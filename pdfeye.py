#!/usr/bin/env python3
"""
PDFEYE - a PDF Malware Analyzer
(c) Roberto Dillon 2026 - Licensed under CC BY-NC 4.0 (see LICENSE)
===================================================================

PDFeye complements an antivirus: it looks inside an unknown PDF and reports
what the document would *do* (run JavaScript, start a program, send data...).

How a file is analysed
----------------------
1. The file is checked for a PDF header.
2. A real PDF parser (pikepdf/qpdf) decodes it. This matters: most of a modern
   PDF is compressed, so searching the raw bytes both misses hidden content and
   "finds" keywords that are only random compressed data.
3. Every object is inspected for actions, scripts and attachments, and we work
   out what TRIGGERS each action. A script that runs by itself when the document
   opens is much more interesting than one attached to a button.
4. Optionally, YARA rules are run on the raw file and on its decoded content.
5. Each finding has a severity. Severities are added up into a score, and the
   score gives the verdict.

Normal PDF features (compression, links, forms, bookmarks, opening at a given
page) are never suspicious by themselves.

Dependencies:
    pip install -r requirements.txt

Usage examples:
    python pdfeye.py document.pdf
    python pdfeye.py suspicious.pdf --yara pdf_yara_rules.yar
    python pdfeye.py ./pdfs --batch --json --output results.json
    python pdfeye.py ./documents --batch --recursive --quiet --output results.json

Exit codes:
    0   nothing suspicious in any file
    1   at least one file is suspicious or high risk
    2   something could not be analysed (or the command line was wrong)
    130 interrupted by the user

Version: 3.3
"""

import argparse
import io
import json
import math
import re
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple
from urllib.parse import urlsplit

# pikepdf is mandatory: without a real parser the results are not trustworthy,
# so we stop with a clear message instead of silently running a weaker scan.
try:
    import pikepdf
except ImportError:
    print("Error: pikepdf is required. Install it with: pip install -r requirements.txt",
          file=sys.stderr)
    sys.exit(2)

# YARA is optional: it is only needed when the user passes --yara. PDFeye uses
# YARA-X, the official successor of YARA: unlike the older yara-python, it can be
# installed on Windows with any recent Python version without a C compiler.
try:
    import yara_x
    YARA_AVAILABLE = True
except ImportError:
    YARA_AVAILABLE = False

VERSION = "3.3"


# =============================================================================
# Scoring
# =============================================================================
# Severity levels and what they mean:
#   info    normal PDF feature, shown for context only
#   low     slightly unusual, common in legitimate files
#   medium  worth a human look
#   high    behaviour typical of malicious PDFs
SEVERITY_POINTS = {"info": 0, "low": 1, "medium": 4, "high": 10}

# "Low" findings together can never add more than this. It keeps a pile of
# harmless oddities below SUSPICIOUS_THRESHOLD, which was a major source of false
# positives in version 2.0.
MAX_LOW_POINTS = 3

SUSPICIOUS_THRESHOLD = 4   # one medium finding is enough
HIGH_THRESHOLD = 10        # one high finding, or three medium ones

# Verdicts: machine-readable name (used in JSON) -> text shown to the user.
VERDICT_HIGH = "HIGH_RISK"
VERDICT_SUSPICIOUS = "SUSPICIOUS"
VERDICT_CLEAN = "NO_OBVIOUS_THREATS"
VERDICT_FAILED = "NOT_ANALYSED"
VERDICT_TEXT = {
    VERDICT_HIGH: "POTENTIAL HIGH RISK!",
    VERDICT_SUSPICIOUS: "SUSPICIOUS",
    VERDICT_CLEAN: "NO OBVIOUS THREATS DETECTED",
    VERDICT_FAILED: "COULD NOT BE FULLY ANALYSED - DO NOT ASSUME IT IS SAFE",
}


# =============================================================================
# Safety limits
# =============================================================================
# The files we open are hostile by assumption. A tiny "decompression bomb" can
# expand to many gigabytes, so qpdf is told to give up beyond these sizes.
MAX_DECODED_STREAM = 200 * 1024 * 1024
# LZW has no limit setting in qpdf, so we refuse large LZW input ourselves.
MAX_LZW_INPUT = 4 * 1024 * 1024
# Maximum amount of decoded content handed to YARA for one file.
MAX_YARA_BUFFER = 100 * 1024 * 1024

pikepdf.settings.set_qpdf_limits(
    flate_max_memory=MAX_DECODED_STREAM,
    run_length_max_memory=MAX_DECODED_STREAM,
    png_max_memory=MAX_DECODED_STREAM,
    tiff_max_memory=MAX_DECODED_STREAM,
)


# =============================================================================
# Knowledge base: what we look for
# =============================================================================
# File types that run code when opened.
EXECUTABLE_EXTENSIONS = {
    "exe", "com", "scr", "pif", "cpl", "dll", "msi", "msix", "bat", "cmd", "ps1",
    "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "lnk", "jar", "reg", "sh",
    "command", "app", "apk", "chm", "iso", "img", "vhd", "settingcontent-ms",
}
# Office formats that can carry macros.
MACRO_EXTENSIONS = {"docm", "dotm", "xlsm", "xltm", "xlsb", "xlam", "pptm", "ppsm", "potm"}
# Containers: legitimate, but their content is not inspected by PDFeye.
ARCHIVE_EXTENSIONS = {"zip", "rar", "7z", "gz", "tar", "cab", "ace"}

# Programs commonly abused to download or start malware.
COMMAND_INTERPRETERS = re.compile(
    r"\b(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin)"
    r"(\.exe)?\b|/bin/(ba|z)?sh\b", re.IGNORECASE)

# URL shorteners hide the real destination of a link.
URL_SHORTENERS = {"bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "cutt.ly",
                  "rebrand.ly", "rb.gy", "t.ly"}

# JavaScript that is malicious wherever it appears: (pattern, explanation).
JS_HIGH_RISK = [
    (re.compile(r"Collab\s*\.\s*(collectEmailInfo|getIcon)|media\s*\.\s*newPlayer"
                r"|spell\s*\.\s*customDictionaryOpen", re.I),
     "calls an Acrobat function known for being exploited"),
    # A normal printf uses small widths ("%.2f"); exploits use enormous ones.
    (re.compile(r"util\s*\.\s*printf\s*\(\s*[\"']%\d{4,}", re.I),
     "calls util.printf with a huge field width (known exploit technique)"),
    (re.compile(r"exportDataObject\s*\([^)]{0,300}nLaunch\s*:\s*[12]", re.I),
     "extracts an attachment and opens it"),
    (re.compile(r"(?:%u[0-9a-f]{4}\s*){8,}|(?:\\u(?:0c0c|9090|0a0a)){2,}", re.I),
     "contains encoded binary data typical of shellcode"),
]
# Functions used to hide code. One alone can be legitimate; two or more in the
# same script are the usual recipe for obfuscated malware.
JS_OBFUSCATION = {
    "eval": re.compile(r"\beval\s*\(", re.I),
    "unescape": re.compile(r"\bunescape\s*\(", re.I),
    "String.fromCharCode": re.compile(r"String\s*\.\s*fromCharCode", re.I),
    "long encoded text": re.compile(r"(?<![A-Za-z0-9+/=%])[A-Za-z0-9+/=%]{2000,}|(?:\\x[0-9a-f]{2}){40,}", re.I),
}
# Functions that contact the network or open a web page.
JS_NETWORK = re.compile(
    r"app\s*\.\s*launchURL|\bgetURL\s*\(|SOAP\s*\.\s*(request|connect)|Net\s*\.\s*HTTP"
    r"|\bsubmitForm\s*\(|\bmailMsg\s*\(|\bmailDoc\s*\(", re.I)
# Scripts that are harmless as a WHOLE: a print command, or only the standard
# Acrobat field-formatting helpers (AFNumber_Format, AFDate_Keystroke...).
# fullmatch() is always used, so extra code after them is never ignored.
JS_TRIVIAL = re.compile(
    r"\s*(?:(?:this\.)?print\([^()]*\)\s*;?\s*"
    r"|AF[A-Za-z_]+\([^()]*\)\s*;?\s*)+")
# Longer scripts are never treated as trivial. The limit also stops a hostile
# file from making the expression above extremely slow.
JS_TRIVIAL_MAX_LENGTH = 2000

# Events (keys of an /AA "additional actions" dictionary) that fire without the
# user doing anything beyond reading, closing, saving or printing the document.
# Other events (mouse, keyboard, field changes) need user interaction.
AUTOMATIC_EVENTS = {"/O", "/PO", "/PV", "/PC", "/PI", "/WC", "/WS", "/DS", "/WP", "/DP"}

# PDF names that matter for security. Writing one with #xx codes (for example
# /J#61vaScript) is legal but has no purpose other than hiding from scanners.
SENSITIVE_NAMES = {"JavaScript", "JS", "OpenAction", "AA", "Launch", "EmbeddedFile",
                   "EmbeddedFiles", "SubmitForm", "ImportData", "URI", "XFA", "RichMedia",
                   "GoToR", "GoToE", "Action", "ObjStm"}
ESCAPED_NAME = re.compile(rb"/([^\s/<>\[\](){}%]*#[0-9A-Fa-f]{2}[^\s/<>\[\](){}%]*)")


# =============================================================================
# Small helpers
# =============================================================================
def printable(text: Any, limit: int = 160) -> str:
    """
    Make text taken from a PDF safe to print, and shorten it.

    An attacker controls this text. Control characters could rewrite the
    terminal and hide a finding, so anything unprintable becomes a dot. Line
    breaks and tabs become spaces, which keeps scripts readable.
    """
    text = "".join(c if c.isprintable() else " " if c.isspace() else "."
                   for c in str(text)[:limit * 4])
    text = re.sub(r"\.{4,}", " ... ", re.sub(r"\s+", " ", text)).strip()
    return text if len(text) <= limit else text[:limit - 3] + "..."


def file_extension(name: str) -> str:
    """Return the lower-case extension of a file name, without the dot."""
    # Windows ignores trailing dots and spaces, so "a.exe. " is still an .exe.
    base = re.split(r"[\\/]", name.strip().rstrip(". \"'"))[-1]
    return base.rsplit(".", 1)[1].lower() if "." in base else ""


def is_network_path(target: str) -> bool:
    """
    True for Windows network paths such as \\\\server\\share or file://server/.

    Opening one makes Windows contact that server and can leak the user's
    password hash.
    """
    target = target.strip()
    return bool(re.match(r"(\\\\|//)[^\\/]+[\\/]|file:/{2}[^/]+/|file:/{4,}[^/]+", target, re.I))


def calculate_entropy(data: bytes) -> float:
    """
    Calculate the Shannon entropy of data (0 = constant, 8 = random).

    Shown for information only. Almost every PDF is compressed and therefore
    has high entropy, so it says nothing about risk and is not scored.
    """
    if not data:
        return 0.0
    total = len(data)
    return round(-sum(n / total * math.log2(n / total) for n in Counter(data).values()), 3)


def bytes_outside_streams(data: bytes) -> bytes:
    """
    Return the file without the content of its streams.

    Streams hold compressed data where any short keyword appears by chance.
    What remains is the readable structure of the PDF.
    """
    parts, position = [], 0
    while True:
        start = data.find(b"stream", position)
        end = data.find(b"endstream", start + 6) if start != -1 else -1
        if end == -1:
            parts.append(data[position:])
            return b"\n".join(parts)
        parts.append(data[position:start])
        position = end + len(b"endstream")


def get_text(value: Any) -> str:
    """Convert a PDF string or name to text ('' when missing or not text)."""
    return str(value) if isinstance(value, (str, pikepdf.String, pikepdf.Name)) else ""


def is_dict(value: Any) -> bool:
    """True for PDF dictionaries, including the dictionary part of a stream."""
    return isinstance(value, (pikepdf.Dictionary, pikepdf.Stream))


def stream_filters(stream: pikepdf.Stream) -> List[str]:
    """Return the names of the filters (compression/encoding) of a stream."""
    value = stream.get("/Filter")
    if isinstance(value, pikepdf.Array):
        return [str(item) for item in value]
    return [str(value)] if value is not None else []


def decode_stream(stream: pikepdf.Stream) -> bytes:
    """
    Return the decoded content of a stream, respecting the safety limits.

    Raises:
        ValueError or pikepdf.PdfError: if the content cannot be decoded
    """
    if any(name in ("/LZWDecode", "/LZW") for name in stream_filters(stream)):
        if len(stream.read_raw_bytes()) > MAX_LZW_INPUT:
            raise ValueError("LZW stream is too large to decode safely")
    return stream.read_bytes()


# =============================================================================
# Results
# =============================================================================
class PDFAnalysisResult:
    """Everything we learned about one file, including its score and verdict."""

    def __init__(self, file_path: str):
        self.file_path = file_path
        self.is_pdf = False
        self.file_size = 0
        self.entropy = 0.0
        self.findings: List[Dict[str, Any]] = []
        self.yara_matches: List[Dict[str, Any]] = []
        self.analysis_timestamp = time.time()
        # errors:   part of the analysis failed, so "clean" cannot be claimed
        # warnings: worth knowing, but the main checks were completed
        self.errors: List[str] = []
        self.warnings: List[str] = []

    def add(self, finding_id: str, severity: str, title: str, reason: str,
            evidence: str = "", location: str = "") -> None:
        """
        Record a finding.

        The same finding is often repeated many times in a file (100 links, 50
        form scripts). Repetitions are merged and counted, never scored again.

        Args:
            finding_id: Stable identifier, useful when processing the JSON
            severity: "info", "low", "medium" or "high"
            title: What was found
            reason: Why it matters, in plain words
            evidence: Extract from the PDF
            location: Where it was found, for example "object 12"
        """
        evidence = printable(evidence)
        for finding in self.findings:
            if finding["id"] == finding_id and finding["severity"] == severity:
                finding["count"] += 1
                # A few examples are enough to investigate.
                if evidence and evidence not in finding["evidence"] and len(finding["evidence"]) < 5:
                    finding["evidence"].append(evidence)
                if location and location not in finding["locations"] and len(finding["locations"]) < 5:
                    finding["locations"].append(location)
                return
        self.findings.append({
            "id": finding_id, "severity": severity, "title": title, "reason": reason,
            "count": 1,
            "evidence": [evidence] if evidence else [],
            "locations": [location] if location else [],
        })

    @property
    def risk_score(self) -> int:
        """
        Score of THIS file only.

        Version 2.0 used a global variable, so in batch mode every file
        inherited the points of the files scanned before it.
        """
        severities = [f["severity"] for f in self.findings]
        severities += [m["severity"] for m in self.yara_matches]
        low = min(severities.count("low") * SEVERITY_POINTS["low"], MAX_LOW_POINTS)
        return low + sum(SEVERITY_POINTS[s] for s in severities if s != "low")

    @property
    def verdict(self) -> str:
        """
        Translate the score into a verdict.

        A failed analysis is never reported as clean, but it does not hide a
        threat that was found before the failure.
        """
        if self.risk_score >= HIGH_THRESHOLD:
            return VERDICT_HIGH
        if self.risk_score >= SUSPICIOUS_THRESHOLD:
            return VERDICT_SUSPICIOUS
        return VERDICT_FAILED if self.errors else VERDICT_CLEAN

    def has_suspicious_content(self) -> bool:
        """True when a person should look at this file."""
        return self.verdict in (VERDICT_HIGH, VERDICT_SUSPICIOUS)

    def to_dict(self) -> Dict[str, Any]:
        """Convert the result to a dictionary, ready to be saved as JSON."""
        return {
            "file_path": self.file_path,
            "file_size": self.file_size,
            "is_pdf": self.is_pdf,
            "verdict": self.verdict,
            "risk_score": self.risk_score,
            "entropy": self.entropy,
            "findings": self.findings,
            "yara_matches": self.yara_matches,
            "analysis_timestamp": self.analysis_timestamp,
            "errors": self.errors,
            "warnings": self.warnings,
        }


# =============================================================================
# Structural analysis
# =============================================================================
class StructureInspector:
    """
    Inspects the decoded objects of one PDF and reports what they can do.

    It works in two phases:
      1. collect(): visit every object, listing the actions, the attachments,
         and the event that triggers each action.
      2. evaluate(): judge each action, now that its trigger is known.
    """

    def __init__(self, pdf: pikepdf.Pdf, result: PDFAnalysisResult):
        self.pdf = pdf
        self.result = result
        # Actions are identified by a key: (object number, path inside it).
        # The same action can be met twice (once through its trigger and once
        # while visiting all objects) and the key avoids counting it twice.
        self.actions: Dict[Tuple, Any] = {}
        self.automatic: Dict[Tuple, str] = {}   # action key -> automatic trigger
        self.attachments: Dict[Tuple, Tuple[str, Any]] = {}  # key -> (name, stream)
        self.scripts: List[str] = []            # decoded JavaScript, reused by YARA

    def inspect(self) -> None:
        """Run the complete structural analysis."""
        self.collect()
        self.evaluate()

    # ----- phase 1: collection ------------------------------------------------
    @staticmethod
    def key_of(value: Any, parent_key: Tuple, name: str) -> Tuple:
        """Identify a value: by object number if it has one, else by position."""
        if getattr(value, "is_indirect", False):
            return (value.objgen, "")
        return (parent_key[0], parent_key[1] + name)

    def collect(self) -> None:
        """Visit every object of the file, including those in object streams."""
        for obj in self.pdf.objects:
            # Plain numbers and booleans can be objects too: nothing to inspect.
            if not isinstance(obj, (pikepdf.Array, pikepdf.Dictionary, pikepdf.Stream)):
                continue
            try:
                self.visit(obj, (obj.objgen, ""))
            except Exception as error:
                # One broken object must not stop the analysis of the others.
                self.result.errors.append(f"Could not inspect an object: {printable(error)}")
        try:
            self.collect_document_scripts()
        except Exception as error:
            self.result.errors.append(f"Could not read document scripts: {printable(error)}")

    def visit(self, root: Any, root_key: Tuple) -> None:
        """
        Visit an object and everything nested directly inside it.

        References to other objects are not followed: collect() reaches those on
        its own, and not following them makes endless loops impossible. An
        explicit stack is used so deep nesting cannot exhaust Python's recursion.
        """
        stack = [(root, root_key)]
        while stack:
            value, key = stack.pop()
            if isinstance(value, pikepdf.Array):
                children = [(f"[{i}]", child) for i, child in enumerate(value)]
            elif is_dict(value):
                children = list(value.items())
                self.examine_dictionary(value, key)
            else:
                continue
            for name, child in children:
                if not getattr(child, "is_indirect", False):
                    stack.append((child, self.key_of(child, key, name)))

    def examine_dictionary(self, item: Any, key: Tuple) -> None:
        """Check one dictionary for actions, triggers, attachments and media."""
        # An action has a type (/S). A /JS entry is accepted on its own because
        # tolerant readers may still run a malformed action.
        action_type = get_text(item.get("/S"))
        if "/JS" in item or action_type in ("/JavaScript", "/Launch", "/URI", "/SubmitForm",
                                            "/ImportData", "/GoToR", "/GoToE"):
            self.actions.setdefault(key, item)

        # /OpenAction runs when the document opens. It is often just an array
        # meaning "start at this page", which is not an action and is ignored.
        opening = item.get("/OpenAction")
        if is_dict(opening):
            self.mark_automatic(opening, self.key_of(opening, key, "/OpenAction"),
                                "when the document is opened")

        # /AA maps events to actions.
        events = item.get("/AA")
        if is_dict(events):
            events_key = self.key_of(events, key, "/AA")
            is_page = get_text(item.get("/Type")) == "/Page"
            for event, action in events.items():
                # /C means "page closed" on a page but "calculate" on a field.
                if event in AUTOMATIC_EVENTS or (event == "/C" and is_page):
                    if is_dict(action):
                        self.mark_automatic(action, self.key_of(action, events_key, event),
                                            f"on event {event}, without a click")

        # A file specification with /EF carries an attachment and its name.
        embedded = item.get("/EF")
        if is_dict(embedded):
            name = get_text(item.get("/UF")) or get_text(item.get("/F"))
            embedded_key = self.key_of(embedded, key, "/EF")
            for entry, stream in embedded.items():
                if isinstance(stream, pikepdf.Stream):
                    self.attachments[self.key_of(stream, embedded_key, entry)] = (name, stream)
        # Attachments without a file specification still deserve a look.
        if isinstance(item, pikepdf.Stream) and get_text(item.get("/Type")) == "/EmbeddedFile":
            self.attachments.setdefault(key, ("", item))

        if get_text(item.get("/Subtype")) in ("/RichMedia", "/Flash"):
            self.result.add("rich_media", "low", "Rich media / Flash content",
                            "Obsolete feature that was often exploited in old readers.",
                            location=self.location(key))
        if "/XFA" in item:
            self.examine_xfa(item.get("/XFA"), key)

    def mark_automatic(self, action: Any, key: Tuple, trigger: str) -> None:
        """Mark an action, and the ones chained to it by /Next, as automatic."""
        stack = [(action, key)]
        seen = set()
        while stack:
            current, current_key = stack.pop()
            if current_key in seen:   # a chain can be a loop
                continue
            seen.add(current_key)
            self.automatic.setdefault(current_key, trigger)
            following = current.get("/Next")
            next_key = self.key_of(following, current_key, "/Next")
            if is_dict(following):
                stack.append((following, next_key))
            elif isinstance(following, pikepdf.Array):
                for i, child in enumerate(following):
                    if is_dict(child):
                        stack.append((child, self.key_of(child, next_key, f"[{i}]")))

    def collect_document_scripts(self) -> None:
        """
        Find document-level scripts: the /Names -> /JavaScript name tree.

        Every script listed there runs when the document is opened.
        """
        names = self.pdf.Root.get("/Names")
        tree = names.get("/JavaScript") if is_dict(names) else None
        if not is_dict(tree):
            return
        names_key = self.key_of(names, (self.pdf.Root.objgen, ""), "/Names")
        stack = [(tree, self.key_of(tree, names_key, "/JavaScript"))]
        seen = set()
        while stack:
            node, key = stack.pop()
            if key in seen or not is_dict(node):
                continue
            seen.add(key)
            # /Names is a flat list [name1, action1, name2, action2, ...]
            # and /Kids points to further branches of the tree.
            for entry, handler in (("/Names", "action"), ("/Kids", "branch")):
                items = node.get(entry)
                if not isinstance(items, pikepdf.Array):
                    continue
                items_key = self.key_of(items, key, entry)
                for i, child in enumerate(items):
                    if not is_dict(child):
                        continue
                    child_key = self.key_of(child, items_key, f"[{i}]")
                    if handler == "branch":
                        stack.append((child, child_key))
                    else:
                        self.mark_automatic(child, child_key, "when the document is opened")

    def examine_xfa(self, xfa: Any, key: Tuple) -> None:
        """
        Check an XFA form (an XML form stored inside the PDF).

        XFA itself is legitimate, so only the content of its scripts is judged.
        """
        location = self.location(key)
        self.result.add("xfa_form", "info", "XFA form", "XML-based form.", location=location)
        # XFA is one stream, or a list alternating part names and streams.
        parts = list(xfa) if isinstance(xfa, pikepdf.Array) else [xfa]
        xml = []
        for part in parts:
            if isinstance(part, pikepdf.Stream):
                try:
                    xml.append(decode_stream(part))
                except Exception as error:
                    self.result.errors.append(f"Could not decode an XFA part: {printable(error)}")
        text = b"".join(xml).decode("utf-8", errors="replace")
        # Text after the last closing tag is dropped: thousands of unclosed
        # <script> tags would otherwise make the search extremely slow.
        text = text[:text.lower().rfind("</script") + len("</script")]
        for script in re.findall(r"<script\b[^<>]*>(.*?)</script", text, re.S | re.I):
            self.scripts.append(script)
            self.judge_script_content(script, False, location)

    @staticmethod
    def location(key: Tuple) -> str:
        """Describe where something is, so that it can be found with other tools."""
        return f"object {key[0][0]}"

    # ----- phase 2: evaluation ------------------------------------------------
    def evaluate(self) -> None:
        """Judge every collected action and attachment."""
        handlers = {
            "/Launch": self.judge_launch,
            "/URI": self.judge_link,
            "/SubmitForm": self.judge_submit,
            "/ImportData": self.judge_import,
            "/GoToR": self.judge_remote_document,
            "/GoToE": self.judge_remote_document,
        }
        for key, action in self.actions.items():
            trigger = self.automatic.get(key)
            try:
                if "/JS" in action:
                    self.judge_javascript(action, trigger, self.location(key))
                handler = handlers.get(get_text(action.get("/S")))
                if handler:
                    handler(action, trigger, self.location(key))
            except Exception as error:
                self.result.errors.append(
                    f"Could not evaluate an action in {self.location(key)}: {printable(error)}")
        for key, (name, stream) in self.attachments.items():
            self.judge_attachment(name, stream, self.location(key))

    def judge_javascript(self, action: Any, trigger: Optional[str], location: str) -> None:
        """Judge a JavaScript action by its trigger and by its content."""
        source = action.get("/JS")
        if isinstance(source, pikepdf.Stream):
            data = decode_stream(source)
            # Scripts are often UTF-16, announced by a byte order mark.
            encoding = "utf-16" if data[:2] in (b"\xfe\xff", b"\xff\xfe") else "latin-1"
            script = data.decode(encoding, errors="replace")
        else:
            script = get_text(source)
        if not script.strip():
            return
        self.scripts.append(script)

        if len(script) <= JS_TRIVIAL_MAX_LENGTH and JS_TRIVIAL.fullmatch(script):
            self.result.add("javascript_trivial", "info", "Harmless JavaScript",
                            "Only prints the document or formats form fields.", script, location)
            return
        if trigger:
            self.result.add("javascript_automatic", "medium", "JavaScript that runs by itself",
                            f"Runs {trigger}. Rare in ordinary documents, common in malware.",
                            script, location)
        else:
            self.result.add("javascript_interactive", "low", "JavaScript",
                            "Runs only after user interaction, typical of interactive forms.",
                            script, location)
        self.judge_script_content(script, bool(trigger), location)

    def judge_script_content(self, script: str, automatic: bool, location: str) -> None:
        """Look for exploits, obfuscation and network access in a script."""
        for number, (pattern, explanation) in enumerate(JS_HIGH_RISK):
            match = pattern.search(script)
            if match:
                self.result.add(f"javascript_exploit_{number}", "high", "Dangerous JavaScript",
                                f"The script {explanation}.", match.group(), location)
        hiding = [name for name, pattern in JS_OBFUSCATION.items() if pattern.search(script)]
        if len(hiding) >= 2:
            self.result.add("javascript_obfuscated", "high", "Obfuscated JavaScript",
                            "Combines several techniques used to hide code.",
                            ", ".join(hiding), location)
        elif hiding:
            self.result.add("javascript_dynamic", "medium" if automatic else "low",
                            "JavaScript that builds code or data at run time",
                            "Sometimes legitimate, but also used to hide code.",
                            hiding[0], location)
        match = JS_NETWORK.search(script)
        if match:
            self.result.add("javascript_network", "medium" if automatic else "low",
                            "JavaScript that contacts the network",
                            "Can send data or open a web page.", match.group(), location)

    def judge_launch(self, action: Any, trigger: Optional[str], location: str) -> None:
        """Judge an action that opens another file or program."""
        # The target is in /F, or in the Windows-specific /Win dictionary where
        # /P holds the command line parameters.
        target, parameters = self.target_of(action), ""
        windows = action.get("/Win")
        if is_dict(windows):
            target = target or get_text(windows.get("/F"))
            parameters = get_text(windows.get("/P"))
        command = f"{target} {parameters}".strip()
        extension = file_extension(target)
        # "www.example.com" is a badly written link, not a .com program.
        is_web = bool(re.match(r"https?:|www\.", target, re.I))
        if not is_web and (extension in EXECUTABLE_EXTENSIONS or COMMAND_INTERPRETERS.search(command)):
            self.result.add("launch_program", "high", "Starts a program",
                            f"Runs {trigger or 'when clicked'}. Documents have no reason to do this.",
                            command, location)
        elif is_network_path(target):
            self.result.add("launch_network", "high" if trigger else "medium",
                            "Opens a file from a network server",
                            "Can run remote content or leak the Windows password hash.",
                            command, location)
        elif trigger or parameters:
            self.result.add("launch_automatic", "medium", "Opens another file",
                            f"Runs {trigger or 'when clicked, with parameters'}.", command, location)
        else:
            self.result.add("launch_document", "low", "Link to another local file",
                            "Common in document collections; needs a click.", command, location)

    def judge_link(self, action: Any, trigger: Optional[str], location: str) -> None:
        """Judge a web link. Links are normal: only unusual ones are reported."""
        url = get_text(action.get("/URI")).strip()
        self.result.add("links", "info", "Web links", "Normal feature.", url, location)
        if trigger:
            self.result.add("link_automatic", "medium", "Opens a web page by itself",
                            f"Runs {trigger}.", url, location)
        if is_network_path(url):
            # Company documents often contain leftover links to internal servers.
            self.result.add("link_network", "high" if trigger else "low",
                            "Link to a network server",
                            "Can leak the Windows password hash.", url, location)
        try:
            parts = urlsplit(url)
            host = (parts.hostname or "").lower()
        except ValueError:   # malformed URL
            return
        # .com, .js, .app and .sh are left out: they are common in normal URLs.
        if parts.scheme in ("http", "https", "ftp") and \
                file_extension(parts.path) in EXECUTABLE_EXTENSIONS - {"com", "js", "app", "sh"}:
            self.result.add("link_executable", "medium", "Link that downloads a program",
                            "Check that the source is trustworthy.", url, location)
        if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
            self.result.add("link_ip", "low", "Link to a numeric address",
                            "Legitimate sites normally use a name.", url, location)
        if host in URL_SHORTENERS:
            self.result.add("link_shortened", "low", "Shortened link",
                            "The real destination is hidden.", url, location)

    def judge_submit(self, action: Any, trigger: Optional[str], location: str) -> None:
        """Judge an action that sends the form content to a server."""
        target = self.target_of(action)
        if trigger:
            self.result.add("submit_automatic", "high", "Sends data by itself",
                            f"Runs {trigger}, without consent.", target, location)
        else:
            self.result.add("submit_form", "info", "Form with a submit button",
                            "Normal, but check the destination before using it.", target, location)

    def judge_import(self, action: Any, trigger: Optional[str], location: str) -> None:
        """Judge an action that loads form data from another file."""
        self.result.add("import_data", "medium" if trigger else "low", "Imports data from a file",
                        f"Runs {trigger or 'after user interaction'}.",
                        self.target_of(action), location)

    def judge_remote_document(self, action: Any, trigger: Optional[str], location: str) -> None:
        """Judge an action that opens another PDF. Only network paths matter."""
        target = self.target_of(action)
        if is_network_path(target):
            self.result.add("remote_document", "high" if trigger else "low",
                            "Opens a document from a network server",
                            "Can leak the Windows password hash.", target, location)

    @staticmethod
    def target_of(action: Any) -> str:
        """Return the target of an action: a string or a file specification."""
        target = action.get("/F")
        if is_dict(target):
            return get_text(target.get("/UF")) or get_text(target.get("/F"))
        return get_text(target)

    def judge_attachment(self, name: str, stream: pikepdf.Stream, location: str) -> None:
        """
        Judge an embedded file by its name AND by its first bytes.

        Checking the content exposes programs disguised as "invoice.jpg".
        """
        head = b""
        try:
            head = decode_stream(stream)
        except Exception as error:
            self.result.errors.append(f"Could not decode an attachment: {printable(error)}")
        extension = file_extension(name)
        # "MZ" alone is only two letters, so the DOS stub text is required too.
        is_program = (head.startswith(b"MZ") and b"This program" in head[:1024]) \
            or head.startswith((b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"))
        label = name or "(no name)"
        if is_program or extension in EXECUTABLE_EXTENSIONS:
            self.result.add("attachment_program", "high", "Program hidden in the document",
                            "The attached file runs code when opened.", label, location)
        elif extension in MACRO_EXTENSIONS or b"vbaProject.bin" in head:
            self.result.add("attachment_macros", "medium", "Attached Office file with macros",
                            "Macros are a common way to deliver malware.", label, location)
        elif extension in ARCHIVE_EXTENSIONS:
            self.result.add("attachment_archive", "low", "Attached archive",
                            "Its content is not inspected by PDFeye.", label, location)
        else:
            self.result.add("attachment", "info", "Attached file",
                            "Normal feature, e.g. in electronic invoices.", label, location)


# =============================================================================
# YARA
# =============================================================================
class YaraScanner:
    """Compiles a YARA rules file once and uses it on every PDF."""

    def __init__(self, rules_file: str):
        """
        Compile the rules.

        Raises:
            RuntimeError: if YARA is missing or the rules cannot be used. The
                program stops, so a wrong path cannot look like a clean scan.
        """
        if not YARA_AVAILABLE:
            raise RuntimeError("yara-x is not installed. Run: pip install yara-x")
        if not Path(rules_file).is_file():
            raise RuntimeError(f"YARA rules file not found: {rules_file}")
        try:
            compiler = yara_x.Compiler()
            # Lets a rules file 'include' others stored next to it.
            compiler.add_include_dir(str(Path(rules_file).resolve().parent))
            compiler.add_source(Path(rules_file).read_text(encoding="utf-8-sig"),
                                origin=str(rules_file))
            self.rules = compiler.build()
        except (yara_x.CompileError, UnicodeDecodeError) as error:
            raise RuntimeError(f"Invalid YARA rules: {error}") from error

    def scan(self, *buffers: bytes) -> List[Dict[str, Any]]:
        """
        Run the rules on each buffer and merge the matches by rule name.

        A rule's 'severity' metadata (info, low, medium, high) decides its
        points. Rules without a valid one count as medium: the user chose them,
        so a match deserves a look.
        """
        matches: Dict[str, Dict[str, Any]] = {}
        scanner = yara_x.Scanner(self.rules)
        scanner.set_timeout(60)   # seconds, against files built to be slow
        for buffer in buffers:
            for match in scanner.scan(buffer).matching_rules:
                # Metadata is a list of (name, value) pairs.
                metadata = dict(match.metadata)
                severity = str(metadata.get("severity", "")).lower()
                matches.setdefault(match.identifier, {
                    "rule_name": match.identifier,
                    "severity": severity if severity in SEVERITY_POINTS else "medium",
                    "metadata": {k: v if isinstance(v, (int, str)) else str(v)
                                 for k, v in metadata.items()},
                    "tags": list(match.tags),
                    # YARA-X lists every string of the rule: keep those found.
                    "strings": [{"identifier": p.identifier, "instances": len(p.matches)}
                                for p in match.patterns if p.matches],
                })
        return list(matches.values())


def decoded_view(pdf: pikepdf.Pdf, scripts: List[str], result: PDFAnalysisResult) -> bytes:
    """
    Build a decompressed version of the PDF for YARA.

    Without it, rules could not see anything stored in a compressed stream. The
    text starts with %PDF- so that rules checking the header also work here.
    Images and fonts are left out: they are large binary data in which short
    patterns match by chance.
    """
    parts, size, skipped = [b"%PDF-1.7 (decoded by PDFeye)"], 0, 0
    # Scripts first: they matter most, and here they are in plain text even if
    # the PDF stores them as UTF-16 or hexadecimal.
    for script in scripts:
        parts.append(script.encode("utf-8", errors="replace"))
        size += len(parts[-1])
    for obj in pdf.objects:
        if size > MAX_YARA_BUFFER:
            result.warnings.append("Very large file: YARA saw only part of the decoded content")
            break
        try:
            if isinstance(obj, pikepdf.Stream):
                parts.append(pikepdf.Dictionary(dict(obj.items())).unparse())
                is_font = "/Length1" in obj or "/Length2" in obj or "/Length3" in obj \
                    or get_text(obj.get("/Subtype")) in ("/Type1C", "/CIDFontType0C", "/OpenType")
                if get_text(obj.get("/Subtype")) != "/Image" and not is_font:
                    parts.append(decode_stream(obj))
            elif isinstance(obj, pikepdf.Object):
                parts.append(obj.unparse())
        except Exception:
            skipped += 1
            continue
        size += len(parts[-1])
    if skipped:
        result.warnings.append(f"YARA could not see {skipped} damaged or unsupported object(s)")
    return b"\n".join(parts)


# =============================================================================
# Analyzer
# =============================================================================
class PDFAnalyzer:
    """Runs all the checks on one file or on a directory."""

    def __init__(self, yara_rules_file: Optional[str] = None, builtin_checks: bool = True):
        """
        Args:
            yara_rules_file: Optional YARA rules to use
            builtin_checks: Whether to run PDFeye's own structural checks
        """
        self.yara_scanner = YaraScanner(yara_rules_file) if yara_rules_file else None
        self.builtin_checks = builtin_checks

    def analyze_file(self, file_path: str) -> PDFAnalysisResult:
        """
        Analyse one file. Problems are stored in the result, never raised, so
        that one bad file cannot interrupt a batch.
        """
        result = PDFAnalysisResult(str(file_path))
        try:
            # The file is read once and every check uses the same bytes.
            data = Path(file_path).read_bytes()
        except OSError as error:
            result.errors.append(f"Cannot read file: {error.strerror or error}")
            return result
        result.file_size = len(data)
        result.entropy = calculate_entropy(data)

        # Readers accept a header anywhere in the first 1024 bytes, so we do too.
        header = data[:1024].find(b"%PDF-")
        result.is_pdf = header != -1
        if not result.is_pdf:
            result.errors.append("Not a PDF file (no %PDF- header)")
            return result

        if self.builtin_checks:
            self.check_raw_file(data, header, result)

        buffers = [data]
        try:
            with pikepdf.open(io.BytesIO(data)) as pdf:
                if pdf.is_encrypted:
                    result.add("encrypted", "info", "Encrypted, but opens without a password",
                               "Often used to restrict printing or copying.")
                # The inspector also collects the scripts that YARA will read.
                # Without built-in checks its findings go to a throw-away result.
                target = result if self.builtin_checks else PDFAnalysisResult("")
                inspector = StructureInspector(pdf, target)
                inspector.inspect()
                if self.yara_scanner:
                    buffers.append(decoded_view(pdf, inspector.scripts, result))
        except pikepdf.PasswordError:
            result.errors.append("Password required: the content cannot be inspected")
        except Exception as error:
            # The text before the last ":" is an internal name, not useful.
            result.errors.append(f"Damaged PDF: {printable(str(error).split('>: ')[-1])}")

        # Even if parsing failed, the rules can still check the raw file.
        if self.yara_scanner:
            try:
                result.yara_matches = self.yara_scanner.scan(*buffers)
            except (yara_x.ScanError, yara_x.TimeoutError) as error:
                result.errors.append(f"YARA scan failed: {printable(error)}")
        return result

    @staticmethod
    def check_raw_file(data: bytes, header: int, result: PDFAnalysisResult) -> None:
        """
        Checks that need the original bytes, because parsing hides these tricks.
        """
        # A file that is both a program and a PDF is built to fool scanners.
        if header > 0 and data.startswith((b"MZ", b"\x7fELF")):
            result.add("polyglot", "high", "File is both a program and a PDF",
                       "Built to be treated differently by different software.")
        elif header > 0 and data.startswith((b"PK\x03\x04", b"Rar!")):
            result.add("polyglot", "medium", "File is both an archive and a PDF",
                       "Built to be treated differently by different software.")

        # Security-related names written with #xx codes.
        for match in ESCAPED_NAME.finditer(bytes_outside_streams(data)):
            decoded = re.sub(rb"#([0-9A-Fa-f]{2})",
                             lambda code: bytes([int(code.group(1), 16)]), match.group(1))
            if decoded.decode("latin-1") in SENSITIVE_NAMES:
                result.add("escaped_name", "high", "Disguised PDF keyword",
                           "Written with codes that only serve to avoid detection.", match.group().decode("latin-1"))

    def analyze_directory(self, directory_path: str,
                          recursive: bool = False) -> Iterator[PDFAnalysisResult]:
        """
        Analyse every .pdf file of a directory, one at a time.

        Progress goes to standard error, so that it never mixes with JSON.
        """
        directory = Path(directory_path)
        if not directory.is_dir():
            raise ValueError(f"Directory not found: {directory_path}")
        candidates = directory.rglob("*") if recursive else directory.glob("*")
        # Comparing in lower case also finds ".PDF" on Linux and macOS.
        files = sorted(p for p in candidates if p.suffix.lower() == ".pdf" and p.is_file())
        if not files:
            raise ValueError(f"No PDF files found in {directory_path}")
        for number, path in enumerate(files, 1):
            print(f"Analyzing {number}/{len(files)}: {printable(path.name)}", file=sys.stderr)
            yield self.analyze_file(str(path))


# =============================================================================
# Output
# =============================================================================
def format_result(result: PDFAnalysisResult) -> str:
    """Write a result as text, for the console and for .txt reports."""
    lines = [
        f"=== Analysis Results: {printable(result.file_path, 500)} ===",
        f"Valid PDF: {'Yes' if result.is_pdf else 'No'}",
        f"File Size: {result.file_size:,} bytes",
        f"Entropy: {result.entropy}/8.0 (information only)",
    ]
    order = ["high", "medium", "low", "info"]
    scored = sorted((f for f in result.findings if f["severity"] != "info"),
                    key=lambda f: order.index(f["severity"]))
    if scored:
        lines.append("Findings:")
        for finding in scored:
            times = f" (x{finding['count']})" if finding["count"] > 1 else ""
            lines.append(f"  [{finding['severity'].upper()}] {finding['title']}{times}")
            lines.append(f"      Why: {finding['reason']}")
            if finding["evidence"]:
                lines.append(f"      Evidence: {finding['evidence'][0]}")
            if finding["locations"]:
                lines.append(f"      Where: {', '.join(finding['locations'])}")
    if result.yara_matches:
        lines.append("YARA matches:")
        for match in result.yara_matches:
            description = printable(match["metadata"].get("description", ""))
            lines.append(f"  [{match['severity'].upper()}] {match['rule_name']}"
                         + (f": {description}" if description else ""))
    normal = [f"{f['title']} (x{f['count']})" for f in result.findings if f["severity"] == "info"]
    if normal:
        lines.append(f"Normal features present: {', '.join(normal)}")
    lines += [f"Error: {error}" for error in result.errors]
    lines += [f"Warning: {warning}" for warning in result.warnings]
    lines.append(f"Risk score: {result.risk_score}")
    lines.append(f"Assessment: {VERDICT_TEXT[result.verdict]}")
    return "\n".join(lines) + "\n"


def format_summary(results: List[PDFAnalysisResult]) -> str:
    """Write the totals of a batch."""
    totals = Counter(result.verdict for result in results)
    return (f"Batch complete: {len(results)} files - {totals[VERDICT_HIGH]} high risk, "
            f"{totals[VERDICT_SUSPICIOUS]} suspicious, {totals[VERDICT_CLEAN]} without obvious "
            f"threats, {totals[VERDICT_FAILED]} not fully analysed")


def format_report(results: List[PDFAnalysisResult], as_json: bool, batch: bool) -> str:
    """Write the complete report, as JSON or as text."""
    if as_json:
        return json.dumps([result.to_dict() for result in results], indent=2)
    report = "\n".join(format_result(result) for result in results)
    return f"{report}\n{format_summary(results)}" if batch else report


# =============================================================================
# Command line
# =============================================================================
def build_parser() -> argparse.ArgumentParser:
    """Define the command line options."""
    parser = argparse.ArgumentParser(
        description="PDFEYE: a PDF Malware Analyzer - (c) Roberto Dillon 2026 - CC BY-NC 4.0",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python pdfeye.py document.pdf
  python pdfeye.py suspicious.pdf --yara pdf_yara_rules.yar
  python pdfeye.py ./pdfs --batch --json --output results.json
  python pdfeye.py ./documents --batch --recursive --quiet --output results.json

Exit codes: 0 = nothing suspicious, 1 = suspicious, 2 = could not analyse
""")
    parser.add_argument("target", help="PDF file, or directory when --batch is used")
    parser.add_argument("--yara", metavar="FILE", help="YARA rules file to use")
    parser.add_argument("--no-strings", action="store_true",
                        help="Skip the built-in checks and use only YARA (requires --yara)")
    parser.add_argument("--batch", action="store_true", help="Analyse every PDF in a directory")
    parser.add_argument("--recursive", action="store_true",
                        help="Include subdirectories (requires --batch)")
    parser.add_argument("--json", action="store_true", help="Produce JSON instead of text")
    parser.add_argument("--output", metavar="FILE",
                        help="Also save the report (JSON if the name ends in .json)")
    parser.add_argument("--quiet", action="store_true",
                        help="No report on the console (requires --output)")
    parser.add_argument("--version", action="version", version=f"PDFeye {VERSION}")
    return parser


def main(arguments: Optional[List[str]] = None) -> int:
    """
    Run the program and return its exit code.

    Args:
        arguments: Command line arguments; by default those given by the user
    """
    parser = build_parser()
    args = parser.parse_args(arguments)
    # Reject combinations that would silently do something else.
    if args.recursive and not args.batch:
        parser.error("--recursive can only be used with --batch")
    if args.quiet and not args.output:
        parser.error("--quiet requires --output")
    if args.no_strings and not args.yara:
        parser.error("--no-strings requires --yara, otherwise nothing would be checked")
    if not args.batch and Path(args.target).is_dir():
        parser.error("the target is a directory: add --batch")

    # Windows consoles may not support every character of a file name. Replace
    # those characters instead of crashing.
    for console in (sys.stdout, sys.stderr):
        if hasattr(console, "reconfigure"):
            console.reconfigure(errors="replace")

    try:
        analyzer = PDFAnalyzer(args.yara, builtin_checks=not args.no_strings)
        if args.batch:
            results = list(analyzer.analyze_directory(args.target, args.recursive))
        else:
            results = [analyzer.analyze_file(args.target)]

        if args.output:
            output = Path(args.output)
            as_json = args.json or output.suffix.lower() == ".json"
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(format_report(results, as_json, args.batch) + "\n",
                              encoding="utf-8", errors="replace")
            print(f"Results saved to {output}", file=sys.stderr)
        if not args.quiet:
            print(format_report(results, args.json, args.batch))
    except KeyboardInterrupt:
        print("\nAnalysis interrupted by user", file=sys.stderr)
        return 130
    except (RuntimeError, ValueError, OSError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2

    if any(result.has_suspicious_content() for result in results):
        return 1
    return 2 if any(result.verdict == VERDICT_FAILED for result in results) else 0


if __name__ == "__main__":
    sys.exit(main())
