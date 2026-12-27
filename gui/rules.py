"""
Checks and saves YARA rules for the editor.

This module has no windows, so it is easy to test.
"""
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Tuple

import pdfeye

# A starting point for new files. It is a working rule, not only a skeleton.
NEW_RULES = '''/*
    What these rules look for, and why.
*/

rule Example_Rule
{
    meta:
        description = "Shown in the results when the rule matches"
        severity = "medium"    // low, medium or high

    strings:
        $pdf = "%PDF-"
        $text = "text to look for" nocase

    condition:
        $pdf in (0..1024) and $text
}
'''


@dataclass
class Problem:
    """An error or a warning found in the rules."""
    message: str
    is_error: bool
    line: int = 0      # 0 when the problem is in another, included file
    start: int = 0     # position in the text, as counted by Qt
    end: int = 0


def qt_position(data: bytes, offset: int) -> int:
    """
    Convert a position in UTF-8 bytes (used by YARA) to one in UTF-16 units (used
    by Qt). They differ as soon as the text contains an accented letter.
    """
    return len(data[:offset].decode("utf-8", errors="ignore").encode("utf-16-le")) // 2


def check(text: str, folder: Optional[Path] = None) -> Tuple[List[Problem], int]:
    """
    Check rules without saving them.

    Args:
        text: The rules
        folder: Where 'include' looks for other files

    Returns:
        The problems, in the order of the text, and the number of rules (0 when
        there are errors)
    """
    compiler = pdfeye.yara_x.Compiler()
    if folder:
        compiler.add_include_dir(str(folder))
    origin = "these rules"
    try:
        compiler.add_source(text, origin=origin)
    except pdfeye.yara_x.CompileError:
        pass   # the details are read below, for all the errors and not only the first
    data = text.encode("utf-8")
    problems = []
    for items, is_error in ((compiler.errors(), True), (compiler.warnings(), False)):
        for item in items:
            # The first label explains the problem and says where it is.
            label = item["labels"][0] if item["labels"] else None
            message = item["title"] + (f": {label['text']}" if label and label["text"] else "")
            if label and label["code_origin"] == origin:
                span = label["span"]
                problems.append(Problem(message, is_error, item["line"],
                                        qt_position(data, span["start"]),
                                        qt_position(data, span["end"])))
            else:
                place = f"{label['code_origin']}, line {label['line']}: " if label else ""
                problems.append(Problem(place + message, is_error))
    problems.sort(key=lambda problem: (problem.line, problem.start))
    has_errors = any(problem.is_error for problem in problems)
    return problems, 0 if has_errors else sum(1 for _ in compiler.build())


def load(path: Path) -> Tuple[str, str]:
    """
    Read a rules file.

    Returns:
        The text, and the line ending it uses, to save it in the same way

    Raises:
        OSError or UnicodeDecodeError: if it cannot be read as text
    """
    text = path.read_bytes().decode("utf-8-sig")
    return text.replace("\r\n", "\n"), "\r\n" if "\r\n" in text else "\n"


def save(path: Path, text: str, line_ending: str) -> None:
    """
    Save a rules file.

    The text is written to a temporary file that then replaces the old one, so a
    full disk or a crash cannot leave a half-written file.

    Raises:
        OSError: if it cannot be saved
    """
    handle, temporary = tempfile.mkstemp(dir=path.parent, prefix=path.name, suffix=".tmp")
    try:
        with os.fdopen(handle, "wb") as file:
            file.write(text.replace("\n", line_ending).encode("utf-8"))
        if path.exists():
            os.chmod(temporary, path.stat().st_mode)   # keep the permissions
        os.replace(temporary, path)
    except OSError:
        os.unlink(temporary)
        raise
