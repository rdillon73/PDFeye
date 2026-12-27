"""
HTML for the details pane and for saved reports.

SECURITY: file names and evidence come from files that may be hostile. All of
them go through text(), which removes control characters and escapes HTML, so a
PDF cannot inject content into a report or disguise its own name.
"""
import html
import time
from pathlib import Path
from typing import Dict, List

import pdfeye

# Short names, used in the list and in the reports.
VERDICT_NAMES = {
    pdfeye.VERDICT_HIGH: "High risk",
    pdfeye.VERDICT_SUSPICIOUS: "Suspicious",
    pdfeye.VERDICT_CLEAN: "No obvious threats",
    pdfeye.VERDICT_FAILED: "Not analysed",
}
# What the user should do next.
VERDICT_ADVICE = {
    pdfeye.VERDICT_HIGH: "This file does things that are typical of malware. Do not open it.",
    pdfeye.VERDICT_SUSPICIOUS: "This file does something unusual. Read the reasons below, and "
                               "open it only if you trust where it came from.",
    pdfeye.VERDICT_CLEAN: "Nothing dangerous was found. This is not a guarantee: be careful "
                          "with links, and with files you did not expect.",
    pdfeye.VERDICT_FAILED: "The file could not be fully checked, so it may still be dangerous.",
}
# Most serious first.
VERDICT_ORDER = [pdfeye.VERDICT_HIGH, pdfeye.VERDICT_SUSPICIOUS, pdfeye.VERDICT_FAILED,
                 pdfeye.VERDICT_CLEAN]
SEVERITY_ORDER = ["high", "medium", "low", "info"]
SEVERITY_NAMES = {"high": "High", "medium": "Medium", "low": "Low", "info": "Information"}


def text(value, limit: int = 1000) -> str:
    """Make any text safe to be included in HTML."""
    return html.escape(pdfeye.printable(value, limit))


def count_of(number: int, noun: str) -> str:
    """Write a quantity: "1 file", "3 files"."""
    return f"{number:,} {noun}" + ("" if number == 1 else "s")


def scored_findings(result: pdfeye.PDFAnalysisResult) -> List[Dict]:
    """
    List what added points to the score, most serious first.

    Built-in findings and YARA matches are given the same form.
    """
    items = [finding for finding in result.findings if finding["severity"] != "info"]
    for match in result.yara_matches:
        items.append({
            "severity": match["severity"],
            "title": match["metadata"].get("description") or match["rule_name"],
            "reason": f"Matches the YARA rule {match['rule_name']}.",
            "evidence": [], "locations": [], "count": 1,
        })
    return sorted(items, key=lambda item: SEVERITY_ORDER.index(item["severity"]))


def main_reason(result: pdfeye.PDFAnalysisResult) -> str:
    """Summarise a result in a few words, for the list of files."""
    findings = scored_findings(result)
    # When the analysis failed, the failure matters more than minor findings.
    if result.verdict == pdfeye.VERDICT_FAILED:
        return pdfeye.printable(result.errors[0])
    if not findings:
        return ""
    more = f" (+{len(findings) - 1})" if len(findings) > 1 else ""
    return pdfeye.printable(findings[0]["title"], 120) + more


def summary(results: List[pdfeye.PDFAnalysisResult]) -> str:
    """Count the results: "12 files: 1 high risk, 11 with no obvious threats"."""
    names = {verdict: name.lower() for verdict, name in VERDICT_NAMES.items()}
    names[pdfeye.VERDICT_CLEAN] = "with no obvious threats"
    counts = [(sum(r.verdict == verdict for r in results), names[verdict])
              for verdict in VERDICT_ORDER]
    parts = ", ".join(f"{number:,} {name}" for number, name in counts if number)
    return f"{count_of(len(results), 'file')}: {parts}" if results else ""


def result_html(result: pdfeye.PDFAnalysisResult, colours: Dict[str, str], muted: str) -> str:
    """
    Describe one result.

    Only simple HTML is used, because the details pane supports little CSS.

    Args:
        result: The result to describe
        colours: Colour of each verdict (see icons.py)
        muted: Colour of secondary text
    """
    path = Path(result.file_path)
    colour = colours[result.verdict]
    severity_colours = {"high": colours[pdfeye.VERDICT_HIGH],
                        "medium": colours[pdfeye.VERDICT_SUSPICIOUS],
                        "low": muted, "info": muted}
    # A score of 0 would look reassuring for a file that was not checked.
    failed = result.verdict == pdfeye.VERDICT_FAILED
    score_note = "" if failed else f"(risk score {result.risk_score})"
    parts = [
        f"<h2>{text(path.name)}</h2>",
        f'<p style="color:{muted}">{text(path.parent)}</p>',
        f'<p class="verdict"><b style="color:{colour}">{VERDICT_NAMES[result.verdict]}</b> '
        f'<span style="color:{muted}">{score_note}</span><br>'
        f"{VERDICT_ADVICE[result.verdict]}</p>",
    ]
    # Problems come first: they limit how far the rest can be trusted.
    if result.errors:
        # The same problem can repeat for hundreds of objects.
        errors = list(dict.fromkeys(result.errors))
        shown = "".join(f"<li>{text(error)}</li>" for error in errors[:5])
        if len(errors) > 5:
            shown += f"<li>and {count_of(len(errors) - 5, 'more problem')}</li>"
        parts.append(f"<h3>What went wrong</h3><ul>{shown}</ul>")

    findings = scored_findings(result)
    if findings:
        parts.append("<h3>What was found</h3>")
    for finding in findings:
        severity = finding["severity"]
        times = f", {finding['count']:,} times" if finding["count"] > 1 else ""
        parts.append(
            f'<p class="finding"><b>{text(finding["title"])}</b> '
            f'<span style="color:{severity_colours[severity]}">'
            f"{SEVERITY_NAMES[severity]}{times}</span><br>{text(finding['reason'])}</p>")
        if finding["evidence"]:
            # One paragraph for each extract, so that long ones stay distinct.
            lines = "".join(f"<p><code>{text(line)}</code></p>" for line in finding["evidence"])
            # "object 7", "object 9" -> "In objects 7, 9"
            numbers = [place.removeprefix("object ") for place in finding["locations"]]
            where = ""
            if numbers:
                noun = "object" if len(numbers) == 1 else "objects"
                where = f'<p style="color:{muted}">In {noun} {text(", ".join(numbers))}</p>'
            parts.append(f"<blockquote>{lines}{where}</blockquote>")

    normal = [f for f in result.findings if f["severity"] == "info"]
    if normal:
        rows = "".join(
            f"<li>{text(f['title'])}" + (f" ({f['count']:,})" if f["count"] > 1 else "")
            + (f'<br><span style="color:{muted}">' + "<br>".join(map(text, f["evidence"])) + "</span>"
               if f["evidence"] else "") + "</li>" for f in normal)
        parts.append(f"<h3>Also in this file</h3><p>Normal features that do not raise the "
                     f"score.</p><ul>{rows}</ul>")
    for warning in result.warnings:
        parts.append(f"<p>Note: {text(warning)}</p>")
    parts.append(f'<p style="color:{muted}">{result.file_size:,} bytes, '
                 f"entropy {result.entropy} of 8</p>")
    return "\n".join(parts)


def report_html(results: List[pdfeye.PDFAnalysisResult], colours: Dict[str, str]) -> str:
    """Create a complete HTML report. It needs no other file and prints well."""
    results = sorted(results, key=lambda r: (VERDICT_ORDER.index(r.verdict), -r.risk_score))
    muted = "#5c5c5c"
    # The index lets the reader jump to a file in long reports.
    index = "".join(
        f'<tr><td><a href="#file{i}">{text(Path(r.file_path).name)}</a></td>'
        f'<td style="color:{colours[r.verdict]}">{VERDICT_NAMES[r.verdict]}</td>'
        f"<td>{'' if r.verdict == pdfeye.VERDICT_FAILED else r.risk_score}</td><td>{html.escape(main_reason(r))}</td></tr>"
        for i, r in enumerate(results))
    files = "".join(f'<section id="file{i}">{result_html(r, colours, muted)}</section>'
                    for i, r in enumerate(results))
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width">
<title>PDFeye report</title>
<style>
body {{ font: 15px/1.5 "Segoe UI", system-ui, sans-serif; color: #1c1c1c; background: #fff;
       max-width: 54rem; margin: 2.5rem auto; padding: 0 1.25rem; overflow-wrap: anywhere; }}
h1 {{ font-size: 1.6rem; margin-bottom: 0; }}
h2 {{ font-size: 1.2rem; margin: 0; }}
h2 + p {{ margin-top: 0; }}
h3 {{ font-size: 1rem; margin: 1.5rem 0 .4rem; }}
table {{ border-collapse: collapse; width: 100%; margin: 1.5rem 0; }}
th, td {{ text-align: left; vertical-align: top; padding: .35rem 1rem .35rem 0;
         border-bottom: 1px solid #d8d8d8; }}
section {{ border-top: 2px solid #1c1c1c; padding-top: 1rem; margin-top: 2.5rem; }}
blockquote {{ margin: .25rem 0 1rem; padding: .5rem .75rem; background: #f4f4f2; }}
blockquote p {{ margin: .3rem 0; }}
code {{ font-family: Consolas, "Cascadia Mono", monospace; font-size: .9em; }}
.finding {{ margin-bottom: .25rem; }}
a {{ color: inherit; }}
@media print {{ body {{ margin: 0; max-width: none; }} .finding {{ break-after: avoid; }} }}
</style>
</head>
<body>
<h1>PDFeye report</h1>
<p style="color:{muted}">{time.strftime("%Y-%m-%d %H:%M")}, PDFeye {pdfeye.VERSION}</p>
<p>{summary(results)}</p>
<table><thead><tr><th>File</th><th>Result</th><th>Score</th><th>Main reason</th></tr></thead>
<tbody>{index}</tbody></table>
{files}
</body>
</html>
"""
