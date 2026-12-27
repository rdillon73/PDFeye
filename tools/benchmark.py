#!/usr/bin/env python3
"""
Measure how reliable PDFeye is on two collections of files.

Run it before and after every change to the checks or to the YARA rules: a
change that catches one more sample but flags many normal documents is not an
improvement.

    python tools/benchmark.py --benign ./normal_pdfs --malicious ./samples \\
                              --yara pdf_yara_rules.yar

  --benign     ordinary documents: every alert is a FALSE POSITIVE
  --malicious  known malicious files: every missing alert is a MISSED THREAT

WARNING: keep malicious samples out of the repository, on an isolated machine
(ideally a virtual machine), and never open them. PDFeye only reads them.
"""
import argparse
import sys
import time
from collections import Counter
from multiprocessing import Pool
from pathlib import Path

# Make pdfeye.py, in the parent directory, importable from anywhere.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import pdfeye  # noqa: E402

analyzer = None  # one analyzer for each worker process


def start_worker(yara_rules):
    """Prepare a worker process, compiling the YARA rules only once."""
    global analyzer
    analyzer = pdfeye.PDFAnalyzer(yara_rules)


def analyze(path):
    """Analyse one file and return only what the report needs."""
    started = time.time()
    result = analyzer.analyze_file(str(path))
    reasons = [f"{f['severity']:6} {f['id']}" for f in result.findings if f["severity"] != "info"]
    reasons += [f"{m['severity']:6} YARA {m['rule_name']}" for m in result.yara_matches]
    return path, result.verdict, reasons, result.errors, time.time() - started


def report(name, directory, pool, details):
    """Analyse a directory and print the verdicts and what caused them."""
    # The extension is ignored, because malware samples often have none.
    files = sorted(p for p in Path(directory).rglob("*") if p.is_file())
    if not files:
        print(f"\n{name}: no files in {directory}")
        return
    rows = list(pool.imap_unordered(analyze, files))
    print(f"\n{name}: {len(rows)} files")
    verdicts = Counter(row[1] for row in rows)
    for verdict in pdfeye.VERDICT_TEXT:
        print(f"  {verdict:20} {verdicts[verdict]:5}  {100 * verdicts[verdict] / len(rows):5.1f}%")
    print(f"  slowest file: {max(row[4] for row in rows):.1f} s")
    print("  files for each finding:")
    for reason, count in Counter(r for row in rows for r in set(row[2])).most_common():
        print(f"    {count:5}  {reason}")
    if details:
        # Show what deserves investigation: alerts and incomplete analyses.
        for path, verdict, reasons, errors, _ in sorted(rows):
            if verdict != pdfeye.VERDICT_CLEAN:
                print(f"    {verdict:12} {path}: {'; '.join(reasons + errors[:2])}")


def main():
    """Read the options and run the benchmark."""
    parser = argparse.ArgumentParser(description="Measure PDFeye's false positives and misses")
    parser.add_argument("--benign", help="directory of ordinary PDFs")
    parser.add_argument("--malicious", help="directory of malicious PDFs")
    parser.add_argument("--yara", help="YARA rules file")
    parser.add_argument("--details", action="store_true", help="list the files that were not clean")
    args = parser.parse_args()
    if not (args.benign or args.malicious):
        parser.error("use --benign, --malicious or both")
    with Pool(initializer=start_worker, initargs=(args.yara,)) as pool:
        if args.benign:
            report("BENIGN (alerts are false positives)", args.benign, pool, args.details)
        if args.malicious:
            report("MALICIOUS (clean verdicts are misses)", args.malicious, pool, args.details)


if __name__ == "__main__":
    main()
