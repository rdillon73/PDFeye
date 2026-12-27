"""
The process that reads the PDFs.

PDFs are analysed here and not in the window's own process, for two reasons:
a hostile file that crashes the parser, or keeps it busy forever, cannot take
the window down with it; and an analysis can be stopped at any moment simply by
ending this process.

This module must not import Qt: it would only make the process slower to start.
"""
from pathlib import Path

import pdfeye


def failed_result(path: str, message: str) -> pdfeye.PDFAnalysisResult:
    """Create the result of a file that could not be analysed."""
    result = pdfeye.PDFAnalysisResult(path)
    result.errors.append(message)
    return result


def serve(connection) -> None:
    """
    Analyse files until the window closes the connection.

    Args:
        connection: Pipe to the window. It receives (file path, YARA rules path
            or None) and answers with a PDFAnalysisResult.
    """
    analyzer = None
    current_rules = ()   # never equal to a real value, so the first file loads
    while True:
        try:
            path, rules = connection.recv()
        except (EOFError, OSError, KeyboardInterrupt):
            return   # the window was closed
        try:
            # Compiling rules takes time: do it only when they change. The date
            # is compared too, in case the file was edited.
            wanted = (rules, Path(rules).stat().st_mtime_ns if rules else None)
            if wanted != current_rules:
                analyzer = pdfeye.PDFAnalyzer(rules)
                current_rules = wanted
            result = analyzer.analyze_file(path)
        except Exception as error:
            result = failed_result(path, f"Analysis failed: {pdfeye.printable(error)}")
        connection.send(result)
