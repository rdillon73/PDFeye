"""
Background thread between the window and the analysis process.

The window submits files and folders, and is told about the progress through Qt
signals. It never waits, so it always stays responsive.
"""
import multiprocessing
import os
import queue
import time
from pathlib import Path
from typing import List, Optional

from PySide6.QtCore import QThread, Signal

import pdfeye
from gui.analysis_process import failed_result, serve

# A file that needs longer than this is abandoned. Ordinary documents take well
# under a second, and very large ones a few seconds.
TIME_LIMIT = 120


class Analyser(QThread):
    """Analyses the submitted files, one at a time and in order."""

    files_found = Signal(list)            # paths about to be analysed
    file_started = Signal(str)            # path
    file_finished = Signal(str, object)   # path, PDFAnalysisResult
    job_finished = Signal()               # everything of one submit() is done

    def __init__(self, parent=None):
        super().__init__(parent)
        self.time_limit = TIME_LIMIT
        self._jobs: queue.Queue = queue.Queue()
        # Each job remembers the generation in which it was submitted. Stopping
        # means starting a new generation, which makes all older jobs void.
        self._generation = 0
        # "spawn" starts a clean process. It is the only method on Windows, and
        # using it everywhere means the same behaviour on every system.
        self._context = multiprocessing.get_context("spawn")
        self._process = None
        self._connection = None

    # ----- called by the window ----------------------------------------------
    def submit(self, paths: List[str], rules: Optional[str]) -> None:
        """Queue files and folders. Folders include their subfolders."""
        self._jobs.put((self._generation, list(paths), rules))

    def stop(self) -> None:
        """Abandon the current file and everything that is queued."""
        self._generation += 1

    def shut_down(self) -> None:
        """Stop everything and wait for the thread to end."""
        self.stop()
        self._jobs.put(None)
        self.wait()

    # ----- runs in the thread -------------------------------------------------
    def run(self) -> None:
        """Thread body: process jobs until shut_down() is called."""
        while (job := self._jobs.get()) is not None:
            self._run_job(*job)
            self.job_finished.emit()
        self._end_process()

    def _run_job(self, generation: int, paths: List[str], rules: Optional[str]) -> None:
        """Find the files of one job and analyse them."""
        files: List[str] = []
        for path in map(Path, paths):
            if not path.is_dir():
                files.append(str(path))   # chosen explicitly: any extension
                continue
            # os.walk() silently skips folders that cannot be read. Checking at
            # every folder lets the user stop a search that takes too long.
            for folder, subfolders, names in os.walk(path):
                if generation != self._generation:
                    return
                subfolders.sort()
                files += [os.path.join(folder, name) for name in sorted(names)
                          if name.lower().endswith(".pdf")]
        self.files_found.emit(files)
        for file in files:
            if generation != self._generation:
                return
            self.file_started.emit(file)
            result = self._analyse(file, rules, generation)
            if result is None:
                return
            self.file_finished.emit(file, result)

    def _analyse(self, file: str, rules: Optional[str],
                 generation: int) -> Optional[pdfeye.PDFAnalysisResult]:
        """
        Have one file analysed by the process.

        Returns:
            The result, or None if the user stopped the analysis. A crash or a
            timeout gives a result that says the file was not analysed.
        """
        self._start_process()
        deadline = time.monotonic() + self.time_limit
        try:
            self._connection.send((file, rules))
            # poll() returns at once when the answer is ready. The short wait
            # only decides how quickly "Stop" is noticed.
            while not self._connection.poll(0.1):
                if generation != self._generation:
                    self._end_process()
                    return None
                if time.monotonic() > deadline:
                    self._end_process()
                    return failed_result(
                        file, f"Abandoned after {self.time_limit} seconds. The file may be "
                              "built to block analysis tools.")
            return self._connection.recv()
        except (EOFError, OSError):
            self._end_process()
            return failed_result(file, "The analysis crashed on this file. It may be "
                                       "built to attack PDF software.")

    def _start_process(self) -> None:
        """Start the analysis process, unless it is already running."""
        if self._process is not None and self._process.is_alive():
            return
        self._end_process()
        self._connection, other_end = self._context.Pipe()
        self._process = self._context.Process(target=serve, args=(other_end,), daemon=True)
        self._process.start()
        # Only the process must hold its end, otherwise a crash goes unnoticed.
        other_end.close()

    def _end_process(self) -> None:
        """End the analysis process immediately."""
        if self._process is not None:
            self._process.kill()
            self._process.join()
            self._connection.close()
            self._process = self._connection = None
