"""
Tests for the graphical interface. They run without a screen.

    python -m unittest discover tests
"""
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import pikepdf
from pikepdf import Dictionary, Name, String

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import pdfeye  # noqa: E402

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")   # no window is shown
try:
    from PySide6.QtCore import QMimeData, QPointF, QSettings, Qt, QUrl
    from PySide6.QtGui import QDropEvent
    from PySide6.QtWidgets import QApplication, QMessageBox
    from gui import analyser, file_list, report
    from gui.window import MainWindow
except ImportError as error:
    raise unittest.SkipTest(f"PySide6 is not usable: {error}")


# Replacements for the analysis process. They must be defined at this level, so
# that the new process can find them.
def crashing_process(connection):
    """End abruptly on files called "bad", like a parser hit by an exploit."""
    while True:
        path, _ = connection.recv()
        if "bad" in path:
            os._exit(1)
        connection.send(pdfeye.PDFAnalysisResult(path))


def frozen_process(connection):
    """Never answer, like a parser caught in an endless loop."""
    while True:
        connection.recv()
        time.sleep(3600)


class GuiTestCase(unittest.TestCase):
    """Opens a window with its own settings, and builds test files."""

    @classmethod
    def setUpClass(cls):
        cls.application = QApplication.instance() or QApplication([])

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name).resolve()
        # Keep the settings of the real program out of the tests.
        QSettings.setDefaultFormat(QSettings.Format.IniFormat)
        with mock.patch("gui.window.QSettings", lambda *_: QSettings(
                str(self.directory / "settings.ini"), QSettings.Format.IniFormat)):
            self.window = MainWindow()
        self.addCleanup(self.window.close)

    def pdf(self, name, dangerous=False):
        """Create a PDF; a dangerous one starts a program when opened."""
        document = pikepdf.new()
        document.add_blank_page()
        if dangerous:
            document.Root.OpenAction = Dictionary(S=Name.Launch, F=String("a.exe"))
        path = self.directory / name
        path.parent.mkdir(exist_ok=True)
        document.save(path)
        return str(path)

    def wait(self, condition, seconds=20):
        """Let the window work until a condition is true."""
        deadline = time.monotonic() + seconds
        while not condition():
            self.assertLess(time.monotonic(), deadline, "The window did not respond in time")
            self.application.processEvents()
            time.sleep(0.005)

    def analyse(self, *paths):
        """Analyse files and wait for the results."""
        self.window.analyse(list(paths))
        self.wait(lambda: not self.window.is_busy)

    def table(self):
        """Return the text of the table, in the order shown."""
        model = self.window.sorted_model
        return [tuple(model.index(row, column).data() for column in range(2))
                for row in range(model.rowCount())]


class Analysis(GuiTestCase):
    """From the files to the results."""

    def test_folder_is_analysed_and_sorted(self):
        self.pdf("a.pdf")
        self.pdf("sub/B.PDF", dangerous=True)
        (self.directory / "c.pdf").write_text("not a pdf")
        (self.directory / "ignored.txt").write_text("x")
        self.analyse(str(self.directory))
        self.assertEqual(self.table(), [("B.PDF", "High risk"), ("c.pdf", "Not analysed"),
                                        ("a.pdf", "No obvious threats")])
        self.assertEqual(self.window.summary_label.text(),
                         "3 files: 1 high risk, 1 not analysed, 1 with no obvious threats")

    def test_drag_and_drop(self):
        data = QMimeData()
        data.setUrls([QUrl.fromLocalFile(self.pdf("one file.pdf", dangerous=True))])
        self.window.dropEvent(QDropEvent(QPointF(5, 5), Qt.DropAction.CopyAction, data,
                                         Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier))
        self.wait(lambda: not self.window.is_busy)
        self.assertEqual(self.table(), [("one file.pdf", "High risk")])
        # The only file is selected and its details are visible.
        self.assertIn("Starts a program", self.window.details.toPlainText())

    def test_same_file_twice_is_listed_once(self):
        path = self.pdf("a.pdf")
        self.analyse(path, path)
        self.pdf("a.pdf", dangerous=True)   # the file changes...
        self.analyse(path)                  # ...and is analysed again
        self.assertEqual(self.table(), [("a.pdf", "High risk")])

    def test_crash_does_not_stop_the_others(self):
        with mock.patch.object(analyser, "serve", crashing_process):
            self.analyse("/x/1.pdf", "/x/bad.pdf", "/x/2.pdf")
        self.assertEqual(sorted(self.table()), [
            ("1.pdf", "No obvious threats"), ("2.pdf", "No obvious threats"),
            ("bad.pdf", "Not analysed")])

    def test_file_that_never_ends_is_abandoned(self):
        self.window.analyser.time_limit = 0.3
        with mock.patch.object(analyser, "serve", frozen_process):
            self.analyse("/x/slow.pdf")
        self.assertEqual(self.table(), [("slow.pdf", "Not analysed")])
        self.assertIn("Abandoned", self.window.details.toPlainText())

    def test_stop_then_analyse_again(self):
        path = self.pdf("a.pdf")
        with mock.patch.object(analyser, "serve", frozen_process):
            self.window.analyse([path])
            self.wait(lambda: self.table() == [("a.pdf", file_list.ANALYSING)])
            self.window.stop()
            self.wait(lambda: not self.window.is_busy, seconds=5)
        self.assertEqual(self.table(), [("a.pdf", file_list.STOPPED)])
        self.window.analyse_again()
        self.wait(lambda: not self.window.is_busy)
        self.assertEqual(self.table(), [("a.pdf", "No obvious threats")])

    def test_clear_while_working(self):
        with mock.patch.object(analyser, "serve", frozen_process):
            self.window.analyse(["/x/1.pdf", "/x/2.pdf"])
            self.wait(lambda: len(self.table()) == 2)
            self.window.clear()
            self.wait(lambda: not self.window.is_busy, seconds=5)
        self.assertEqual(self.table(), [])
        self.assertIs(self.window.pages.currentWidget(), self.window.drop_page)

    def test_close_while_working(self):
        with mock.patch.object(analyser, "serve", frozen_process):
            self.window.analyse(["/x/1.pdf"])
            self.wait(lambda: self.table() and self.table()[0][1] == file_list.ANALYSING)
            self.window.close()
        self.assertTrue(self.window.analyser.isFinished())

    def test_folder_without_pdfs(self):
        with mock.patch.object(QMessageBox, "information") as message:
            self.analyse(str(self.directory))
        message.assert_called_once()


class Commands(GuiTestCase):
    """Reports, rules and list management."""

    def test_reports(self):
        self.analyse(self.pdf("a.pdf", dangerous=True), self.pdf("b.pdf"))
        for name in ("r.html", "r.txt", "r.json"):
            path = self.directory / name
            with mock.patch("gui.window.QFileDialog.getSaveFileName",
                            return_value=(str(path), "")):
                self.window.save_action.trigger()
            self.assertIn("a.pdf", path.read_text(encoding="utf-8"))
        saved = json.loads((self.directory / "r.json").read_text())
        self.assertEqual([item["verdict"] for item in saved],
                         [pdfeye.VERDICT_HIGH, pdfeye.VERDICT_CLEAN])

    def test_report_without_extension_uses_the_chosen_format(self):
        self.analyse(self.pdf("a.pdf"))
        with mock.patch("gui.window.QFileDialog.getSaveFileName",
                        return_value=(str(self.directory / "v1.2 results"), "JSON (*.json)")):
            self.window.save_action.trigger()
        json.loads((self.directory / "v1.2 results.json").read_text())

    def test_hostile_text_is_neutralised(self):
        """A PDF cannot inject HTML or hide the real extension of its name."""
        result = pdfeye.PDFAnalysisResult("/x/<img src=x>invoice\u202efdp.exe")
        result.add("t", "high", "Title", "Reason", "</code><script>alert(1)</script>", "object 1")
        page = report.report_html([result], dict.fromkeys(pdfeye.VERDICT_TEXT, "#000"))
        self.assertNotIn("<script", page)
        self.assertNotIn("<img", page)
        self.assertNotIn("\u202e", page)
        self.window.model.add([result.file_path])
        self.assertNotIn("\u202e", self.table()[0][0])

    def test_remove(self):
        self.analyse(self.pdf("a.pdf"), self.pdf("b.pdf"), self.pdf("c.pdf"))
        self.window.table.setCurrentIndex(self.window.sorted_model.index(1, 0))
        self.window.remove_action.trigger()
        self.assertEqual([row[0] for row in self.table()], ["a.pdf", "c.pdf"])
        self.assertTrue((self.directory / "b.pdf").exists())   # only the list changes

    def choose_rules(self, content):
        """Choose a new rules file through the toolbar."""
        path = self.directory / "own.yar"
        path.write_text(content)
        with mock.patch("gui.window.QFileDialog.getOpenFileName", return_value=(str(path), "")):
            self.window.choose_rules(self.window.rules_box.count() - 1)
        return str(path)

    @unittest.skipUnless(pdfeye.YARA_AVAILABLE, "yara-x is not installed")
    def test_own_rules(self):
        self.analyse(self.pdf("a.pdf"))
        with mock.patch.object(QMessageBox, "question",
                               return_value=QMessageBox.StandardButton.Yes):
            path = self.choose_rules('rule own { strings: $a = "%PDF-" condition: $a }')
        self.wait(lambda: not self.window.is_busy)
        self.assertEqual(self.window.rules, path)
        self.assertEqual(self.table(), [("a.pdf", "Suspicious")])

    @unittest.skipUnless(pdfeye.YARA_AVAILABLE, "yara-x is not installed")
    def test_invalid_rules_are_refused(self):
        before = self.window.rules
        with mock.patch.object(QMessageBox, "exec") as message:
            self.choose_rules("not a rule")
        message.assert_called_once()
        self.assertEqual(self.window.rules, before)
        self.assertEqual(self.window.rules_box.currentIndex(), 0)


if __name__ == "__main__":
    unittest.main()
