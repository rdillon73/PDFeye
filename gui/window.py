"""
The main window.

Files on the left, details of the selected file on the right. The window uses the
standard controls, colours and icons of the system, so it follows the user's
theme, text size and accessibility settings.
"""
import json
import time
from pathlib import Path
from typing import List, Optional

from PySide6.QtCore import QEvent, QSettings, QSize, Qt, QUrl
from PySide6.QtGui import (QAction, QActionGroup, QDesktopServices, QFontDatabase, QIcon, QKeySequence, QPainter,
                           QPalette, QPen, QTextOption)
from PySide6.QtWidgets import (QAbstractItemView, QApplication, QComboBox, QFileDialog, QHBoxLayout,
                               QHeaderView, QLabel, QMainWindow, QMenu, QMessageBox, QProgressBar,
                               QPushButton, QSizePolicy, QSplitter, QStackedWidget, QTextBrowser,
                               QToolBar, QTreeView, QVBoxLayout, QWidget)

import pdfeye
from gui import file_list, icons, report, themes
from gui.analyser import Analyser
from gui.editor import RulesWindow

# The rules supplied with PDFeye, next to pdfeye.py.
SUPPLIED_RULES = Path(pdfeye.__file__).resolve().parent / "pdf_yara_rules.yar"

REPORT_FORMATS = {"Web page (*.html)": ".html", "Text (*.txt)": ".txt", "JSON (*.json)": ".json"}


class DropPage(QWidget):
    """What the window shows while the list is empty: how to begin."""

    def __init__(self, open_files: QAction, open_folder: QAction):
        super().__init__()
        self.highlighted = False   # True while files are dragged over the window

        title = QLabel("Drop PDF files or folders here")
        font = title.font()
        font.setPointSizeF(font.pointSizeF() * 1.5)
        title.setFont(font)

        buttons = QHBoxLayout()
        buttons.addStretch()
        for action in (open_files, open_folder):
            button = QPushButton(action.text())
            button.clicked.connect(action.trigger)
            buttons.addWidget(button)
        buttons.addStretch()

        note = QLabel("PDFeye reads files without opening them in a PDF viewer.\n"
                      "Nothing is sent over the internet.")
        # The system's own colour for secondary text.
        note.setForegroundRole(QPalette.ColorRole.PlaceholderText)

        layout = QVBoxLayout(self)
        layout.addStretch(4)
        layout.addWidget(title, alignment=Qt.AlignmentFlag.AlignHCenter)
        layout.addSpacing(12)
        layout.addLayout(buttons)
        layout.addSpacing(20)
        note.setAlignment(Qt.AlignmentFlag.AlignHCenter)
        layout.addWidget(note)
        layout.addStretch(5)

    def paintEvent(self, event) -> None:
        """Draw the dashed border that marks the drop area."""
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        role = QPalette.ColorRole.Highlight if self.highlighted else QPalette.ColorRole.Mid
        painter.setPen(QPen(self.palette().color(role), 2 if self.highlighted else 1,
                            Qt.PenStyle.DashLine))
        painter.drawRoundedRect(self.rect().adjusted(16, 16, -17, -17), 4, 4)


class MainWindow(QMainWindow):
    """The window, and the connection between its parts."""

    def __init__(self):
        super().__init__()
        self.setWindowTitle("PDFeye")
        self.setAcceptDrops(True)
        self.settings = QSettings("PDFeye", "PDFeye")
        themes.apply_theme(self.settings.value("theme", "system"))
        self.rules_window: Optional[RulesWindow] = None   # created when first needed
        self.pending_jobs = 0   # submissions not finished yet
        self.total_files = 0    # progress of the current run
        self.finished_files = 0

        self.analyser = Analyser(self)
        self.analyser.files_found.connect(self.on_files_found)
        self.analyser.file_started.connect(self.on_file_started)
        self.analyser.file_finished.connect(self.on_file_finished)
        self.analyser.job_finished.connect(self.on_job_finished)
        self.analyser.start()

        self.create_actions()
        self.create_content()
        self.create_menus()
        self.create_toolbar()
        self.create_status_bar()
        self.update_interface()

        # Reopen with the size and the column widths of the last time.
        if not self.restoreGeometry(self.settings.value("geometry", b"")):
            self.resize(1120, 680)
        self.splitter.restoreState(self.settings.value("splitter", b""))

    # =========================================================================
    # Construction
    # =========================================================================
    def new_action(self, text: str, slot, shortcut=None, icon=None, tip: str = "") -> QAction:
        """Create a command, shared by the menus, the toolbar and the shortcuts."""
        action = QAction(text, self)
        action.triggered.connect(slot)
        if shortcut:
            action.setShortcut(QKeySequence(shortcut))
        if icon:
            # An icon of the system. Where there is none, the text is enough.
            action.setIcon(QIcon.fromTheme(icon))
        if tip:
            action.setToolTip(tip)
        return action

    def create_actions(self) -> None:
        """Define every command of the program."""
        system = QIcon.ThemeIcon
        self.open_files_action = self.new_action(
            "Open files\u2026", self.open_files, "Ctrl+O", system.DocumentOpen,
            "Choose PDF files to analyse (Ctrl+O)")
        self.open_folder_action = self.new_action(
            "Open folder\u2026", self.open_folder, "Ctrl+Shift+O", system.FolderNew,
            "Analyse every PDF in a folder and its subfolders (Ctrl+Shift+O)")
        self.save_action = self.new_action(
            "Save report\u2026", lambda: self.save_report(self.model.results()), "Ctrl+S",
            system.DocumentSave, "Save the results of all the files (Ctrl+S)")
        self.save_selected_action = self.new_action(
            "Save report for selected files\u2026",
            lambda: self.save_report([e.result for e in self.selected_entries() if e.result]))
        self.exit_action = self.new_action("Exit", self.close, "Ctrl+Q")
        self.analyse_again_action = self.new_action(
            "Analyse again", self.analyse_again, "F5", system.ViewRefresh)
        self.stop_action = self.new_action(
            "Stop", self.stop, "Esc", system.ProcessStop, "Stop the analysis (Esc)")
        self.remove_action = self.new_action("Remove from list", self.remove_selected, "Del")
        self.clear_action = self.new_action("Clear list", self.clear)
        self.show_folder_action = self.new_action("Open containing folder", self.show_folder)
        self.edit_rules_action = self.new_action(
            "Edit rules\u2026", self.edit_rules, "Ctrl+E",
            tip="Read, change or create YARA rules (Ctrl+E)")
        self.edit_rules_action.setEnabled(pdfeye.YARA_AVAILABLE)
        self.about_action = self.new_action("About PDFeye", self.show_about)

    def create_content(self) -> None:
        """Create the list, the details pane and the page shown when empty."""
        self.model = file_list.FileModel(self)
        self.sorted_model = file_list.SortedFiles(self.model, self)

        self.table = QTreeView()
        self.table.setModel(self.sorted_model)
        self.table.setRootIsDecorated(False)      # a plain list, not a tree
        self.table.setUniformRowHeights(True)     # keeps thousands of rows fast
        self.table.setAllColumnsShowFocus(True)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.table.setSortingEnabled(True)
        self.table.sortByColumn(file_list.RESULT, Qt.SortOrder.AscendingOrder)   # worst first
        self.table.setItemDelegate(file_list.RowStyle(self.table))
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self.show_context_menu)
        header = self.table.header()
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        header.setStretchLastSection(True)
        header.resizeSection(file_list.FILE, 230)
        header.resizeSection(file_list.RESULT, 160)
        selection = self.table.selectionModel()
        selection.currentChanged.connect(lambda *_: self.show_details())
        selection.selectionChanged.connect(lambda *_: self.update_interface())

        self.details = QTextBrowser()
        # Text found in a PDF may contain addresses: none can be clicked.
        self.details.setOpenLinks(False)
        self.details.setWordWrapMode(QTextOption.WrapMode.WrapAtWordBoundaryOrAnywhere)
        self.details.document().setDocumentMargin(16)

        self.splitter = QSplitter()
        self.splitter.addWidget(self.table)
        self.splitter.addWidget(self.details)
        self.splitter.setChildrenCollapsible(False)
        self.splitter.setSizes([610, 510])

        self.drop_page = DropPage(self.open_files_action, self.open_folder_action)
        self.pages = QStackedWidget()
        self.pages.addWidget(self.drop_page)
        self.pages.addWidget(self.splitter)
        self.setCentralWidget(self.pages)

    def create_menus(self) -> None:
        """Create the menu bar."""
        menu = self.menuBar().addMenu("&File")
        menu.addActions([self.open_files_action, self.open_folder_action])
        menu.addSeparator()
        menu.addActions([self.save_action, self.save_selected_action])
        menu.addSeparator()
        menu.addAction(self.exit_action)
        menu = self.menuBar().addMenu("&Analysis")
        menu.addActions([self.analyse_again_action, self.stop_action])
        menu.addSeparator()
        menu.addActions([self.show_folder_action, self.remove_action, self.clear_action])
        menu.addSeparator()
        menu.addAction(self.edit_rules_action)
        menu = self.menuBar().addMenu("&View").addMenu("Theme")
        group = QActionGroup(self)   # only one can be chosen
        current = self.settings.value("theme", "system")
        for name, (text, _) in themes.THEMES.items():
            action = group.addAction(text)
            action.setCheckable(True)
            action.setChecked(name == current)
            action.triggered.connect(lambda _, name=name: self.change_theme(name))
            menu.addAction(action)
        self.menuBar().addMenu("&Help").addAction(self.about_action)

    def create_toolbar(self) -> None:
        """Create the toolbar, with the frequent commands and the YARA rules."""
        toolbar = QToolBar("Toolbar")
        toolbar.setMovable(False)
        toolbar.setContextMenuPolicy(Qt.ContextMenuPolicy.PreventContextMenu)   # cannot be hidden
        toolbar.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        toolbar.setIconSize(QSize(16, 16))
        toolbar.addActions([self.open_files_action, self.open_folder_action])
        toolbar.addSeparator()
        toolbar.addAction(self.stop_action)
        toolbar.addAction(self.save_action)
        # An empty widget that grows pushes the rules to the right.
        space = QWidget()
        space.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        toolbar.addWidget(space)

        self.rules_box = QComboBox()
        self.rules_box.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToContents)
        # The data of each entry is the path of the rules, or None.
        if pdfeye.YARA_AVAILABLE:
            self.rules_box.addItem("Supplied with PDFeye", str(SUPPLIED_RULES))
            self.rules_box.addItem("None", None)
            self.rules_box.addItem("Choose a file\u2026")
        else:
            self.rules_box.addItem("Not available (yara-x is not installed)", None)
            self.rules_box.setEnabled(False)
        self.rules_index = 0   # the entry in use, to go back to if a choice fails
        self.rules_box.activated.connect(self.choose_rules)
        label = QLabel("&YARA rules: ")
        label.setBuddy(self.rules_box)
        toolbar.addWidget(label)
        toolbar.addWidget(self.rules_box)
        toolbar.addAction(self.edit_rules_action)
        self.addToolBar(toolbar)

    def create_status_bar(self) -> None:
        """Create the status bar: totals on the left, progress on the right."""
        self.summary_label = QLabel()
        self.progress = QProgressBar()
        self.progress.setMaximumWidth(220)
        self.progress.setTextVisible(False)
        self.statusBar().addWidget(self.summary_label, 1)
        self.statusBar().addPermanentWidget(self.progress)

    # =========================================================================
    # State
    # =========================================================================
    @property
    def rules(self) -> Optional[str]:
        """Path of the YARA rules in use, or None."""
        return self.rules_box.itemData(self.rules_index)

    @property
    def is_busy(self) -> bool:
        """True while something is being analysed."""
        return self.pending_jobs > 0

    def selected_entries(self) -> List[file_list.FileEntry]:
        """Return the selected files."""
        return [self.model.entries[self.sorted_model.mapToSource(index).row()]
                for index in self.table.selectionModel().selectedRows()]

    def current_entry(self) -> Optional[file_list.FileEntry]:
        """Return the file whose details are shown."""
        index = self.sorted_model.mapToSource(self.table.currentIndex())
        return self.model.entries[index.row()] if index.isValid() else None

    def update_interface(self) -> None:
        """Make commands, page and status bar match the current state."""
        results = self.model.results()
        selected = self.selected_entries()
        self.pages.setCurrentWidget(self.splitter if self.model.entries else self.drop_page)
        self.stop_action.setEnabled(self.is_busy)
        self.save_action.setEnabled(bool(results))
        self.save_selected_action.setEnabled(any(entry.result for entry in selected))
        self.analyse_again_action.setEnabled(bool(self.model.entries) and not self.is_busy)
        self.remove_action.setEnabled(bool(selected))
        self.clear_action.setEnabled(bool(self.model.entries))
        self.show_folder_action.setEnabled(len(selected) == 1)

        self.progress.setVisible(self.is_busy)
        # A range of 0 shows an animated bar: folders are still being searched.
        self.progress.setMaximum(self.total_files)
        self.progress.setValue(self.finished_files)
        if self.is_busy and self.total_files:
            self.summary_label.setText(
                f"Analysing {min(self.finished_files + 1, self.total_files):,} "
                f"of {self.total_files:,}")
        elif self.is_busy:
            self.summary_label.setText("Looking for PDF files\u2026")
        else:
            self.summary_label.setText(report.summary(results))

    def show_details(self) -> None:
        """Show the result of the current file in the details pane."""
        entry = self.current_entry()
        if entry is None:
            self.details.clear()
        elif entry.result is None:
            self.details.setHtml(f"<h2>{report.text(Path(entry.path).name)}</h2>"
                                 f"<p>{entry.state}</p>")
        else:
            palette = self.palette()
            # Mix text and background to get a secondary colour for any theme.
            front = palette.color(QPalette.ColorRole.Text)
            back = palette.color(QPalette.ColorRole.Base)
            muted = "#%02x%02x%02x" % tuple(
                round(0.65 * f + 0.35 * b) for f, b in zip(front.getRgb()[:3], back.getRgb()[:3]))
            mono = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont).family()
            self.details.document().setDefaultStyleSheet(
                "h2 { font-size: large; margin-bottom: 0; } h3 { font-size: medium; }"
                f"code {{ font-family: '{mono}'; }}"
                ".finding { margin-bottom: 2px; } blockquote { margin: 0 0 12px 16px; }"
                "blockquote p { margin: 3px 0; }"
                "ul { margin-left: 16px; -qt-list-indent: 0; }")
            self.details.setHtml(report.result_html(entry.result, icons.colours_for(palette), muted))

    # =========================================================================
    # Analysis
    # =========================================================================
    def analyse(self, paths: List[str]) -> None:
        """Analyse files and folders."""
        if not paths:
            return
        if not self.is_busy:   # a new run starts: reset the progress
            self.total_files = self.finished_files = 0
        self.pending_jobs += 1
        self.analyser.submit(paths, self.rules)
        self.update_interface()

    def on_files_found(self, paths: List[str]) -> None:
        """The analyser knows which files it is going to read."""
        was_empty = not self.model.entries
        self.total_files += len(paths)
        self.model.add(paths)
        if was_empty and self.model.entries:
            # Select a file, so that the details pane is never blank.
            self.table.setCurrentIndex(self.sorted_model.index(0, 0))
        if not paths:
            QMessageBox.information(self, "PDFeye", "There are no PDF files in that folder.")
        self.update_interface()

    def on_file_started(self, path: str) -> None:
        """The analyser is reading a file."""
        self.model.update(path, file_list.ANALYSING, None)
        self.refresh_details_of(path)

    def on_file_finished(self, path: str, result: pdfeye.PDFAnalysisResult) -> None:
        """A result has arrived."""
        self.finished_files += 1
        self.model.update(path, "", result)
        self.refresh_details_of(path)
        self.update_interface()

    def on_job_finished(self) -> None:
        """Everything submitted together has been analysed, or was stopped."""
        self.pending_jobs -= 1
        if not self.is_busy:
            self.model.mark_unfinished_as_stopped()
            self.show_details()
        self.update_interface()

    def refresh_details_of(self, path: str) -> None:
        """Update the details pane, only if it is showing this file."""
        entry = self.current_entry()
        if entry is not None and entry.path == path:
            self.show_details()

    def stop(self) -> None:
        """Stop the analysis. Results already available are kept."""
        self.analyser.stop()

    def analyse_again(self) -> None:
        """Analyse the selected files again, or all of them if none is selected."""
        entries = self.selected_entries() or self.model.entries
        self.analyse([entry.path for entry in entries])

    # =========================================================================
    # Commands
    # =========================================================================
    def last_folder(self) -> str:
        """Folder where the last file was opened or saved."""
        return self.settings.value("folder", str(Path.home()))

    def open_files(self) -> None:
        """Ask for files and analyse them."""
        paths, _ = QFileDialog.getOpenFileNames(
            self, "Open PDF files", self.last_folder(), "PDF files (*.pdf);;All files (*)")
        if paths:
            self.settings.setValue("folder", str(Path(paths[0]).parent))
            self.analyse([str(Path(path)) for path in paths])

    def open_folder(self) -> None:
        """Ask for a folder and analyse the PDFs in it."""
        folder = QFileDialog.getExistingDirectory(self, "Open folder", self.last_folder())
        if folder:
            self.settings.setValue("folder", folder)
            self.analyse([str(Path(folder))])

    def change_theme(self, name: str) -> None:
        """Change the theme and remember it."""
        self.settings.setValue("theme", name)
        themes.apply_theme(name)

    def edit_rules(self) -> None:
        """Open the editor with the rules in use, or bring it to the front."""
        if self.rules_window is None:
            self.rules_window = RulesWindow(SUPPLIED_RULES, self.settings)
            self.rules_window.use_requested.connect(self.use_rules)
            self.rules_window.saved.connect(self.on_rules_saved)
        if not self.rules_window.isVisible():
            # If the file in use has disappeared, the supplied rules are shown.
            if not self.rules_window.show_file(Path(self.rules or SUPPLIED_RULES)):
                self.rules_window.show_file(SUPPLIED_RULES)
        self.rules_window.show()
        self.rules_window.raise_()
        self.rules_window.activateWindow()

    def on_rules_saved(self, path: str) -> None:
        """The editor saved a file. Warn if older results used the old version."""
        if path == self.rules and self.model.entries:
            self.statusBar().showMessage(
                "The rules changed. The results in the list were made with the old ones.", 8000)

    def use_rules(self, path: str) -> None:
        """Use the rules of the editor, even if they were already in use."""
        index = self.rules_box.findData(path)
        if index == -1:
            index = self.add_rules(path)
        self.rules_index = -1   # the content may have changed: always ask
        self.choose_rules(index)
        self.raise_()
        self.activateWindow()

    def add_rules(self, path: str) -> int:
        """Add a file to the list of rules. Returns its position."""
        index = self.rules_box.count() - 1   # just before "Choose a file"
        self.rules_box.insertItem(index, pdfeye.printable(Path(path).name), path)
        self.rules_box.setItemData(index, path, Qt.ItemDataRole.ToolTipRole)
        return index

    def choose_rules(self, index: int) -> None:
        """Change the YARA rules, after checking that they can be used."""
        if self.rules_box.itemText(index) == "Choose a file\u2026":
            name, _ = QFileDialog.getOpenFileName(
                self, "Choose YARA rules", self.last_folder(),
                "YARA rules (*.yar *.yara);;All files (*)")
            path = str(Path(name)) if name else ""
            error = ""
            if path:
                try:
                    pdfeye.YaraScanner(path)
                except (RuntimeError, OSError) as problem:
                    error = str(problem)
            if error:
                box = QMessageBox(QMessageBox.Icon.Warning, "PDFeye",
                                  "These rules contain an error and cannot be used.", parent=self)
                box.setInformativeText(Path(path).name)
                box.setDetailedText(error)
                box.exec()
            if error or not path:
                self.rules_box.setCurrentIndex(self.rules_index)
                return
            # Reuse the entry if the same file was chosen before.
            index = self.rules_box.findData(path)
            if index == -1:
                index = self.add_rules(path)
        self.rules_box.setCurrentIndex(index)
        if index == self.rules_index:
            return
        self.rules_index = index
        # Results obtained with other rules would be misleading.
        if self.model.entries:
            answer = QMessageBox.question(
                self, "PDFeye", "Analyse the files in the list again with these rules?")
            if answer == QMessageBox.StandardButton.Yes:
                self.analyser.stop()
                self.analyse([entry.path for entry in self.model.entries])

    def save_report(self, results: List[pdfeye.PDFAnalysisResult]) -> None:
        """Ask for a file name and save a report. The extension decides the format."""
        suggested = Path(self.last_folder()) / f"PDFeye report {time.strftime('%Y-%m-%d')}.html"
        name, chosen = QFileDialog.getSaveFileName(
            self, "Save report", str(suggested), ";;".join(REPORT_FORMATS))
        if not name:
            return
        path = Path(name)
        if path.suffix.lower() not in REPORT_FORMATS.values():
            path = path.with_name(path.name + REPORT_FORMATS.get(chosen, ".html"))
        try:
            self.write_report(path, results)
        except OSError as error:
            QMessageBox.warning(self, "PDFeye", f"The report could not be saved.\n\n{error}")
            return
        self.settings.setValue("folder", str(path.parent))
        self.statusBar().showMessage(f"Saved {path.name}", 5000)

    @staticmethod
    def write_report(path: Path, results: List[pdfeye.PDFAnalysisResult]) -> None:
        """Write a report. Text and JSON are the same as in the command line."""
        suffix = path.suffix.lower()
        if suffix == ".json":
            content = json.dumps([result.to_dict() for result in results], indent=2)
        elif suffix == ".txt":
            content = pdfeye.format_report(results, as_json=False, batch=len(results) > 1)
        else:
            content = report.report_html(results, icons.LIGHT_COLOURS)
        path.write_text(content + "\n", encoding="utf-8", errors="replace")

    def remove_selected(self) -> None:
        """Remove the selected files from the list."""
        rows = [self.sorted_model.mapToSource(index).row()
                for index in self.table.selectionModel().selectedRows()]
        self.model.remove(rows)
        self.show_details()
        self.update_interface()

    def clear(self) -> None:
        """Stop, and empty the list."""
        self.analyser.stop()
        self.model.remove(list(range(len(self.model.entries))))
        self.show_details()
        self.update_interface()

    def show_folder(self) -> None:
        """
        Open the folder of the selected file.

        The file is not selected in it on purpose: the preview pane of the file
        manager would open the PDF.
        """
        for entry in self.selected_entries()[:1]:
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(Path(entry.path).parent)))

    def show_context_menu(self, position) -> None:
        """Show the commands for the selected files."""
        if self.selected_entries():
            menu = QMenu(self)
            menu.addActions([self.analyse_again_action, self.save_selected_action,
                             self.show_folder_action])
            menu.addSeparator()
            menu.addAction(self.remove_action)
            menu.exec(self.table.viewport().mapToGlobal(position))

    def show_about(self) -> None:
        """Show version, author and licence."""
        QMessageBox.about(
            self, "About PDFeye",
            f"<h3>PDFeye {pdfeye.VERSION}</h3>"
            "<p>Finds suspicious behaviour in PDF files. It complements an antivirus and does "
            "not replace it.</p>"
            "<p>\u00a9 2026 Roberto Dillon<br>Licensed under CC BY-NC 4.0</p>")

    # =========================================================================
    # Events
    # =========================================================================
    def dragEnterEvent(self, event) -> None:
        """Accept files dragged over any part of the window."""
        if any(url.isLocalFile() for url in event.mimeData().urls()):
            event.acceptProposedAction()
            self.set_drop_highlight(True)

    def dragLeaveEvent(self, event) -> None:
        """The files were dragged away."""
        self.set_drop_highlight(False)

    def dropEvent(self, event) -> None:
        """Analyse the dropped files and folders."""
        self.set_drop_highlight(False)
        event.acceptProposedAction()
        self.analyse([str(Path(url.toLocalFile())) for url in event.mimeData().urls()
                      if url.isLocalFile()])

    def set_drop_highlight(self, active: bool) -> None:
        """Show that the files can be dropped."""
        self.drop_page.highlighted = active
        self.drop_page.update()
        if active:
            self.statusBar().showMessage("Drop to analyse")
        else:
            self.statusBar().clearMessage()

    def changeEvent(self, event) -> None:
        """Follow a change between light and dark theme while running."""
        super().changeEvent(event)
        if event.type() == QEvent.Type.PaletteChange and hasattr(self, "details"):
            self.model.refresh_theme()
            self.show_details()

    def closeEvent(self, event) -> None:
        """Remember the layout and end the analysis process."""
        # The editor may contain unsaved rules, and the user may cancel.
        if self.rules_window is not None and not self.rules_window.close():
            event.ignore()
            return
        self.settings.setValue("geometry", self.saveGeometry())
        self.settings.setValue("splitter", self.splitter.saveState())
        QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        self.analyser.shut_down()
        QApplication.restoreOverrideCursor()
        super().closeEvent(event)
