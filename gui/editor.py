"""
The window to read, write and check YARA rules.

The rules supplied with PDFeye can be read but not changed: an update would
overwrite any change. "Edit a copy" turns them into a new file.
"""
import re
from pathlib import Path
from typing import Optional

from PySide6.QtCore import QEvent, QRect, QSize, Qt, QTimer, Signal
from PySide6.QtGui import (QAction, QColor, QFont, QFontDatabase, QIcon, QKeySequence, QPainter,
                           QPalette, QSyntaxHighlighter, QTextCharFormat, QTextCursor, QTextFormat)
from PySide6.QtWidgets import (QFileDialog, QHBoxLayout, QLabel, QLineEdit, QListWidget,
                               QListWidgetItem, QMainWindow, QMessageBox, QPlainTextEdit,
                               QPushButton, QSplitter, QStyle, QTextEdit, QToolBar, QVBoxLayout,
                               QWidget)

import pdfeye
from gui import icons, rules

FILE_FILTER = "YARA rules (*.yar *.yara);;All files (*)"

# Rules are checked while typing, unless the file is so long that the check
# would make typing slow. "Check rules" always works.
AUTOMATIC_CHECK_LIMIT = 300_000

KEYWORDS = (
    "rule private global import include meta strings condition and or not all any none of them "
    "for in at entrypoint filesize true false defined contains icontains startswith istartswith "
    "endswith iendswith iequals matches nocase wide ascii xor base64 base64wide fullword "
    "u?int(?:8|16|32)(?:be)?").split()


class RulesHighlighter(QSyntaxHighlighter):
    """Colours the rules. Colours are few: comments, texts, names and keywords."""

    # The first alternative that matches wins: a keyword in a text or in a
    # comment must not be coloured as a keyword.
    TOKENS = re.compile(
        r'(?P<comment>//.*)'
        r'|(?P<text>"(?:\\.|[^"\\])*"?|(?<=[=(] )/(?![/*])(?:\\.|[^/\\])+/[is]*)'
        r'|(?P<name>[$#@!]\w*\*?)'
        r'|(?P<keyword>\b(?:' + "|".join(KEYWORDS) + r')\b)'
        r'|(?P<open>/\*)')

    LIGHT = {"comment": "#5f6b5f", "text": "#96281b", "name": "#1f5c99", "keyword": "#1c1c1c"}
    DARK = {"comment": "#93a393", "text": "#e8a08c", "name": "#8ec1ee", "keyword": "#f2f2f2"}

    def set_dark(self, dark: bool) -> None:
        """Choose the colours of the theme and apply them again."""
        self.formats = {}
        for token, colour in (self.DARK if dark else self.LIGHT).items():
            self.formats[token] = QTextCharFormat()
            self.formats[token].setForeground(QColor(colour))
        self.formats["keyword"].setFontWeight(QFont.Weight.Bold)
        self.rehighlight()

    def highlightBlock(self, line: str) -> None:
        """Colour one line. State 1 means that a /* comment */ is still open."""
        position = 0
        if self.previousBlockState() == 1:
            position = self._colour_comment(line, 0, 0)
        while position != -1 and (match := self.TOKENS.search(line, position)):
            if match.lastgroup == "open":
                position = self._colour_comment(line, match.start(), match.end())
            else:
                self.setFormat(match.start(), match.end() - match.start(),
                               self.formats[match.lastgroup])
                position = match.end()

    def _colour_comment(self, line: str, start: int, search_from: int) -> int:
        """Colour a block comment. Returns where it ends, or -1 if it goes on."""
        end = line.find("*/", search_from)
        self.setCurrentBlockState(1 if end == -1 else 0)
        stop = len(line) if end == -1 else end + 2
        self.setFormat(start, stop - start, self.formats["comment"])
        return -1 if end == -1 else stop


class LineNumbers(QWidget):
    """The strip with the line numbers. The editor does the drawing."""

    def __init__(self, editor: "CodeEditor"):
        super().__init__(editor)
        self.editor = editor

    def sizeHint(self) -> QSize:
        return QSize(self.editor.numbers_width(), 0)

    def paintEvent(self, event) -> None:
        self.editor.paint_numbers(event)


class CodeEditor(QPlainTextEdit):
    """A text editor with line numbers, indentation and marked problems."""

    def __init__(self):
        super().__init__()
        font = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
        font.setPointSizeF(max(font.pointSizeF(), 10))
        self.setFont(font)
        self.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.setTabStopDistance(4 * self.fontMetrics().horizontalAdvance(" "))
        self.problems = []
        self.numbers = LineNumbers(self)
        self.highlighter = RulesHighlighter(self.document())
        self.blockCountChanged.connect(self.update_margin)
        self.updateRequest.connect(self.scroll_numbers)
        self.cursorPositionChanged.connect(self.mark)
        self.refresh_theme()
        self.update_margin()

    def text(self) -> str:
        """
        Return the text exactly as written.

        toPlainText() is not used because it changes special spaces, which may
        be part of what a rule looks for.
        """
        return self.document().toRawText().replace("\u2029", "\n").replace("\u2028", "\n")

    def refresh_theme(self) -> None:
        """Follow a change of theme."""
        self.highlighter.set_dark(self.palette().color(QPalette.ColorRole.Base).lightness() < 128)
        self.mark()

    def changeEvent(self, event) -> None:
        super().changeEvent(event)
        if event.type() == QEvent.Type.PaletteChange and hasattr(self, "highlighter"):
            self.refresh_theme()

    # ----- typing -------------------------------------------------------------
    def keyPressEvent(self, event) -> None:
        """Tab inserts four spaces, and Enter keeps the indentation of the line."""
        if not self.isReadOnly():
            cursor = self.textCursor()
            if event.key() == Qt.Key.Key_Tab and not cursor.hasSelection():
                cursor.insertText(" " * (4 - cursor.positionInBlock() % 4))
                return
            if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
                before = cursor.block().text()[:cursor.positionInBlock()]
                indentation = before[:len(before) - len(before.lstrip())]
                if before.rstrip().endswith((":", "{")):
                    indentation += "    "
                cursor.insertText("\n" + indentation)
                self.ensureCursorVisible()
                return
        super().keyPressEvent(event)

    # ----- line numbers -------------------------------------------------------
    def numbers_width(self) -> int:
        """Width of the strip: enough for the last line number."""
        digits = max(3, len(str(self.blockCount())))
        return self.fontMetrics().horizontalAdvance("9") * digits + 16

    def update_margin(self) -> None:
        """Leave room for the strip."""
        self.setViewportMargins(self.numbers_width(), 0, 0, 0)

    def scroll_numbers(self, area: QRect, scrolled: int) -> None:
        """Move the numbers together with the text."""
        if scrolled:
            self.numbers.scroll(0, scrolled)
        else:
            self.numbers.update(0, area.y(), self.numbers.width(), area.height())

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        area = self.contentsRect()
        self.numbers.setGeometry(area.left(), area.top(), self.numbers_width(), area.height())

    def paint_numbers(self, event) -> None:
        """Draw the visible line numbers. Lines with an error are in red."""
        painter = QPainter(self.numbers)
        painter.setFont(self.font())
        palette = self.palette()
        painter.fillRect(event.rect(), palette.color(QPalette.ColorRole.Window))
        normal = palette.color(QPalette.ColorRole.PlaceholderText)
        error = QColor(icons.colours_for(palette)[pdfeye.VERDICT_HIGH])
        error_lines = {problem.line for problem in self.problems if problem.is_error}
        block = self.firstVisibleBlock()
        top = self.blockBoundingGeometry(block).translated(self.contentOffset()).top()
        while block.isValid() and top <= event.rect().bottom():
            number = block.blockNumber() + 1
            painter.setPen(error if number in error_lines else normal)
            painter.drawText(0, round(top), self.numbers.width() - 8, self.fontMetrics().height(),
                             Qt.AlignmentFlag.AlignRight, str(number))
            top += self.blockBoundingRect(block).height()
            block = block.next()

    # ----- problems -----------------------------------------------------------
    def show_problems(self, problems: list) -> None:
        """Underline the problems in the text."""
        self.problems = problems
        self.mark()
        self.numbers.update()

    def mark(self) -> None:
        """Mark the current line and the problems."""
        marks = []
        if not self.isReadOnly():
            line = QTextEdit.ExtraSelection()
            colour = self.palette().color(QPalette.ColorRole.Text)
            colour.setAlpha(14)   # barely visible, on both themes
            line.format.setBackground(colour)
            line.format.setProperty(QTextFormat.Property.FullWidthSelection, True)
            line.cursor = self.textCursor()
            line.cursor.clearSelection()
            marks.append(line)
        colours = icons.colours_for(self.palette())
        last = self.document().characterCount() - 1
        for problem in self.problems[:200]:
            if problem.line and problem.end <= last:
                mark = QTextEdit.ExtraSelection()
                mark.format.setUnderlineStyle(QTextCharFormat.UnderlineStyle.WaveUnderline)
                mark.format.setUnderlineColor(QColor(colours[
                    pdfeye.VERDICT_HIGH if problem.is_error else pdfeye.VERDICT_SUSPICIOUS]))
                mark.cursor = self.textCursor()
                mark.cursor.setPosition(problem.start)
                mark.cursor.setPosition(problem.end, QTextCursor.MoveMode.KeepAnchor)
                marks.append(mark)
        self.setExtraSelections(marks)

    def go_to(self, position: int) -> None:
        """Move the cursor to a position and show it."""
        cursor = self.textCursor()
        cursor.setPosition(min(position, self.document().characterCount() - 1))
        self.setTextCursor(cursor)
        self.centerCursor()
        self.setFocus()


class RulesWindow(QMainWindow):
    """The editor window."""

    use_requested = Signal(str)   # the user wants to analyse files with these rules
    saved = Signal(str)           # a file was saved

    def __init__(self, supplied: Path, settings):
        """
        Args:
            supplied: The rules supplied with PDFeye, which are read-only
            settings: Where the window size and the last folder are remembered
        """
        super().__init__()
        self.supplied = supplied
        self.settings = settings
        self.path: Optional[Path] = None
        self.line_ending = "\n"

        self.create_content()
        self.create_commands()
        # Check when the user stops typing for a moment.
        self.timer = QTimer(self, singleShot=True, interval=500)
        self.timer.timeout.connect(self.check)
        self.editor.textChanged.connect(self.on_text_changed)
        self.editor.cursorPositionChanged.connect(self.show_position)
        self.editor.modificationChanged.connect(self.setWindowModified)

        if not self.restoreGeometry(settings.value("rules geometry", b"")):
            self.resize(860, 680)

    # =========================================================================
    # Construction
    # =========================================================================
    def create_content(self) -> None:
        """Create the editor, the list of problems and the two bars above."""
        self.editor = CodeEditor()

        # Shown only for the supplied rules.
        self.notice = QWidget()
        layout = QHBoxLayout(self.notice)
        layout.setContentsMargins(12, 6, 8, 6)
        layout.addWidget(QLabel("These rules come with PDFeye and cannot be changed."))
        layout.addStretch()
        copy_button = QPushButton("Edit a copy")
        copy_button.clicked.connect(self.edit_copy)
        layout.addWidget(copy_button)

        # Shown with Ctrl+F.
        self.find_bar = QWidget()
        layout = QHBoxLayout(self.find_bar)
        layout.setContentsMargins(12, 6, 8, 6)
        self.find_box = QLineEdit(placeholderText="Find")
        self.find_box.setClearButtonEnabled(True)
        self.find_box.returnPressed.connect(self.find_next)
        next_button = QPushButton("Find next")
        next_button.clicked.connect(self.find_next)
        close_button = QPushButton("Close")
        close_button.clicked.connect(self.hide_find)
        for widget in (self.find_box, next_button, close_button):
            layout.addWidget(widget)
        self.find_bar.hide()

        self.problem_list = QListWidget()
        self.problem_list.setWordWrap(True)
        self.problem_list.itemActivated.connect(self.go_to_problem)
        self.problem_list.itemClicked.connect(self.go_to_problem)
        self.problem_list.hide()

        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.addWidget(self.editor)
        splitter.addWidget(self.problem_list)
        splitter.setStretchFactor(0, 1)
        splitter.setSizes([540, 110])
        splitter.setChildrenCollapsible(False)

        content = QWidget()
        layout = QVBoxLayout(content)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        for widget in (self.notice, self.find_bar, splitter):
            layout.addWidget(widget)
        layout.setStretchFactor(splitter, 1)
        self.setCentralWidget(content)

        self.check_label = QLabel()
        self.position_label = QLabel()
        self.statusBar().addWidget(self.check_label, 1)
        self.statusBar().addPermanentWidget(self.position_label)

    def create_commands(self) -> None:
        """Create the menus and the toolbar."""
        def command(text, slot, shortcut=None, icon=None) -> QAction:
            action = QAction(text, self)
            action.triggered.connect(lambda: slot())   # drops Qt's "checked" argument
            if shortcut:
                action.setShortcut(QKeySequence(shortcut))
            if icon:
                action.setIcon(QIcon.fromTheme(icon))
            return action

        system = QIcon.ThemeIcon
        new = command("New", self.new, "Ctrl+N", system.DocumentNew)
        open_file = command("Open\u2026", self.open, "Ctrl+O", system.DocumentOpen)
        self.save_action = command("Save", self.save, "Ctrl+S", system.DocumentSave)
        save_as = command("Save as\u2026", self.save_as, "Ctrl+Shift+S")
        supplied = command("Open the supplied rules", lambda: self.show_file(self.supplied))
        close = command("Close", self.close, "Ctrl+W")
        undo = command("Undo", self.editor.undo, "Ctrl+Z", system.EditUndo)
        redo = command("Redo", self.editor.redo, "Ctrl+Y", system.EditRedo)
        find = command("Find\u2026", self.show_find, "Ctrl+F", system.EditFind)
        find_next = command("Find next", self.find_next, "F3")
        check = command("Check rules", self.check, "F7")
        self.use_action = command("Use for analysis", self.use, "Ctrl+Return")
        self.use_action.setToolTip("Save, and analyse files with these rules (Ctrl+Enter)")

        for action, signal in ((undo, self.editor.undoAvailable), (redo, self.editor.redoAvailable)):
            action.setEnabled(False)
            signal.connect(action.setEnabled)

        menu = self.menuBar().addMenu("&File")
        menu.addActions([new, open_file, supplied])
        menu.addSeparator()
        menu.addActions([self.save_action, save_as])
        menu.addSeparator()
        menu.addAction(close)
        menu = self.menuBar().addMenu("&Edit")
        menu.addActions([undo, redo])
        menu.addSeparator()
        menu.addActions([find, find_next])
        self.menuBar().addMenu("&Rules").addActions([check, self.use_action])

        toolbar = QToolBar("Toolbar")
        toolbar.setMovable(False)
        toolbar.setContextMenuPolicy(Qt.ContextMenuPolicy.PreventContextMenu)
        toolbar.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        toolbar.setIconSize(QSize(16, 16))
        toolbar.addActions([new, open_file, self.save_action])
        toolbar.addSeparator()
        toolbar.addActions([check, self.use_action])
        self.addToolBar(toolbar)

    # =========================================================================
    # Files
    # =========================================================================
    @property
    def is_supplied(self) -> bool:
        """True while the supplied, read-only rules are shown."""
        return self.path == self.supplied

    def show_text(self, text: str, path: Optional[Path], line_ending: str = "\n") -> None:
        """Replace the content of the window."""
        self.path, self.line_ending = path, line_ending
        self.editor.setReadOnly(self.is_supplied)
        self.editor.setPlainText(text)
        self.editor.document().setModified(False)
        self.notice.setVisible(self.is_supplied)
        self.save_action.setEnabled(not self.is_supplied)
        self.update_title()
        self.show_position()
        self.check()

    def update_title(self) -> None:
        """Show the file name. Qt puts a mark at [*] when there are changes."""
        name = pdfeye.printable(self.path.name) if self.path else "New rules"
        self.setWindowTitle(f"{name}[*] - YARA rules - PDFeye")
        self.setWindowModified(self.editor.document().isModified())

    def show_file(self, path: Path) -> bool:
        """Open a file, unless the user prefers to keep unsaved changes."""
        if not self.confirm_discard():
            return False
        try:
            text, line_ending = rules.load(path)
        except (OSError, UnicodeDecodeError) as error:
            reason = "It is not a UTF-8 text file." if isinstance(error, UnicodeDecodeError) \
                else str(error)
            QMessageBox.warning(self, "PDFeye", f"{path.name} could not be opened.\n\n{reason}")
            return False
        self.show_text(text, path, line_ending)
        return True

    def new(self) -> None:
        """Start a new file from the example rule."""
        if self.confirm_discard():
            self.show_text(rules.NEW_RULES, None)

    def edit_copy(self) -> None:
        """Turn the supplied rules into a new, editable file."""
        self.show_text(self.editor.text(), None)
        self.editor.document().setModified(True)   # nothing is saved yet
        self.editor.setFocus()

    def open(self) -> None:
        """Ask for a file and open it."""
        name, _ = QFileDialog.getOpenFileName(self, "Open YARA rules", self.folder(), FILE_FILTER)
        if name and self.show_file(Path(name)):
            self.settings.setValue("rules folder", str(Path(name).parent))

    def folder(self) -> str:
        """Folder to propose: the one used last."""
        return self.settings.value("rules folder", str(Path.home()))

    def save(self) -> bool:
        """Save the file. Returns False if it was not saved."""
        return self.write(self.path) if self.path and not self.is_supplied else self.save_as()

    def save_as(self) -> bool:
        """Ask for a name and save. Returns False if it was not saved."""
        name = self.path.name if self.path and not self.is_supplied else "my rules.yar"
        chosen, _ = QFileDialog.getSaveFileName(
            self, "Save YARA rules", str(Path(self.folder()) / name), FILE_FILTER)
        if not chosen:
            return False
        path = Path(chosen)
        if not path.suffix:
            path = path.with_suffix(".yar")
        if path.resolve() == self.supplied.resolve():
            QMessageBox.warning(self, "PDFeye", "The rules supplied with PDFeye cannot be "
                                                "replaced. Choose another name.")
            return False
        self.settings.setValue("rules folder", str(path.parent))
        return self.write(path)

    def write(self, path: Path) -> bool:
        """Write the text to a file. Returns False if it was not possible."""
        try:
            rules.save(path, self.editor.text(), self.line_ending)
        except OSError as error:
            QMessageBox.warning(self, "PDFeye", f"The rules could not be saved.\n\n{error}")
            return False
        was_supplied = self.is_supplied
        self.path = path
        if was_supplied:   # "Save as" on the supplied rules: now it is a normal file
            self.editor.setReadOnly(False)
            self.notice.hide()
            self.save_action.setEnabled(True)
        self.editor.document().setModified(False)
        self.update_title()
        self.check()   # 'include' may now find other files
        self.saved.emit(str(path))
        return True

    def confirm_discard(self) -> bool:
        """Offer to save the changes. Returns False if the user cancels."""
        if not self.editor.document().isModified():
            return True
        button = QMessageBox.StandardButton
        answer = QMessageBox.question(self, "PDFeye", "Save the changes to these rules?",
                                      button.Save | button.Discard | button.Cancel)
        return self.save() if answer == button.Save else answer == button.Discard

    # =========================================================================
    # Checking
    # =========================================================================
    def on_text_changed(self) -> None:
        """Check the rules shortly after the last change."""
        if self.editor.document().characterCount() <= AUTOMATIC_CHECK_LIMIT:
            self.timer.start()
        else:
            self.check_label.setText("Long file: press F7 to check the rules")

    def check(self) -> bool:
        """Check the rules and show the problems. Returns True without errors."""
        self.timer.stop()
        problems, count = rules.check(self.editor.text(), self.path.parent if self.path else None)
        self.editor.show_problems(problems)
        self.problem_list.clear()
        style = self.style()
        for problem in problems:
            place = f"Line {problem.line}: " if problem.line else ""
            item = QListWidgetItem(place + problem.message)
            item.setIcon(style.standardIcon(
                QStyle.StandardPixmap.SP_MessageBoxCritical if problem.is_error
                else QStyle.StandardPixmap.SP_MessageBoxWarning))
            item.setData(Qt.ItemDataRole.UserRole, problem)
            self.problem_list.addItem(item)
        self.problem_list.setVisible(bool(problems))

        def quantity(number, noun):
            return f"{number} {noun}" + ("" if number == 1 else "s")
        errors = sum(problem.is_error for problem in problems)
        if errors:
            self.check_label.setText(quantity(errors, "error"))
        else:
            warnings = quantity(len(problems), "warning") if problems else "no errors"
            self.check_label.setText(f"{quantity(count, 'rule')}, {warnings}")
        self.use_action.setEnabled(not errors and count > 0)
        return not errors

    def go_to_problem(self, item: QListWidgetItem) -> None:
        """Show a problem in the text."""
        problem = item.data(Qt.ItemDataRole.UserRole)
        if problem.line:
            self.editor.go_to(problem.start)

    def use(self) -> None:
        """Save the rules if needed and analyse files with them."""
        if not self.check():
            return
        if self.path is None or self.editor.document().isModified():
            if not self.save():
                return
        self.use_requested.emit(str(self.path))

    # =========================================================================
    # Small things
    # =========================================================================
    def show_position(self) -> None:
        """Show line and column of the cursor."""
        cursor = self.editor.textCursor()
        self.position_label.setText(
            f"Line {cursor.blockNumber() + 1}, column {cursor.positionInBlock() + 1}")

    def show_find(self) -> None:
        """Show the search bar, with the selected text if there is one."""
        selected = self.editor.textCursor().selectedText()
        if selected and "\u2029" not in selected:
            self.find_box.setText(selected)
        self.find_bar.show()
        self.find_box.setFocus()
        self.find_box.selectAll()

    def hide_find(self) -> None:
        """Hide the search bar."""
        self.find_bar.hide()
        self.editor.setFocus()

    def find_next(self) -> None:
        """Find the next occurrence, starting again from the top at the end."""
        wanted = self.find_box.text()
        if not wanted:
            self.show_find()
            return
        if not self.editor.find(wanted):
            before = self.editor.textCursor()
            self.editor.moveCursor(QTextCursor.MoveOperation.Start)
            if not self.editor.find(wanted):
                self.editor.setTextCursor(before)
                self.statusBar().showMessage("Not found", 3000)

    def keyPressEvent(self, event) -> None:
        """Esc closes the search bar."""
        if event.key() == Qt.Key.Key_Escape and self.find_bar.isVisible():
            self.hide_find()
        else:
            super().keyPressEvent(event)

    def closeEvent(self, event) -> None:
        """Do not lose changes, and remember the window size."""
        if not self.confirm_discard():
            event.ignore()
            return
        self.editor.document().setModified(False)   # the question was answered
        self.settings.setValue("rules geometry", self.saveGeometry())
        super().closeEvent(event)
