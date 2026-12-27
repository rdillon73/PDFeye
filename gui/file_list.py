"""The table of files: its content, its order and its appearance."""
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QSortFilterProxyModel, Qt
from PySide6.QtGui import QBrush, QColor
from PySide6.QtWidgets import QApplication, QStyledItemDelegate

import pdfeye
from gui import icons, report

COLUMNS = ["File", "Result", "Main reason"]
FILE, RESULT, REASON = range(3)

# What the Result column says while there is no result.
WAITING, ANALYSING, STOPPED = "Waiting", "Analysing\u2026", "Stopped"

SORT_ROLE = Qt.ItemDataRole.UserRole


@dataclass
class FileEntry:
    """One row of the table."""
    path: str
    state: str = WAITING
    result: Optional[pdfeye.PDFAnalysisResult] = None


class FileModel(QAbstractTableModel):
    """The files added by the user, in the order they were added."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.entries: List[FileEntry] = []
        self._rows: Dict[str, int] = {}   # path -> row, to find rows quickly
        self.refresh_theme()

    # ----- changes ------------------------------------------------------------
    def add(self, paths: List[str]) -> None:
        """Add files. The ones already in the list go back to waiting."""
        new = []
        for path in dict.fromkeys(paths):   # removes duplicates, keeps the order
            if path in self._rows:
                self.update(path, WAITING, None)
            else:
                new.append(path)
        if new:
            first = len(self.entries)
            self.beginInsertRows(QModelIndex(), first, first + len(new) - 1)
            for path in new:
                self._rows[path] = len(self.entries)
                self.entries.append(FileEntry(path))
            self.endInsertRows()

    def update(self, path: str, state: str, result: Optional[pdfeye.PDFAnalysisResult]) -> None:
        """Change the state of a file. Files removed in the meantime are ignored."""
        row = self._rows.get(path)
        if row is not None:
            self.entries[row].state = state
            self.entries[row].result = result
            self.dataChanged.emit(self.index(row, 0), self.index(row, len(COLUMNS) - 1))

    def mark_unfinished_as_stopped(self) -> None:
        """Called when the user stops the analysis."""
        for entry in self.entries:
            if entry.result is None:
                self.update(entry.path, STOPPED, None)

    def remove(self, rows: List[int]) -> None:
        """Remove rows from the list. The files themselves are not touched."""
        for row in sorted(rows, reverse=True):   # last first: rows do not shift
            self.beginRemoveRows(QModelIndex(), row, row)
            del self.entries[row]
            self.endRemoveRows()
        self._rows = {entry.path: row for row, entry in enumerate(self.entries)}

    def results(self) -> List[pdfeye.PDFAnalysisResult]:
        """Return the results available so far."""
        return [entry.result for entry in self.entries if entry.result]

    def refresh_theme(self) -> None:
        """Choose colours and symbols again, after a light/dark theme change."""
        palette = QApplication.palette()
        self._colours = icons.colours_for(palette)
        self._icons = {verdict: icons.verdict_icon(verdict, palette)
                       for verdict in report.VERDICT_NAMES}
        if self.entries:
            self.dataChanged.emit(self.index(0, 0),
                                  self.index(len(self.entries) - 1, len(COLUMNS) - 1))

    # ----- what Qt asks to display the table ----------------------------------
    def rowCount(self, parent=QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self.entries)

    def columnCount(self, parent=QModelIndex()) -> int:
        return 0 if parent.isValid() else len(COLUMNS)

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            return COLUMNS[section]
        return None

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        entry = self.entries[index.row()]
        column, result = index.column(), entry.result
        if role == Qt.ItemDataRole.DisplayRole:
            if column == FILE:
                # printable() exposes names written to look like another type.
                return pdfeye.printable(Path(entry.path).name)
            if column == RESULT:
                return report.VERDICT_NAMES[result.verdict] if result else entry.state
            return report.main_reason(result) if result else ""
        if role == Qt.ItemDataRole.ToolTipRole:
            return pdfeye.printable(entry.path, 500) if column == FILE else None
        if role == Qt.ItemDataRole.DecorationRole and column == RESULT and result:
            return self._icons[result.verdict]
        # Only alerts are coloured, so that they stand out in a long list.
        if role == Qt.ItemDataRole.ForegroundRole and column == RESULT and result \
                and result.has_suspicious_content():
            return QBrush(QColor(self._colours[result.verdict]))
        if role == SORT_ROLE:
            return self._sort_key(entry, column)
        return None

    @staticmethod
    def _sort_key(entry: FileEntry, column: int):
        """Give the value used to sort a column."""
        if column == FILE:
            return Path(entry.path).name.lower()
        if column == RESULT:
            # Most serious first; files without a result go last.
            if not entry.result:
                return 10_000
            order = report.VERDICT_ORDER.index(entry.result.verdict)
            return order * 1000 - min(entry.result.risk_score, 999)
        return report.main_reason(entry.result).lower() if entry.result else ""


class RowStyle(QStyledItemDelegate):
    """Small adjustments to the standard appearance of the rows."""

    def sizeHint(self, option, index):
        """Make rows a little taller, for comfortable reading and clicking."""
        size = super().sizeHint(option, index)
        size.setHeight(max(size.height(), option.fontMetrics.height() + 10))
        return size

    def initStyleOption(self, option, index) -> None:
        """Shorten long file names in the middle, so the extension stays visible."""
        super().initStyleOption(option, index)
        option.textElideMode = (Qt.TextElideMode.ElideMiddle if index.column() == FILE
                                else Qt.TextElideMode.ElideRight)


class SortedFiles(QSortFilterProxyModel):
    """Sorted view of the table. It keeps itself in order as results arrive."""

    def __init__(self, model: FileModel, parent=None):
        super().__init__(parent)
        self.setSourceModel(model)
        self.setSortRole(SORT_ROLE)
        self.setDynamicSortFilter(True)

    def lessThan(self, left, right) -> bool:
        """Compare two rows. Equal ones stay in the order they were added."""
        a, b = left.data(SORT_ROLE), right.data(SORT_ROLE)
        return left.row() < right.row() if a == b else a < b
