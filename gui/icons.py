"""
Symbols drawn by the program.

Each verdict has its own SHAPE as well as its own colour, so that the list can be
read by people who do not distinguish red from orange.
"""
from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QFont, QIcon, QPainter, QPainterPath, QPalette, QPen, QPixmap, QPolygonF

import pdfeye

# Text and symbol colours for a light and for a dark window. "Nothing found" is
# deliberately not green: it is not a promise that the file is safe.
LIGHT_COLOURS = {
    pdfeye.VERDICT_HIGH: "#b3140c",
    pdfeye.VERDICT_SUSPICIOUS: "#8f5200",
    pdfeye.VERDICT_CLEAN: "#5c5c5c",
    pdfeye.VERDICT_FAILED: "#5c5c5c",
}
DARK_COLOURS = {
    pdfeye.VERDICT_HIGH: "#ff8f85",
    pdfeye.VERDICT_SUSPICIOUS: "#f0b45c",
    pdfeye.VERDICT_CLEAN: "#a8a8a8",
    pdfeye.VERDICT_FAILED: "#a8a8a8",
}


def colours_for(palette: QPalette) -> dict:
    """Choose the colours that are readable on the user's theme."""
    is_dark = palette.color(QPalette.ColorRole.Base).lightness() < 128
    return DARK_COLOURS if is_dark else LIGHT_COLOURS


def _canvas(size: int) -> tuple:
    """Create a transparent image and a painter using a 16 x 16 grid."""
    pixmap = QPixmap(size, size)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.scale(size / 16, size / 16)
    return pixmap, painter


def verdict_icon(verdict: str, palette: QPalette) -> QIcon:
    """
    Draw the symbol of a verdict.

    High risk: filled octagon. Suspicious: filled triangle. Nothing found: empty
    circle. Not analysed: dashed circle with a question mark.
    """
    colour = QColor(colours_for(palette)[verdict])
    icon = QIcon()
    for size in (16, 32, 48):   # sizes for 100%, 200% and 300% display scaling
        pixmap, painter = _canvas(size)
        mark = ""
        mark_colour = palette.color(QPalette.ColorRole.Base)
        area = QRectF(0, 0, 16, 16)
        if verdict == pdfeye.VERDICT_HIGH:
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(colour)
            painter.drawPolygon(QPolygonF([QPointF(x, y) for x, y in (
                (5, 1), (11, 1), (15, 5), (15, 11), (11, 15), (5, 15), (1, 11), (1, 5))]))
            mark = "!"
        elif verdict == pdfeye.VERDICT_SUSPICIOUS:
            painter.setPen(QPen(colour, 1.5, j=Qt.PenJoinStyle.RoundJoin))
            painter.setBrush(colour)
            painter.drawPolygon(QPolygonF([QPointF(8, 2), QPointF(14.8, 14), QPointF(1.2, 14)]))
            mark = "!"
            area = QRectF(0, 1.8, 16, 14)
        elif verdict == pdfeye.VERDICT_CLEAN:
            painter.setPen(QPen(colour, 1.4))
            painter.drawEllipse(QRectF(3, 3, 10, 10))
        else:
            pen = QPen(colour, 1.2)
            pen.setDashPattern([2, 1.6])
            painter.setPen(pen)
            painter.drawEllipse(QRectF(1.5, 1.5, 13, 13))
            mark, mark_colour = "?", colour
        if mark:
            font = QFont()
            font.setPixelSize(10)
            font.setBold(True)
            painter.setFont(font)
            painter.setPen(mark_colour)
            painter.drawText(area, Qt.AlignmentFlag.AlignCenter, mark)
        painter.end()
        icon.addPixmap(pixmap)
        # Without this, some styles tint the symbol of the selected row.
        icon.addPixmap(pixmap, QIcon.Mode.Selected)
    return icon


def application_icon() -> QIcon:
    """Draw the program icon: a page with a folded corner and an eye on it."""
    icon = QIcon()
    for size in (16, 24, 32, 48, 64, 128, 256):
        pixmap, painter = _canvas(size)
        page = QPainterPath(QPointF(2.5, 0.8))
        for x, y in ((10, 0.8), (13.5, 4.3), (13.5, 15.2), (2.5, 15.2)):
            page.lineTo(x, y)
        page.closeSubpath()
        painter.setPen(QPen(QColor("#37474f"), 0.9, j=Qt.PenJoinStyle.RoundJoin))
        painter.setBrush(QColor("#fdfdfb"))
        painter.drawPath(page)
        painter.drawPolyline(QPolygonF([QPointF(10, 0.8), QPointF(10, 4.3), QPointF(13.5, 4.3)]))
        # The eye is two arcs that meet at the corners, with the iris inside.
        eye = QPainterPath(QPointF(3.8, 9.6))
        eye.quadTo(QPointF(8, 5.2), QPointF(12.2, 9.6))
        eye.quadTo(QPointF(8, 14), QPointF(3.8, 9.6))
        painter.setBrush(Qt.GlobalColor.white)
        painter.drawPath(eye)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor("#b3140c"))
        painter.drawEllipse(QPointF(8, 9.6), 1.7, 1.7)
        painter.end()
        icon.addPixmap(pixmap)
    return icon
