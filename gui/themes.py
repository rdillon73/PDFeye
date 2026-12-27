"""Light and dark theme."""
from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QPalette
from PySide6.QtWidgets import QApplication

# Name saved in the settings -> (text in the menu, Qt value).
THEMES = {
    "system": ("Same as system", Qt.ColorScheme.Unknown),
    "light": ("Light", Qt.ColorScheme.Light),
    "dark": ("Dark", Qt.ColorScheme.Dark),
}


def apply_theme(name: str) -> None:
    """
    Change the theme of the whole program at once.

    Windows, macOS and most Linux desktops do the work. Where the system does not
    support it, a palette is created here instead.
    """
    _, scheme = THEMES.get(name, THEMES["system"])
    hints = QApplication.styleHints()
    hints.setColorScheme(scheme)
    if scheme == Qt.ColorScheme.Unknown or hints.colorScheme() == scheme:
        QApplication.setPalette(QPalette())   # the colours of the system
    else:
        QApplication.setPalette(_simple_palette(scheme == Qt.ColorScheme.Dark))


def _simple_palette(dark: bool) -> QPalette:
    """Create a neutral palette. Qt derives the other shades from the first colour."""
    window, base, front = ("#2b2b2b", "#1e1e1e", "#eeeeee") if dark \
        else ("#efefef", "#ffffff", "#1c1c1c")
    palette = QPalette(QColor(window), QColor(window))
    role = QPalette.ColorRole
    palette.setColor(role.Base, QColor(base))
    for text in (role.Text, role.WindowText, role.ButtonText):
        palette.setColor(text, QColor(front))
        palette.setColor(QPalette.ColorGroup.Disabled, text, QColor("#888888"))
    palette.setColor(role.PlaceholderText, QColor("#a0a0a0" if dark else "#666666"))
    palette.setColor(role.Highlight, QColor("#2f5d8a" if dark else "#2f7fc4"))
    palette.setColor(role.HighlightedText, QColor("#ffffff"))
    return palette
