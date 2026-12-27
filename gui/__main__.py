"""
Starts the graphical interface:  python -m gui [files or folders]

Files can be given as arguments, so PDFs can also be dropped on the program icon.
"""
import multiprocessing
import sys
from pathlib import Path


def main() -> int:
    """Create the application and run it until the window is closed."""
    # Imported here and not above, because the analysis process also loads this
    # file and must not load the whole graphical library.
    try:
        from PySide6.QtWidgets import QApplication
    except ImportError as error:
        print(f"Error: the graphical interface cannot start ({error}).\n"
              "Install it with: pip install -r requirements-gui.txt", file=sys.stderr)
        return 2
    from gui import icons
    from gui.window import MainWindow

    application = QApplication(sys.argv)
    application.setApplicationName("PDFeye")
    application.setWindowIcon(icons.application_icon())
    window = MainWindow()
    window.show()
    window.analyse([str(Path(path).resolve()) for path in application.arguments()[1:]])
    return application.exec()


if __name__ == "__main__":
    # Needed by the analysis process when the program is packaged as an .exe.
    multiprocessing.freeze_support()
    sys.exit(main())
