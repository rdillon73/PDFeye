"""
Starts the graphical interface:  python -m gui [files or folders]

Files can be given as arguments, so PDFs can also be dropped on the program icon.
"""
import multiprocessing
import sys
from pathlib import Path


def self_test(application, window, folder: Path, files: list) -> int:
    """
    Check that the packaged program works, without a person using it.

    The Windows build runs:  PDFeye.exe --self-test FOLDER FILES...
    It analyses the files, saves a report and pictures of the windows in FOLDER,
    and ends. An exit code of 0 means that everything worked.
    """
    import time

    folder.mkdir(parents=True, exist_ok=True)
    window.analyse(files)
    deadline = time.monotonic() + 60
    while window.is_busy and time.monotonic() < deadline:
        application.processEvents()
        time.sleep(0.01)
    results = window.model.results()
    window.write_report(folder / "report.json", results)
    window.write_report(folder / "report.html", results)

    if window.edit_rules_action.isEnabled():
        window.edit_rules()
    before = window.settings.value("theme", "system")
    for theme in ("light", "dark"):
        window.change_theme(theme)
        for _ in range(20):   # let the style finish its animations
            application.processEvents()
            time.sleep(0.02)
        window.grab().save(str(folder / f"window {theme}.png"))
        if window.rules_window:
            window.rules_window.grab().save(str(folder / f"rules {theme}.png"))
    window.change_theme(before)
    window.close()
    # The rules must be present, and every file must have been analysed.
    worked = window.rules_window is not None and len(results) == len(files) \
        and not any(result.errors for result in results)
    return 0 if worked else 1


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
    arguments = application.arguments()[1:]
    if arguments[:1] == ["--self-test"]:
        return self_test(application, window, Path(arguments[1]).resolve(),
                         [str(Path(path).resolve()) for path in arguments[2:]])
    window.analyse([str(Path(path).resolve()) for path in arguments])
    return application.exec()


if __name__ == "__main__":
    # Needed by the analysis process when the program is packaged as an .exe.
    multiprocessing.freeze_support()
    sys.exit(main())
