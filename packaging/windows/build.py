#!/usr/bin/env python3
"""
Builds PDFeye for Windows.

    pip install -r requirements-gui.txt pyinstaller
    python packaging/windows/build.py

The result is dist/PDFeye-<version>-windows.zip. It must be built ON Windows:
PyInstaller packages the program for the system it runs on. GitHub does it
automatically (see .github/workflows/windows.yml).

The zip contains a folder and not a single .exe. A single .exe would have to
unpack itself in a temporary folder at every start, which is slower and is a
typical behaviour of malware, so antivirus programs flag it much more often.
"""
import importlib.metadata
import os
import re
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
BUILD, DIST = ROOT / "build", ROOT / "dist"
sys.path.insert(0, str(ROOT))

import pdfeye  # noqa: E402

# Packages whose own licence files are copied into the program folder.
PACKAGES = ["pikepdf", "yara-x", "PySide6-Essentials", "shiboken6", "lxml", "pillow",
            "packaging", "pyinstaller"]
# Large parts of Python that PDFeye does not use.
UNUSED = ["tkinter", "unittest", "pydoc", "PySide6.QtQml", "PySide6.QtQuick", "PySide6.QtTest",
          "numpy"]


def create_icon(path: Path) -> None:
    """Save the icon drawn by the program as an .ico file with several sizes."""
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")   # no screen is needed
    from PIL import Image
    from PySide6.QtWidgets import QApplication
    from gui.icons import application_icon

    application = QApplication.instance() or QApplication([])
    icon = application_icon()
    images = []
    for size in (256, 128, 64, 48, 32, 24, 16):
        picture = path.with_name(f"icon{size}.png")
        icon.pixmap(size, size).save(str(picture))
        images.append(Image.open(picture))
    images[0].save(path, sizes=[image.size for image in images], append_images=images[1:])
    del application


def create_version_file(path: Path) -> None:
    """Write what Windows shows in Properties > Details of the .exe."""
    numbers = tuple(int(n) for n in pdfeye.VERSION.split("."))
    numbers += (0,) * (4 - len(numbers))
    details = {
        "CompanyName": "Roberto Dillon",
        "FileDescription": "PDFeye - PDF malware analyzer",
        "FileVersion": pdfeye.VERSION,
        "LegalCopyright": "\u00a9 2026 Roberto Dillon, CC BY-NC 4.0",
        "OriginalFilename": "PDFeye.exe",
        "ProductName": "PDFeye",
        "ProductVersion": pdfeye.VERSION,
    }
    strings = ", ".join(f"StringStruct({name!r}, {value!r})" for name, value in details.items())
    path.write_text(
        f"VSVersionInfo(ffi=FixedFileInfo(filevers={numbers}, prodvers={numbers}), kids=[\n"
        f"  StringFileInfo([StringTable('040904B0', [{strings}])]),\n"
        "  VarFileInfo([VarStruct('Translation', [1033, 1200])])])\n", encoding="utf-8")


def copy_licences(folder: Path) -> None:
    """Copy PDFeye's licence and those of the included software."""
    shutil.copytree(HERE / "licenses", folder)
    shutil.copy(ROOT / "LICENSE", folder / "LICENSE.txt")
    for package in PACKAGES:
        try:
            files = importlib.metadata.files(package) or []
        except importlib.metadata.PackageNotFoundError:
            continue
        for file in files:
            source = Path(file.locate())
            if ".dist-info" in str(file) and source.is_file() \
                    and re.search(r"licen[cs]e|copying|notice", str(file), re.I):
                target = folder / package / source.name
                target.parent.mkdir(exist_ok=True)
                shutil.copy(source, target)
    # Python's own licence is next to python.exe.
    python_licence = Path(sys.base_prefix) / "LICENSE.txt"
    if python_licence.is_file():
        (folder / "Python").mkdir(exist_ok=True)
        shutil.copy(python_licence, folder / "Python")


def main() -> None:
    """Build the program folder and compress it."""
    import PyInstaller.__main__

    for folder in (BUILD, DIST):
        shutil.rmtree(folder, ignore_errors=True)
    BUILD.mkdir()
    create_icon(BUILD / "PDFeye.ico")
    create_version_file(BUILD / "version.txt")
    options = [
        str(ROOT / "gui" / "__main__.py"), "--name=PDFeye", "--onedir", "--noconfirm",
        "--windowed",   # no black console window behind the program
        f"--paths={ROOT}", f"--distpath={DIST}", f"--workpath={BUILD}", f"--specpath={BUILD}",
        f"--icon={BUILD / 'PDFeye.ico'}", f"--version-file={BUILD / 'version.txt'}",
        # Next to pdfeye.py inside the package, where window.py looks for it.
        f"--add-data={ROOT / 'pdf_yara_rules.yar'}{os.pathsep}.",
        "--noupx",      # compressed programs alarm antivirus software
        *(f"--exclude-module={module}" for module in UNUSED),
    ]
    PyInstaller.__main__.run(options)
    copy_licences(DIST / "PDFeye" / "licenses")

    system = "windows" if sys.platform == "win32" else sys.platform   # others only for tests
    archive = shutil.make_archive(str(DIST / f"PDFeye-{pdfeye.VERSION}-{system}"), "zip",
                                  root_dir=DIST, base_dir="PDFeye")
    print(f"Created {archive} ({Path(archive).stat().st_size / 1e6:.0f} MB)")


if __name__ == "__main__":
    main()
