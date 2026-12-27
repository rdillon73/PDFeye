"""
Creates harmless sample PDFs, to try PDFeye by hand:

    python tests/create_samples.py FOLDER

They imitate the structure of an attack without any working payload: one names a
program that does not exist, the other only shows a message.
"""
import sys
from pathlib import Path

import pikepdf
from pikepdf import Dictionary, Name, String

SAMPLES = {
    "normal.pdf": None,
    "starts-a-program.pdf": Dictionary(S=Name.Launch, F=String("this-does-not-exist.exe")),
    "script.pdf": Dictionary(S=Name.JavaScript, JS=String("app.alert('Harmless test');")),
}


def main(folder: Path) -> None:
    """Create one PDF for each sample."""
    folder.mkdir(parents=True, exist_ok=True)
    for name, action in SAMPLES.items():
        pdf = pikepdf.new()
        pdf.add_blank_page()
        if action is not None:
            pdf.Root.OpenAction = action
        pdf.save(folder / name)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(Path(sys.argv[1]))
