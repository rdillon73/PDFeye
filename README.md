# PDFEYE - a PDF Malware Analyzer

(c) Roberto Dillon 2026 - [CC BY-NC 4.0](LICENSE)

PDFeye complements an antivirus. It looks inside an unknown PDF and tells you
what the document would *do* when opened: run JavaScript, start a program, send
data, or carry a hidden program.

It decodes the PDF with a real parser, so it sees content hidden in compressed
objects and is not confused by random binary data. Normal features, such as
links, forms and compression, never raise an alert by themselves.

There are three ways to use it. They share the same engine and give the same results.

- **[Windows program](#windows-program)**: released as a portable exe. Nothing to install.
- **[Graphical interface with Python](#graphical-interface-with-python)**: the same
  windows, on Windows and Linux.
- **[Command line](#command-line)**: for scripts and automation, on Windows and Linux.

## Windows program

1. Download `PDFeye-<version>-windows.zip` from the
   [Releases page](https://github.com/rdillon73/PDFeye/releases).
2. Extract the whole zip.
3. Start `PDFeye.exe`. Keep it together with the `_internal` folder.

The program is not digitally signed, so Windows may show a warning the first time it is run.
The release notes give the SHA-256 checksum of the zip.

## Graphical interface with Python

Python 3.11 or later is required.

```
pip install -r requirements-gui.txt
python -m gui
```

On some Linux distributions the window also needs a system library. On Debian and
Ubuntu: `sudo apt install libxcb-cursor0`.

Drop PDF files or folders anywhere on the window. The most serious files are
listed first; select one to see what was found and why. *Save report* creates a
web page, a text file or a JSON file. *View > Theme* switches between light and dark.

*Edit rules* opens the YARA editor, which checks the rules while you type. The rules
supplied with PDFeye cannot be changed, but *Edit a copy* makes them a new file. *Use
for analysis* applies the rules to the files in the list.

PDFs are analysed in a separate process, so a file built to crash or block PDF
software cannot take the window down with it. They are never opened in a PDF
viewer, and nothing is sent over the internet.

## Command line

Python 3.11 or later is required.

```
pip install -r requirements.txt
```

YARA rules are run with [YARA-X](https://github.com/VirusTotal/yara-x), the official
successor of YARA. It is only needed for the `--yara` option.

```
# One file
python pdfeye.py document.pdf

# One file, with the YARA rules
python pdfeye.py suspicious.pdf --yara pdf_yara_rules.yar

# All the PDFs of a directory, saved as JSON
python pdfeye.py ./pdfs --batch --json --output results.json

# Including subdirectories, without console output
python pdfeye.py ./documents --batch --recursive --quiet --output results.json
```

`--no-strings` skips the built-in checks and uses only the YARA rules.

## Reading the results

| Assessment | JSON `verdict` | Meaning |
|---|---|---|
| POTENTIAL HIGH RISK! | `HIGH_RISK` | Behaviour typical of malware. Do not open the file. |
| SUSPICIOUS | `SUSPICIOUS` | Unusual behaviour. Read the reasons and decide. |
| NO OBVIOUS THREATS DETECTED | `NO_OBVIOUS_THREATS` | Nothing found. This is not a guarantee. |
| COULD NOT BE FULLY ANALYSED | `NOT_ANALYSED` | Damaged, password-protected or not a PDF. Do not assume it is safe. |

Each finding explains why it matters, with evidence and the PDF object it came
from. Findings add to the score by severity:

| Severity | Points | Example |
|---|---|---|
| high | 10 | Starting a program, obfuscated JavaScript, a program attached as `photo.jpg` |
| medium | 4 | JavaScript that runs when the document is opened |
| low | 1 (3 at most in total) | JavaScript behind a button, a shortened link |
| info | 0 | Links, forms, ordinary attachments |

A score of 4 means *suspicious* and 10 means *high risk*.

The exit code is 0 when nothing suspicious was found, 1 when at least one file is
suspicious, and 2 when something could not be analysed.

## Limitations

- PDFeye does not run the document, and does not visit its links. A phishing PDF
  containing only a normal-looking link will not be reported.
- PDFs and archives attached to a PDF are listed, but their content is not analysed.
- Attacks hidden in malformed images or fonts are not detected.
- It does not replace an antivirus.

## Development

```
python -m unittest discover tests
```

`pdfeye.py` contains the engine and the command line, and never depends on the
`gui` directory. The tests of the interface are skipped if PySide6 is not installed.

`tools/benchmark.py` measures false positives on ordinary documents and missed
threats on malicious samples. Run it before and after changing a check or a rule:

```
python tools/benchmark.py --benign ./normal_pdfs --malicious ./samples --yara pdf_yara_rules.yar
```

Never add malicious samples to the repository.

### Windows releases

The Windows program is built by GitHub and never stored in the repository. Every
change is tested and built on Windows; the result is in the *Actions* tab, under
*Artifacts*. To publish a version:

1. Set the version in `pdfeye.py` (`VERSION`, and the text at the top).
2. On GitHub, open *Actions > Windows build*, press *Run workflow* and choose `main`.
3. When it ends, a draft with the zip is in the *Releases* page. Check it and press
   *Publish release*, which also creates the version tag.

To build it on your own Windows PC: `pip install -r requirements-gui.txt pyinstaller`,
then `python packaging/windows/build.py`.
