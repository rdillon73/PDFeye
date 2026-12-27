"""
PDFeye graphical interface.

Start it from the project directory with:  python -m gui

The interface only displays: every check is made by pdfeye.py, which does not
know that this package exists. The command line works without it.

    __main__.py          starts the application
    window.py            main window: menus, toolbar, drag and drop, saving
    file_list.py         the table of files and its sorting
    report.py            HTML shown in the details pane and in saved reports
    analyser.py          background thread that feeds the analysis process
    analysis_process.py  separate process where the PDFs are actually read
    editor.py            window to read and write YARA rules
    rules.py             checks and saves the rules of the editor
    themes.py            light and dark theme
    icons.py             verdict symbols and application icon
"""
