"""
Tests for PDFeye. Run them from the project directory with:

    python -m unittest discover tests

Every PDF is created by the tests in a temporary directory. The "malicious" ones
only imitate the STRUCTURE of an attack: they contain no working payload.
"""
import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

import pikepdf
from pikepdf import Array, Dictionary, Name, String

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import pdfeye  # noqa: E402

RULES = str(ROOT / "pdf_yara_rules.yar")
HIGH, SUSPICIOUS = pdfeye.VERDICT_HIGH, pdfeye.VERDICT_SUSPICIOUS
CLEAN, FAILED = pdfeye.VERDICT_CLEAN, pdfeye.VERDICT_FAILED


def javascript(code):
    """Create a JavaScript action."""
    return Dictionary(S=Name.JavaScript, JS=String(code))


class PDFeyeTestCase(unittest.TestCase):
    """Common tools: a temporary directory and helpers to build PDFs."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)

    def build(self, change=None, name="test.pdf", compressed=True, **options):
        """
        Create a one-page PDF and return its path.

        change:     function that receives the PDF and modifies it
        compressed: store the objects in compressed object streams
        """
        pdf = pikepdf.new()
        pdf.add_blank_page()
        if change:
            change(pdf)
        mode = pikepdf.ObjectStreamMode
        path = self.directory / name
        pdf.save(path, object_stream_mode=mode.generate if compressed else mode.disable, **options)
        return path

    def analyze(self, change=None, yara=None, **options):
        """Create a PDF and analyse it."""
        return pdfeye.PDFAnalyzer(yara).analyze_file(str(self.build(change, **options)))

    def opening(self, action, **options):
        """Analyse a PDF that runs an action when it is opened."""
        def change(pdf):
            pdf.Root.OpenAction = pdf.make_indirect(action)
        return self.analyze(change, **options)

    def clicking(self, action, **options):
        """Analyse a PDF that runs an action when a link is clicked."""
        def change(pdf):
            pdf.pages[0].Annots = Array([pdf.make_indirect(Dictionary(
                Type=Name.Annot, Subtype=Name.Link, Rect=[0, 0, 9, 9], A=action))])
        return self.analyze(change, **options)

    def attaching(self, name, content, **options):
        """Analyse a PDF with an attachment."""
        def change(pdf):
            pdf.attachments[name] = pikepdf.AttachedFileSpec(pdf, content, filename=name)
        return self.analyze(change, **options)

    def assertVerdict(self, result, verdict, *finding_ids):
        """Check the verdict and that the given findings are present."""
        self.assertEqual(result.verdict, verdict, pdfeye.format_result(result))
        found = {finding["id"] for finding in result.findings}
        self.assertLessEqual(set(finding_ids), found)

    def run_program(self, *arguments):
        """Run the command line and return (exit code, stdout, stderr)."""
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = pdfeye.main([str(argument) for argument in arguments])
            except SystemExit as stop:   # raised by argparse for wrong options
                code = stop.code
        return code, out.getvalue(), err.getvalue()


class NormalDocuments(PDFeyeTestCase):
    """Legal features that must NOT raise an alert (false positives)."""

    def test_empty_document(self):
        result = self.analyze()
        self.assertVerdict(result, CLEAN)
        self.assertEqual(result.risk_score, 0)

    def test_open_at_a_page(self):
        def change(pdf):
            pdf.Root.OpenAction = Array([pdf.pages[0].obj, Name.Fit])
        self.assertEqual(self.analyze(change).risk_score, 0)

    def test_many_links(self):
        def change(pdf):
            pdf.pages[0].Annots = Array([
                Dictionary(Subtype=Name.Link, Rect=[0, 0, 9, 9],
                           A=Dictionary(S=Name.URI, URI=String(f"https://example.com/{i}")))
                for i in range(50)])
        result = self.analyze(change)
        self.assertVerdict(result, CLEAN, "links")
        self.assertEqual(result.risk_score, 0)
        self.assertEqual(result.findings[0]["count"], 50)

    def test_keywords_in_binary_data(self):
        """Regression: '/JS' inside compressed data was reported as JavaScript."""
        def change(pdf):
            stream = pdf.make_stream(b"\x81/JS\x1a /AA\x00 /Launch\x01 /F/G/H \xe8\x01\x02\x03\x04\x58")
            pdf.Root.Extra = stream
        result = self.analyze(change, yara=RULES, compress_streams=False)
        self.assertEqual((result.risk_score, result.verdict), (0, CLEAN))

    def test_form_formatting_and_print(self):
        for code in ('AFNumber_Format(2, 0, 0, 0, "", true);', "this.print(true);"):
            with self.subTest(code):
                self.assertEqual(self.opening(javascript(code)).risk_score, 0)

    def test_ordinary_attachment(self):
        self.assertVerdict(self.attaching("invoice.xml", b"<xml/>"), CLEAN, "attachment")

    def test_link_to_local_document(self):
        result = self.clicking(Dictionary(S=Name.Launch, F=String("chapter2.pdf")))
        self.assertVerdict(result, CLEAN, "launch_document")

    def test_encrypted_without_password(self):
        result = self.analyze(encryption=pikepdf.Encryption(owner="secret", user=""))
        self.assertVerdict(result, CLEAN, "encrypted")

    def test_low_findings_never_add_up_to_an_alert(self):
        result = pdfeye.PDFAnalysisResult("x")
        for i in range(20):
            result.add(f"low_{i}", "low", "", "")
        self.assertEqual(result.verdict, CLEAN)

    def test_names_that_are_not_utf8(self):
        """Regression: such names made the object impossible to inspect."""
        path = self.build(lambda pdf: pdf.Root.__setitem__("/Hxgst", Dictionary(A=1)),
                          compressed=False)
        path.write_bytes(path.read_bytes().replace(b"/Hxgst", b"/H\xf6gst"))
        self.assertVerdict(pdfeye.PDFAnalyzer().analyze_file(str(path)), CLEAN)


class Threats(PDFeyeTestCase):
    """Dangerous behaviour that must be reported."""

    def test_automatic_javascript(self):
        """The same threat must be found whether or not it is compressed."""
        for compressed in (True, False):
            with self.subTest(compressed=compressed):
                self.assertVerdict(self.opening(javascript("app.alert('x')"), compressed=compressed),
                                   SUSPICIOUS, "javascript_automatic")

    def test_every_automatic_trigger(self):
        # A new action for each PDF: objects cannot be shared between files.
        def action():
            return javascript("app.alert('x')")

        def page_open(pdf):
            pdf.pages[0].AA = Dictionary(O=action())

        def page_close(pdf):
            pdf.pages[0].AA = pdf.make_indirect(Dictionary(C=action()))

        def name_tree(pdf):
            leaf = pdf.make_indirect(Dictionary(Names=[String("a"), pdf.make_indirect(action())]))
            pdf.Root.Names = Dictionary(JavaScript=Dictionary(Kids=[leaf]))

        def chained(pdf):
            pdf.Root.OpenAction = Dictionary(S=Name.GoTo, D=String("p"), Next=Array([action()]))

        for change in (page_open, page_close, name_tree, chained):
            with self.subTest(change.__name__):
                self.assertVerdict(self.analyze(change), SUSPICIOUS, "javascript_automatic")

    def test_trigger_matters(self):
        """The same script is less serious when it needs a click."""
        self.assertVerdict(self.clicking(javascript("app.alert('x')")), CLEAN,
                           "javascript_interactive")

    def test_looped_action_chain_terminates(self):
        def change(pdf):
            action = pdf.make_indirect(javascript("app.alert('x')"))
            action.Next = action
            pdf.Root.OpenAction = action
        self.assertVerdict(self.analyze(change), SUSPICIOUS)

    def test_dangerous_scripts(self):
        """These are malicious even when a click is needed."""
        scripts = {
            "exploit": "Collab.collectEmailInfo({msg: x});",
            "printf": "util.printf('%45000f', n);",
            "dropper": "this.exportDataObject({cName: 'a', nLaunch: 2});",
            "shellcode": "var s = '" + "%u9090" * 10 + "';",
            "obfuscation": "eval(unescape(x));",
        }
        for name, code in scripts.items():
            with self.subTest(name):
                self.assertVerdict(self.clicking(javascript(code)), HIGH)

    def test_code_after_a_trivial_script_is_not_ignored(self):
        self.assertVerdict(self.opening(javascript("this.print(true); eval(unescape(x));")), HIGH)

    def test_script_in_utf16_stream(self):
        def change(pdf):
            code = pdf.make_stream(b"\xfe\xff" + "eval(unescape(x))".encode("utf-16-be"))
            pdf.Root.OpenAction = Dictionary(S=Name.JavaScript, JS=code)
        self.assertVerdict(self.analyze(change), HIGH, "javascript_obfuscated")

    def test_xfa_script(self):
        def change(pdf):
            xml = pdf.make_stream(b"<t><script contentType='x'>eval(unescape(a))</script></t>")
            pdf.Root.AcroForm = Dictionary(Fields=[], XFA=[String("template"), xml])
        self.assertVerdict(self.analyze(change), HIGH, "xfa_form", "javascript_obfuscated")

    def test_launching_programs(self):
        actions = {
            "file": Dictionary(S=Name.Launch, F=String("setup.exe")),
            "file specification": Dictionary(S=Name.Launch, F=Dictionary(UF=String("a.PS1. "))),
            "windows": Dictionary(S=Name.Launch, Win=Dictionary(F=String("cmd"), P=String("/c x"))),
        }
        for name, action in actions.items():
            with self.subTest(name):
                self.assertVerdict(self.clicking(action), HIGH, "launch_program")

    def test_automatic_network_access(self):
        """Opening the file must not contact a server."""
        actions = {
            "submit_automatic": Dictionary(S=Name.SubmitForm, F=String("http://example.com")),
            "remote_document": Dictionary(S=Name.GoToR, F=String("\\\\server\\share\\a.pdf")),
            "link_network": Dictionary(S=Name.URI, URI=String("file://server/share")),
        }
        for finding, action in actions.items():
            with self.subTest(finding):
                self.assertVerdict(self.opening(action), HIGH, finding)

    def test_attachments(self):
        program = b"MZ" + b"\0" * 76 + b"This program cannot be run in DOS mode."
        self.assertVerdict(self.attaching("photo.jpg", program), HIGH, "attachment_program")
        self.assertVerdict(self.attaching("invoice.pdf.js", b"x"), HIGH, "attachment_program")
        self.assertVerdict(self.attaching("report.docm", b"x"), SUSPICIOUS, "attachment_macros")

    def test_disguised_keywords(self):
        path = self.build(lambda pdf: pdf.Root.__setitem__("/OpenAction", javascript("x()")),
                          compressed=False)
        path.write_bytes(path.read_bytes().replace(b"/JavaScript", b"/J#61vaScript"))
        self.assertVerdict(pdfeye.PDFAnalyzer().analyze_file(str(path)), HIGH,
                           "escaped_name", "javascript_automatic")


class YaraRules(PDFeyeTestCase):
    """The rules supplied with PDFeye."""

    def setUp(self):
        super().setUp()
        if not pdfeye.YARA_AVAILABLE:
            self.skipTest("yara-x is not installed")

    def test_each_rule_matches_its_threat(self):
        program = b"MZ" + b"\0" * 76 + b"This program cannot be run in DOS mode."
        cases = {
            "PDF_JavaScript_Exploit": lambda: self.opening(javascript("media.newPlayer(null)"), yara=RULES),
            "PDF_Heap_Spray": lambda: self.opening(javascript("'%u0c0c%u0c0c'"), yara=RULES),
            "PDF_Embedded_Windows_Program": lambda: self.attaching("a.bin", program, yara=RULES),
            "PDF_Malicious_Command": lambda: self.opening(Dictionary(
                S=Name.Launch, Win=Dictionary(F=String("cmd.exe"),
                                              P=String("/c powershell -w hidden x"))), yara=RULES),
            "PDF_Attachment_Dropper": lambda: self.opening(javascript(
                "this.exportDataObject({cName:'a',nLaunch:2})"), yara=RULES),
            "PDF_Office_Macros": lambda: self.attaching("a.bin", b"PK word/vbaProject.bin", yara=RULES),
        }
        for rule, analyze in cases.items():
            with self.subTest(rule):
                self.assertIn(rule, [match["rule_name"] for match in analyze().yara_matches])
        # Adding a rule without a test must be noticed.
        self.assertEqual(set(cases), {rule.identifier for rule in pdfeye.YaraScanner(RULES).rules})

    def test_matches_count_in_the_score(self):
        """Regression: YARA matches had no effect on the verdict."""
        rules = self.directory / "own.yar"
        rules.write_text('rule own { strings: $a = "%PDF-" condition: $a }')
        self.assertVerdict(self.analyze(yara=str(rules)), SUSPICIOUS)

    def test_rules_can_include_other_files(self):
        (self.directory / "other.yar").write_text('rule other { strings: $a = "%PDF-" condition: $a }')
        main_rules = self.directory / "main.yar"
        main_rules.write_text('include "other.yar"')
        self.assertVerdict(self.analyze(yara=str(main_rules)), SUSPICIOUS)

    def test_wrong_rules_stop_the_program(self):
        """Regression: a wrong path looked like a clean scan."""
        broken = self.directory / "broken.yar"
        broken.write_text("not a rule")
        for rules in ("missing.yar", broken):
            with self.subTest(rules):
                self.assertEqual(self.run_program(self.build(), "--yara", rules)[0], 2)


class FailedAnalyses(PDFeyeTestCase):
    """What cannot be analysed must never be called clean."""

    def test_unreadable_files(self):
        (self.directory / "text.pdf").write_text("hello")
        (self.directory / "damaged.pdf").write_bytes(b"%PDF-1.4\ngarbage")
        (self.directory / "empty.pdf").write_bytes(b"")
        for name in ("missing.pdf", "text.pdf", "damaged.pdf", "empty.pdf"):
            with self.subTest(name):
                code, out, _ = self.run_program(self.directory / name)
                self.assertEqual(code, 2)
                self.assertNotIn(pdfeye.VERDICT_TEXT[CLEAN], out)

    def test_password_required(self):
        result = self.analyze(encryption=pikepdf.Encryption(owner="a", user="b"))
        self.assertVerdict(result, FAILED)
        self.assertIn("Password", result.errors[0])

    def test_decompression_bomb(self):
        """A script that expands beyond the limit is refused, not loaded."""
        old = pikepdf.settings.set_qpdf_limits(flate_max_memory=100_000)
        self.addCleanup(lambda: pikepdf.settings.set_qpdf_limits(**old))

        def change(pdf):
            pdf.Root.OpenAction = Dictionary(S=Name.JavaScript, JS=pdf.make_stream(b" " * 5_000_000))
        path = self.build(change)
        self.assertLess(path.stat().st_size, 20_000)
        self.assertVerdict(pdfeye.PDFAnalyzer().analyze_file(str(path)), FAILED)


class CommandLine(PDFeyeTestCase):
    """Options, reports and exit codes."""

    def test_suspicious_label(self):
        path = self.build(lambda pdf: pdf.Root.__setitem__("/OpenAction", javascript("x()")))
        code, out, _ = self.run_program(path)
        self.assertEqual(code, 1)
        self.assertIn("Assessment: SUSPICIOUS\n", out)

    def test_batch(self):
        """Regression: batch mode crashed, and scores added up across files."""
        def bad(pdf):
            pdf.Root.OpenAction = Dictionary(S=Name.Launch, F=String("a.exe"))
        self.build(bad, name="0_bad.pdf")   # first, so its score could leak
        for i in range(1, 4):
            self.build(name=f"{i}.PDF")     # upper case must be found too
        code, out, _ = self.run_program(self.directory, "--batch")
        self.assertEqual(code, 1)
        self.assertIn("4 files - 1 high risk, 0 suspicious, 3 without", out)

    def test_recursive(self):
        (self.directory / "sub").mkdir()
        self.build(name="sub/a.pdf")
        self.assertEqual(self.run_program(self.directory, "--batch")[0], 2)
        self.assertEqual(self.run_program(self.directory, "--batch", "--recursive")[0], 0)

    def test_json_output_is_valid(self):
        code, out, _ = self.run_program(self.build().parent, "--batch", "--json")
        self.assertEqual(code, 0)
        report = json.loads(out)
        self.assertEqual((report[0]["verdict"], report[0]["risk_score"]), (CLEAN, 0))

    def test_saved_reports(self):
        path = self.build()
        for name in ("new/report.json", "report.txt"):
            with self.subTest(name):
                output = self.directory / name
                code, out, _ = self.run_program(path, "--output", output, "--quiet")
                self.assertEqual((code, out), (0, ""))
                self.assertIn("NO", output.read_text(encoding="utf-8"))
        json.loads((self.directory / "new/report.json").read_text())

    def test_wrong_options(self):
        path = self.build()
        for options in ([path, "--recursive"], [path, "--quiet"], [path, "--no-strings"],
                        [self.directory], [self.directory / "missing", "--batch"]):
            with self.subTest(options):
                self.assertEqual(self.run_program(*options)[0], 2)

    def test_hostile_text_cannot_control_the_terminal(self):
        result = self.opening(javascript("a()\x1b[2J\u202e\r\nAssessment: NO OBVIOUS THREATS"))
        text = pdfeye.format_result(result)
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\u202e", text)
        self.assertEqual(sum(line.startswith("Assessment:") for line in text.splitlines()), 1)


if __name__ == "__main__":
    unittest.main()
