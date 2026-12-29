"""tools/make_pii.py: what Trawl PII Check is given of this kit, without the forensic parts."""
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import make_pii  # noqa: E402


class MarkTests(unittest.TestCase):
    def test_marked_lines_are_left_out(self):
        self.assertEqual(make_pii.without_kit("a\n// [kit\nb\n// kit]\n  // pii: c\nd"), "a\n  c\nd")
        self.assertEqual(make_pii.without_kit("a\n    # [kit\n    b\n    # kit]\n    # pii: c = 1\n"), "a\n    c = 1\n")
        self.assertEqual(make_pii.without_kit("/* [kit */\n.a { }\n/* kit] */\n/* pii: .b { } */"), ".b { }")
        self.assertEqual(make_pii.without_kit("<!-- [kit -->\n<b>\n<!-- kit] -->\n<i>"), "<i>")

    def test_a_marked_part_of_a_line_is_left_out(self):
        self.assertEqual(make_pii.without_kit("f(a/*[kit*/, b/*kit]*/)"), "f(a)")
        self.assertEqual(make_pii.without_kit("const/*[kit*/ a = 1,/*kit]*/ b = 2;"), "const b = 2;")
        self.assertEqual(make_pii.without_kit("x = a /*[kit*/+ b/*kit]*/;"), "x = a;")

    def test_a_mark_with_no_partner_is_an_error(self):
        for text in ("// [kit\na", "a\n// kit]", "// [kit\n// [kit\n// kit]", "a /*[kit*/ b", "a // pii: b"):
            with self.subTest(text), self.assertRaises(make_pii.MarkError):
                make_pii.without_kit(text, "a.js")

    def test_the_names_kept_in_the_browser_are_its_own(self):
        self.assertEqual(make_pii.without_kit('"trawl-dfir-tab", DB = "trawl-dfir"'), '"trawl-tab", DB = "trawl"')


class SharedFiles(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.shared = make_pii.shared()

    def test_the_kit_keeps_what_only_it_has(self):
        for name in ("backend/artefacts.py", "docs/evidence/registry.js", "web/toolkit.js", "web/learn.js", "docs/preview.css", "docs/targets.js", "tests/test_evidence.py", "tools/make_pii.py"):
            self.assertTrue((ROOT / name).is_file(), name)
            self.assertNotIn(name, self.shared)
        self.assertFalse([name for name in self.shared if name.startswith("collector/")])
        self.assertTrue({"backend/regions.py", "web/explorer.js", "docs/worker.js", "tests/test_pii.py", "frontend/src/App.tsx"} <= set(self.shared))

    def test_no_test_goes_over_without_what_it_needs(self):
        # Every file in tests/ is copied unless KIT_ONLY names it, so a new test of a forensic part is easily forgotten there.
        kept = {name for name in make_pii._named(ROOT, make_pii.KIT_ONLY) if name.endswith((".py", ".js", ".json"))}
        there = {Path(name).name for name in self.shared}
        files = {Path(name).name for name in kept} - there
        modules = {Path(name).stem for name in kept if name.endswith(".py")}
        named = re.compile(r"(?<![\w.-])(?:%s)(?![\w-])" % "|".join(map(re.escape, sorted(files))))
        imported = re.compile(r"^\s*(?:from|import)\b[^\n]*\b(?:%s)\b" % "|".join(sorted(modules)), re.MULTILINE)
        for name, text in self.shared.items():
            if name.startswith("tests/"):
                needs = [m[0].strip() for rx in (named, imported, re.compile(r'docs(?:/|", ")evidence\b')) for m in rx.finditer(text)]
                self.assertEqual(needs, [], f"{name} needs what only the kit has: add it to KIT_ONLY in tools/make_pii.py")

    def test_nothing_forensic_is_left_on_the_page(self):
        gone = r"Investigate|Prefetch file|Toolkit|persistence|(?<!page-)break-in|\bev-|SRUM|registry|KAPE"
        # A saved review with marks in it, a place kept from before the split, why some columns are read, and who writes big zips.
        kept = r"Trawl DFIR Kit|Windows and KAPE use in large zips|Investigate, which are for|kept before the split|for Investigate in"
        for name, text in self.shared.items():
            if name.startswith("tests/") or name in ("backend/db.py", "tools/make_pii.py"):
                continue
            left = [line.strip()[:120] for line in text.split("\n") if re.search(gone, line, re.IGNORECASE) and not re.search(kept, line)]
            self.assertEqual(left, [], name)

    def test_marks_stay_out_of_text(self):
        # Between quotes a mark would be shown to people, not read as a comment.
        for path in [*ROOT.glob("web/*.js"), *ROOT.glob("docs/*.js"), *ROOT.glob("tests/*.js")]:
            if path.name in ("offline.js", "patterns.js"):
                continue
            for number, line in enumerate(path.read_text(encoding="utf-8").split("\n"), 1):
                before = line.split("/*[kit*/")[0] if "/*[kit*/" in line else ""
                self.assertFalse(before.count('"') % 2 or before.count("`") % 2, f"{path.name}:{number}")

    @unittest.skipUnless(shutil.which("node"), "Node is not installed")
    def test_every_script_still_reads_as_javascript(self):
        with tempfile.TemporaryDirectory() as folder:
            for name, text in self.shared.items():
                if name.endswith(".js"):
                    path = Path(folder) / name.replace("/", "-")
                    path.write_text(text, encoding="utf-8")
                    done = subprocess.run(["node", "--check", str(path)], capture_output=True, text=True, encoding="utf-8")
                    self.assertEqual(done.returncode, 0, name + done.stderr[:400])

    def test_every_python_file_still_compiles(self):
        for name, text in self.shared.items():
            if name.endswith(".py"):
                compile(text, name, "exec")


class WhereItGoes(unittest.TestCase):
    def test_only_a_copy_of_the_other_repository_is_written_to(self):
        with tempfile.TemporaryDirectory() as folder:
            for target in (ROOT, Path(folder)):
                before = sorted(p.name for p in target.iterdir())
                done = subprocess.run([sys.executable, str(ROOT / "tools" / "make_pii.py"), str(target)], capture_output=True, text=True)
                self.assertEqual((done.returncode, sorted(p.name for p in target.iterdir())), (2, before))

    def test_a_file_git_does_not_have_is_never_deleted(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder)
            for name in ("collector/main.go", "collector/a case.zip", "web/learn.js", "docs/worker.js"):
                (target / name).parent.mkdir(exist_ok=True)
                (target / name).write_text("made up", encoding="utf-8")
            for args in (["init", "-q"], ["add", "collector/main.go", "web/learn.js", "docs/worker.js"]):
                subprocess.run(["git", "-C", folder, *args], check=True, capture_output=True)
            self.assertEqual(make_pii.differences(target)[1], ["collector/main.go", "web/learn.js"])


if __name__ == "__main__":
    unittest.main()
