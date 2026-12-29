"""tools/practice/counts.js prints what a machine's collection set off, and nothing that names anybody."""
from __future__ import annotations

import re
import shutil
import struct
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PRACTICE = ROOT / "tools" / "practice"
NODE = shutil.which("node")
WRITE = """const path=require("path"),fs=require("fs"),[root,out]=process.argv.slice(1);global.window={};global.self=global;
for(const n of ["patterns.js","worker.js","sample.js"])require(path.join(root,"docs",n));
const e=path.join(root,"docs/evidence");for(const f of fs.readdirSync(e))if(f.endsWith(".js"))require(path.join(e,f));
(async()=>{for(const g of window.JEB_SAMPLE.collection("full")){const p=path.join(out,g.path);fs.mkdirSync(path.dirname(p),{recursive:true});
fs.writeFileSync(p,Buffer.from(await g.file.arrayBuffer()))}})()"""
PLACE = "(?:test data|code|old Windows|Windows|Program Files|ProgramData|AppData|Downloads|a user's folder|Recycle Bin|elsewhere|no folder)"
FIRST = r"(?m)^Machine {}: (\d+) findings stand out, (\d+) of them strong\. (\d+) are marked ordinary\. (\d+) files could not be read\.$"
# A compressed Prefetch file with nothing in it that can be unpacked.
BROKEN = b"MAM\x04" + struct.pack("<I", 5000) + b"\xff" * 600


def node(*given: object) -> subprocess.CompletedProcess:
    return subprocess.run([NODE, *map(str, given)], capture_output=True, text=True, encoding="utf-8", timeout=240)


@unittest.skipUnless(NODE, "Node is not installed")
class CountsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        made = tempfile.TemporaryDirectory()
        cls.addClassCleanup(made.cleanup)
        cls.made = Path(made.name)
        cls.folder = cls.made / "in"
        written = node("-e", WRITE, ROOT, cls.folder)
        if written.returncode:
            raise AssertionError(written.stderr)
        whole, broken = cls.made / "private-name.zip", cls.made / "private-name-2.zip"
        with zipfile.ZipFile(whole, "w", zipfile.ZIP_DEFLATED) as z:
            for file in sorted(cls.folder.rglob("*")):
                if file.is_file():
                    z.write(file, file.relative_to(cls.folder).as_posix())
        shutil.copyfile(whole, broken)
        with zipfile.ZipFile(broken, "a", zipfile.ZIP_DEFLATED) as z:
            for i in range(25):
                z.writestr(f"C/Windows/Prefetch/MADEUP{i:02}.EXE-0A1B2C{i:02X}.pf", BROKEN)
        before = sorted(cls.made.iterdir())
        cls.done = node(PRACTICE / "counts.js", whole, broken)
        cls.left = sorted(cls.made.iterdir()) == before

    def numbers(self, machine: int) -> list[int]:
        said = re.search(FIRST.format(machine), self.done.stdout)
        self.assertTrue(said, self.done.stdout[:300])
        return [int(n) for n in said.groups()]

    def test_only_rules_and_numbers_are_printed(self):
        self.assertEqual((self.done.returncode, self.done.stderr), (0, ""))
        self.assertTrue(self.left, "it wrote something beside the collection")
        self.assertRegex(self.done.stdout, r"(?m)^3 +\d+ +\d+ +ev-")
        self.assertRegex(self.done.stdout, r"tool-[a-z]+: .*(?:Downloads|a user's folder|ProgramData|Windows|elsewhere) \d")
        # Every line has one of these shapes and nothing else, so no name can be in it.
        for line in self.done.stdout.splitlines():
            self.assertRegex(line, r"^(?:|Machine \d+: [\d a-z,.A]+|weight  stand out  ordinary  rule: where those that stand out are|[0-3] +\d+ +\d+ +[a-z0-9-]+(?:: PLACE \d+(?:, PLACE \d+)*)?)$".replace("PLACE", PLACE))
        self.assertIsNone(re.search(r"private-name|example|\\|:\\|@", self.done.stdout, re.I))

    def test_every_file_that_could_not_be_read_is_counted(self):
        # Trawl names only the first 20 of them.
        self.assertEqual(self.numbers(1)[3], 0)
        self.assertEqual(self.numbers(2), self.numbers(1)[:3] + [25])

    def test_it_counts_the_same_as_open_js(self):
        done = node(PRACTICE / "open.js", self.folder, self.made / "out.json")
        self.assertEqual(done.returncode, 0, done.stderr)
        every, standing, strong = map(int, re.search(r"(?m)^findings (\d+) standing (\d+) strong standing (\d+)$", done.stdout).groups())
        self.assertEqual(self.numbers(1)[:3], [standing, strong, every - standing])

    def test_what_cannot_be_opened_is_not_named(self):
        bad = self.made / "private-bad.zip"
        bad.write_bytes(b"not a zip")
        for file, says in ((bad, "Trawl could not open file 1."), (self.made / "private-missing.zip", "File 1 is not there, or it cannot be read.")):
            with self.subTest(says):
                done = node(PRACTICE / "counts.js", file)
                self.assertEqual((done.returncode, done.stdout, done.stderr.strip()), (1, "", says))


if __name__ == "__main__":
    unittest.main()
