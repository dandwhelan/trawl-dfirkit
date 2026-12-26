"""tools/practice/counts.js prints what a machine's collection set off, and nothing that names anybody."""
from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NODE = shutil.which("node")
WRITE = """const path=require("path"),fs=require("fs"),[root,out]=process.argv.slice(1);global.window={};global.self=global;
for(const n of ["patterns.js","worker.js","sample.js"])require(path.join(root,"docs",n));
const e=path.join(root,"docs/evidence");for(const f of fs.readdirSync(e))if(f.endsWith(".js"))require(path.join(e,f));
(async()=>{for(const g of window.JEB_SAMPLE.collection("full")){const p=path.join(out,g.path);fs.mkdirSync(path.dirname(p),{recursive:true});
fs.writeFileSync(p,Buffer.from(await g.file.arrayBuffer()))}})()"""


PLACE = "(?:test data|code|old Windows|Windows|Program Files|ProgramData|AppData|Downloads|a user's folder|Recycle Bin|elsewhere|no folder)"


@unittest.skipUnless(NODE, "Node is not installed")
class CountsTests(unittest.TestCase):
    def test_only_rules_and_numbers_are_printed(self):
        with tempfile.TemporaryDirectory() as made:
            folder, zipped = Path(made) / "in", Path(made) / "private-name.zip"
            done = subprocess.run([NODE, "-e", WRITE, str(ROOT), str(folder)], capture_output=True, text=True, timeout=120)
            self.assertEqual(done.returncode, 0, done.stderr)
            with zipfile.ZipFile(zipped, "w", zipfile.ZIP_DEFLATED) as z:
                for file in sorted(folder.rglob("*")):
                    if file.is_file():
                        z.write(file, file.relative_to(folder).as_posix())
            before = sorted(Path(made).iterdir())
            done = subprocess.run([NODE, str(ROOT / "tools" / "practice" / "counts.js"), str(zipped), str(zipped)], capture_output=True, text=True, timeout=180)
            self.assertEqual((done.returncode, done.stderr), (0, ""))
            self.assertEqual(sorted(Path(made).iterdir()), before)
        self.assertRegex(done.stdout, r"Machine 1: \d+ findings stand out, [1-9]\d* of them strong\. \d+ are marked ordinary\. 0 files could not be read\.")
        self.assertIn("Machine 2:", done.stdout)
        self.assertRegex(done.stdout, r"(?m)^3 +\d+ +\d+ +ev-")
        self.assertRegex(done.stdout, r"tool-[a-z]+: .*(?:Downloads|a user's folder|ProgramData|Windows|elsewhere) \d")
        # Every line has one of these shapes and nothing else, so no name can be in it.
        for line in done.stdout.splitlines():
            self.assertRegex(line, r"^(?:|Machine \d+: [\d a-z,.A]+|weight  stand out  ordinary  rule: where those that stand out are|[0-3] +\d+ +\d+ +[a-z0-9-]+(?:: PLACE \d+(?:, PLACE \d+)*)?)$".replace("PLACE", PLACE))
        self.assertIsNone(re.search(r"private-name|example|\\|:\\|@", done.stdout, re.I))

    def test_what_cannot_be_opened_is_not_named(self):
        with tempfile.TemporaryDirectory() as made:
            bad = Path(made) / "private-name.zip"
            bad.write_bytes(b"not a zip")
            done = subprocess.run([NODE, str(ROOT / "tools" / "practice" / "counts.js"), str(bad)], capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertNotIn("private-name", done.stdout + done.stderr)


if __name__ == "__main__":
    unittest.main()
