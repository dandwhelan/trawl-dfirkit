"""Some of the worker's work is done in a quick way: many expressions joined into one, days that are kept, numbers in place
of dates. Each has to give the same answer as the plain way it stands for, on every name and time the tests have."""

import json
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


@unittest.skipUnless(shutil.which("node"), "needs Node")
class QuickWaysTests(unittest.TestCase):
    def test_the_quick_ways_give_the_same_answers(self):
        done = subprocess.run(["node", str(ROOT / "tests" / "worker_quick.js"), str(ROOT)], capture_output=True, text=True, encoding="utf-8", timeout=120)
        self.assertEqual(0, done.returncode, done.stderr[-2000:])
        got = json.loads(done.stdout)
        self.assertEqual([], got["differ"])
        # And that there was something to tell apart.
        for what, least in {"paths": 5000, "kinds": 100, "folders": 1000, "kept": 1000, "linux": 100, "text": 20, "nas": 10, "times": 40000, "clocks": 1000}.items():
            self.assertGreater(got["tried"][what], least, what)


if __name__ == "__main__":
    unittest.main()
