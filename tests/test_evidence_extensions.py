"""Browser extensions, from the settings Chrome and its kind keep and from Firefox's extensions.json, read by
docs/evidence/browser.js. Every file here is made up, by docs/evidence/browser.make.js."""
from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
at = lambda text: int(datetime.strptime(text, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp())
ASKED = {
    "chrome": [
        {"t": at("2025-02-01 09:00:00"), "name": "Example Notes", "version": "3.0", "rights": ["storage"]},
        {"t": at("2025-02-01 09:05:00"), "name": "Example Reader", "location": 6, "rights": ["nativeMessaging"], "off": True},
        {"t": at("2026-03-03 14:07:52"), "name": "By hand", "location": 4, "path": "C:\\Users\\Public\\handy", "rights": ["debugger"], "sites": ["<all_urls>"]},
        {"t": at("2026-03-03 14:09:00"), "name": "Handed out", "location": 7, "update": "https://user:HUSH01@updates.example.net/a.xml?key=HUSH02"},
        {"t": at("2026-03-03 14:10:00"), "name": "Part of the browser", "location": 5},
    ],
    "firefox": [
        {"t": at("2025-02-02 10:00:00"), "name": "Example Tabs"},
        {"t": at("2026-03-04 11:00:00"), "name": "Put there by hand", "foreign": True, "from": None, "sites": ["*://*/*"], "rights": ["cookies"]},
        {"t": at("2026-03-04 11:01:00"), "name": "From a site", "from": "https://files.example.net/x.xpi"},
        {"t": at("2026-03-04 11:02:00"), "name": "Firefox's own", "location": "app-builtin"},
    ],
}


@unittest.skipUnless(shutil.which("node"), "Node.js is not here")
class Extensions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.folder.cleanup)
        cls.work = Path(cls.folder.name)
        (cls.work / "asked.json").write_text(json.dumps(ASKED), encoding="utf-8")
        cls.text = cls.node("evidence_extensions.js", cls.work / "asked.json", cls.work)
        cls.got = json.loads(cls.text)

    @classmethod
    def node(cls, script, *given):
        done = subprocess.run(["node", str(ROOT / "tests" / script), str(ROOT), *map(str, given)], capture_output=True, text=True, encoding="utf-8", timeout=120)
        if done.returncode:
            raise AssertionError(done.stderr[-3000:])
        return done.stdout

    def test_chrome(self):
        got = self.got["Secure Preferences"]
        self.assertEqual(got["result"]["what"], "Extensions of Chrome")
        events = [(e["t"], e["path"], e["detail"].split("; ID ")[0]) for e in got["result"]["events"]]
        self.assertEqual(events, [
            (at("2025-02-01 09:00:00"), "", "Example Notes 3.0. From the browser's store. In Chrome"),
            (at("2025-02-01 09:05:00"), "", "Example Reader 1.0. From the browser's store, put there by another program or the browser itself. It may talk to a program on this machine. Switched off. In Chrome"),
            (at("2026-03-03 14:07:52"), "C:\\Users\\Public\\handy", "handy. Loaded from a folder, not from a store. It may read and change every page, take over any page the way a developer's tools do. In Chrome"),
            (at("2026-03-03 14:09:00"), "", "Handed out 1.0. Kept up to date from updates.example.net, not from a store, put there by a policy. In Chrome")])
        self.assertEqual([r["text"] for r in got["result"]["lists"][0]["rows"]], ["Handed out 1.0", "handy", "Example Reader 1.0", "Example Notes 3.0"])

    def test_firefox(self):
        got = self.got["extensions.json"]["result"]
        self.assertEqual([e["detail"].split(". In ")[0] for e in got["events"]], ["Example Tabs 1.0. From the browser's store",
            "Put there by hand 1.0. Put there by another program, not from a store. It may read and change every page, read cookies", "From a site 1.0. Came from files.example.net, not from a store"])

    def test_opened_in_the_toolkit(self):
        self.assertEqual([self.got[k]["view"]["total"] for k in self.got], [4, 3])
        self.assertEqual([[r["cells"][1] for r in self.got[k]["found"]["rows"]] for k in self.got], [["Handed out 1.0", "handy"], ["Put there by hand 1.0"]])

    def test_damage_and_secrets(self):
        for name, got in self.got.items():
            self.assertEqual(got["cut"], "This settings file is damaged and could not be read.", name)
            self.assertIsNone(got["other"], name)
            self.assertEqual(got["bare"]["events"], [], name)
            self.assertIsInstance(got["strange"], dict, name)
        self.assertNotIn("HUSH", self.text)

    def test_what_investigate_makes_of_it(self):
        base = "C/Users/j.example/AppData/"
        got = json.loads(self.node("worker_evidence.js", "files", f"{self.work / 'Secure Preferences'}={base}Local/Google/Chrome/User Data/Default/Secure Preferences",
                                   f"{self.work / 'extensions.json'}={base}Roaming/Mozilla/Firefox/Profiles/abcd1234.default-release/extensions.json"))
        self.assertEqual((got["evidence"]["kinds"]["browser"]["read"], got["evidence"]["failed"]), (2, []))
        self.assertEqual(sorted(f["event"]["detail"].split(". ")[0] for f in got["findings"] if f["rule"] == "ev-extension"), ["From a site 1.0", "Handed out 1.0", "Put there by hand 1.0", "handy"])
        # The settings say nothing of the pages somebody was on, so nothing may read as "looked for and not found".
        self.assertNotIn("ev-visit-share", json.dumps(got["findings"]))

    def test_a_quick_assist_session(self):
        """Only a session, and only in Quick Assist's own history: opening it and leaving again is none."""
        own = "AppData/Local/Temp/QuickAssist/EBWebView/Default/History"
        got = json.loads(self.node("worker_evidence.js", "files", f"{self.work / 'helped'}=C/Users/j.example/{own}", f"{self.work / 'opened'}=C/Users/s.sample/{own}",
                                   f"{self.work / 'chrome'}=C/Users/k.example/AppData/Local/Google/Chrome/User Data/Default/History"))
        [found] = [f for f in got["findings"] if f["rule"] == "ev-quick-assist"]
        self.assertEqual((found["event"]["who"], found["event"]["what"], found["event"]["n"]), ("j.example", "Joined a Quick Assist session", 1))
        self.assertRegex(found["event"]["detail"], r" The session ended at \d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.$")
        self.assertEqual(found["first"], "", "a beginning and an end are one session")


if __name__ == "__main__":
    unittest.main()
