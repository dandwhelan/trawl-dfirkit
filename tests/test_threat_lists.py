"""Switching the public threat lists on and off: the table, the server, and every place the website shows findings."""
import json
import re
import shutil
import subprocess
import sys
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend import artefacts, listings, threat_lists  # noqa: E402
from backend.db import get_db  # noqa: E402
from backend.handlers import FileBrowserHandler  # noqa: E402
from tests.test_pii import _PiiTestBase  # noqa: E402

WORKER = (ROOT / "docs" / "worker.js").read_text(encoding="utf-8")
NODE = shutil.which("node")
LISTING = ("Folder,Name,Size,Modified,Created\n"
           "C:\\Users\\ann\\Desktop,akira_readme.txt,2000,2024-03-13 10:00:00,2024-03-13 10:00:00\n"
           "C:\\Windows\\Temp,lsass.dmp,50000,2024-03-13 09:00:00,2024-03-13 09:00:00\n")


class Table(unittest.TestCase):
    def test_every_rule_is_real_and_in_one_list(self):
        rules = [rule for some in threat_lists.RULES.values() for rule in some]
        known = {r["id"] for r in artefacts.RULES} | set(re.findall(r'\bid: "(ev-[a-z-]+)"', WORKER))
        self.assertEqual(len(rules), len(set(rules)))
        self.assertEqual(set(), set(rules) - known)
        self.assertLessEqual(set(threat_lists.RULES), set(threat_lists.IDS))
        self.assertEqual("attack", threat_lists.IDS[0])  # Settings shows MITRE's by itself, first

    def test_only_known_lists_are_kept(self):
        for given, kept in ((["notes", "attack", "attack"], ["attack", "notes"]), (["nothing", 4, None], []), ("attack", []), (None, []), ({"a": 1}, [])):
            with self.subTest(given):
                self.assertEqual(kept, threat_lists.clean(given))

    def test_only_a_list_with_findings_is_said_to_be_missing(self):
        self.assertEqual([], threat_lists.silent(["attack", "notes"]))
        self.assertEqual(["Signs from public threat lists"], threat_lists.silent(["attack", "signs"]))


class Server(_PiiTestBase):
    def setUp(self):
        super().setUp()
        self.conn = get_db()
        src = Path(self._tmp.name) / "list.csv"
        src.write_text(LISTING, encoding="utf-8")
        self.lid = listings.import_listing(self.conn, src, "Made-up")["id"]

    def tearDown(self):
        self.conn.close()
        super().tearDown()

    def seen(self):
        got = listings.findings(self.conn, self.lid, {})
        return got, {f["rule"]: f["key"] for f in got["findings"]}, {r["id"]: r["attack"] for r in got["catalogue"]["rules"]}

    def test_what_is_off_is_not_shown_and_comes_back(self):
        got, found, rules = self.seen()
        self.assertEqual([], got["off"])
        self.assertLessEqual({"ransom-note", "lsass-dump"}, set(found))
        threat_lists.set_off(self.conn, ["signs"])
        less, kept, fewer = self.seen()
        self.assertEqual(["Signs from public threat lists"], less["off"])
        self.assertEqual({k: v for k, v in found.items() if k != "ransom-note"}, kept)  # the others keep their number
        self.assertNotIn("ransom-note", less["totals"])
        self.assertEqual(set(threat_lists.RULES["signs"]) & set(rules), set(rules) - set(fewer))
        self.assertTrue(fewer["lsass-dump"])
        threat_lists.set_off(self.conn, ["attack"])
        plain, same, bare = self.seen()
        self.assertEqual((found, []), (same, plain["off"]))
        self.assertFalse(any(bare.values()))
        threat_lists.set_off(self.conn, [])
        self.assertEqual(got, self.seen()[0])

    def test_the_settings_page_reads_and_keeps_it(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), type("Quiet", (FileBrowserHandler,), {"log_message": lambda *a: None}))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

        def ask(body=None):
            url, data = f"http://127.0.0.1:{server.server_port}/api/threat-lists", None if body is None else json.dumps(body).encode()
            request = urllib.request.Request(url, data, {"Content-Type": "application/json"}, method="PUT" if data else "GET")
            with urllib.request.urlopen(request, timeout=10) as r:
                return {row["id"]: row["on"] for row in json.load(r)["lists"]}
        self.assertEqual(dict.fromkeys(threat_lists.IDS, True), ask())
        self.assertFalse(ask({"off": ["attack"]})["attack"])
        self.assertFalse(ask()["attack"])
        for wrong in ({"off": ["other"]}, {"off": "attack"}, {"off": [None]}, {}, []):
            with self.subTest(wrong), self.assertRaises(urllib.error.HTTPError) as said:
                ask(wrong)
            self.assertEqual(422, said.exception.code)
        self.assertFalse(ask()["attack"])


@unittest.skipUnless(NODE, "Node is not installed")
class Website(unittest.TestCase):
    @classmethod
    def run_it(cls, off="[]"):
        done = subprocess.run([NODE, str(ROOT / "tests" / "worker_lists.js"), str(ROOT), "long", off], capture_output=True, text=True, encoding="utf-8", timeout=120)
        if done.returncode == 3:
            raise unittest.SkipTest("Node is too old")
        if done.returncode:
            raise AssertionError(done.stderr[-2000:])
        return json.loads(done.stdout)

    @classmethod
    def setUpClass(cls):
        cls.out = cls.run_it()

    @staticmethod
    def pairs(some):
        return [row[:2] for row in some["found"]]

    def test_without_mitre_every_finding_stays_and_no_number_is_left(self):
        whole, less = self.out["all"], self.out["attack"]
        self.assertEqual(whole["found"], less["found"])
        self.assertGreater(whole["numbers"], 50)
        self.assertEqual((0, []), (less["numbers"], less["off"]))
        number = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
        for where in ("report", "table", "ai"):
            with self.subTest(where):
                self.assertRegex(whole[where], number)
                self.assertNotRegex(less[where], number)
        self.assertNotIn("ATT&amp;CK", less["report"])
        self.assertNotIn("MITRE", less["report"])
        self.assertTrue(whole["layer"].startswith("{"))
        self.assertRegex(less["layer"], "^refused: MITRE ATT&CK is switched off in Settings")

    def test_without_a_list_its_findings_are_gone_and_the_report_says_so(self):
        whole = self.out["all"]
        for name, rules in threat_lists.RULES.items():
            less, title = self.out[name], threat_lists.LISTS[threat_lists.IDS.index(name)][1]
            with self.subTest(name):
                self.assertTrue({r for r, *_ in whole["found"]} & set(rules), "the made-up break-in has none of these")
                self.assertEqual([p for p in self.pairs(whole) if p[0] not in rules], self.pairs(less))
                self.assertFalse(set(rules) & (set(less["kinds"]) | set(less["totals"])))
                self.assertEqual([title], less["off"])
                self.assertIn("Switched off in Settings: " + title, less["report"])
                self.assertIn("Switched off in Trawl's settings", less["ai"])
                self.assertIn("Switched off in Trawl's settings, so not counted either: " + title, less["layer"])
                self.assertEqual(list(range(1, len(less["found"]) + 1)), [row[2] for row in less["found"]])
        self.assertNotIn("Switched off in", whole["report"] + whole["ai"] + whole["layer"])

    def test_without_the_notes_their_tools_and_links_are_gone(self):
        whole, less = self.out["all"], self.out["notes"]
        self.assertEqual(whole["found"], less["found"])
        self.assertEqual({"notes", "codes"}, set(whole["tools"]) - set(less["tools"]))
        self.assertIn("jwdfir.com", whole["report"])
        self.assertNotIn("jwdfir.com", less["report"])
        self.assertIn("https://example.com/y", less["report"])

    def test_switched_on_again_everything_is_back(self):
        time = re.compile(r"Written [\d :-]+ UTC|\d{4}-\d\d-\d\d \d\d:\d\d(?= UTC\))")
        for where, was in self.out["all"].items():
            with self.subTest(where):
                now = self.out["again"][where]
                self.assertEqual(time.sub("", was) if isinstance(was, str) else was, time.sub("", now) if isinstance(now, str) else now)

    def test_off_from_the_start_is_the_same_as_switched_off_later(self):
        self.assertEqual(self.out["signs"]["found"], self.run_it('["signs"]')["all"]["found"])


if __name__ == "__main__":
    unittest.main()
