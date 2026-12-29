"""When to look first, on Investigate: which stretches of time web/explorer.js points at, and on which it says nothing.

The made-up cases are opened the way the website opens them, and tests/stories.json says when each one happened."""
import json
import shutil
import subprocess
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NODE = shutil.which("node")
START = datetime(2026, 3, 10, 9, 0, tzinfo=timezone.utc)


def at(minutes):
    return int((START + timedelta(minutes=minutes)).timestamp() * 1000)


def mark(minutes, rule, weight=2, question="ran"):
    return {"t": None if minutes is None else at(minutes), "rule": rule, "weight": weight, "question": question}


def look(cases):
    done = subprocess.run([NODE, str(ROOT / "tests" / "explorer_reads.js"), str(ROOT)], input=json.dumps([["firstLook", *c] for c in cases]),
                          capture_output=True, text=True, encoding="utf-8", timeout=60, check=True)
    return json.loads(done.stdout)


@unittest.skipUnless(NODE, "Node is not installed")
class FirstLookTest(unittest.TestCase):
    def test_strong_and_different_findings_together_come_first(self):
        attack = [mark(0, "a", 3), mark(5, "b", 3, "persist"), mark(9, "c", 2, "creds"), mark(12, "a", 3)]
        weaker = [mark(4000, "d", 3), mark(4010, "e", 2, "left")]
        [got] = look([[weaker + attack]])
        self.assertEqual([at(0), at(4000)], [g["from"] for g in got])
        self.assertEqual((at(12), 4, ["a", "b", "c"]), (got[0]["to"], got[0]["n"], [k["rule"] for k in got[0]["kinds"]]))

    def test_an_hour_between_two_findings_parts_them(self):
        [near, far] = look([[[mark(0, "a", 3), mark(60, "b", 3)]], [[mark(0, "a", 3), mark(61, "b", 3)]]])
        self.assertEqual((1, 2), (len(near), len(far)))

    def test_no_more_than_three(self):
        [got] = look([[[mark(i * 600, f"r{i}", 3) for i in range(9)]]])
        self.assertEqual(3, len(got))

    def test_what_does_not_stand_out(self):
        cases = {
            "nothing": [],
            "weak ones alone": [mark(0, "a"), mark(1000, "b"), mark(2000, "c")],
            "remote support by itself": [mark(0, "teamviewer", 3, "remote"), mark(5, "ev-remote-in", 3, "remote"), mark(6, "anydesk", 3, "remote")],
            "no date": [mark(None, "a", 3), mark(None, "b", 3, "persist")],
            "the smallest kind of sign": [mark(0, "a", 1), mark(1, "b", 1, "persist"), mark(2, "c", 1, "left"), mark(3, "d", 1, "creds")],
        }
        for (name, _), got in zip(cases.items(), look([[c] for c in cases.values()])):
            with self.subTest(name):
                self.assertEqual([], got)

    def test_something_that_happens_every_day_says_less(self):
        daily = [mark(1440 * d, "daily", 3) for d in range(20)]
        [got] = look([[daily + [mark(1440 * 8 + 700, "once", 3)]]])
        self.assertEqual([["once"]], [[k["rule"] for k in g["kinds"]] for g in got])

    def test_one_finding_that_came_back_for_weeks(self):
        """One command on forty nights is one finding, dated the last night. It says no more of that night than of the others."""
        nightly = {**mark(1440 * 39, "nightly", 3), "first": at(0), "times": 40}
        [alone, beside, twice] = look([[[nightly]], [[nightly, mark(10, "account", 3, "persist")]], [[{**mark(90, "a", 3), "first": at(0), "times": 2}, mark(45, "b", 3)]]])
        self.assertEqual([], alone)
        self.assertEqual([(at(0), at(10), 2)], [(g["from"], g["to"], g["n"]) for g in beside])
        self.assertEqual([(at(0), at(90), 2)], [(g["from"], g["to"], g["n"]) for g in twice], "a finding counts once")

    def test_the_day_windows_was_installed_counts_for_less(self):
        setup, later = [mark(0, "a", 3), mark(1, "b", 3, "persist")], [mark(9000, "c", 3), mark(9001, "d", 2, "left")]
        self.assertEqual([[at(0), at(9000)], [at(9000)]], [[g["from"] for g in got] for got in look([[setup + later], [setup + later, at(-30)]])])


@unittest.skipUnless(NODE, "Node is not installed")
class DrawnAtOnceTest(unittest.TestCase):
    def test_a_clock_with_no_time_zone_counts_only_by_itself(self):
        own = lambda log, minutes=0: {"t": None if minutes is None else at(minutes), "loose": True, "log": log}
        utc = {"t": at(0), "loose": False, "log": "logs|"}
        cases = {"one log": ([own("linux|"), own("linux|", 9), own("linux|", None)], True), "beside a time in UTC": ([own("linux|"), utc], False),
                 "two kinds of record": ([own("linux|"), own("firewall|")], False), "two machines": ([own("linux|a"), own("linux|b")], False),
                 "in UTC": ([utc], False), "nothing with a time": ([own("linux|", None)], False)}
        done = subprocess.run([NODE, str(ROOT / "tests" / "explorer_reads.js"), str(ROOT)], input=json.dumps([["oneClock", c] for c, _ in cases.values()]),
                              capture_output=True, text=True, encoding="utf-8", timeout=60, check=True)
        self.assertEqual({k: v for k, (_, v) in cases.items()}, dict(zip(cases, json.loads(done.stdout))))

    def test_the_first_time_can_be_asked_for_before_the_page_is_finished(self):
        """Where less motion is asked for, the time line is drawn at once and asks where to start before the rest of the page
        exists. A ``const`` is not there yet at that moment, and the whole page stayed empty."""
        page = (ROOT / "web" / "explorer.js").read_text(encoding="utf-8")
        self.assertIn("function firstTimes()", page)
        self.assertNotRegex(page, r"(?:const|let)\s+firstTimes\b")


class MadeUpCasesTest(unittest.TestCase):
    """"quiet" has no break-in. "helpdesk" and "insider" have one that leaves no strong findings close together: Trawl has to
    say that nothing stands out, and that this proves nothing."""
    HAPPENED = {"gpo": ["2026-03-23 23:00"], "macro": ["2026-03-04 09:12", "2026-03-04 11:31"]}  # not in stories.json
    ATTACKS = ("paste", "webshell", "rdp", "vpn", "teamviewer", "screenconnect", "full", "nemesiis", "installer", "package", "backup", "sqli", "roller", "esxi", "gpo", "macro")
    NOTHING = ("quiet", "helpdesk", "insider")

    @staticmethod
    def first(story):
        script = """
const { execFileSync } = require("child_process"), path = require("path"), root = process.argv[1], story = process.argv[2];
const d = JSON.parse(execFileSync(process.execPath, [path.join(root, "tests", "worker_evidence.js"), root, "story:" + story], { maxBuffer: 1 << 30, encoding: "utf8" }));
global.window = {}; global.document = { addEventListener() {}, createElement: () => ({ getContext: () => ({}) }) }; global.addEventListener = () => {};
require(path.join(root, "web", "visuals.js")); require(path.join(root, "web", "explorer.js"));
const marks = d.findings.filter((f) => !f.calm && !(f.event && f.event.loose)).map((f) => ({ t: window.Visuals.timeOf(f.when), rule: f.rule, weight: d.kinds[f.rule][0], question: d.kinds[f.rule][1] }));
const out = JSON.stringify(window.Explorer.reads.firstLook(marks, window.Visuals.timeOf(d.installed)));
process.stdout.write(out, () => process.exit(0));
"""
        done = subprocess.run([NODE, "-e", script, str(ROOT), story], capture_output=True, text=True, encoding="utf-8", timeout=300)
        if done.returncode:
            raise AssertionError(done.stderr[-2000:])
        return json.loads(done.stdout)

    def test_the_first_time_is_the_attack(self):
        facts = json.loads((ROOT / "tests" / "stories.json").read_text(encoding="utf-8"))
        with ThreadPoolExecutor(4) as pool:
            answers = dict(zip(self.ATTACKS + self.NOTHING, pool.map(self.first, self.ATTACKS + self.NOTHING)))
        for story, answer in answers.items():
            with self.subTest(story):
                if story in self.NOTHING:
                    self.assertEqual([], answer)
                    continue
                times = [datetime.strptime(w[:16], "%Y-%m-%d %H:%M").replace(tzinfo=timezone.utc).timestamp() * 1000
                         for w in self.HAPPENED.get(story) or [f["when"] for f in facts[story]["facts"]] if w and len(w) >= 16]
                first = answer[0]
                self.assertTrue(any(first["from"] - 9e5 <= t <= first["to"] + 9e5 for t in times), first)


if __name__ == "__main__":
    unittest.main()
