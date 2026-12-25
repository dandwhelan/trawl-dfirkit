"""The layer for MITRE's ATT&CK Navigator: the same techniques as the report's table, in layer format 4.5, with nothing
from the case in it. It is made by docs/worker.js from a made-up break-in, run in Node."""
import html
import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NODE = shutil.which("node")
TABLE = json.loads((ROOT / "backend" / "attack.json").read_text(encoding="utf-8"))
# Who and what the made-up story is about, the case's name in worker_layer.js and the notes it gives its marks.
REAL = ("j.example", "s.sample", "svc_backup", "FS01", "WS21", "WS22", "Example Ltd", "198.51.100.77", "10.0.0.31", "731900245", "S-1-5-21-", "guest@files", "Nightjar", "Inspector")
SPAN = r"\d{4}-\d\d-\d\d(?: to \d{4}-\d\d-\d\d)?"
COLOUR = r"^#[0-9a-f]{6}$"
# The parts of layer format 4.5 that are used here: each field's type, and whether it has to be there. From
# https://github.com/mitre-attack/attack-navigator/blob/master/layers/spec/v4.5/layerformat.md
PAIR = {"name": (str, True), "value": (str, True)}
FORMAT = {
    "name": (str, True), "versions": ({"attack": (str, False), "navigator": (str, True), "layer": (str, True)}, False), "description": (str, False), "domain": (str, True),
    "layout": ({"layout": (str, False), "showID": (bool, False), "showName": (bool, False)}, False),
    "techniques": ([{"techniqueID": (str, True), "comment": (str, False), "score": (int, False), "metadata": ([PAIR], False), "showSubtechniques": (bool, False)}], False),
    "gradient": ({"colors": ([str], True), "minValue": (int, True), "maxValue": (int, True)}, False),
    "legendItems": ([{"label": (str, True), "color": (str, True)}], False), "metadata": ([PAIR], False),
}


def wrong(value, kind, at="layer") -> list[str]:
    """What in ``value`` is not as ``kind`` says."""
    if isinstance(kind, list):
        return [w for i, x in enumerate(value) for w in wrong(x, kind[0], f"{at}[{i}]")] if isinstance(value, list) else [f"{at} is not a list"]
    if isinstance(kind, dict):
        if not isinstance(value, dict):
            return [f"{at} is not an object"]
        out = [f"{at}.{k} is not in the format" for k in value if k not in kind] + [f"{at}.{k} is missing" for k, (_, needed) in kind.items() if needed and k not in value]
        return out + [w for k, v in value.items() if k in kind for w in wrong(v, kind[k][0], f"{at}.{k}")]
    return [] if type(value) is kind else [f"{at} is not {kind.__name__}"]


def in_report(page: str) -> dict:
    """The report's table: each technique's kinds of finding and how many."""
    if "<h2>By ATT&amp;CK technique</h2>" not in page:
        return {}
    part = page.split("<h2>By ATT&amp;CK technique</h2>")[1].split("</table>")[0]
    rows = re.findall(r'<tr><td><a href="[^"]*"[^>]*>(T[\d.]+)</a>.*?</td><td>.*?</td><td>(.*?)</td></tr>', part)
    return {number: sorted((html.unescape(t), int(n.replace(",", ""))) for t, n in (re.fullmatch(r"(.*) \(([\d,]+)\)", x).groups() for x in found.split("<br>"))) for number, found in rows}


def in_layer(layer: dict) -> dict:
    return {t["techniqueID"]: sorted((m["name"], int(m["value"].split(" ")[0].replace(",", ""))) for m in t["metadata"]) for t in layer["techniques"] if "score" in t}


@unittest.skipUnless(NODE, "needs Node")
class LayerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        def run(story):
            done = subprocess.run([NODE, str(ROOT / "tests" / "worker_layer.js"), str(ROOT), story], capture_output=True, text=True, encoding="utf-8", timeout=120)
            if done.returncode == 3:
                raise unittest.SkipTest("needs Node 20 or later")
            if done.returncode:
                raise AssertionError(done.stderr)
            return json.loads(done.stdout)
        cls.got, cls.nothing = run("full"), run("nothing")
        cls.layers = {which: json.loads(cls.got[which]["layer"]) for which in ("whole", "dated", "marked")}

    def score(self, which: str) -> dict:
        return {t["techniqueID"]: t["score"] for t in self.layers[which]["techniques"] if "score" in t}

    def test_it_counts_what_the_report_counts(self):
        for which, layer in self.layers.items():
            with self.subTest(which):
                table = in_report(self.got[which]["report"])
                self.assertGreater(len(table), 5)
                self.assertEqual(table, in_layer(layer))

    def test_it_is_in_layer_format_4_5(self):
        for which, layer in self.layers.items():
            with self.subTest(which):
                self.assertEqual([], wrong(layer, FORMAT))
                self.assertEqual(("4.5", "enterprise-attack", TABLE["version"].split(".")[0]), (layer["versions"]["layer"], layer["domain"], layer["versions"]["attack"]))
                self.assertRegex(layer["versions"]["navigator"], r"^\d+\.\d+\.\d+$")
                self.assertIn(layer["layout"]["layout"], ("side", "flat", "mini"))
                grade = layer["gradient"]
                self.assertLess(grade["minValue"], grade["maxValue"])
                self.assertEqual(grade["colors"], [x["color"] for x in layer["legendItems"]])
                for colour in grade["colors"]:
                    self.assertRegex(colour, COLOUR)

    def test_the_check_of_the_format_finds_what_is_wrong(self):
        layer = json.loads(self.got["whole"]["layer"])
        del layer["domain"]
        layer["techniques"][0]["score"] = "2"
        layer["techniques"][1]["note"] = ""
        self.assertEqual({"layer.domain is missing", "layer.techniques[0].score is not int", "layer.techniques[1].note is not in the format"}, set(wrong(layer, FORMAT)))

    def test_every_technique_is_known_and_said_once(self):
        for which, layer in self.layers.items():
            with self.subTest(which):
                numbers = [t["techniqueID"] for t in layer["techniques"]]
                self.assertEqual(len(numbers), len(set(numbers)))
                scored = {t["techniqueID"] for t in layer["techniques"] if "score" in t}
                self.assertLessEqual(scored, set(TABLE["techniques"]))
                # Named with no stage, a technique is coloured in every stage it has.
                self.assertFalse([t for t in layer["techniques"] if "tactic" in t])
                self.assertTrue([n for n in scored if len(TABLE["techniques"][n][1]) > 1])
                # A technique is open when, and only when, one below it is coloured. One that is only opened says nothing else.
                self.assertEqual({n.split(".")[0] for n in scored if "." in n}, {t["techniqueID"] for t in layer["techniques"] if t.get("showSubtechniques")})
                for t in layer["techniques"]:
                    if "score" not in t:
                        self.assertEqual({"techniqueID", "showSubtechniques"}, set(t))

    def test_the_score_is_the_strongest_finding(self):
        scores, whole = self.score("whole"), {t["techniqueID"]: t for t in self.layers["whole"]["techniques"]}
        self.assertEqual({1, 2}, set(scores.values()))
        for number, score in scores.items():
            self.assertIn('marked "Look at first"' if score == 2 else 'marked "Worth a look"', whole[number]["comment"])
        self.assertEqual(["1: Worth a look", "2: Look at first", "3: Marked relevant by hand"], [x["label"] for x in self.layers["whole"]["legendItems"]])

    def test_the_marks_are_obeyed(self):
        before, after, good, gone = self.score("whole"), self.score("marked"), self.got["good"], self.got["gone"]
        self.assertEqual({n for n, _ in good["attack"]}, {n for n, score in after.items() if score == 3})
        kinds = {title for rows in in_layer(self.layers["marked"]).values() for title, _ in rows}
        self.assertIn(good["title"], kinds)
        self.assertNotIn(gone["title"], kinds)
        self.assertIn(gone["title"], {title for rows in in_layer(self.layers["whole"]).values() for title, _ in rows})
        self.assertLessEqual(set(after), set(before))
        self.assertTrue(any("1 finding was marked relevant by hand." in t.get("comment", "") for t in self.layers["marked"]["techniques"]))

    def test_the_chosen_dates_are_obeyed(self):
        day, layer = self.got["dates"]["from"], self.layers["dated"]
        self.assertLess(len(self.score("dated")), len(self.score("whole")))
        self.assertEqual({day}, {d for t in layer["techniques"] for m in t.get("metadata", []) for d in re.findall(r"\d{4}-\d\d-\d\d", m["value"])})
        self.assertIn({"name": "Dates chosen", "value": f"{day} to {day}"}, layer["metadata"])
        self.assertIn("those outside the chosen dates", layer["description"])
        self.assertNotIn("chosen dates", self.layers["whole"]["description"])

    def test_nothing_from_the_case_is_in_it(self):
        self.assertGreater(self.got["quiet"], 10)
        self.assertGreater(len(self.got["names"]), 200)
        for which, layer in self.layers.items():
            with self.subTest(which):
                # The rules' own titles have words that are also names on a machine, such as Windows and TeamViewer.
                text = json.dumps(layer, ensure_ascii=False)
                for title in sorted(self.got["rules"], key=len, reverse=True):
                    text = text.replace(json.dumps(title, ensure_ascii=False), '""')
                self.assertEqual([], [name for name in (*REAL, *self.got["names"]) if name.lower() in text.lower()])
                # Each value is one of the shapes Trawl writes itself, so there is no room for anything else.
                for t in layer["techniques"]:
                    self.assertRegex(t.get("comment", "none"), r'^(?:none|[\d,]+ findings? of \d+ kinds? points? here, if an intruder did it\. The strongest is marked "(?:Worth a look|Look at first)"\.(?: [\d,]+ findings? (?:was|were) marked relevant by hand\.)?)$')
                    for m in t.get("metadata", []):
                        self.assertIn(m["name"], self.got["rules"])
                        self.assertRegex(m["value"], rf"^[\d,]+ findings?, (?:{SPAN}|no date)$")
                self.assertEqual("Trawl DFIR Kit findings", layer["name"])
                for m in layer["metadata"]:
                    self.assertRegex(f"{m['name']}: {m['value']}", rf"^(?:Findings counted: [\d,]+|Days: {SPAN} \(UTC\)|Dates chosen: {SPAN}|ATT&CK version: [\d.]+)$")
        self.assertEqual(self.layers["whole"]["description"], self.layers["marked"]["description"])

    def test_it_says_it_is_not_proof_and_carries_the_notice(self):
        words = self.layers["whole"]["description"]
        for part in ("not proof of a technique", "if an intruder did it, not that one did", "not how likely it is", "no names from the case", TABLE["notice"]):
            self.assertIn(part, words)

    def test_there_is_no_empty_layer(self):
        self.assertIn("There is no ATT&CK layer to save: no finding points to a technique.", self.nothing["whole"]["layer"]["why"])
        self.assertEqual({}, in_report(self.nothing["whole"]["report"]))
        self.assertIn("no finding in the chosen dates points", self.got["never"]["layer"]["why"])
        self.assertEqual({}, in_report(self.got["never"]["report"]))


if __name__ == "__main__":
    unittest.main()
