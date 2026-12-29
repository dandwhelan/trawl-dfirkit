"""The four views, Simple, Analyst, Expert and Learn. They change what web/explorer.js draws and nothing else.

There is no browser in the tests, so what is checked here is the rule for what Simple leaves out, that neither the
worker nor the server is told which view is chosen, how the choice is kept, and the words."""
import itertools
import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

from tools import make_pii

ROOT = Path(__file__).resolve().parent.parent
EXPLORER = (ROOT / "web" / "explorer.js").read_text(encoding="utf-8")
NODE = shutil.which("node")


def run(calls):
    done = subprocess.run([NODE, str(ROOT / "tests" / "explorer_reads.js"), str(ROOT)], input=json.dumps(calls),
                          capture_output=True, text=True, encoding="utf-8", timeout=60, check=True)
    return json.loads(done.stdout)


@unittest.skipUnless(NODE, "Node is not installed")
class SimpleRuleTest(unittest.TestCase):
    CASES = list(itertools.product((1, 2, 3), (False, True), (False, True), (False, True)))  # weight, calm, relevant, aside

    @classmethod
    def setUpClass(cls):
        cls.listed = dict(zip(cls.CASES, run([["inSimple", w, "why" if calm else "", relevant, aside] for w, calm, relevant, aside in cls.CASES])))

    def test_a_stronger_finding_is_never_left_out(self):
        for weight in (2, 3):
            self.assertTrue(self.listed[weight, False, False, False], weight)

    def test_one_marked_relevant_is_never_left_out(self):
        for case, listed in self.listed.items():
            if case[2]:
                self.assertTrue(listed, case)

    def test_the_rest_is_left_out(self):
        for (weight, calm, relevant, aside), listed in self.listed.items():
            self.assertEqual(listed, relevant or (not aside and not calm and weight >= 2), (weight, calm, relevant, aside))

    def test_a_value_that_is_not_a_view_is_analyst(self):
        given = ["simple", "analyst", "expert", "learn", "", "Simple", "easy", None, 3]
        self.assertEqual(run([["depthFrom", v] for v in given]), ["simple", "analyst", "expert", "learn"] + ["analyst"] * 5)

    def test_learn_without_lessons_is_analyst(self):
        self.assertEqual(run([["depthFrom", "learn", False], ["depthFrom", "simple", False]]), ["analyst", "simple"])


@unittest.skipUnless(NODE, "Node is not installed")
class LayoutTest(unittest.TestCase):
    """What is remembered of how Investigate is laid out: it is read back from storage, where anything can be."""
    USUAL = {"opens": "below", "loose": None, "flat": False, "checks": False, "lane": 0, "wide": 0}

    def test_what_somebody_chose_comes_back(self):
        chosen = {"opens": "side", "loose": False, "flat": True, "checks": True, "lane": 26, "wide": 40.5}
        self.assertEqual(run([["layoutFrom", chosen]]), [chosen])

    def test_anything_else_is_the_usual_layout(self):
        for given in (None, "side", 3, [], {}, {"opens": "right", "loose": "yes", "flat": 1, "checks": "yes", "lane": "20", "wide": None}, {"lane": 4000, "wide": 99}, {"lane": -1, "wide": 1}):
            self.assertEqual(run([["layoutFrom", given]]), [self.USUAL], given)

    def test_one_wrong_part_does_not_lose_the_others(self):
        self.assertEqual(run([["layoutFrom", {"opens": "side", "lane": 900, "more": "x"}]]), [{**self.USUAL, "opens": "side"}])

    def test_it_is_kept_and_can_be_cleared(self):
        self.assertIn('localStorage.getItem("trawl-dfir-layout")', EXPLORER)
        self.assertIn('localStorage.setItem("trawl-dfir-layout", JSON.stringify(value))', EXPLORER)
        settings = re.search(r"SETTINGS = \[(.*?)\]", (ROOT / "docs" / "remember.js").read_text(encoding="utf-8"))[1]
        self.assertIn('"trawl-dfir-layout"', settings)

    def test_the_words(self):
        for words in ('[["below", "Below"], ["side", "At the side"]]', '"Hide"', '"When to look first"', '"Filters"', '"Checklist"', '"Search every record and file"', '"No time stands out"', '"Keep the checklist open"', '"Back to a drop-down"'):
            self.assertIn(words, EXPLORER)

    def test_the_rules_of_a_line_stay_out_of_the_open_finding(self):
        # A finding opens inside its line, and its card has a .when, a .what, a .weight and lists of its own.
        css = (ROOT / "web" / "explorer.css").read_text(encoding="utf-8")
        self.assertIn(".ti-row > button .what", css)
        self.assertEqual(re.findall(r"\.ti-row[.\w-]* [.\w][\w-]*|\.ti-(?:list|day|row)[.\w-]* (?:ol|ul|li|small|b)\b", css), [])

    def test_the_moving_pictures(self):
        css = (ROOT / "web" / "explorer.css").read_text(encoding="utf-8")
        start = css.index("@media (prefers-reduced-motion: no-preference) {\n  .ti-peek")
        moving = css[start:css.index("\n}\n", start)]
        used, made = set(re.findall(r"animation(?:-name)?:(pv-[\w-]+)", moving)), set(re.findall(r"@keyframes (pv-[\w-]+)", moving))
        self.assertEqual(used, made)
        self.assertGreater(len(made), 10)
        # With less motion asked for nothing of them moves, so none of it is outside.
        self.assertNotRegex(css.replace(moving, ""), r"animation(?:-name)?:pv-|@keyframes pv-")
        for kind in ("below", "side", "checks", "drop"):
            self.assertIn(f'["{kind}", ', EXPLORER)
            self.assertIn(f".pv-{kind} .pv-hand {{ animation-name:", moving)


class ViewsTest(unittest.TestCase):
    def test_the_worker_and_the_server_are_not_told(self):
        for name in ("docs/worker.js", "docs/app.js", "web/review.js", "backend/handlers.py", "backend/listings.py"):
            self.assertNotIn("trawl-dfir-view", (ROOT / name).read_text(encoding="utf-8"), name)
        # Nothing asked of the worker or the server has the view in it.
        self.assertEqual(re.findall(r"source\.[\w.]+\([^()]*\b(?:depth|chosenDepth|simple|expert)\b", EXPLORER), [])

    def test_the_choice_is_kept_and_can_be_cleared(self):
        self.assertIn('localStorage.getItem("trawl-dfir-view")', EXPLORER)
        self.assertIn('localStorage.setItem("trawl-dfir-view", value)', EXPLORER)
        settings = re.search(r"SETTINGS = \[(.*?)\]", (ROOT / "docs" / "remember.js").read_text(encoding="utf-8"))[1]
        self.assertIn('"trawl-dfir-view"', settings)

    def test_the_words(self):
        for words in ('["simple", "Simple", "What happened, in plain words"]',
                      '["analyst", "Analyst", "The time line and every record. This is how Trawl starts"]',
                      '["expert", "Expert", "Every finding in one table, with its rule and record"]',
                      '["learn", "Learn", "What to look for in each kind of break-in, step by step"]',
                      '"Three views"', '"Technical details"', '"More downloads"', '"What happened, day by day"',
                      "No one of them is proof by itself.", "not shown. ", "in Analyst`", '"Show everything"'):
            self.assertIn(words, EXPLORER)

    def test_only_a_source_with_findings_has_the_switch(self):
        self.assertIn("source.findings ? keptDepth(", EXPLORER)
        self.assertIn('source.findings ? menu("Analyst"', EXPLORER)

    def test_the_file_browser_alone_gets_none_of_it(self):
        shared = make_pii.shared()
        for name in ("web/explorer.js", "web/explorer.css", "docs/remember.js"):
            for word in ("trawl-view", "trawl-dfir-view", "depthMenu", "view-simple", "view-expert", "inv-days", "inSimple", "inOrder", "layoutFrom", "layoutPicture", "ti-peek", "in-order", "ti-row", "trawl-layout", "trawl-dfir-layout", "LearnView", "learnPage", "walkThrough"):
                self.assertNotIn(word, shared[name], f"{word} in {name}")


if __name__ == "__main__":
    unittest.main()
