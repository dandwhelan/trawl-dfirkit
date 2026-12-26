"""The lessons of the Learn view, docs/lessons.js: their shape, the rules and made-up break-ins they name, and that
each step of a walk and each question finds what it talks about."""
import json
import re
import shutil
import subprocess
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from backend import artefacts

ROOT = Path(__file__).resolve().parent.parent
NODE = shutil.which("node")
TEXT = (ROOT / "docs" / "lessons.js").read_text(encoding="utf-8")
FIELDS = {"id", "group", "name", "line", "lately", "what", "does", "signs", "ordinary", "blind", "next", "story", "walk", "quiz"}
TIME = r"^\d{4}-\d\d-\d\d \d\d:\d\d$"


def node(script):
    done = subprocess.run([NODE, "-e", "global.window={};require(process.argv[1]);" + script, str(ROOT / "docs" / "lessons.js"), str(ROOT / "docs" / "sample.js")],
                          capture_output=True, text=True, encoding="utf-8", timeout=60, check=True)
    return json.loads(done.stdout)


@unittest.skipUnless(NODE, "Node is not installed")
class ShapeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lessons = node("console.log(JSON.stringify(window.TRAWL_LESSONS))")
        cls.stories = node("require(process.argv[2]);console.log(JSON.stringify(window.JEB_SAMPLE.stories.map((s)=>s.id)))")
        rules = {r["id"] for r in artefacts.RULES}
        cls.rules = rules | set(re.findall(r'"(ev-[a-z0-9-]+)"', (ROOT / "docs" / "worker.js").read_text(encoding="utf-8")))

    def words(self, value, where):
        self.assertTrue(isinstance(value, str) and value.strip(), where)

    def lines(self, value, where):
        self.assertTrue(isinstance(value, list) and value, where)
        for one in value:
            self.words(one, where)

    def test_every_lesson(self):
        self.assertTrue(self.lessons)
        for key in ("id", "name"):
            every = [one[key] for one in self.lessons]
            self.assertEqual(len(every), len(set(every)), f"two lessons with the same {key}")
        for lesson in self.lessons:
            with self.subTest(lesson["id"]):
                self.assertEqual(set(lesson), FIELDS, lesson["id"])
                for key in ("id", "group", "name", "line"):
                    self.words(lesson[key], f"{lesson['id']} {key}")
                for key in ("what", "does", "ordinary", "blind", "next"):
                    self.lines(lesson[key], f"{lesson['id']} {key}")
                for one in lesson["lately"]:
                    self.assertEqual(set(one), {"name", "when", "words", "url"}, lesson["id"])
                    self.assertTrue(one["url"].startswith("https://"), one["url"])
                    for key in one:
                        self.words(one[key], f"{lesson['id']} lately {key}")
                self.assertTrue(lesson["signs"], lesson["id"])
                names = [s["name"] for s in lesson["signs"]]
                self.assertEqual(len(names), len(set(names)), f"{lesson['id']}: two signs with the same name")
                for sign in lesson["signs"]:
                    self.assertEqual(set(sign), {"name", "rules", "where", "words"}, lesson["id"])
                    for key in ("name", "where", "words"):
                        self.words(sign[key], f"{lesson['id']} sign {key}")
                    self.assertTrue(sign["rules"], f"{lesson['id']} {sign['name']}")
                    self.assertEqual(set(sign["rules"]) - self.rules, set(), f"{lesson['id']}, sign {sign['name']}: no such rule")

    def test_every_walk_and_question(self):
        for lesson in self.lessons:
            self.assertIn(lesson["story"], ["", *self.stories], f"{lesson['id']}: no such made-up break-in")
            if not lesson["story"]:
                self.assertEqual(lesson["walk"], [], f"{lesson['id']}: a walk needs a made-up break-in")
            for i, step in enumerate(lesson["walk"], 1):
                where = f"{lesson['id']}, walk step {i}"
                self.assertEqual(set(step) - {"rule", "name", "at", "span", "part"}, {"title", "text"}, where)
                self.words(step["title"], where)
                self.words(step["text"], where)
                self.assertIn(step.get("part", "stage"), ("stage", "finding", "list"), where)
                self.assertGreater(step.get("span", 60), 0, where)
            for i, q in enumerate(lesson["quiz"], 1):
                where = f"{lesson['id']}, question {i}"
                self.assertEqual(set(q) - {"rule", "name", "at", "hint"}, {"q", "options", "right", "why"}, where)
                self.words(q["q"], where)
                self.words(q["why"], where)
                self.lines(q["options"], where)
                self.assertTrue(len(q["options"]) >= 2 and 0 <= q["right"] < len(q["options"]), where)
            for one in [*lesson["walk"], *lesson["quiz"]]:
                if "rule" in one:
                    self.assertIn(one["rule"], self.rules, f"{lesson['id']}: no such rule")
                if "at" in one:
                    self.assertRegex(one["at"], TIME, lesson["id"])

    def test_the_right_answer_is_not_always_in_the_same_place(self):
        """Nobody should get through the questions by pressing the same button."""
        for size in (2, 3):
            right = [q["right"] for lesson in self.lessons for q in lesson["quiz"] if len(q["options"]) == size]
            for place in range(size):
                self.assertLess(right.count(place), 0.6 * len(right), f"answer {place + 1} of {size}")

    def test_no_em_dash(self):
        self.assertNotIn("\u2014", TEXT)
        self.assertNotIn("\\u2014", TEXT)


@unittest.skipUnless(NODE, "Node is not installed")
class StoryTest(unittest.TestCase):
    def test_every_step_finds_its_finding(self):
        stories = sorted({one["story"] for one in node("console.log(JSON.stringify(window.TRAWL_LESSONS))") if one["story"]})

        def run(story):
            return subprocess.run([NODE, str(ROOT / "tests" / "worker_lessons.js"), str(ROOT), story], capture_output=True, text=True, encoding="utf-8", timeout=180)

        with ThreadPoolExecutor(3) as some:
            for story, done in zip(stories, some.map(run, stories)):
                with self.subTest(story):
                    if done.returncode == 3:
                        self.skipTest("needs Node 20 or later")
                    self.assertEqual(done.returncode, 0, done.stderr)
                    self.assertEqual(json.loads(done.stdout), [])


if __name__ == "__main__":
    unittest.main()
