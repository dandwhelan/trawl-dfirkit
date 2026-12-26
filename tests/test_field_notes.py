"""The field notes index (docs/fieldnotes.js) and everything that points into it."""
import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NODE = shutil.which("node")


@unittest.skipUnless(NODE, "needs Node")
class FieldNotesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        run = ("global.window = {}; for (const f of ['docs/fieldnotes.js', 'web/learn.js']) require(process.argv[1] + '/' + f);"
               "process.stdout.write(JSON.stringify([window.TRAWL_NOTES, window.TRAWL_LEARN]))")
        cls.notes, cls.learn = json.loads(subprocess.run([NODE, "-e", run, str(ROOT)], capture_output=True, text=True, encoding="utf-8", check=True).stdout)
        cls.pages = {(at, row["id"]) for row in cls.notes["rows"] for at in row["in"]}

    def test_every_record_can_be_found_and_opened(self):
        ids = [row["id"] for row in self.notes["rows"]]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertGreater(len(ids), 400)
        for row in self.notes["rows"]:
            self.assertTrue(row["name"] and row["ask"] and row["in"], row["id"])
            for at in row["in"]:
                self.assertIn(at, self.notes["topics"])
                self.assertIn(at.split("/")[0], self.notes["platforms"])
            for question in row.get("answers", []):
                self.assertIn(question, self.notes["questions"])
        self.assertTrue(all(len(row) == 5 and row[1] and row[2] for row in self.notes["codes"]))

    def test_every_card_leads_to_a_note_that_is_there(self):
        base, seen = "https://jwdfir.com/field-notes/", 0
        for card, about in self.learn.items():
            for _, href in about.get("more", []):
                if not href.startswith(base):
                    continue
                seen += 1
                at, _, note = href[len(base):].partition("/#")
                if note:
                    self.assertIn((at, note), self.pages, card)
                else:
                    self.assertIn(at.rstrip("/"), self.notes["topics"], card)
        self.assertGreater(seen, 40)

    def test_every_rule_has_its_card(self):
        worker = (ROOT / "docs" / "worker.js").read_text(encoding="utf-8")
        for card in set(re.findall(r'\blearn: "([\w-]+)"', worker)):
            self.assertIn(card, self.learn)
        for card, about in self.learn.items():
            for part in ("name", "what", "why", "cannot", "where", "look"):
                self.assertTrue(about.get(part), f"{card} has no {part}")

    def test_the_tools_a_note_opens_are_there(self):
        worker = (ROOT / "docs" / "worker.js").read_text(encoding="utf-8")
        held = dict(re.findall(r'"(a-[\w-]+)": "(\w+)"', worker[worker.index("const HELD = "):worker.index("const topicOf")]))
        ids, tools = {row["id"] for row in self.notes["rows"]}, set(re.findall(r'\{ id: "(\w+)", group: ', worker))
        self.assertLessEqual(set(held), ids)
        self.assertLessEqual(set(held.values()), tools)

    def test_the_site_is_credited(self):
        self.assertIn("https://jwdfir.com", (ROOT / "README.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
