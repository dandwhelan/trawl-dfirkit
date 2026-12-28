"""What's new on the start page: docs/news.js."""
import json
import re
import shutil
import subprocess
import unittest
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
# The list is read the way the page reads it, so Node does the reading.
READ = """const vm = require("vm"), context = { window: {}, addEventListener() {} };
vm.runInNewContext(require("fs").readFileSync(process.argv[1], "utf8"), context);
process.stdout.write(JSON.stringify(context.window.TRAWL_NEWS), () => process.exit(0));"""


def numbers(version):
    return tuple(int(n) for n in version.split("."))


def collectors(entry):
    made = entry.get("collector", [])
    return [made] if isinstance(made, str) else made


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class ListTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        done = subprocess.run(["node", "-e", READ, str(DOCS / "news.js")], capture_output=True, text=True, encoding="utf-8", check=True)
        cls.news = json.loads(done.stdout)

    def test_every_entry_has_the_right_shape(self):
        self.assertTrue(self.news)
        for entry in self.news:
            self.assertLessEqual(set(entry), {"date", "collector", "items"})
            self.assertRegex(entry["date"], r"^\d{4}-\d\d-\d\d$")
            date.fromisoformat(entry["date"])
            self.assertTrue(entry["items"])
            for version in collectors(entry):
                self.assertRegex(version, r"^\d+\.\d+\.\d+$")
            for item in entry["items"]:
                self.assertEqual(set(item), {"kind", "name", "words"})
                self.assertIn(item["kind"], ("new", "better", "fixed"))
                self.assertTrue(item["name"].strip() and item["words"].strip())

    def test_newest_date_first_and_each_once(self):
        dates = [entry["date"] for entry in self.news]
        self.assertEqual(dates, sorted(set(dates), reverse=True))

    def test_no_name_twice(self):
        names = [item["name"].lower() for entry in self.news for item in entry["items"]]
        self.assertEqual(sorted({n for n in names if names.count(n) > 1}), [])

    def test_the_words_are_short_and_plain(self):
        for entry in self.news:
            for item in entry["items"]:
                self.assertLessEqual(len(item["words"]), 200, item["name"])
                self.assertLessEqual(len(item["name"]), 45, item["name"])
                for text in (item["name"], item["words"]):
                    self.assertNotIn("\u2014", text)
                    self.assertNotRegex(text, r"<|>|&\w+;|&#")

    def test_every_release_of_the_collector_is_in_it(self):
        listed = {version for entry in self.news for version in collectors(entry)}
        released = {p.stem[1:] for p in (ROOT / ".github/releases").glob("v*.md")}
        built = re.search(r'toolVersion = "([^"]+)"', (ROOT / "collector/manifest.go").read_text(encoding="utf-8"))[1]
        self.assertEqual(sorted((released | {built}) - listed), [])
        # The newest said is the one being built, or a newer one on its way.
        self.assertGreaterEqual(max(map(numbers, listed)), max(map(numbers, released | {built})))


class PageTest(unittest.TestCase):
    def test_the_start_page_loads_it_and_it_makes_the_button(self):
        page = (DOCS / "index.html").read_text(encoding="utf-8")
        self.assertIn('<script defer src="news.js"></script>', page)
        script = (DOCS / "news.js").read_text(encoding="utf-8")
        self.assertIn('"#start > header"', script)
        self.assertIn('className: "news-button"', script)
        # Text goes on the page as text, and nothing is fetched or styled in the page.
        for never in ("innerHTML", "insertAdjacentHTML", "fetch(", ".style"):
            self.assertNotIn(never, script)

    def test_what_was_seen_can_be_cleared(self):
        self.assertIn('"trawl-dfir-news-seen"', (DOCS / "news.js").read_text(encoding="utf-8"))
        settings = re.search(r"SETTINGS = \[(.*?)\]", (DOCS / "remember.js").read_text(encoding="utf-8"))[1]
        self.assertIn('"trawl-dfir-news-seen"', settings)


if __name__ == "__main__":
    unittest.main()
