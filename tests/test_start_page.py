"""The start page comes up with a few small scripts, and app.js fetches the others after it (fetchRest)."""
import html
import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
NODE = shutil.which("node")

# fetchRest as it is in app.js, with a made-up page round it. ``bad`` are the scripts that do not come, for each try.
FETCH = r"""
const [listed, tries] = JSON.parse(process.argv[1]);
const asked = [], ran = [];
let here = false, coming = null, settled = 0, bad = [];
const settle = () => { settled++; };
const inTemplate = listed.map((src) => { const one = { getAttribute: () => src, remove: () => inTemplate.splice(inTemplate.indexOf(one), 1) }; return one; });
const $ = () => ({ content: { querySelectorAll: () => [...inTemplate] } });
const el = (tag, props) => ({ ...props, remove() {} });
const document = { head: { append: (s) => { asked.push([s.src, s.async]); const fails = bad.includes(s.src); setTimeout(() => { if (fails) s.onerror(); else { ran.push(s.src); s.onload(); } }); } } };
@@FETCH@@
(async () => {
  const said = [];
  for (bad of tries) {
    // Two presses at once are one fetch.
    const [a, b] = await Promise.allSettled([fetchRest(), fetchRest()]);
    said.push([a.status, b.status, here, settled, a.reason ? a.reason.message : ""]);
  }
  process.stdout.write(JSON.stringify({ asked, ran, said }));
})();
"""


class StartPage(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        page = (DOCS / "index.html").read_text(encoding="utf-8")
        cls.head, body = page.split("</head>")
        cls.body, rest = body.split('<template id="rest">')
        rest, cls.after = rest.split("</template>")
        cls.first = re.findall(r'<script defer src="([^"]+)"></script>', cls.after)
        cls.rest = re.findall(r'<script src="([^"]+)"></script>', rest)
        cls.app = (DOCS / "app.js").read_text(encoding="utf-8")

    def test_few_scripts_are_waited_for(self):
        # Without "defer" they are fetched one after another: see the comment in index.html.
        self.assertEqual(self.after.count("<script"), len(self.first))
        self.assertEqual(self.first, ["visuals.js", "remember.js", "install.js", "news.js", "app.js"])
        self.assertEqual(re.findall(r'<script src="([^"]+)"', self.head), ["look.js"])
        self.assertNotIn("<script", self.body)

    def test_they_stay_small(self):
        loaded = ["index.html", "look.js", *self.first, *re.findall(r'<link rel="stylesheet" href="([^"]+)"', self.head)]
        size = sum((DOCS / name).stat().st_size for name in loaded)
        self.assertLess(size, 500_000, "The start page waits for all of this. Put what it can do without in the template.")

    def test_every_other_script_comes_after_once(self):
        by_name = {"offline.js", "sw.js"}  # fetched when an offline copy is made, and by the browser
        there = {p.relative_to(DOCS).as_posix() for p in DOCS.rglob("*.js")} - by_name
        self.assertEqual(len(self.rest), len(set(self.rest)))
        self.assertFalse(set(self.rest) & {*self.first, "look.js"})
        left = there - {*self.rest, *self.first, "look.js"}
        # The makers of the logs of other machines are only for the tests.
        self.assertEqual([name for name in sorted(left) if not name.endswith(".make.js")], [])

    def test_the_example_is_in_the_page(self):
        # Drawn by a script it came late and pushed the page down.
        self.assertEqual(self.body.count("<time>"), 6)
        self.assertIn('<ol class="lanes tale">', self.body)

    def test_nothing_that_comes_later_is_used_at_the_start(self):
        # Each of these is in a script from the template, so it may only be named inside a function.
        for line in self.app.splitlines():
            if re.match(r"  (?! |//)", line) and "=>" not in line and "function" not in line and "RULES = window.JEB_RULES, here" not in line:
                self.assertNotRegex(line, r"\b(?:Explorer|Toolkit|LearnView|TrawlAnalyst|JEB_SAMPLE|JEB_WORKER|TRAWL_\w+|RULES)\b", line)

    @unittest.skipUnless(NODE, "needs Node")
    def test_what_did_not_come_is_asked_for_again_and_nothing_runs_twice(self):
        text = re.search(r"  function fetchRest\(\) \{.*?\n  \}\n", self.app, re.S)[0]
        asked = json.dumps([["a.js", "b.js", "c.js"], [["b.js"], ["b.js"], [], []]])
        done = subprocess.run([NODE, "-e", FETCH.replace("@@FETCH@@", text), asked], capture_output=True, text=True, encoding="utf-8", timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        got = json.loads(done.stdout)
        # Asked for in the order of the page, with "async" off, which is what makes them run in that order.
        self.assertEqual(got["asked"], [["a.js", False], ["b.js", False], ["c.js", False], ["b.js", False], ["b.js", False]])
        self.assertEqual(got["ran"], ["a.js", "c.js", "b.js"])
        self.assertEqual([said[:4] for said in got["said"]], [["rejected", "rejected", False, 0]] * 2 + [["fulfilled", "fulfilled", True, 1]] * 2)
        self.assertIn("try again", got["said"][0][4])

    @unittest.skipUnless(NODE, "needs Node")
    def test_the_cards_say_what_the_stories_say(self):
        run = "global.window = {}; require(process.argv[1] + '/sample.js'); process.stdout.write(JSON.stringify(window.JEB_SAMPLE.stories))"
        stories = json.loads(subprocess.run([NODE, "-e", run, str(DOCS)], capture_output=True, text=True, encoding="utf-8", check=True).stdout)
        self.assertTrue(all(s["tag"] for s in stories))
        cards = re.findall(r'<button type="button" data-story="(\w+)"><small>(.*?)</small><b>(.*?)</b><span>(.*?)</span></button>', self.body)
        told = {s["id"]: (s["tag"], s["title"], s["line"].split(" Modelled on")[0]) for s in stories}
        for name, *words in cards:
            self.assertEqual(tuple(html.unescape(w) for w in words), told[name])
        # The cards, the example at the top, and the others that the button brings.
        self.assertNotIn("paste", [c[0] for c in cards])
        self.assertIn(f"Show the other {['six', 'seven', 'eight', 'nine', 'ten'][len(stories) - len(cards) - 1 - 6]}<", self.body)

    def test_every_choice_has_its_part(self):
        picks = re.findall(r'<input type="radio" name="have" value="(\w+)"', self.body)
        self.assertEqual(picks, re.findall(r'data-have="(\w+)"', self.body))
        self.assertEqual(self.body.count(" checked>"), 1)
        style = (DOCS / "home.css").read_text(encoding="utf-8")
        for one in picks:
            self.assertRegex(style, r'\.have:has\(\[value="%s"\]:checked\) > \.[\w-]+(?:\[data-have="%s"\])? \{ display:' % (one, one))

    def test_nothing_opens_by_itself_on_a_first_visit(self):
        self.assertNotRegex(self.app, r"(?m)^\s*if \(!toured\) welcome\(\);")
        self.assertIn('$("how").onclick = welcome;', self.app)

    @unittest.skipUnless(NODE, "needs Node")
    def test_the_look_up(self):
        asked = {
            "4625": "4625", "event id 4625": "4625", "what does 4688 mean": "4688", "1102 cleared": "1102", "logon type 10": "10", "type 3": "3",
            "0xC0000234": "0xC0000234", "c000006a": "0xC000006A", "kerberos 0x18": "0x18", "%%2313": "%%2313",
            "shimcache": "ShimCache (AppCompatCache)", "wtmp": "wtmp, btmp and utmp", "Prefetch": "Prefetch", "xyzzy": None, "  ": None, "<b>": None,
        }
        run = ("global.window = {}; for (const f of ['fieldnotes', 'lookup']) require(process.argv[1] + '/' + f + '.js');"
               "process.stdout.write(JSON.stringify(JSON.parse(process.argv[2]).map((q) => window.TRAWL_LOOKUP.find(q, window.TRAWL_NOTES).slice(0, 8))))")
        got = json.loads(subprocess.run([NODE, "-e", run, str(DOCS), json.dumps(list(asked))], capture_output=True, text=True, encoding="utf-8", check=True).stdout)
        for (typed, first), found in zip(asked.items(), got):
            with self.subTest(typed):
                self.assertEqual(first, (found[0]["code"] or found[0]["name"]) if found else None)
                for one in found:
                    self.assertTrue(one["href"].startswith("https://jwdfir.com/"))
        # Ten is ten: the hexadecimal 0x10 is sixteen.
        self.assertNotIn("0x10", [one["code"] for one in got[list(asked).index("logon type 10")]])

    def test_the_look_up_says_whose_words_they_are(self):
        self.assertIn("Joseph Williams (JWDFIR), with permission", self.body)


if __name__ == "__main__":
    unittest.main()
