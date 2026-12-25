"""The AI review as the page does it: the worker's tools and the loop in docs/analyst.js, run in Node on a made-up
break-in with a scripted model. No model is asked and nothing goes on the network."""
import base64
import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
NODE = shutil.which("node")
# Who and what the made-up story is about: none of them may be in anything that would be sent with names hidden.
REAL = ("j.example", "s.sample", "svc_backup", "FS01", "WS21", "WS22", "Example Ltd", "198.51.100.77", "10.0.0.31", "731900245", "S-1-5-21-", "guest@files")
TOOLS = {"findings", "finding", "events", "staying", "tables", "table", "evidence", "record_claim", "finish"}


class PageTests(unittest.TestCase):
    """What can be checked from the files alone."""

    def test_the_public_page_can_ask_nothing(self):
        page = (DOCS / "index.html").read_text(encoding="utf-8")
        self.assertIn("connect-src 'none'", page)
        self.assertNotIn('name="trawl-ai"', page)
        self.assertLess(page.index('src="analyst.js"'), page.index('src="app.js"'))

    def test_every_request_is_behind_the_mark(self):
        script = (DOCS / "analyst.js").read_text(encoding="utf-8")
        self.assertEqual(re.findall(r'\btalk\("([^"]*)"', script), ["ai/message", "ai/status"])
        self.assertEqual(len(re.findall(r"\bfetch\(", script)), 1)
        for before in ('if (!on()) throw new Error("The AI review is not here.");', "if (asking || !on()) return;"):
            self.assertIn(before, script)
        # The program's start key is the one thing kept, for this tab, and it goes with "Clear what Trawl keeps".
        self.assertEqual(re.findall(r"sessionStorage\.(\w+)\((\w+)", script), [("setItem", "START"), ("getItem", "START")])
        self.assertIn('"trawl-ai-start"', (DOCS / "remember.js").read_text(encoding="utf-8"))
        for never in ("localStorage", "indexedDB", "innerHTML", "insertAdjacentHTML", "XMLHttpRequest", "sendBeacon", "WebSocket"):
            self.assertNotIn(never, script)

    def test_no_model_is_named_in_the_page(self):
        for name in ("analyst.js", "worker.js", "app.js"):
            self.assertIsNone(re.search(r"claude-[a-z]+-\d|\b(?:opus|sonnet|haiku)\b", (DOCS / name).read_text(encoding="utf-8"), re.I), name)

    def test_the_program_that_serves_it_keeps_no_copy(self):
        self.assertIn('!document.querySelector(\'meta[name="trawl-ai"]\')', (DOCS / "install.js").read_text(encoding="utf-8"))


@unittest.skipUnless(NODE, "needs Node")
class ReviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        done = subprocess.run([NODE, str(ROOT / "tests" / "worker_analyst.js"), str(ROOT)], capture_output=True, text=True, timeout=240)
        if done.returncode == 3:
            raise unittest.SkipTest("needs Node 20 or later")
        if done.returncode:
            raise AssertionError(done.stderr)
        cls.got = json.loads(done.stdout)

    def runs(self):
        return [("done", self.got["done"]), ("full", self.got["full"]), ("tight", self.got["tight"]), ("other", self.got["other"]), *self.got["ends"].items()]

    def everything_sent(self):
        """Every page of every tool, every first message and every request body, as text."""
        texts = [*self.got["all"]["texts"], self.got["dated"]]
        texts += [request for _, run in self.runs() for request in run["requests"]]
        return "\n".join(texts)

    def test_every_tool_was_gone_through(self):
        everything = self.got["all"]
        self.assertGreater(everything["refs"], 100)
        self.assertGreater(len(everything["tables"]), 12)
        self.assertLessEqual(everything["longest"], 16000)
        self.assertLessEqual(everything["first"], 62000)
        text = "\n".join(everything["texts"])
        for words in ("[F1] ", "[E1] ", "[T1] ", "What it cannot show: ", "if an intruder did it", "What was read:", "entries about staying"):
            self.assertIn(words, text)
        self.assertIn("the person marked it relevant, with the note: a note of mine", text)
        self.assertIn("the person marked it not relevant, because: IT put it there", text)
        self.assertIn("looks ordinary: ", text)

    def test_no_real_name_is_in_anything_that_would_be_sent(self):
        text = self.everything_sent().lower()
        for name in REAL:
            self.assertNotIn(name.lower(), text)
        self.assertRegex(self.everything_sent(), r"ADDRESS-\d+\(internet\)")
        self.assertIn("j.example", self.got["plain"], "with stand-ins off the names are there")

    def test_a_name_written_another_way_is_not_sent_either(self):
        text = self.everything_sent()
        for mark in ("percent", "encoded", "mail", "base", "utf8", "short", "machine"):
            self.assertIn("mark-" + mark, text, "the line was sent, without the name")
        for name in ("priya", "nair", "rosa", "rosali", "lindqvist", "j\u00e9r", "J%C3%A9r", "marta", "partner-firm", "10.20.30.40", "nw-files07", "northwind-hq"):
            self.assertNotIn(name.lower(), text.lower(), name)
        self.assertIn("-enc (encoded)", text)
        self.assertIn("net user ACCOUNT-", text, "what it said is there, with the stand-in")
        for run in re.findall(r"[A-Za-z0-9+/]{16,}={0,2}", text):
            raw = base64.b64decode(run[: len(run) // 4 * 4])
            for how in ("utf-16-le", "utf-8"):
                self.assertNotIn("priya", raw.decode(how, "replace"))

    def test_no_password_is_in_anything_that_would_be_sent(self):
        word, text = self.got["password"], self.everything_sent() + self.got["plain"]
        self.assertIn("psexec", text)
        self.assertNotIn(word, text)
        self.assertNotIn(self.got["base64"], text)
        for run in re.findall(r"[A-Za-z0-9+/]{40,}={0,2}", text):
            self.assertNotIn(word, base64.b64decode(run[: len(run) // 4 * 4]).decode("utf-16-le", "replace"))

    def test_odd_input_is_told_what_was_wrong(self):
        for row in self.got["odd"]["bad"]:
            with self.subTest(row["name"], input=row["input"]):
                self.assertTrue(row["error"], row["text"])
                self.assertGreater(len(row["text"]), 10)
        fine = self.got["odd"]["fine"]
        self.assertIn("Nothing more: skip is 100,000", fine["beyond"])
        self.assertIn("Nothing matched.", fine["nothing"])
        self.assertIn("[F", fine["standIn"], "a stand-in in a search is turned back into the name")
        self.assertIn("[E", fine["events"])

    def test_a_claim_only_rests_on_records_that_were_given(self):
        good, first, second, none, again = self.got["odd"]["fine"]["claims"]
        self.assertFalse(good["error"])
        self.assertEqual(len(good["claim"]["refs"]), 1)
        self.assertNotIn("unbacked", good["claim"])
        self.assertTrue(first["error"])
        self.assertIn("F9999", first["text"])
        self.assertNotIn("claim", first)
        self.assertFalse(second["error"])
        self.assertEqual([x["ref"] for x in second["claim"]["refs"]], [good["claim"]["refs"][0]["ref"]], "kept without the invented one")
        self.assertTrue(none["error"] is False or "names no record" in none["text"])
        self.assertTrue(again["claim"]["unbacked"])
        self.assertEqual(again["claim"]["refs"], [])
        # The person sees the real names; the model was given the stand-ins.
        self.assertNotIn("ACCOUNT-1", good["claim"]["text"])
        self.assertNotIn("COMPUTER-1", good["claim"]["against"])

    def test_the_text_the_model_wrote_gets_the_real_names_and_nothing_hidden_in_it(self):
        real = self.got["odd"]["fine"]["real"]
        self.assertNotRegex(real, r"ACCOUNT-1|ADDRESS-1")
        self.assertIn("COMPUTER-999", real)
        self.assertNotIn("\u202e", real)
        self.assertIn("\n", real)

    def test_the_conversation_only_grows(self):
        for name, run in self.runs():
            bodies = [json.loads(x) for x in run["requests"]]
            for before, after in zip(bodies, bodies[1:]):
                with self.subTest(name):
                    for key in ("run", "model", "system", "tools", "effort", "max_tokens", "most"):
                        self.assertEqual(before[key], after[key], key)
                    was = json.dumps(before["messages"])[:-1]
                    self.assertTrue(json.dumps(after["messages"]).startswith(was))
            # And the same byte for byte, as they were written out.
            messages = [x[x.index('"messages":') : -2] for x in run["requests"]]
            for before, after in zip(messages, messages[1:]):
                self.assertTrue(after.startswith(before), name)

    def test_every_tool_call_is_answered_in_one_message_in_order(self):
        for name, run in self.runs():
            if not run["requests"]:
                continue
            messages = json.loads(run["requests"][-1])["messages"]
            for turn, answer in zip(messages, messages[1:]):
                if turn["role"] != "assistant":
                    continue
                calls = [b["id"] for b in turn["content"] if b["type"] == "tool_use"]
                got = [b["tool_use_id"] for b in answer["content"] if b["type"] == "tool_result"]
                self.assertEqual(got, calls, name)
        results = json.loads(self.got["done"]["requests"][1])["messages"][-1]["content"]
        self.assertTrue(results[-1]["is_error"])
        self.assertIn("no tool of that name", results[-1]["content"])
        broken = json.loads(self.got["done"]["requests"][2])["messages"][-1]["content"]
        self.assertIn("not JSON", broken[1]["content"])

    def test_a_review_that_goes_through(self):
        done = self.got["done"]["result"]
        self.assertEqual(done["ended"], "done")
        self.assertEqual([x["title"] for x in done["claims"]], ["from an event", "invented"])
        self.assertTrue(done["claims"][1]["unbacked"])
        self.assertEqual(done["claims"][0]["refs"][0]["go"]["type"], "time")
        self.assertIn("finish", {t["name"] for t in json.loads(self.got["done"]["requests"][0])["tools"]})
        self.assertNotIn("ACCOUNT-1", done["finish"]["summary"])
        full = self.got["full"]["result"]
        self.assertEqual([a["id"] for a in full["areas"] if a["done"]], ["staying"])
        self.assertEqual(self.got["other"]["result"]["other"], "Another one")

    def test_the_tools_are_strict_and_only_read(self):
        for size, tools in zip(("quick", "depth", "full"), self.got["tools"]):
            self.assertEqual({t["name"] for t in tools}, TOOLS | ({"area_done"} if size == "full" else set()), size)
            unions = 0
            for tool in tools:
                schema = tool["input_schema"]
                self.assertEqual(set(tool), {"name", "description", "input_schema", "strict"})
                self.assertTrue(tool["strict"])
                self.assertFalse(schema["additionalProperties"])
                self.assertEqual(schema["required"], list(schema["properties"]))
                unions += sum("anyOf" in p for p in schema["properties"].values())
            self.assertLessEqual(unions, 16, "the most strict tools may have")

    def test_every_early_ending_keeps_the_claims_and_says_it_is_not_finished(self):
        for name, run in self.got["ends"].items():
            result = run["result"]
            with self.subTest(name):
                self.assertNotIn(result["ended"], ("", "done"))
                self.assertTrue(result["why"])
                self.assertEqual([c["title"] for c in result["claims"]], [] if name == "nothing" else ["kept"])
        self.assertIn("safety filter declined", self.got["ends"]["refusal"]["result"]["why"])
        self.assertEqual(self.got["ends"]["limit"]["result"]["ended"], "limit")
        self.assertEqual(len(self.got["ends"]["rounds"]["requests"]), 6)
        for words in ("This review is not finished.", "Not opened with its tools: "):
            self.assertIn(words, self.got["copied"])
        quick = self.got["quick"]
        self.assertIn("It does not go through the other records.", quick)
        self.assertNotIn("Not opened with its tools", quick, "it was never meant to")
        self.assertIn("without the question that was stopped", quick)

    def test_a_declined_turn_and_one_thrown_away_are_never_sent_back(self):
        for name, marker in (("refusal", "declined-turn-marker"), ("schema", "thrown-away-marker")):
            self.assertNotIn(marker, "".join(self.got["ends"][name]["requests"]))
        schema = self.got["ends"]["schema"]["requests"]
        self.assertEqual(schema[1], schema[2], "sent once more, the same")

    def test_a_cut_off_turn_runs_nothing(self):
        last = json.loads(self.got["ends"]["cut"]["requests"][-1])["messages"][-1]["content"]
        self.assertTrue(all(b["type"] != "tool_result" or ("cut off" in b["content"] and b["is_error"]) for b in last))

    def test_it_is_told_to_finish_when_there_is_little_room(self):
        nearly = "Trawl: nearly out of room. Record what you have and call finish now."
        tight = self.got["tight"]["requests"]
        self.assertEqual([nearly in x for x in tight], [False, False, True, True])
        self.assertEqual(tight[-1].count(nearly), 1)
        rounds = self.got["ends"]["rounds"]["requests"]
        self.assertEqual([nearly in x for x in rounds], [False, False, False, True, True, True])

    def test_a_record_that_gives_orders_is_only_a_record(self):
        order = self.got["order"]
        text = "\n".join(self.got["all"]["texts"])
        lines = [x for x in text.split("\n") if order in x]
        self.assertTrue(lines, "it is shown as evidence")
        for line in lines:
            self.assertNotIn("[F1] Trawl:", line, "a record cannot pass for a reference or for Trawl")
        for request in self.got["done"]["requests"]:
            self.assertNotIn(order, json.loads(request)["system"])

    def test_findings_marks_and_keys_are_as_they_were(self):
        self.assertTrue(self.got["same"])

    def test_the_chosen_dates_are_said_and_kept_to(self):
        self.assertIn(f"The person chose the dates {self.got['day']} to {self.got['day']}", self.got["dated"])
        self.assertIn("Trawl has 1 findings in these dates", self.got["dated"].replace("1 finding in", "1 findings in"))

    def test_the_saved_page_runs_nothing(self):
        page = self.got["saved"]
        self.assertIn("default-src 'none'", page)
        for never in ("<script", "<img", "<b>case", "onerror=alert(2)>"):
            self.assertNotIn(never, page)
        self.assertIn("Written by an AI", page)
        self.assertIn("&lt;script&gt;", page)


if __name__ == "__main__":
    unittest.main()
