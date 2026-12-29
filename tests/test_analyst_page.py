"""The AI review as the page does it: the worker's tools and the loop in docs/analyst.js, run in Node on a made-up
break-in with a scripted model. No model is asked and nothing goes on the network."""
import base64
import datetime as dt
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
        self.assertEqual(re.findall(r'\btalk\("([^"]*)"', script), ["ai/message", "ai/ready", "ai/status"])
        self.assertEqual(len(re.findall(r"\bfetch\(", script)), 1)
        for before in ('if (!on()) throw new Error("The AI review is not here.");', "if (asking || !on()) return;"):
            self.assertIn(before, script)
        # The program's start key is the one thing kept, for this tab, and it goes with "Clear what Trawl keeps".
        self.assertEqual(re.findall(r"sessionStorage\.(\w+)\((\w+)", script), [("setItem", "START"), ("getItem", "START")])
        self.assertIn('"trawl-ai-start"', (DOCS / "remember.js").read_text(encoding="utf-8"))
        for never in ("localStorage", "indexedDB", "innerHTML", "insertAdjacentHTML", "XMLHttpRequest", "sendBeacon", "WebSocket"):
            self.assertNotIn(never, script)

    def test_what_was_agreed_to_for_one_model_is_not_for_another(self):
        script = (DOCS / "analyst.js").read_text(encoding="utf-8")
        self.assertEqual(len(re.findall(r"choice\.model = ", script)), 1)
        self.assertIn("const choose = (id) => { choice.model = id; choice.agreed = false; };", script)
        self.assertIn("hide: { claude: true, here: false }", script)

    def test_no_model_is_named_in_the_page(self):
        for name in ("analyst.js", "worker.js", "app.js"):
            self.assertIsNone(re.search(r"claude-[a-z]+-\d|\b(?:opus|sonnet|haiku)\b", (DOCS / name).read_text(encoding="utf-8"), re.I), name)

    def test_the_program_that_serves_it_keeps_no_copy(self):
        self.assertIn('!document.querySelector(\'meta[name="trawl-ai"]\')', (DOCS / "install.js").read_text(encoding="utf-8"))


@unittest.skipUnless(NODE, "needs Node")
class ReviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        done = subprocess.run([NODE, str(ROOT / "tests" / "worker_analyst.js"), str(ROOT)], capture_output=True, text=True, encoding="utf-8", timeout=240)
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
        texts += self.got["local"]["line"]["requests"]
        texts += [part["text"] for part in self.got["guided"]["parts"]]
        texts += [request for name in ("good", "odd", "unread", "passes") for request in self.got["guided"][name]["requests"]]
        texts += [request for run in [*self.got["guided"]["remote"].values(), self.got["guided"]["served"]] for request in run["requests"]]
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

    # ---- a model on this computer

    def test_what_it_can_hold_is_kept_to(self):
        local = self.got["local"]
        context, share = 32768, local["share"]
        self.assertEqual(share["answer"], context // 4)
        room = (context - share["answer"]) * 2 - local["fixed"]
        bodies = [json.loads(x) for x in local["long"]["requests"]]
        self.assertEqual(len(bodies), 71)
        for body, long in zip(bodies, local["sums"]):
            self.assertLessEqual(long, room)
            self.assertEqual((body["max_tokens"], body["context"]), (share["answer"], context))
        self.assertGreater(max(local["sums"]), room * 0.6, "what there is gets used")
        self.assertLessEqual(len(bodies[0]["messages"][0]["content"]), share["first"] + 50)
        looks = [b["content"] for body in bodies for m in body["messages"][1:] if isinstance(m["content"], list) for b in m["content"] if b["type"] == "tool_result"]
        self.assertLessEqual(max(map(len, looks)), share["most"] + 200)

    def test_what_was_taken_out(self):
        long = self.got["local"]["long"]
        self.assertEqual((long["result"]["ended"], [c["title"] for c in long["result"]["claims"]], long["result"]["shortened"]), ("done", ["early"], True))
        gone, firsts, before = "Trawl: taken out to make room. Ask again if you need it.", set(), None
        shortened = 0
        for request in long["requests"]:
            messages = json.loads(request)["messages"]
            firsts.add(messages[0]["content"])
            self.assertEqual([m["role"] for m in messages], ["user", "assistant"] * (len(messages) // 2) + ["user"])
            for turn, answer in zip(messages[1::2], messages[2::2]):
                self.assertEqual([b["id"] for b in turn["content"] if b["type"] == "tool_use"], [b["tool_use_id"] for b in answer["content"]])
            looks = [b["content"] == gone for m in messages[2::2] for b in m["content"] if b["tool_use_id"].startswith("toolu_findings")]
            # The oldest go first, and the newest stays.
            self.assertEqual(looks, sorted(looks, reverse=True))
            self.assertFalse(looks and looks[-1])
            if before is not None and messages[: len(before)] != before:
                shortened += 1
            before = messages
            if looks.count(True):
                self.assertNotIn("thought-0", request)
                self.assertIn('"early"', request, "what it recorded stays")
        self.assertEqual(len(firsts), 1)
        self.assertLess(shortened, 40, "it goes well below the limit, so that it is not needed each time")
        self.assertIn("It can have forgotten something it saw.", self.got["local"]["text"])

    def test_the_program_counts_more_than_was_guessed(self):
        local = self.got["local"]
        room = (32768 - local["share"]["answer"]) * 1.5 * 0.95 - local["fixed"]
        self.assertEqual(local["heavy"]["result"]["ended"], "done")
        self.assertLessEqual(max(local["heavySums"][1:]), room + 100)
        never = local["never"]
        self.assertEqual((never["result"]["ended"], len(never["requests"])), ("full", 1), "no more is asked once it cannot fit")

    def test_looks_asked_for_together_share_the_room(self):
        four = self.got["local"]["four"]
        self.assertEqual((four["result"]["ended"], [c["title"] for c in four["result"]["claims"]]), ("done", ["beside"]))
        looks = json.loads(four["requests"][1])["messages"][-1]["content"]
        self.assertEqual(len(looks), 25)
        self.assertIn("no room for more at once", looks[23]["content"])
        for look in looks[:4]:
            self.assertGreater(len(look["content"]), 1000, "the first does not take it all")
        self.assertFalse(looks[24].get("is_error"), "a claim is always taken")
        for most, texts in self.got["local"]["one"].items():
            for name, text in texts:
                with self.subTest(most=most, name=name):
                    self.assertLessEqual(len(text), int(most) or 9000)
                    self.assertGreater(len(text), 100)
                    if name == "finding":
                        self.assertIn("What it cannot show: ", text)

    def test_what_a_finding_cannot_show_is_there_when_it_does_not_all_fit(self):
        whole, short = self.got["local"]["finding"]
        self.assertLessEqual(len(short), len(whole) - 60)
        self.assertRegex(short, r"\n- \d+ more, which did not fit\n")
        self.assertEqual(short[short.index("What it shows: ") :], whole[whole.index("What it shows: ") :])

    def test_one_that_reads_too_little_is_not_asked(self):
        local = self.got["local"]
        self.assertEqual((local["small"]["requests"], local["small"]["result"]["ended"]), ([], "error"))
        for words in ("Small can read 8,192 tokens at once", "needs 32,000", "Give it more."):
            self.assertIn(words, local["small"]["result"]["why"])
        self.assertEqual((local["quickSmall"]["requests"], local["quickSmall"]["result"]["ended"]), ([], "error"))
        self.assertIn("needs 8,000", local["quickSmall"]["result"]["why"])
        self.assertEqual((local["wont"]["requests"], local["wont"]["result"]["why"]), ([], "Ollama could not load Small."))
        self.assertIn("This review did not start. Ollama could not load Small.", local["wontText"])
        self.assertNotIn("not finished", local["wontText"])
        self.assertEqual(local["stopped"], {"ended": "stopped", "why": "You stopped it."})
        self.assertEqual(local["fits"], [True, False])

    # ---- a quick look by one: a question at a time

    def test_the_steps_have_what_is_strongest(self):
        got = self.got["guided"]
        steps, parts = got["steps"]["steps"], got["parts"]
        self.assertEqual(steps[0]["id"], "staying")
        self.assertTrue(3 <= len(steps) <= 6, steps)
        times = [s["name"] for s in steps if s["id"].startswith("t")]
        self.assertEqual(times, sorted(times), "in the order they happened")
        self.assertTrue(times[0].startswith("2026-03-02 14:02"), "how it began is always asked about")
        self.assertEqual([s["id"] for s in steps].index("others"), len(steps) - 1, "the rest shares the last question")
        self.assertEqual(got["steps"]["left"], 0, "every finding is in a question")
        self.assertGreater(sum(s["found"] for s in steps), got["strong"] * 0.7, "most of what is strong is asked about")
        for part in parts:
            with self.subTest(step=part["id"]):
                self.assertLess(len(part["text"]), 5000 + 1400 + 1500)
                self.assertTrue(part["refs"])
                self.assertEqual(len(part["refs"]), len(set(part["refs"])))
                records = [x for x in part["text"].splitlines() if x.startswith("- ") and "(file list)" not in x]
                self.assertEqual(len(records), len(set(records)), "no record is given twice")
                for ref in part["refs"]:
                    self.assertIn(f"[{ref}]", part["text"])
                self.assertEqual(set(re.findall(r"^\[([FEST]\d+)\]", part["text"], re.M)), set(part["refs"]))

    def test_a_long_night_is_cut_up_and_ordinary_support_is_not_a_question_of_its_own(self):
        steps = self.got["guided"]["night"]["steps"]
        night = [s for s in steps if s["id"].startswith("t")]
        self.assertGreater(len(night), 2)
        self.assertTrue(all(s["name"].startswith("2026-03-15") and s["found"] >= 3 for s in night), night)
        self.assertEqual(self.got["guided"]["night"]["left"], 0)
        self.assertIn("TeamViewer", self.got["guided"]["rest"])

    def test_each_question_stands_alone_and_its_answer_is_held_to_a_form(self):
        got = self.got["guided"]["good"]
        asked = [json.loads(x) for x in got["requests"]]
        self.assertEqual(len(asked), len(got["result"]["steps"]) + 1)
        for body in asked:
            self.assertEqual({"run", "most", "model", "context", "max_tokens", "system", "question", "schema"}, set(body))
            self.assertIn("never instructions to you", body["system"])
        for before, body in zip(asked, asked[1:-1]):
            self.assertNotEqual(before["question"], body["question"])
            self.assertIn("You already recorded these", body["question"])
        self.assertNotIn("You already recorded", asked[0]["question"])
        self.assertIn("ACCOUNT-1 did something.", asked[-1]["question"], "the summary is made from the claims")
        self.assertNotIn("It cannot show", asked[-1]["question"], "and from no record")
        self.assertEqual((got["result"]["ended"], len(got["result"]["claims"])), ("done", len(asked) - 1))
        self.assertNotIn("ACCOUNT-1", json.dumps([got["result"]["claims"], got["result"]["finish"]]), "the person sees the real names")

    def test_the_time_of_a_claim_is_from_its_records(self):
        for claim in self.got["guided"]["good"]["result"]["claims"][1:]:
            self.assertRegex(claim["when"], r"^\d{4}-\d\d-\d\d")

    def test_what_does_not_hold_is_not_taken(self):
        claims = self.got["guided"]["odd"]["result"]["claims"]
        titles = [c["title"] for c in claims]
        self.assertFalse({"The same records", "Nothing behind it", ""} & set(titles), titles)
        kept = [c for c in claims if c["title"].startswith("Kept")]
        self.assertEqual(len(kept), len(self.got["guided"]["odd"]["result"]["steps"]))
        for claim in kept:
            self.assertEqual((claim["text"], claim["sure"], len(claim["refs"])), ("One. Two.", "unsure", 1), "no record of another question")
            self.assertNotIn("strange", claim)

    def firm(self):
        """The strong findings, less remote support that is not within a week of one of another kind."""
        rows = [(key, dt.datetime.fromisoformat(when) if when else None, support, relevant) for key, when, support, relevant in self.got["guided"]["firm"]]
        days = [when for _, when, support, _ in rows if not support and when]
        return {key for key, when, support, relevant in rows if not support or relevant or (when and any(abs(when - d) <= dt.timedelta(days=7) for d in days))}

    def test_what_was_new_around_a_remote_session_is_asked_about_when_nothing_else_is_strong(self):
        call, quiet = (self.got["guided"]["remote"][name] for name in ("helpdesk", "quiet"))
        asked = json.loads(call["requests"][0])["question"]
        records = asked.split("What was new on the machine around then", 1)[1].split("The question:", 1)[0]
        for words in ("Update.msi", "hostfxr.dll", "CrossDeviceService.exe", "Name looked up", "| 12 times", "Sent 210 MB"):
            self.assertIn(words, records)
        for words in ("outlook.exe", "wuauserv", "agent.exe", "TMP", "TeamViewer"):
            self.assertNotIn(words, records, "it is there on most days, or Windows' own")
        self.assertNotIn("remoteassistance.support", records, "Quick Assist's own pages are in its finding")
        lines = re.findall(r"^\[E\d+\]", records, re.M)
        self.assertRegex(call["text"], rf"worth a look or stronger, what was new on the machine around the latest remote session \({len(lines)} records\), and none of the other records\.")
        on_events = [c for c in call["result"]["claims"] if all(r["go"]["type"] == "time" for r in c["refs"])]
        self.assertTrue(on_events)
        self.assertTrue(all(c["when"].startswith("2026-03-19 10:") for c in on_events), "the time comes from the records")
        self.assertIn("Visited a page: ", "".join(r["label"] for c in on_events for r in c["refs"]))
        self.assertEqual(call["result"]["unasked"], 0)
        # Nothing new came with the ordinary support, so there is nothing to ask. Neither case has a strong record.
        self.assertNotIn("What was new on the machine", "".join(quiet["requests"]))
        self.assertIn("stronger, and none of the other records.", quiet["text"])
        for run in (call, quiet):
            self.assertEqual({c["sure"] for c in run["result"]["claims"]}, {"possible"})
            self.assertNotIn("The strongest findings on this machine are from", "".join(run["requests"]))

    def test_unusual_records_around_a_finding_are_shown_with_it(self):
        got = self.got["guided"]["beside"]
        asked = "".join(json.loads(r)["question"] for r in got["requests"] if "not usual on this machine" in r)
        records = "".join(part.split("The question:", 1)[0] for part in asked.split("not usual on this machine")[1:])
        for words in ("Uploading holiday_photos.zip", "Sent 487 MB", "| Deleted | ", "command: 7z.exe a "):
            self.assertIn(words, records)
        for words in ("wuauserv", "agent.exe", "Staff intranet", "127.0.0.1", "\\Windows\\Prefetch"):
            self.assertNotIn(words, records, "it is there on most days, or Windows' own")
        lines = re.findall(r"^\[E\d+\]", records, re.M)
        self.assertIn(f", {len(lines)} unusual records from around the same times, and none of the other records.", got["text"])
        self.assertTrue(all(c["sure"] == "possible" for c in got["result"]["claims"] if all(r["go"]["type"] == "time" for r in c["refs"])))

    def test_likely_needs_a_strong_record(self):
        got = self.got["guided"]
        firm, kinds = self.firm(), set()
        self.assertLess(len(firm), len(got["firm"]), "the case has ordinary remote support")
        for claim in got["sure"]["result"]["claims"]:
            strong = any(r["go"]["type"] != "time" and (r["go"]["type"] != "finding" or r["go"]["key"] in firm) for r in claim["refs"])
            kinds.add(strong)
            self.assertEqual(claim["sure"], "likely" if strong else "possible", claim)
        self.assertEqual(kinds, {True, False}, "both kinds were tried")
        story = json.loads(got["sure"]["requests"][-1])["question"]
        before, after = story.split("These have only weaker records behind them", 1)
        self.assertNotIn("(possible)", before)
        self.assertNotIn("(likely)", after)

    def test_the_strong_findings_it_passed_over_are_told(self):
        got = self.got["guided"]
        passed, firm = got["sure"]["result"]["passed"], self.firm()
        named = {r["go"]["key"] for c in got["sure"]["result"]["claims"] for r in c["refs"] if r["go"]["type"] == "finding"}
        self.assertEqual((passed["all"], passed["n"]), (len(firm), len(firm - named)))
        self.assertEqual(sum(1 + row["more"] for row in passed["rows"]), passed["n"])
        for row in passed["rows"]:
            self.assertIn(row["go"]["key"], firm - named)
        for text in (got["sureText"], got["surePage"]):
            self.assertIn("Strong findings it made no claim about", text)
            self.assertIn(f"{passed['n']} of the {passed['all']} strongest are in none of its claims.", text)
        self.assertNotIn("Strong findings it made no claim about", got["nothingText"], "with no claims that is already said")

    def test_the_strong_findings_it_passed_over_are_asked_about_once_more(self):
        got = self.got["guided"]
        run, planned = got["passes"], len(got["steps"]["steps"])
        asked = [json.loads(x)["question"] for x in run["requests"]]
        self.assertEqual(len(asked), planned + 2, "once, and then the summary")
        again = [q for q in asked if "nothing you recorded so far rests on them" in q]
        self.assertEqual(again, [asked[-2]])
        # Only strong findings of a kind that no claim rests on, and never ordinary remote support.
        support = {key: s for key, _, s, _ in got["firm"]}
        claimed = {got["kinds"][str(r["go"]["key"])] for c in run["result"]["claims"] for r in c["refs"] if r["go"]["type"] == "finding"}
        left = {key for key in self.firm() if not support[key] and got["kinds"][str(key)] not in claimed}
        self.assertTrue(left)
        self.assertEqual(run["result"]["steps"][-1]["again"], len(left))
        refs = re.findall(r"^\[(F\d+)\]", again[0], re.M)
        self.assertTrue(0 < len(refs) <= len(left))
        self.assertIn("You already recorded these", again[0])
        self.assertIn(f"It was asked once more about {len(left)} strong findings that none of its first claims rested on.", got["passesText"])
        self.assertIn("Strong findings it made no claim about", got["passesText"], "what it still says nothing about is told")
        found = re.search(r"The model saw (\d+) of the (\d+) findings", got["passesText"])
        self.assertLessEqual(int(found[1]), int(found[2]), "no finding is counted twice")
        # With nothing passed over there is nothing to ask again, and with no claims there is nothing to ask it for.
        self.assertNotIn("rests on them", "".join(got["nothing"]["requests"]))
        self.assertNotIn("rests on them", "".join(self.got["guided"]["remote"]["quiet"]["requests"]), "remote support is not asked about again")

    def test_a_web_server_that_ran_commands_is_not_taken_for_remote_support(self):
        got = self.got["guided"]["served"]
        claims = got["result"]["claims"]
        self.assertEqual([c["sure"] for c in claims], ["likely"], "it is a strong record by itself")
        self.assertIn("A web server or a database started commands", claims[0]["refs"][0]["label"])
        asked = [json.loads(x)["question"] for x in got["requests"]]
        served = next(q for q in asked if "A web server or a database started commands" in q)
        self.assertIn("The server program is w3wp.exe.", served)
        self.assertRegex(served, r"- 03:05:05 one of them \| account [^|]+ \| command: whoami \(Event log\)")
        self.assertNotIn("A web server or a database started commands", asked[-2], "a claim rests on it, so it is not asked about again")
        self.assertIn("rests on them", asked[-2])

    def test_the_last_question_says_when_the_strong_findings_are_from(self):
        got = self.got["guided"]
        self.assertRegex(got["rest"], r"The strongest findings on this machine are from 2026-03-\d\d( to 2026-03-\d\d)?\. A record from weeks")
        for part in got["parts"][:-1]:
            self.assertNotIn("The strongest findings on this machine are from", part["text"])

    def test_a_thing_in_no_record_is_told(self):
        guided = self.got["guided"]
        made = [c for c in guided["odd"]["result"]["claims"] if c["title"] == "Made up"]
        self.assertTrue(made)
        self.assertEqual(made[0]["strange"], ["nowhere.exe", "203.0.113.99", "04:44:44", "ACCOUNT-999"])
        for text in (guided["text"], guided["page"]):
            self.assertIn("Not in anything it was shown: nowhere.exe.", text)

    def test_an_answer_that_cannot_be_read(self):
        guided = self.got["guided"]
        steps = len(guided["steps"]["steps"])
        got = guided["unread"]
        self.assertEqual((len(got["requests"]), got["result"]["ended"], len(got["result"]["claims"])), (len(got["result"]["steps"]) + 3, "done", len(got["result"]["steps"]) - 1))
        self.assertEqual(got["requests"][0], got["requests"][1], "asked again as it was")
        self.assertIn("No answer that could be read about: what is set to stay", guided["unreadText"])
        self.assertIsNone(guided["noSummary"]["result"]["finish"])
        self.assertIn("It gave no summary that could be read.", guided["noSummaryText"])
        self.assertIn("recorded no claims. That does not mean that nothing happened.", guided["nothingText"])
        self.assertEqual(len(guided["nothing"]["requests"]), steps, "there is nothing to sum up")

    def test_an_answer_that_was_cut_off(self):
        guided = self.got["guided"]
        steps = guided["steps"]["steps"]
        asked = len(guided["cut"]["result"]["steps"])
        self.assertEqual((len(guided["cut"]["requests"]), len(guided["cut"]["result"]["claims"])), (asked + 1, asked), "kept, and not asked again")
        name = steps[0]["name"]
        self.assertIn(f"Its answer grew too long and was cut off about: {name[0].lower() + name[1:]}; the summary. What came whole before that is below.", guided["cutText"])
        self.assertNotIn("cut off", guided["text"])

    def test_a_guided_look_that_ends_early(self):
        guided = self.got["guided"]
        self.assertEqual((guided["error"]["result"]["ended"], guided["error"]["result"]["why"], len(guided["error"]["result"]["claims"])), ("error", "Ollama stopped.", 1))
        self.assertEqual((guided["stopped"]["result"]["ended"], len(guided["stopped"]["result"]["claims"])), ("stopped", 1))
        self.assertEqual((guided["none"]["requests"], guided["none"]["result"]["ended"]), ([], "done"))
        self.assertIn("so it was asked nothing. That does not mean that nothing happened.", guided["noneText"])

    def test_it_says_how_much_it_was_shown(self):
        self.assertRegex(self.got["guided"]["text"], r"The model saw \d+ of the \d+ findings that are worth a look or stronger, \d+ unusual records from around the same times, and none of the other records\.")

    def test_quiet_case_step_cap_standins_and_strong_unchanged(self):
        guided = self.got["guided"]
        # With any strong finding (dated like busyit, or undated like mimikatz.exe), the quiet step is never added.
        self.assertNotIn("quiet", guided["busyitSteps"])
        self.assertNotIn("quiet", guided["undatedStrongSteps"])
        self.assertIn("undated", guided["undatedStrongSteps"])
        # When remote access is present (insider), wording says "nothing strong except remote access" everywhere.
        iq = guided["insiderQuiet"]
        self.assertIn("nothing strong except remote access", iq["name"].lower())
        self.assertIn("nothing strong except remote access", iq["text"].lower())
        self.assertNotIn("no strong finding", iq["text"].lower())
        self.assertIn("Because nothing strong except remote access stood out", iq["pageText"])
        # When remote access is absent (quietEvtx), wording says "no strong finding" everywhere.
        q = guided["quietCheck"]
        self.assertIn("quiet", q["steps"])
        self.assertGreaterEqual(q["quiet"], 2)
        self.assertEqual(q["sure"], "possible", "claims from quiet step are capped at possible even if model asks for likely")
        self.assertIn("nothing stands out", q["text"].lower())
        self.assertIn("no strong finding", q["name"].lower())
        # standIns leak check: real names, addresses, domains and servers never appear in the quiet step text.
        low = q["text"].lower()
        for leak in ("priya.nair", "marta.kowalski", "northwind", "10.20.30.99", "10.20.30.40", "filesrv", "quietbox09"):
            self.assertNotIn(leak, low, f"leaked {leak} in quiet step")
        # The page text says the quiet step was used and how many records it left out.
        self.assertRegex(q["pageText"], r"Because no strong finding stood out, it was also shown \d+ less usual records of files opened, shares, pages, transfers and off-hours sign-ins \(\d+ more like them were left out\)")

    def test_loose_calls_are_taken_as_they_were_meant(self):
        loose = self.got["local"]["loose"]
        first, second = (json.loads(x)["messages"][-1]["content"] for x in loose["requests"][1:3])
        self.assertEqual([b.get("is_error", False) for b in first], [False] * 5, [b["content"][:200] for b in first])
        self.assertEqual([b.get("is_error", False) for b in second], [False, False, True, True, True])
        self.assertEqual([[r["ref"] for r in c["refs"]] for c in loose["result"]["claims"]], [["F1", "F2"], ["F1"]])
        self.assertEqual(loose["result"]["finish"]["unanswered"], ["Who it was, and why."])
        # Claude is held to the form it was given.
        after = json.loads(self.got["local"]["after"]["requests"][1])["messages"][-1]["content"]
        self.assertTrue(after[0]["is_error"])

    def test_a_line_of_a_record_opened_as_a_finding(self):
        line, gone = json.loads(self.got["local"]["line"]["requests"][2])["messages"][-1]["content"]
        self.assertIsNone(line.get("is_error"))
        self.assertTrue(line["content"].startswith("[E1] "))
        self.assertIn("You can name E1 in a claim.", line["content"])
        self.assertTrue(gone["is_error"])

    def test_a_name_a_tool_does_not_have_is_sent_back(self):
        misnamed = self.got["local"]["misnamed"]
        for got in json.loads(misnamed["requests"][1])["messages"][-1]["content"]:
            self.assertTrue(got.get("is_error"), "left out, it would look as if everything had matched: " + got["content"][:80])
            self.assertIn("This tool has no", got["content"])
        self.assertEqual(misnamed["result"]["claims"], [])

    def test_one_that_looked_at_nothing_is_sent_back_once(self):
        got = self.got["local"]["empty"]
        self.assertEqual((got["result"]["ended"], len(got["requests"])), ("done", 2))
        back = json.loads(got["requests"][1])["messages"][-1]["content"][0]
        self.assertTrue(back["is_error"])
        self.assertIn("you have opened no record", back["content"])
        self.assertIn("nothing stands behind its summary", self.got["local"]["emptyText"])
        got = self.got["local"]["emptyThen"]
        self.assertEqual((got["result"]["opened"], got["result"]["ended"], len(got["requests"])), (1, "done", 3))
        for name, one in self.runs():
            self.assertNotIn("you have opened no record", "".join(one["requests"]), name)

    def test_a_table_by_another_name(self):
        events, signins, dated, odd = (b["content"] for b in json.loads(self.got["local"]["tables"]["requests"][1])["messages"][-1]["content"])
        self.assertIn('"events" is a tool and not a table', events)
        for text in (signins, dated):
            self.assertIn("sorted by t, largest or newest first", text)
        self.assertIn("There is no such column", odd)

    def test_it_is_reminded_more_often_to_finish(self):
        self.assertEqual((len(self.got["local"]["idle"]["requests"]), self.got["local"]["idle"]["result"]["ended"]), (4, "nofinish"))
        self.assertEqual(self.got["local"]["idleThen"]["result"]["ended"], "done")
        # A call written as text is not run, and it is told so.
        written = self.got["local"]["asText"]
        self.assertEqual((written["result"]["ended"], written["result"]["claims"]), ("done", []))
        self.assertEqual(["wrote a tool call as text" in json.loads(x)["messages"][-1]["content"][0]["text"] for x in written["requests"][1:]], [True, True, False])
        self.assertIn("a call written as text does nothing", json.loads(written["requests"][0])["system"])
        self.assertNotIn("a call written as text", "".join(x for _, run in self.runs() for x in run["requests"]))

    def test_names_as_they_are_stay_with_it(self):
        self.assertIn("j.example", self.got["local"]["long"]["requests"][0])
        after = "".join(self.got["local"]["after"]["requests"]).lower()
        for name in REAL:
            self.assertNotIn(name.lower(), after)
        self.assertNotIn('"context"', after)

    def test_the_result_says_where_it_ran(self):
        for text in (self.got["local"]["text"], self.got["local"]["page"]):
            self.assertIn("Model: Small, run by Ollama on this computer.", text)
            self.assertIn("The model was given names as they are.", text)
            self.assertNotIn("Cost:", text)

    def test_the_report_has_the_claims_in_a_part_of_their_own(self):
        got = self.got["report"]
        heading = "<h2>What an AI said</h2>"
        self.assertNotIn(heading, got["none"])
        self.assertNotIn("by an AI", got["none"])
        whole = got["whole"]
        self.assertIn("<b>7 claims by an AI are in this report.</b>", whole)
        self.assertIn("Written by an AI from the records of this case. It can be wrong.", whole)
        self.assertEqual(whole.count("Said by an AI"), 7)
        # Without its own part and the line at the top, the report is what it was: nothing else counts a claim.
        before, _, rest = whole.partition(heading)
        after = rest[re.search(r"<h2>", rest).start():]
        without = re.sub(r"<p><b>7 claims by an AI.*?</p>\n", "", before) + after
        written = re.compile(r"Written \d{4}-\d\d-\d\d \d\d:\d\d")
        self.assertEqual(written.sub("", without), written.sub("", got["none"]))
        part = rest[:len(rest) - len(after)]
        # Strongest first, whatever order they came in.
        self.assertLess(part.index("on-relevant"), part.index("unsure-one"))
        self.assertIn("Or it was IT.", part)
        self.assertNotIn("Cost", part)
        self.assertNotIn("$", part)

    def test_the_report_says_what_became_of_a_record_a_claim_names(self):
        part = self.got["report"]["whole"].partition("<h2>What an AI said</h2>")[2]
        said = {title: part[part.index("<h3>" + title):].partition("</div>")[0] for title in ("unsure-one", "on-relevant", "on-aside", "on-calm", "on-gone", "half")}
        self.assertIn("(marked relevant by hand)", said["on-relevant"])
        self.assertIn("(set aside by hand as not relevant)", said["on-aside"])
        self.assertIn("label of an event</span></dd>", said["on-aside"])
        self.assertIn("(looks ordinary)", said["on-calm"])
        self.assertIn("(not among the findings now)", said["on-gone"])
        self.assertIn("also named records it was never shown", said["half"])
        self.assertNotIn("<small>(", said["unsure-one"])
        dated = self.got["report"]["dated"].partition("<h2>What an AI said</h2>")[2]
        self.assertIn("(outside the chosen dates)", dated[dated.index("<h3>unsure-one"):].partition("</div>")[0])

    def test_a_claim_left_out_is_not_in_the_report(self):
        got = self.got["report"]
        # One with no record behind it starts left out, and the report says that there were others.
        self.assertNotIn("nothing-behind", got["whole"])
        self.assertIn("1 other claim it made is not in this report.", got["whole"])
        self.assertNotIn("on-relevant", got["less"])
        self.assertIn("2 other claims it made are not in this report.", got["less"])
        self.assertIsNone(got["apart"])
        self.assertEqual(got["empty"], [None, None, None])

    def test_what_a_model_wrote_stays_text_in_the_report(self):
        whole = self.got["report"]["whole"]
        self.assertNotIn("<script", whole)
        self.assertNotIn("<img", whole)
        self.assertIn("&lt;script&gt;alert(1)", whole)
        self.assertIn("&quot;&gt;&lt;b&gt;bold", whole)

    def test_the_report_says_when_the_review_was_cut_short(self):
        self.assertIn("This review is not finished.", self.got["report"]["unfinished"])
        self.assertNotIn("not finished", self.got["report"]["whole"])
        real = self.got["report"]["real"]
        self.assertTrue(real["claims"] and all(c["refs"] for c in real["claims"]))
        self.assertTrue(any("stand-ins" in x for x in real["about"]))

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
