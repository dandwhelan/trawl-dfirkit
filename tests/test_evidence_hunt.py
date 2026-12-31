"""The reader of what Hayabusa, Chainsaw and THOR found, docs/evidence/hunt.js, on made-up results, and what the worker
makes of them beside a case's own records."""

import functools
import html
import json
import pathlib
import re
import shutil
import subprocess
import unittest

REPO = pathlib.Path(__file__).resolve().parent.parent
SETUP = "C:\\Users\\sam\\AppData\\Local\\Temp\\setup7.exe"
TOLD = "Example: a program from a Temp folder"
MADE = 9 * 3600 + 14 * 60 + 2  # 09:14:02, when it happened
CREATED = 8 * 3600 + 10 * 60 + 3  # 08:10:03, when the file was made


@functools.lru_cache(maxsize=None)
def node(script, part):
    done = subprocess.run(
        ["node", str(REPO / "tests" / script), str(REPO), part],
        capture_output=True, encoding="utf-8", timeout=600,
    )
    if done.returncode == 3:
        raise unittest.SkipTest("Node 20 or later is needed")
    if done.returncode:
        raise AssertionError(done.stderr[-4000:])
    return json.loads(done.stdout)


def reader(part):
    return node("evidence_hunt.js", part)


@unittest.skipUnless(shutil.which("node"), "Node is needed")
class ReaderTests(unittest.TestCase):
    def test_every_format_gives_the_telling_result_and_only_counts_the_ordinary(self):
        got = reader("formats")
        self.assertEqual(len(got), 38)
        for name, one in got.items():
            with self.subTest(format=name):
                self.assertTrue(one["mine"])
                self.assertEqual(one["tool"], {"hayabusa": "Hayabusa", "chainsaw": "Chainsaw", "thor": "THOR"}[name.split()[0]])
                self.assertEqual(len(one["results"]), 1)
                result, flagged = one["results"][0], name == "thor flagged"
                self.assertEqual(result["path"], SETUP)
                self.assertEqual(result["t"], 0 if flagged else CREATED if name.startswith("thor") else MADE)
                self.assertEqual(result["computer"], "" if flagged else "WKS-7")
                # What only counts is in the rules with weight 0, and is never a result.
                strong = [r["title"] for r in one["rules"] if r["weight"]]
                self.assertEqual(result["rules"], strong)
                if name.startswith("hayabusa"):
                    self.assertEqual(strong, [TOLD])
                    self.assertEqual([r["n"] for r in one["rules"] if not r["weight"]], [1, 1])

    def test_an_event_keeps_its_numbers_its_account_and_its_command(self):
        for name, one in reader("formats").items():
            if name.startswith("thor"):
                continue
            with self.subTest(format=name):
                r = one["results"][0]
                self.assertEqual((r["log"], r["event"], r["record"]), ("Security", 4688, 41))
                self.assertEqual((r["who"], r["command"]), ("OFFICE\\sam", f'"{SETUP}" /quiet'))
                self.assertEqual(r["paths"], [SETUP, "C:\\Windows\\explorer.exe"])
                self.assertFalse(r["loose"])

    def test_who_wrote_a_rule_is_only_said_where_the_file_says_it(self):
        got = reader("formats")
        writer = lambda name: next(r["author"] for r in got[name]["rules"] if r["weight"])
        self.assertEqual(writer("hayabusa super-verbose csv"), "A. Writer")
        self.assertEqual(writer("hayabusa standard csv"), "")
        self.assertEqual(writer("chainsaw json"), "A. Writer")
        self.assertEqual(writer("thor text"), "A. Writer")
        # Chainsaw's CSV has neither the level nor the author, and says so.
        rule = got["chainsaw csv"]["rules"][0]
        self.assertEqual((rule["level"], rule["weight"], rule["author"]), ("", 2, ""))
        self.assertTrue(any("does not say how serious" in n for n in got["chainsaw csv"]["notes"]))

    def test_attack_numbers_are_written_one_way(self):
        got = reader("formats")
        for name in ("hayabusa verbose csv", "hayabusa super-verbose json", "hayabusa timesketch-minimal csv", "chainsaw jsonl", "thor text", "thor json3"):
            with self.subTest(format=name):
                self.assertIn("attack.t1204.002", next(r["tags"] for r in got[name]["rules"] if r["weight"]))
        self.assertIn("attack.execution", next(r["tags"] for r in got["hayabusa verbose csv"]["rules"] if r["weight"]))

    def test_the_strongest_reason_thor_gives_comes_first_with_its_level(self):
        for name, one in reader("formats").items():
            if not name.startswith("thor") or name == "thor flagged":
                continue
            with self.subTest(format=name):
                rules = {r["title"]: (r["level"], r["weight"]) for r in one["rules"]}
                self.assertEqual(rules["Example_Loader"], ("Alert", 3))
                self.assertEqual(rules["Filename IOC: Odd name"], ("Warning", 2))
                self.assertEqual(rules["Example_Small_Thing"][1], 0)
                r = one["results"][0]
                self.assertEqual((r["rules"], r["also"], r["score"]), (["Example_Loader", "Filename IOC: Odd name"], ["Example_Small_Thing"], 91))
                self.assertEqual((r["how"], r["hash"], r["seen"]), ("File created", "cd" * 32, "2026-03-07 11:00:00 UTC"))
                # Only version 3 writes a time zone beside a file's times.
                self.assertEqual(r["loose"], name != "thor json3")
                self.assertNotIn("from", one)

    def test_an_ordinary_day_gives_no_result(self):
        got = reader("quiet")
        self.assertEqual(len(got), 13)
        for name, one in got.items():
            with self.subTest(format=name):
                self.assertTrue(one["mine"])
                self.assertEqual(one["results"], [])
                self.assertTrue(one["rules"])
                self.assertFalse([r for r in one["rules"] if r["weight"]])
                self.assertTrue(any("counted and not told one by one" in n for n in one["notes"]))

    def test_every_way_hayabusa_writes_a_time(self):
        got = reader("times")
        for name, one in got["hayabusa"].items():
            with self.subTest(time=name):
                self.assertEqual(one, [[MADE, False]])

    def test_day_first_and_month_first_are_told_apart_by_the_whole_file(self):
        got = reader("times")
        for way, word in (("european", "Day"), ("us", "Month")):
            with self.subTest(way=way):
                self.assertEqual(got[way]["all"], got["wanted"])
                self.assertEqual(got[way]["own"], got["wanted"])
                self.assertTrue(any(f"{word} first is taken" in n for n in got[way]["notes"]))
        # A day that no month has, and a word: no time, and never a wrong one.
        self.assertEqual(got["bad"], [0, 0])

    def test_thor_times_with_no_zone_are_never_called_utc(self):
        for form, one in reader("times")["thor"].items():
            with self.subTest(form=form):
                self.assertEqual(one, [[CREATED, form != "json3", "File created", "2026-03-07 11:00:00 UTC"]])

    def test_levels_and_what_is_only_counted(self):
        got = reader("counts")
        for tool in ("hayabusa", "chainsaw"):
            weights = {level: w for title, level, w, *_ in got[tool]["rules"] if title.startswith("Level")}
            self.assertEqual(weights, {"emergency": 3, "critical": 3, "high": 3, "medium": 2, "low": 0, "informational": 0, "undefined": 0})
            self.assertEqual(got[tool]["results"], 4)
        self.assertEqual([r[1:3] for r in got["thor"]["rules"] if r[0].startswith("Level")], [["Alert", 3], ["Warning", 2], ["Notice", 0]])

    def test_one_rule_is_one_rule_however_often_it_matched(self):
        got = reader("counts")
        self.assertEqual(got["twice"]["rules"], [[TOLD, 2, MADE, 36000], ["Example: another view of it", 1, MADE, MADE]])
        self.assertEqual([r for _, r in got["twice"]["results"]], [41, 41, 42])
        self.assertEqual(got["oneCell"]["results"], [[[TOLD, "Example: another view of it"], 3]])
        self.assertEqual(got["several"]["results"], [[3, [[4625, 71, 32400], [4625, 72, 32405], [4625, 73, 32409]]]])
        self.assertEqual(got["several"]["computers"], ["WKS-7", "SRV-2"])
        self.assertEqual(got["mft"], [["Users\\sam\\AppData\\Local\\Temp\\setup7.exe", "File table", "One of the file's times", 0]])

    def test_what_is_past_the_most_is_said(self):
        got = reader("counts")["long"]
        self.assertEqual((got["results"], got["rule"]), (5000, [[5200, 200]]))
        self.assertTrue(any("200 more are only counted" in n for n in got["notes"]))

    def test_thor_on_a_process_an_event_and_a_key(self):
        got = reader("thor")
        for form in ("text", "json1", "json2", "json3"):
            with self.subTest(form=form):
                process, event, key = got[form]
                self.assertEqual((process["how"], process["t"], process["path"], process["who"]), ("Process started", 8 * 3600 + 660, SETUP, "OFFICE\\sam"))
                self.assertEqual(process["command"], f'"{SETUP}" /quiet')
                self.assertEqual((event["rules"], event["log"], event["event"], event["record"], event["t"]), (["Example: service set up"], "System", 7045, 512, 8 * 3600 + 720))
                self.assertIn(SETUP, event["paths"])
                self.assertIn("HKLM\\SOFTWARE\\Example\\Run", key["detail"])
                self.assertEqual(process["loose"], form != "json3")
        older = got["older"][0]
        self.assertEqual((older["path"], older["how"], older["loose"], older["hash"]), (SETUP, "First run", True, "ef" * 20))

    def test_whether_the_scan_was_finished_is_said(self):
        got = reader("thor")
        said = lambda part, words: any(words in n for n in got[part])
        self.assertFalse(said("closed", "closing line"))
        self.assertTrue(said("open", "no closing line"))
        self.assertTrue(said("stopped", "stopped before its end"))
        self.assertTrue(said("stopped", "THOR met 1 error"))
        self.assertTrue(said("muted", "counts are not complete"))
        self.assertIn("10.7.99", got["version"])

    def test_no_secret_and_no_licence_holder_comes_back(self):
        got = reader("secrets")
        self.assertEqual(len(got), 12)
        for name, one in got.items():
            with self.subTest(file=name):
                self.assertEqual((one["read"], one["look"], one["searched"]), ([], [], []))
                self.assertTrue(one["hidden"])
                self.assertEqual(one["rows"] > 1, name != "chainsaw csv")  # that one has no levels, so nothing ordinary in it

    def test_the_hiding_patterns_are_the_ones_the_other_readers_have(self):
        block = lambda name: re.search(r'    const HID = "\(hidden\)";\n.*?\n    function hide\(text\) \{.*?\n    \}\n', (REPO / "docs" / "evidence" / name).read_text(encoding="utf-8"), re.S).group(0)
        self.assertEqual(block("hunt.js"), block("text.js"))

    def test_broken_and_hostile_files(self):
        got = reader("hostile")
        for tool in ("hayabusa", "chainsaw", "thor"):
            with self.subTest(tool=tool):
                self.assertEqual(got[tool]["title"], "<img src=x onerror=alert(1)> fdp.exe")
                self.assertFalse(got[tool]["odd"], "a character that turns the letters round was left in")
                self.assertLessEqual(got[tool]["detail"], 501)
                self.assertLessEqual(got[tool]["about"], 601)
        self.assertEqual(got["names"], ["__proto__", "constructor", "toString", "hasOwnProperty"])
        self.assertTrue(got["polluted"])
        for name in ("jsonl", "csv"):
            self.assertEqual(got["cut"][name], [1, ["1 record could not be read."]])
        self.assertEqual(got["cut"]["thor"][0], 2)
        self.assertEqual([got["rubbish"][k][0] for k in ("jsonl", "csv", "thor")], [2, 2, 2])
        self.assertEqual([v[0] for v in got["marked"].values()], [2, 2, 2, 2])
        self.assertEqual(got["none"], [None] * 5 + [False] * 2)
        self.assertEqual(got["unknown"][-1], ["purple", 2])

    def test_reading_in_pieces_gives_the_same(self):
        for name, same in reader("pieces").items():
            with self.subTest(file=name):
                self.assertEqual(same, [True, True, True])

    def test_no_other_log_is_taken_for_one_of_these(self):
        got = reader("others")
        self.assertEqual(got["claimed"], {})
        self.assertGreater(got["tried"], 100)

    def test_one_file_as_a_table(self):
        for name, one in reader("table").items():
            with self.subTest(file=name):
                self.assertEqual(one["columns"], ["When", "Level", "Rule", "What", "Account", "Computer", "Event"])
                self.assertEqual((one["found"], one["none"]), (1, 0))
                self.assertGreater(one["total"], one["found"])
                self.assertEqual(one["up"], sorted(one["up"]))


def case(part):
    return node("evidence_hunt_case.js", part)


def words(page):
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", page)))


@unittest.skipUnless(shutil.which("node"), "Node is needed")
class CaseTests(unittest.TestCase):
    """The same machine with and without what the three tools found on it."""

    def test_no_finding_or_key_of_trawls_own_moves(self):
        got = case("own")
        self.assertEqual(got["before"], ["tool-psexec", "odd-program", "ev-log-cleared", "ev-account", "ev-service"])
        self.assertEqual(got["theirsBefore"], 0)
        self.assertTrue(got["same"])
        # Theirs come after all of Trawl's own, each with a number and a key that nothing else has.
        self.assertEqual(got["order"], [False] * 5 + [True] * 11)
        self.assertEqual(got["ids"], list(range(1, 17)))
        self.assertEqual(got["keys"], 16)
        self.assertEqual(got["totals"], [1] * 11)

    def test_the_longest_demo_stays_as_it_was(self):
        got = case("story")
        self.assertGreater(got["own"], 200)
        self.assertEqual(got["theirs"], 11)
        self.assertTrue(got["same"] and got["totals"] and got["days"] and got["none"])

    def test_an_event_both_have_is_no_second_sign(self):
        told = {f["rule"]: f for f in case("told")["all"]}
        for rule, own in (("Example: the log was cleared", "An event log was cleared"), ("Example: an account was made", "An account was created or changed")):
            with self.subTest(rule=rule):
                f = told[rule]
                self.assertEqual(f["again"], [own])
                self.assertIn(f"Trawl has this event too, in \u201c{own}\u201d, so it is no second sign.", f["calm"])
        # Trawl calls the service weaker than Hayabusa does, so that one stays in sight, and still counts once.
        service = told["Example: a service in a public folder"]
        self.assertEqual(service["calm"], "")
        self.assertIn("A service was installed", service["again"])
        self.assertTrue(any("no second sign" in x for x in service["says"]))

    def test_an_event_only_in_trawls_lists_is_said_and_still_told(self):
        f = next(f for f in case("told")["all"] if f["rule"] == "Example: a program was started")
        self.assertEqual((f["again"], f["calm"]), ([], ""))
        self.assertIn("Trawl has this event in its own lists and makes no finding of it.", f["says"])

    def test_two_rules_on_one_event_are_one_sign(self):
        told = {f["rule"]: f for f in case("told")["all"]}
        first, second = told["Example: a log Trawl was not given"], told["Example: the same seen another way"]
        self.assertEqual((first["again"], first["others"]), ([], ["Example: the same seen another way | same"]))
        self.assertEqual((second["again"], second["calm"]), (["Example: a log Trawl was not given"], ""))

    def test_another_computers_event_with_the_same_number_is_not_this_ones(self):
        got = case("told")
        f = next(f for f in got["all"] if f["rule"] == "Example: a log cleared elsewhere")
        self.assertEqual((f["again"], f["calm"], f["others"]), ([], "", []))
        self.assertIn("It was on SRV-2, which is not the machine this collection is from.", f["says"])
        # With only the results there is no telling which machine is meant, so each says its own.
        alone = {f["rule"]: f["says"] for f in got["alone"]}
        self.assertIn("It was on SRV-2.", alone["Example: a log cleared elsewhere"])
        self.assertIn("It was on WKS-7.", alone["Example: the log was cleared"])

    def test_a_file_both_have_is_two_signs_and_said_on_both(self):
        f = next(f for f in case("told")["all"] if f["rule"] == "Example_Remote_Tool")
        self.assertEqual((f["again"], f["calm"]), ([], ""))
        self.assertIn("Trawl has this file too, in \u201cPsExec or a tool like it\u201d.", f["says"])
        self.assertIn(["THOR", "Example_Remote_Tool", "file", "THOR flagged this file with its rule"], case("own")["others"]["tool-psexec"])

    def test_an_event_thor_dates_in_local_time_is_still_found(self):
        f = next(f for f in case("told")["all"] if f["rule"] == "Example: service seen by THOR")
        self.assertIn("A service was installed", f["again"])
        self.assertTrue(f["loose"])

    def test_which_tool_its_level_and_its_count_are_said(self):
        got = case("told")
        self.assertEqual({(f["tool"], f["level"], f["weight"]) for f in got["all"]}, {("Hayabusa", "critical", 3), ("Hayabusa", "high", 3), ("Hayabusa", "medium", 2), ("Chainsaw", "high", 3), ("THOR", "Alert", 3), ("THOR", "Warning", 2)})
        self.assertIn("does not say how serious", got["csv"][0]["says"][0])
        flagged = got["flagged"][0]
        self.assertEqual((flagged["n"], flagged["when"]), (2, ""))
        self.assertIn("Nothing says when it happened.", flagged["says"])
        self.assertEqual(case("own")["said"][1], "Hayabusa: 9 rules matched, 9 times in all. 7 are findings here, and 2 that it calls low or informational are only counted.")
        self.assertEqual(case("own")["brief"], "Other tools: 7 findings from Hayabusa, 3 from THOR and 1 from Chainsaw. 5 rules they call low are only counted.")

    def test_the_same_results_given_twice_count_once(self):
        got = case("twice")
        self.assertEqual(got["forms"], got["once"])
        self.assertEqual(got["parts"]["n"], got["once"]["n"])
        self.assertEqual(got["scans"]["n"], got["scan"]["n"])
        self.assertIn("the same scan in another form", got["scans"]["said"][0])

    def test_what_is_said_counts_the_findings_there_are(self):
        most = case("twice")["most"]
        self.assertEqual(len(most["n"]), 400)
        self.assertIn("407 rules matched, 407 times in all. 399 are findings here", most["said"][0])
        self.assertIn("4 rules matched, 4 times in all. 1 is a finding here", most["said"][1])
        self.assertTrue(most["brief"].startswith("Other tools: 399 findings from Hayabusa and 1 from THOR."), most["brief"])
        self.assertTrue(most["brief"].endswith("The Toolkit lists the other 8 as well."), most["brief"])

    def test_a_tool_that_matched_nothing_is_said_too(self):
        got = case("twice")
        self.assertEqual(got["clean"], {"said": ["Hayabusa: none of its rules matched.", "THOR: none of its rules matched."], "brief": "Other tools: no findings from Hayabusa and none from THOR.", "n": []})
        self.assertIn("<li>THOR: none of its rules matched.</li>", got["page"])
        self.assertNotIn("Each finding from them is told below", got["page"])
        self.assertEqual(got["kit"], 0)
        self.assertEqual(got["none"], "Other tools: 3 findings from THOR and none from Hayabusa. 1 rule they call low is only counted.")

    def test_nothing_in_the_report_can_run_or_pass_for_trawls_own(self):
        got = case("outputs")
        page = got["report"]
        self.assertNotIn("<script", page.lower())
        self.assertNotIn("<img", page.lower())
        self.assertNotIn("<b>nobody", page)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", page)
        text = words(page)
        self.assertIn("What other tools found", text)
        self.assertIn("Example_Loader (THOR's rule, by B. Writer)", text)
        told = text[text.index("Told already"):text.index("Check it yourself")]
        for rule in ("Example: the log was cleared", "Example: an account was made", "Example: Chainsaw saw the log cleared", "Example: service seen by THOR"):
            self.assertIn(rule, told)
        self.assertNotIn("Example: a log Trawl was not given", told)

    def test_no_spreadsheet_runs_a_rules_title(self):
        got = case("outputs")
        self.assertIn("\"'=1+1 (Hayabusa's rule, by A. Writer)\"", got["findings"])
        self.assertNotRegex(got["findings"] + got["timeline"], r'(?m)(^|,)"?=1\+1')

    def test_a_time_with_no_zone_is_never_called_utc(self):
        got = case("outputs")
        self.assertTrue(got["loose"])
        lines = got["timeline"].split("\r\n")
        thor = [x for x in lines if "Matched a rule of THOR" in x]
        self.assertEqual(len(thor), 3)
        self.assertFalse([x for x in thor if re.match(r"[\d:T-]+Z,", x)])
        self.assertTrue(all(re.match(r"[\d:T-]+Z,", x) for x in lines if "Matched a rule of Hayabusa" in x))
        for name in ("report", "ai", "start"):
            with self.subTest(name=name):
                self.assertNotRegex(words(got[name]) if name == "report" else got[name], r"Times are UTC\.")
        self.assertEqual(words(got["report"]).count("Local time, not UTC. Malware file found; Score 70"), 2)
        self.assertIn("Local time, not UTC. Malware file found; Score 70", got["ai"])

    def test_the_ai_export_gives_no_name_away(self):
        got = case("outputs")
        self.assertIn("a rule of Hayabusa, titled", got["ai"])
        for name in ("sam", "helper", "WKS-7", "SRV-2", "OFFICE", "example.test"):
            for text in ("ai", "start"):
                with self.subTest(name=name, text=text):
                    # "helper.exe" is a file, and file names are not hidden.
                    self.assertNotRegex(got[text], rf"(?<![A-Za-z]){re.escape(name)}(?![A-Za-z.])")
        self.assertIn("SRV-2", got["open"])

    def test_the_attack_layer_prints_none_of_their_titles(self):
        layer = case("outputs")["layer"]
        self.assertIn("Rules of other tools", layer)
        for words_ in ("Example", "alert(1)", "Writer", "1+1"):
            self.assertNotIn(words_, layer)

    def test_the_plan_does_not_count_an_event_twice(self):
        got = case("outputs")
        # Three of Trawl's own, THOR's tool, the log elsewhere and the three programs Trawl was not given a record of.
        self.assertEqual(got["plan"]["strong"], 3 + 1 + 1 + 3)
        # Marked relevant by somebody it counts, because they said so.
        self.assertEqual(got["marked"], got["plan"]["strong"] + 1)
        self.assertEqual(len(got["toldAgain"]), 6)

    def test_a_saved_review_takes_their_findings_back(self):
        got = case("outputs")
        self.assertEqual((got["restored"]["relevant"], got["restored"]["missing"], got["restored"]["checked"]), (1, 0, 1))
        self.assertEqual(len(got["checked"]), 1)
        self.assertNotIn("Example", got["review"])

    def test_the_search_finds_them_and_the_number_is_the_lists(self):
        got = case("outputs")["search"]
        self.assertTrue([x for x in got["lists"] if x["go"]["tool"] == "hunts" and x["total"] == 2])

    def test_the_toolkit_lists_every_result(self):
        got = case("list")
        self.assertEqual((got["title"], got["total"], got["n"]), ("What other tools found", 16, 16))
        self.assertEqual((got["thor"], got["one"]), (4, 1))
        self.assertEqual(sorted(got["files"]), ["hunt.json", "timeline.csv", "wks7_thor.txt"])
        self.assertEqual(got["evidence"]["hunt"]["read"], 3)
        self.assertEqual(dict(map(tuple, dict(got["filters"])["told"])), {"In a finding": 6, "No": 4, "In its lists": 1})
        self.assertIn("Trawl did not write these rules and has not checked them.", got["notes"])

    def test_a_row_says_itself_that_its_time_is_local(self):
        got = case("list")
        self.assertEqual({(tool, local) for tool, local in got["local"]}, {("THOR", True), ("Hayabusa", False), ("Chainsaw", False)})
        self.assertRegex(got["notes"][0], "which time zone")  # web/toolkit.js goes by these words, and then writes UTC nowhere
        found = case("outputs")["locally"]
        self.assertEqual({row["title"]: row.get("loose", False) for row in found["findings"]["rows"]}, {"Example_Remote_Tool (THOR's rule, by B. Writer)": True, "PsExec or a tool like it": False})
        self.assertEqual({one["name"]: [row.get("loose", False) for row in one["rows"]] for one in found["lists"]}["What other tools found"], [True])

    def test_thors_files_in_a_zip_of_the_collector_are_read_and_nothing_counts_twice(self):
        for tool, got in case("collector").items():
            with self.subTest(tool=tool):
                got = got["there"]
                self.assertEqual((got["hunt"]["files"], got["hunt"]["read"], got["failed"]), (2, 2, []))
                self.assertEqual(sorted(got["files"]), ["WKS-7_files_md5s.csv", "WKS-7_thor_2026-03-07_0800.txt"])
                self.assertEqual(sorted(got["found"]), [["Example: service seen by THOR", 1], ["Example_Loader", 1], ["Example_Remote_Tool", 1]])

    def test_the_page_can_say_what_the_collector_says_of_thor(self):
        both, words = case("collector"), {name: (REPO / name).read_text(encoding="utf-8") for name in ("web/explorer.js", "collector/thor.go", "collector/Collect-Trawl.ps1")}
        start = re.search(r'k === "hunt" && own.*?startsWith\("([^"]+)"\)', words["web/explorer.js"], re.S).group(1)
        self.assertEqual(sorted(both), ["Collect-Trawl.ps1", "trawl-collect"])
        for tool, got in both.items():  # the script and the program write the same record under their own names
            with self.subTest(tool=tool):
                self.assertEqual((got["later"]["found"], got["later"]["hunt"]["files"], got["failed"]["hunt"]["files"]), ([], 0, 0))
                self.assertEqual((got["later"]["tool"], got["later"]["looked"]), (tool, [["journal", "only made up"]]))
                self.assertTrue(got["later"]["notes"][0].startswith(start))
                self.assertEqual(got["failed"]["errors"][0]["step"], "thor")
        self.assertIn("ToolName = 'Collect-Trawl.ps1'", words["collector/Collect-Trawl.ps1"])
        self.assertIn('thorLater  = "' + start, words["collector/thor.go"])
        self.assertIn("$script:ThorLater = '" + start, words["collector/Collect-Trawl.ps1"])
        self.assertIn('x.step === "thor"', words["web/explorer.js"])
        self.assertIn('man.AddError("thor", ', words["collector/thor.go"])
        self.assertIn("Add-CollectionError 'thor' ", words["collector/Collect-Trawl.ps1"])


if __name__ == "__main__":
    unittest.main()
