"""Any other text log: docs/evidence/anylog.js.

Everything it reads here is made up (tests/evidence_anylog.js has it all).
"""
from __future__ import annotations

import json
import shutil
import subprocess
import unittest
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT, OUT2, OUT6 = "203.0.113.9", "198.51.100.77", "2001:db8::5"


def at(month, day, hour=0, minute=0, second=0, year=2024):
    return int(datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc).timestamp())


T = at(3, 13, 10)


@lru_cache(maxsize=None)
def node(part: str):
    """Runs the harness once for each part of it. Skips when Node is older than 20."""
    done = subprocess.run(["node", str(ROOT / "tests" / "evidence_anylog.js"), str(ROOT), part], capture_output=True, text=True, encoding="utf-8", timeout=600)
    if done.returncode == 3:
        raise unittest.SkipTest("Node is older than 20")
    if done.returncode:
        raise AssertionError(done.stderr[:2000])
    return json.loads(done.stdout)


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class Layouts(unittest.TestCase):
    def result(self, name):
        return node("layouts")[name]["result"]

    def rows(self, name):
        """The table, oldest first, each row as {column: cell}."""
        view = node("layouts")[name]["view"]
        labels = [c["label"] for c in view["columns"]]
        return [dict(zip(labels, row["cells"])) for row in view["rows"]]

    def notes(self, name):
        return " ".join(self.result(name)["notes"])

    def check(self, name, mine, what, records, first=None, last=None):
        got, r = node("layouts")[name], self.result(name)
        self.assertEqual((mine, what, records), (got["mine"], r["what"], r["records"]), name)
        if first is not None:
            self.assertEqual((first, last), (r.get("from"), r.get("to")), name)

    def test_lines_that_start_with_a_time(self):
        self.check("iso", "lines", "Log with times", 3, T, T + 9)
        self.assertIn("2 lines with no time of their own", self.notes("iso"))
        self.assertIn("which time zone", self.notes("iso"))
        self.check("isoZone", "lines", "Log with times", 2, at(3, 13, 8), T + 1)
        self.assertIn("in UTC", self.notes("isoZone"))
        self.check("compact", "lines", "Log with times", 2, T, T + 1)
        self.check("named", "lines", "Log with times", 2, T, at(3, 14, 10))
        self.check("ctime", "lines", "Log with times", 2, T, at(3, 14, 10))
        self.assertEqual("one", self.rows("ctime")[0]["Message"])
        self.check("bracket", "lines", "Log with times", 2, at(3, 13, 9), at(3, 13, 9, 0, 1))
        for name in ("epoch", "millis"):
            self.check(name, "lines", "Log with times", 2, T, T + 1)
        self.check("audit", "lines", "Log with times", 2, T, T + 60)
        self.check("filetime", "lines", "Log with times", 3, T, T + 20)

    def test_day_and_month(self):
        for name, words in (("dmy", "day first"), ("mdy", "month first")):
            self.check(name, "lines", "Log with times", 2, at(3, 5, 10), at(3, 25, 11))
            self.assertIn(words, self.notes(name))
        self.check("unsure", "lines", "Log with times", 3, at(3, 5, 10), at(3, 7, 11))
        self.assertIn("No line settles", self.notes("unsure"))
        self.check("half", "lines", "Log with times", 2, at(3, 25), at(3, 25, 13, 5))
        self.check("dotted", "lines", "Log with times", 2, at(3, 5, 10), at(3, 6, 10))
        self.assertNotIn("day/month", self.notes("dotted"))

    def test_syslog(self):
        self.check("syslog", "syslog", "Log with times (syslog)", 4, T, at(3, 14, 9))
        first = self.rows("syslog")[0]
        self.assertEqual(("web01", "sshd", OUT, "admin"), (first["Host"], first["Program"], first["Address"], first["Account"]))
        self.assertIn("2024-03-20", self.notes("syslog"))
        lists = {x["title"]: x["rows"] for x in self.result("syslog")["lists"]}
        self.assertEqual("sshd: 2 lines", lists["Busiest programs"][0])
        self.check("turn", "syslog", "Log with times (syslog)", 4, at(12, 30, 23, year=2023), at(1, 2, 10))
        self.check("s5424", "syslog", "Log with times (syslog)", 2, T, T + 1)
        row = self.rows("s5424")[0]
        self.assertEqual(("host7", "myapp", "Critical", OUT6), (row["Host"], row["Program"], row["Level"], row["Address"]))
        self.assertEqual(["Error", "Information"], [r["Level"] for r in self.rows("priority")])

    def test_esxi(self):
        self.check("esxi", "syslog", "Log with times (syslog)", 2, T, T + 1)
        row = self.rows("esxi")[1]
        self.assertEqual(("vpxa", "Error", "could not reach it"), (row["Program"], row["Level"], row["Message"]))

    def test_no_date_for_a_log_without_years(self):
        r = self.result("noDate")
        self.assertNotIn("from", r)
        self.assertEqual([0, 0], [r["seen"][0]["first"], r["seen"][0]["last"]])
        self.assertIn("no times are claimed", self.notes("noDate"))

    def test_no_time_at_all(self):
        self.check("noTime", "", "Log lines with no times", 3)
        self.assertNotIn("from", self.result("noTime"))
        self.assertEqual(OUT, self.result("noTime")["seen"][0]["ip"])

    def test_other_encodings(self):
        for name in ("utf16", "utf16Plain"):
            self.assertEqual(self.result("syslog"), self.result(name))
        self.assertEqual("café ouvert", self.rows("latin")[0]["Message"])

    def test_tables(self):
        self.check("csv", "csv", "Table (CSV) with 6 columns", 2, T, T + 300)
        a, b = self.rows("csv")
        self.assertEqual(("Failed, with a comma and a second line", 'Said "hello"'), (a["Message"], b["Message"]))
        self.assertEqual("admin", a["UserName"])
        self.check("tsv", "tsv", "Table (TSV) with 3 columns", 2, T, T + 60)
        self.check("semicolons", "csv", "Table (semicolons) with 3 columns", 2, T, at(3, 14, 10))
        self.check("twoColumns", "csv", "Table (CSV) with 4 columns", 2, T, T + 30)
        self.check("utcColumn", "csv", "Table (CSV) with 3 columns", 2, T, T + 1)
        self.assertIn("in UTC", self.notes("utcColumn"))
        self.check("dhcp", "csv", "Table (CSV) with 7 columns", 2, at(2, 5, 0, 0, 4), at(2, 5, 9, 10, 4))

    def test_json(self):
        self.check("jsonl", "json", "JSON log", 2, T, T + 1)
        self.assertEqual("srv1", self.rows("jsonl")[0]["host.name"])
        self.assertIn("1 record could not be read", self.notes("jsonl"))
        self.check("jsonArray", "json", "JSON log", 2, T, T + 60)
        self.check("jsonPretty", "json", "JSON log", 2, T, T + 3600)
        self.assertEqual("a {brace} in text", self.rows("jsonPretty")[0]["action"])
        self.check("records", "json", "JSON log", 2, T, T + 120)
        self.assertEqual(("ConsoleLogin", "bob", "a, b"), tuple(self.rows("records")[0][k] for k in ("eventName", "userIdentity.userName", "userIdentity.arns")))

    def test_name_value_and_w3c(self):
        self.check("kv", "kv", "Log of name=value lines", 2, T, T + 5)
        self.assertEqual('a "quoted" thing', self.rows("kv")[1]["msg"])
        self.check("logfmt", "kv", "Log of name=value lines", 2, T, T + 1)
        self.check("w3c", "w3c", "W3C log with 8 fields", 2, T, T + 2)
        self.assertIn("which time zone", self.notes("w3c"))
        self.assertEqual(OUT, self.rows("w3c")[0]["src-ip"])
        self.check("w3cUtc", "w3c", "W3C log with 6 fields", 1, T, T)
        self.assertIn("in UTC", self.notes("w3cUtc"))


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class Mine(unittest.TestCase):
    def test_what_is_no_log(self):
        for name, got in node("mine")["no"].items():
            self.assertEqual("", got, name)

    def test_read_it_anyway(self):
        for name, got in node("mine")["forced"].items():
            self.assertEqual(name != "empty", bool(got), name)

    def test_a_binary_file(self):
        self.assertEqual(["", "", None, None], node("mine")["binary"])


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class Content(unittest.TestCase):
    def test_no_secret_is_shown(self):
        out = node("secrets")
        self.assertEqual([], out["leaks"])
        self.assertIn("password=(hidden)", out["kept"][0])

    def test_a_secret_column_is_hidden_everywhere(self):
        got = node("secret")
        for column, layout, one in got["cases"]:
            with self.subTest(column=column, layout=layout):
                self.assertEqual(one, {"shown": False, "found": 0, "ordinary": 3})
        self.assertEqual(got["kept"][:3], ["bob", "0123456789abcdef0123456789abcdef", "HKLM\\Software\\Example"])
        self.assertIn(got["kept"][3], ("1", "2"))

    def test_no_password_of_a_command_line(self):
        got = node("secret")
        self.assertEqual(got["passwords"], [])
        self.assertFalse(got["address"])

    def test_internet_addresses(self):
        seen = {x["ip"]: x for x in node("seen")["r"]["seen"]}
        self.assertEqual({OUT, OUT2, OUT6}, set(seen))
        self.assertEqual((2, T - 3600, T), (seen[OUT]["n"], seen[OUT]["first"], seen[OUT]["last"]))

    def test_programs_and_hashes(self):
        names = {x["name"]: x["n"] for x in node("seen")["r"]["names"]}
        self.assertEqual({"tool.exe": 2, "helper.PS1": 1, "lib.dll": 1, "a1b2c3d4" * 4: 1, "a1b2c3d4" * 5: 1, "a1b2c3d4" * 8: 1}, names)

    def test_a_long_silence(self):
        out = node("gaps")
        for name in ("steady", "nightly", "short"):
            self.assertEqual([], out[name], name)
        self.assertEqual(["log-gap"], [e["kind"] for e in out["one"]])
        self.assertIn("No line for 3 days", out["one"][0]["detail"])
        self.assertEqual(2, len(out["two"]))


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class Table(unittest.TestCase):
    def test_columns_filters_search_and_order(self):
        out = node("view")
        self.assertEqual(["When", "Host", "Program", "Address", "Account", "Message"], [c["label"] for c in out["all"]["columns"]])
        self.assertEqual(["host", "program", "address"], [f["id"] for f in out["all"]["filters"]])
        self.assertEqual(sorted(out["asc"]), out["asc"])
        self.assertEqual((1, 1, 2, 1, 2), (out["q"], out["host"], out["program"], out["address"], out["range"]))
        self.assertEqual([4] * 6, out["sorted"])
        self.assertEqual(2, out["page"])
        self.assertEqual({"q": 1, "sort": ["4624", "4625"], "none": 0}, out["csv"])
        self.assertEqual(1, out["accent"])

    def test_pieces_of_any_size(self):
        out = node("pieces")
        self.assertEqual([], out["bad"])
        self.assertEqual({"bigSyslog": 1200, "bigCsv": 1200, "bigArray": 900, "bigRecords": 900}, out["big"])

    def test_damage_never_hangs_or_breaks(self):
        out = node("damage")
        self.assertEqual([], out["failed"])
        self.assertLess(out["seconds"], 120)
        self.assertEqual(4, out["openQuote"])

    def test_speed(self):
        out = node("speed")
        self.assertEqual(out["lines"], out["records"])
        self.assertLess(out["read"], 8, out)
        self.assertLess(out["look"], 10, out)
        self.assertLess(out["search"], 2, out)


if __name__ == "__main__":
    unittest.main()
