"""Indicators (docs/intel.js): finding them in text, leaving out what says nothing, reading somebody's list and writing them
for others. Every address is one that is kept for examples, or a made-up name."""
import csv
import io
import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NODE = shutil.which("node")
MD5, SHA1, SHA256 = "0123456789abcdef" * 2, "0123456789abcdef0123" * 2, "0123456789abcdef" * 4
MADE = {"made": "2026-03-14T10:00:00.000Z", "tlp": "green"}


def ask(*calls: list) -> list:
    done = subprocess.run([NODE, str(ROOT / "tests" / "intel.js"), str(ROOT)], input=json.dumps(calls), capture_output=True, text=True, encoding="utf-8", timeout=60)
    if done.returncode:
        raise AssertionError(done.stderr[-2000:])
    return json.loads(done.stdout)


def held(name: str, text: str, step: int = 0) -> dict:
    return ask(["held", name, text, step])[0]


def pairs(got: list) -> list:
    return [(x["kind"], x["value"]) for x in got]


def row(kind: str, value: str, **more) -> dict:
    return {"kind": kind, "value": value, "file": "", "first": "2026-03-13 21:00:00", "last": "2026-03-13 22:00:00", "n": 2, "why": "A finding", "seen": "Event log", "techniques": [], "sure": False, **more}


@unittest.skipUnless(NODE, "Node is not installed")
class FindingTests(unittest.TestCase):
    """What is one in a line of a record, and what only looks like one."""

    def test_each_kind_is_found(self):
        cases = {
            "from 203.0.113.7 port 51234": [("ip", "203.0.113.7")],
            "to 2001:db8::5 now": [("ip", "2001:db8::5")],
            "asked for c2.example.net twice": [("domain", "c2.example.net")],
            "GET http://203.0.113.7:8080/a.exe": [("url", "http://203.0.113.7:8080/a.exe"), ("ip", "203.0.113.7")],
            "sent to somebody@example.net.": [("email", "somebody@example.net")],
            f"SHA-256: {SHA256.upper()}": [("sha256", SHA256)],
            f"sha1={SHA1}": [("sha1", SHA1)],
            f"MD5 {MD5}": [("md5", MD5)],
        }
        for (text, want), got in zip(cases.items(), ask(*(["pull", text] for text in cases))):
            with self.subTest(text):
                self.assertEqual(want, pairs(got))

    def test_what_only_looks_like_one_is_not(self):
        cases = (
            "Example 10.0.3.7 was installed", "version 24.7.0.12", "build: 198.51.100.4", "6.11.0.0", "01.02.03.04", "1.2.3.4.5",  # versions
            "from 10.0.0.31", "192.168.1.1", "127.0.0.1", "169.254.1.1", "100.101.102.103", "224.0.0.251", "fe80::1", "::1",  # inside
            "at 12:30:45", "00:11:22:33:44:55",  # a clock and a network card
            "powershell.exe a.dll b.ps1 notes.txt script.sh setup.py", "System.Net", "command.com", "Microsoft.Win32.Registry",  # files and code
            "\\\\FS01.example.local\\share", "fs01.corp", "C:\\inetpub\\example.com\\a.txt",  # this network, and a folder
            f"{SHA1}", f"the key {MD5}", "SHA-1: " + "0" * 40,  # nothing says that it is a hash, or it is none
        )
        for text, got in zip(cases, ask(*(["pull", text] for text in cases))):
            with self.subTest(text):
                self.assertEqual([], pairs(got))

    def test_a_web_address_loses_a_password_and_what_was_asked(self):
        got = ask(["pull", "https://j.example:secret@files.example.net:443/a/b.zip?user=j.example&key=1."])[0]
        self.assertEqual([("url", "https://files.example.net/a/b.zip"), ("domain", "files.example.net")], pairs(got))
        # What was asked is only kept apart, to tell whether a list means this very page. It is never a value.
        self.assertNotIn("secret", got[0]["value"] + got[1]["value"])

    def test_brackets_around_an_address_are_no_part_of_it(self):
        for text in ("(see https://files.example.net/a_(1).zip)", "[https://files.example.net/a_(1).zip].", "“https://files.example.net/a_(1).zip”"):
            with self.subTest(text):
                self.assertIn(("url", "https://files.example.net/a_(1).zip"), pairs(ask(["pull", text])[0]))

    def test_a_list_may_write_them_so_that_nobody_follows_one(self):
        for text in ("hxxps://bad[.]example[.]net/x", "h**ps://bad.example.net/x", "hxxps[://]bad(dot)example{.}net/x", "https[:]//bad[.]example.net/x"):
            with self.subTest(text):
                self.assertEqual([("url", "https://bad.example.net/x"), ("domain", "bad.example.net")], pairs(ask(["pull", text, {"list": True}])[0]))
        self.assertEqual([("ip", "203.0.113.7")], pairs(ask(["pull", "203[.]0[.]113[.]7", {"list": True}])[0]))
        self.assertEqual([("email", "somebody@example.net")], pairs(ask(["pull", "somebody[@]example[.]net", {"list": True}])[0]))
        # In a record brackets are only brackets.
        self.assertEqual([], pairs(ask(["pull", "bad[.]example[.]net"])[0]))

    def test_it_is_quick_on_text_made_to_be_slow(self):
        long = ["a." * 9000, "a" * 20000, "1." * 9000, ":" * 20000, "a:" * 9000, "http://" * 2800, "a@" * 9000, "[." * 9000, "0" * 20000, "(" * 9000 + "http://a.example.net/" + ")" * 9000, "http://a.example.net/" + ")" * 19000]
        done = subprocess.run([NODE, "-e", "global.window={};require(process.argv[1]);const I=window.TRAWL_INTEL(),t=performance.now();for(const x of JSON.parse(require('fs').readFileSync(0,'utf8')))for(const list of [false,true])I.pull(x,{list});console.log(performance.now()-t)",
                               str(ROOT / "docs" / "intel.js")], input=json.dumps(long), capture_output=True, text=True, encoding="utf-8", timeout=60)
        self.assertEqual(0, done.returncode, done.stderr[-500:])
        self.assertLess(float(done.stdout), 5000)


@unittest.skipUnless(NODE, "Node is not installed")
class QuietTests(unittest.TestCase):
    """What nobody should block, or tell others to look for."""

    def test_which_say_nothing_by_themselves(self):
        cases = {
            ("ip", "8.8.8.8"): "resolver", ("ip", "203.0.113.7"): "",
            ("domain", "update.microsoft.com"): "ordinary", ("domain", "microsoft.com.example.net"): "", ("domain", "notmicrosoft.com"): "",
            ("domain", "download.anydesk.com"): "maker", ("domain", "anydesk.com.example.net"): "",
            ("domain", "gist.github.com"): "shared", ("url", "https://github.com/"): "shared", ("url", "https://github.com/somebody/tool.zip"): "",
            # A site that rents out names: its own name is nobody's, and one under it is somebody's.
            ("domain", "duckdns.org"): "shared", ("domain", "somebody.duckdns.org"): "",
            ("url", "https://download.anydesk.com/AnyDesk.exe"): "maker", ("url", "https://www.microsoft.com/x"): "ordinary",
            # The hash of an empty file.
            ("sha1", "da39a3ee5e6b4b0d3255bfef95601890afd80709"): "ordinary", ("sha1", SHA1): "",
        }
        for (key, want), got in zip(cases.items(), ask(*(["quiet", *key] for key in cases))):
            with self.subTest(key):
                self.assertEqual(want, got)

    def test_screenconnects_own_site_is_not_the_makers(self):
        """The name says whose copy the machine answered to, so it is worth telling others."""
        self.assertEqual([""], ask(["quiet", "domain", "instance-abc123-relay.screenconnect.com"]))


@unittest.skipUnless(NODE, "Node is not installed")
class LookUpTests(unittest.TestCase):
    def test_every_link_is_https_and_carries_only_the_thing(self):
        things = [["ip", "203.0.113.7"], ["ip", "2001:db8::5"], ["domain", "c2.example.co.uk"], ["url", "https://bad.example.net/a%20b/(c)&d.exe"], ["sha1", SHA1], ["sha256", SHA256], ["md5", MD5], ["cve", "CVE-2025-0411"],
                  ["event", "4624"], ["extension", "a" * 32], ["misused", "certutil"], ["unix", "tar"], ["windows", "svchost.exe"], ["ransom", ""], ["driver", ""], ["remote", "anydesk"]]
        for (kind, value), got in zip(things, ask(*(["sites", *x, "2026-03-13"] for x in things))):
            with self.subTest(kind):
                self.assertTrue(got)
                for site in got:
                    self.assertRegex(site["href"], r"^https://[a-z0-9.-]+/[^\s\"<>]*$")
                    self.assertTrue(site["name"] and site["what"])
        self.assertEqual([[], [], []], ask(["sites", "email", "somebody@example.net"], ["sites", "nothing", "x"], ["sites", "constructor", "x"]))

    def test_a_site_is_asked_for_by_the_name_somebody_bought(self):
        names = {"www.example.net": "example.net", "a.b.example.co.uk": "example.co.uk", "x.duckdns.org": "duckdns.org", "example.net": "example.net"}
        self.assertEqual(list(names.values()), ask(*(["registered", x] for x in names)))

    def test_only_a_programs_own_start_counts(self):
        self.assertEqual([["certutil"], [], ["cmd", "certutil"]], ask(
            ["programsIn", r"C:\Windows\System32\certutil.exe -dump a.cer", False], ["programsIn", r"notes about certutil and others", False], ["programsIn", r"cmd.exe /c certutil -dump a.cer", False]))
        self.assertEqual([["tar"], ["awk"]], ask(["programsIn", "/usr/bin/tar tf a.tgz", True], ["programsIn", "awk '{print $1}' names", True]))


@unittest.skipUnless(NODE, "Node is not installed")
class ListTests(unittest.TestCase):
    """The forms lists come in. Each is cut into small pieces as well: a list is read a piece at a time."""

    def both(self, name: str, text: str) -> dict:
        whole = held(name, text)
        self.assertEqual(whole, held(name, text, 7), "cut into pieces it is another list")
        return whole

    def test_plain_text_with_remarks(self):
        got = self.both("bad.txt", "# made for a test\r\n203.0.113.7 # c2 of an example\r\n\r\nbad.example.net\r\n; another\r\n8.8.8.8\r\n10.0.0.1\r\n")
        self.assertEqual([("ip", "203.0.113.7"), ("domain", "bad.example.net")], pairs(got["got"]))
        self.assertEqual((2, 1), (got["counts"]["entries"], got["counts"]["left"]))
        self.assertIn("c2 of an example", got["got"][0]["says"])

    def test_a_table_says_what_its_columns_say(self):
        got = self.both("t.csv", 'ioc,threat_type,malware,confidence_level\n"203.0.113.7:443","botnet_cc","Example, the ""worm""",75\n')
        self.assertEqual([("ip", "203.0.113.7")], pairs(got["got"]))
        self.assertIn('malware: Example, the "worm"', got["got"][0]["says"])

    def test_the_columns_can_be_named_in_a_remark(self):
        got = self.both("t.txt", f'# "first_seen_utc","sha256_hash","md5_hash","signature"\n"2026-03-01 10:00:00", "{SHA256}", "{MD5}", "ExampleStealer"\n')
        self.assertEqual({("sha256", SHA256), ("md5", MD5)}, set(pairs(got["got"])))
        self.assertIn("signature: ExampleStealer", got["got"][0]["says"])

    def test_ranges_and_whole_sites(self):
        got = self.both("r.txt", "203.0.113.0/24 ; SBL1\n198.51.100.4/32\n*.bad.example.net\n.worse.example.net\nexample.org/a.exe\n0.0.0.0/0\n")
        self.assertEqual([("range", "203.0.113.0/24"), ("ip", "198.51.100.4"), ("domain", "bad.example.net"), ("domain", "worse.example.net"), ("url", "http://example.org/a.exe"), ("domain", "example.org")], pairs(got["got"]))
        # A list that has one page of a site does not call the site bad.
        self.assertEqual("url", got["got"][-1]["by"])

    def test_stix(self):
        bundle = {"type": "bundle", "objects": [
            {"type": "indicator", "name": "Example C2", "pattern": "[ipv4-addr:value = '203.0.113.7' OR domain-name:value = 'bad.example.net']"},
            {"type": "indicator", "name": "A file", "pattern": f"[file:hashes.'SHA-256' = '{SHA256}' AND file:name = 'evil.example.com']"},
            {"type": "indicator", "name": "Taken back", "revoked": True, "pattern": "[ipv4-addr:value = '198.51.100.9']"},
            {"type": "malware", "name": "Example", "description": "see report.example.org"}]}
        got = self.both("s.json", json.dumps(bundle))
        self.assertEqual([("ip", "203.0.113.7"), ("domain", "bad.example.net"), ("sha256", SHA256)], pairs(got["got"]), "the name of a file is no site, and only what an indicator says is one")
        self.assertIn("Example C2", got["got"][0]["says"])

    def test_misp(self):
        event = {"Event": {"info": "An example", "Attribute": [
            {"type": "ip-dst", "value": "203.0.113.7", "to_ids": True, "comment": "the server"}, {"type": "domain", "value": "context.example.net", "to_ids": False, "comment": "a victim"}]}}
        got = self.both("m.json", json.dumps(event))
        self.assertEqual([("ip", "203.0.113.7")], pairs(got["got"]))
        self.assertIn("the server", got["got"][0]["says"])

    def test_xml_and_objects_on_lines(self):
        old = f'<stix:Indicator><stix:Title>Example</stix:Title><FileObj:Simple_Hash_Value>{MD5}</FileObj:Simple_Hash_Value>\n<AddrObj:Address_Value>203.0.113.7</AddrObj:Address_Value></stix:Indicator>\n'
        self.assertEqual({("md5", MD5), ("ip", "203.0.113.7")}, set(pairs(self.both("old.xml", old)["got"])))
        lines = '{"ioc":"203.0.113.7","malware":"Example"}\n{"ioc":"bad.example.net","malware":"Other"}\n'
        got = self.both("l.json", lines)
        self.assertEqual([("ip", "203.0.113.7"), ("domain", "bad.example.net")], pairs(got["got"]))
        self.assertIn("Other", got["got"][1]["says"])

    def test_something_else_is_no_list(self):
        for name, text in (("a.txt", "Dear all,\nthe meeting is on Monday.\n"), ("b.json", '{"a": [1, 2, {"b": "words"}]}'), ("c.json", "{broken"), ("d.txt", ""), ("e.json", "[" * 5000)):
            with self.subTest(name):
                self.assertEqual((0, []), (held(name, text)["counts"]["entries"], held(name, text)["got"]))

    def test_what_it_says_has_no_hidden_signs(self):
        got = held("bidi.txt", "203.0.113.7 ab\u202ecd\u0007ef\n")
        self.assertEqual("203.0.113.7 ab cd ef", got["got"][0]["says"])


@unittest.skipUnless(NODE, "Node is not installed")
class WritingTests(unittest.TestCase):
    ROWS = [row("ip", "203.0.113.7", techniques=["T1021.001"], sure=True), row("domain", "bad.example.net"), row("url", "https://bad.example.net/a'b\\c.exe"), row("email", "somebody@example.net"),
            row("sha1", SHA1, file="=svchost.exe"), row("sha256", SHA256), row("md5", MD5)]

    def test_text_is_no_link_and_says_who_may_see_it(self):
        text = ask(["write", "text", self.ROWS, MADE])[0]
        self.assertIn("TLP:GREEN", text)
        self.assertIn("203[.]0[.]113[.]7", text)
        self.assertIn("hxxps://bad[.]example[.]net/", text)
        self.assertIn(SHA1 + "  =svchost.exe", text)
        self.assertNotRegex(text, r"https?://|203\.0\.113\.7")

    def test_the_text_can_be_read_again_as_a_list(self):
        text = ask(["write", "text", self.ROWS, MADE])[0]
        self.assertEqual({(r["kind"], r["value"]) for r in self.ROWS if "'" not in r["value"]}, set(pairs(held("again.txt", text)["got"])) & {(r["kind"], r["value"]) for r in self.ROWS})

    def test_csv_runs_nothing_in_a_spreadsheet(self):
        rows = list(csv.reader(io.StringIO(ask(["write", "csv", self.ROWS, MADE])[0].lstrip("\ufeff"))))
        self.assertEqual("value", rows[0][1])
        self.assertEqual(len(self.ROWS) + 1, len(rows))
        self.assertEqual("'=svchost.exe", rows[5][2])
        self.assertFalse([c for r in rows for c in r if c[:1] in ("=", "+", "-", "@")])

    def test_stix(self):
        bundle = json.loads(ask(["write", "stix", self.ROWS, MADE])[0])
        mark, *found = bundle["objects"]
        self.assertEqual(("bundle", "marking-definition", "TLP:GREEN"), (bundle["type"], mark["type"], mark["name"]))
        self.assertEqual(len(self.ROWS), len(found))
        stamp = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$")
        for x in found:
            with self.subTest(x["pattern"]):
                self.assertRegex(x["id"], r"^indicator--[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
                self.assertEqual(("2.1", "stix", [mark["id"]]), (x["spec_version"], x["pattern_type"], x["object_marking_refs"]))
                for field in ("created", "modified", "valid_from"):
                    self.assertRegex(x[field], stamp)
        self.assertEqual("[ipv4-addr:value = '203.0.113.7']", found[0]["pattern"])
        self.assertEqual(["malicious-activity"], found[0]["indicator_types"])
        self.assertEqual("https://attack.mitre.org/techniques/T1021/001/", found[0]["external_references"][0]["url"])
        # A quotation mark or a backslash in an address does not end the pattern.
        self.assertEqual("[url:value = 'https://bad.example.net/a\\'b\\\\c.exe']", found[2]["pattern"])
        self.assertEqual("[file:hashes.'SHA-1' = '" + SHA1 + "']", found[4]["pattern"])

    def test_misp(self):
        event = json.loads(ask(["write", "misp", self.ROWS, MADE])[0])["Event"]
        self.assertEqual(("0", False, ["tlp:green"]), (event["distribution"], event["published"], [t["name"] for t in event["Tag"]]), "it is not made public by itself")
        self.assertEqual(["ip-dst", "domain", "url", "email", "sha1", "sha256", "md5"], [a["type"] for a in event["Attribute"]])
        self.assertIn("=svchost.exe", event["Attribute"][4]["comment"])

    def test_a_time_whose_zone_nobody_knows_is_not_called_utc(self):
        rows = [row("ip", "203.0.113.7", loose=True), row("domain", "bad.example.net"), row("md5", MD5, first="", last="")]
        sheet = list(csv.reader(io.StringIO(ask(["write", "csv", rows, MADE])[0].lstrip("\ufeff"))))
        self.assertNotIn("UTC", "".join(sheet[0]))
        self.assertEqual(["not known", "UTC", ""], [r[sheet[0].index("time zone")] for r in sheet[1:]])
        # STIX takes only UTC, so it gets the earliest the time can have been, and the words say what the clock showed.
        loose, known, undated = json.loads(ask(["write", "stix", rows, MADE])[0])["objects"][1:]
        self.assertEqual(["2026-03-13T07:00:00.000Z", "2026-03-13T21:00:00.000Z", MADE["made"]], [x["valid_from"] for x in (loose, known, undated)])
        self.assertIn("from 2026-03-13 21:00:00 to 2026-03-13 22:00:00, by a clock whose time zone is not known", loose["description"])
        self.assertNotIn("clock", known["description"] + undated["description"])
        # MISP can do without. The day of the export is not when a thing was seen either.
        loose, known, undated = json.loads(ask(["write", "misp", rows, MADE])[0])["Event"]["Attribute"]
        self.assertEqual([False, True, False], ["first_seen" in x or "last_seen" in x for x in (loose, known, undated)])
        self.assertIn("by a clock whose time zone is not known", loose["comment"])

    def test_a_file_is_named_once_beside_its_finding(self):
        rows = [row("sha1", SHA1, file="ct.exe", why="ct.exe, a renamed copy of finger.exe"), row("sha1", SHA1[::-1], file="tool.exe", why="A program was stopped")]
        got = json.loads(ask(["write", "misp", rows, MADE])[0])["Event"]["Attribute"]
        self.assertEqual(["ct.exe, a renamed copy of finger.exe", "tool.exe. A program was stopped"], [x["comment"] for x in got])

    def test_a_hunting_query_quotes_every_value(self):
        text = ask(["write", "kql", [*self.ROWS, row("domain", 'x".example.net')], MADE])[0]
        self.assertIn('let addresses = dynamic(["203.0.113.7"]);', text)
        self.assertIn('"x\\".example.net"', text)
        self.assertIn("SHA1 in~ (sha1s)", text)
        only = ask(["write", "kql", [row("md5", MD5)], MADE])[0]
        self.assertNotIn("addresses", only)
        self.assertNotIn("DeviceNetworkEvents", only)
        self.assertNotIn("EmailEvents", only)
        # With nothing but an email address there is still something to look in.
        mail = ask(["write", "kql", [row("email", "a@bad.example.net")], MADE])[0]
        self.assertIn('let mails = dynamic(["a@bad.example.net"]);', mail)
        self.assertRegex(mail, r"union isfuzzy=true\n  \(EmailEvents \| where SenderFromAddress in~ \(mails\)")

    def test_a_query_has_every_kind(self):
        # A kind the query has no line for would be left out without a word.
        for kind, value in (("ip", "203.0.113.7"), ("domain", "bad.example.net"), ("url", "https://bad.example.net/a"), ("email", "a@bad.example.net"), ("sha1", SHA1), ("sha256", "ab" * 32), ("md5", MD5), ("file", "a.exe")):
            with self.subTest(kind):
                text = ask(["write", "kql", [row(kind, value)], MADE])[0]
                self.assertRegex(text, r"union isfuzzy=true\n  \(\w+Events \| where ")
                self.assertIn(value.replace("https://", ""), text)

    def test_with_no_choice_it_is_for_the_organisation_and_its_clients(self):
        self.assertIn("TLP:AMBER.", ask(["write", "text", self.ROWS, {"made": MADE["made"], "tlp": "nonsense"}])[0])


class PageTests(unittest.TestCase):
    def test_it_asks_nobody_and_runs_nothing(self):
        text = (ROOT / "docs" / "intel.js").read_text(encoding="utf-8")
        for word in ("fetch(", "XMLHttpRequest", "WebSocket", "sendBeacon", "eval(", "new Function", "document.create", "innerHTML", "importScripts"):
            self.assertNotIn(word, text)


if __name__ == "__main__":
    unittest.main()
