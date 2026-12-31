"""The map of sign-ins: the Toolkit's list "Sign-ins and accounts" as a picture. The worker is run in Node on made-up cases and
logs, and docs/signmap.js draws what it gives on a page that is only a stand-in (tests/worker_signmap.js)."""
import json
import re
import shutil
import subprocess
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NODE = shutil.which("node")
T, DAY = 1772323200, 86400  # 1 March 2026
STORIES = ("rdp", "quiet", "busyit", "full", "roller", "esxi", "gpo", "vpn")
WIDTHS = ("wide", "middle", "phone")
SECURITY = "Windows/System32/winevt/Logs/Security.evtx"
RESULTS: dict[str, dict] = {}


# ---- made-up logs

def iso(t: int) -> str:
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00")


def bare(t: int) -> str:
    """The older way to write a line's time: no year, and no time zone."""
    when = datetime.fromtimestamp(t, timezone.utc)
    return f"{when:%b} {when.day:2d} {when:%H:%M:%S}"


def ssh(rows: list, when=iso) -> str:
    return "".join(f"{when(t)} {host} sshd[{1000 + n}]: {words}\n" for n, (t, host, words) in enumerate(sorted(rows)))


def came(who: str, where: str) -> str:
    return f"Accepted publickey for {who} from {where} port 50022 ssh2: ED25519 SHA256:made-up"


def failed(who: str, where: str) -> str:
    return f"Failed password for {who} from {where} port 50022 ssh2"


def many() -> list:
    """640 addresses that only knocked, 14 machines that sign in every day, and one that guessed a password."""
    rows, names = [], ("root", "admin", "test", "oracle", "ubuntu", "git")
    for i in range(640):
        where = ("192.0.2.", "198.51.100.", "203.0.113.")[i % 3] + str(1 + i // 3)
        rows += [(T + i * 977 + k * 31, "kestrel", failed(names[(i + k) % 6], where)) for k in range(1 + i % 5)]
    rows += [(T + d * DAY + 28800 + i * 60, "kestrel", came(f"user{i}", f"10.0.0.{21 + i}")) for i in range(14) for d in range(10)]
    return rows + [(T + 8 * DAY + 7200 + k * 3, "kestrel", failed("deploy", "203.0.113.250")) for k in range(40)] + [(T + 8 * DAY + 7400, "kestrel", came("deploy", "203.0.113.250"))]


def servers() -> list:
    """The log of a log server. Somebody guessed their way in to one machine and went on to the next from there."""
    rows = [(T + d * DAY + 28800 + i * 420 + n * 1800, host, came(who, where)) for i, host in enumerate(("kestrel", "heron", "osprey")) for d in range(8)
            for n, (who, where) in enumerate((("j.example", "10.0.0.21"), ("s.sample", "10.0.0.22")))]
    rows += [(T + 7 * DAY + 7200 + k * 3, "kestrel", failed("deploy", "203.0.113.250")) for k in range(40)]
    return rows + [(T + 7 * DAY + 7400, "kestrel", came("deploy", "203.0.113.250")), (T + 7 * DAY + 8100, "heron", came("deploy", "kestrel")), (T + 7 * DAY + 8700, "osprey", came("deploy", "10.0.0.12"))]


LOOSE = [(T + d * DAY + 28800, "kestrel", came("j.example", "10.0.0.21")) for d in range(5)] + [(T + 100 + k, "kestrel", failed("root", "203.0.113.9")) for k in range(30)]


def record(number: int, t: int, computer: str = "", **data) -> dict:
    return {"id": number, "t": t, "provider": "Microsoft-Windows-Security-Auditing", "sid": "S-1-5-18", "data": data, **({"computer": computer} if computer else {})}


def signed(t: int, who: str, where: str, computer: str = "", name: str = "", domain: str = "EXAMPLE", way: int = 10, number: int = 4624) -> dict:
    return record(number, t, computer, TargetUserName=who, TargetDomainName=domain, LogonType=way, IpAddress=where, WorkstationName=name)


def written() -> list[dict]:
    """One account and one machine, each written in several ways, as real logs do."""
    guess = [signed(T + k, "Administrator", "203.0.113.9", name="NULL", domain="", way=3, number=4625) for k in range(30)]
    got_in = [signed(T + 60, "Administrator", "203.0.113.9", way=3), signed(T + 65, "administrator", "203.0.113.9", domain="EXAMPLE.TEST")]
    two = [signed(T + 100 + i, "sample", "10.0.0.21", domain=domain, way=3, number=number) for i, (domain, number) in enumerate((("EXAMPLE", 4624), ("KESTREL", 4624), ("", 4625)))]
    onward = [other(T + 200 + i, "j.example", "admin.sample", server) for i, server in enumerate(("HERON.example.test", "HERON", "mail.one.example", "mail.two.example", "mail", "KESTREL$"))]
    # Somebody at the machine itself, when it still had another name, and somebody who took up a session from far away.
    unlocked = [signed(T + 290, "j.example", "127.0.0.1", name="WIN-FARAWAY"), signed(T + 300, "j.example", "-", "WIN-OLDNAME", "WIN-OLDNAME", way=7), signed(T + 310, "j.example", "-", "WIN-OLDNAME", "WIN-OLDNAME", way=2), signed(T + 320, "j.example", "10.0.0.15", way=7)]
    return guess + got_in + two + onward + unlocked


def other(t: int, who: str, used: str, server: str) -> dict:
    """Event 4648: somebody gave another account's name and password."""
    return record(4648, t, SubjectUserName=who, SubjectDomainName="EXAMPLE", TargetUserName=used, TargetDomainName="EXAMPLE", TargetServerName=server, TargetInfo=server, ProcessName=r"C:\Windows\System32\svchost.exe", IpAddress="-")


def log(path: str, *events: dict) -> dict:
    return {"path": path, "log": {"channel": "Security", "computer": "KESTREL.example.test", "events": list(events)}}


FAR, LONG = "KESTREL.a-rather-long-domain-of-a-company.example.test", "j.example-of-the-night-shift"
MSTSC, RECENT = r"C:\Windows\System32\mstsc.exe", "Users/j.example/AppData/Roaming/Microsoft/Windows/Recent/AutomaticDestinations/1bc392b8e104a00e.automaticDestinations-ms"
LOGS = {
    "servers": {"files": [{"path": "auth.log", "text": ssh(servers())}], "modified": T + 10 * DAY, "ai": True},
    "fleet": {"files": [{"path": "auth.log", "text": ssh([(T + d * DAY + i * 60, f"box{i:02d}", came("j.example", "10.0.0.21")) for i in range(12) for d in range(3 if i == 5 else 2)])}], "modified": T + 10 * DAY},
    "loose": {"files": [{"path": "var/log/auth.log", "text": ssh(LOOSE, bare)}], "modified": T + 10 * DAY},
    "half": {"files": [{"path": "var/log/auth.log", "text": ssh(LOOSE, bare)}, {"path": "var/log/secure", "text": ssh([(T + 9 * DAY, "kestrel", came("s.sample", "10.0.0.22"))])}], "modified": T + 10 * DAY},
    "exported": {"files": [log("export/Security.evtx", signed(T + 60, "j.example", "10.0.0.21"), signed(T + 120, "j.example", "10.0.0.21", "HERON.example.test"), signed(T + 180, "s.sample", "203.0.113.7", "HERON.example.test"))], "ai": True},
    "renamed": {"files": [log(SECURITY, signed(T + 60, "j.example", "10.0.0.21", "WIN-ABCDEF12345"), signed(T + 120, "j.example", "10.0.0.21"), signed(T + 180, "s.sample", "10.0.0.22"))]},
    "asked": {"files": [log(SECURITY, other(T + 60, "j.example", "admin.sample", "HERON.example.test"), other(T + 120, "j.example", "admin.sample", "TERMSRV/OSPREY"), other(T + 180, "j.example", "admin.sample", "localhost"), other(T + 240, "KESTREL$", "j.example", "-"))]},
    "links": {"files": [{"path": RECENT, "jump": {"entries": [{"path": MSTSC, "t": T + 60, "count": 3, "args": "/v:HERON"}, {"path": MSTSC, "t": T + 120, "args": "/v:10.0.0.44:3390"}, {"path": r"C:\Windows\System32\notepad.exe", "t": T + 150, "args": "/v:OSPREY"}]}},
                        {"path": "Users/j.example/Desktop/Server.lnk", "shortcut": {"target": MSTSC, "args": "/v:10.0.0.44 /f", "modified": T + 30, "accessed": T + 30}}], "modified": T + 200},
    "written": {"files": [log(SECURITY, *written())], "ai": True},
    "far": {"files": [log("export/Security.evtx", signed(T + 60, LONG, "10.0.0.21", FAR, domain="A-RATHER-LONG-DOMAIN"))]},
    "console": {"files": [{"path": "var/log/auth.log", "text": ssh([(T + 60, "kestrel", came("root", "10.0.0.21"))]) + f"{iso(T + 90)} kestrel login[900]: FAILED LOGIN 1 FROM tty1 FOR root, Authentication failure\n"},
                          {"path": "var/log/wtmp", "wtmp": {"entries": [{"t": T + 60, "in": "root", "ip": "10.0.0.21", "line": "pts/0"}, {"t": T + 400, "out": "pts/0"}]}}], "modified": T + 10 * DAY},
    "names": {"files": [log(SECURITY, signed(T + 60, "<b>j</b>", "10.0.0.21", name="<img src=x onerror=alert(1)>"))]},
}


def run(*cases: dict) -> list[dict]:
    done = subprocess.run([NODE, str(ROOT / "tests" / "worker_signmap.js"), str(ROOT)], input=json.dumps(cases), capture_output=True, text=True, encoding="utf-8", timeout=180)
    if done.returncode == 3:
        raise unittest.SkipTest("Node is too old")
    if done.returncode:
        raise AssertionError(done.stderr[-2000:])
    return json.loads(done.stdout)


def setUpModule():
    if not NODE:
        return
    jobs = [((s,), [{"story": s, "ai": s in ("rdp", "gpo"), "marks": s == "rdp"}]) for s in STORIES] + [(tuple(LOGS), list(LOGS.values())), (("many",), [{"files": [{"path": "var/log/auth.log", "text": ssh(many())}], "modified": T + 10 * DAY}])]
    with ThreadPoolExecutor(4) as pool:
        for (names, _), got in zip(jobs, pool.map(lambda job: run(*job[1]), jobs)):
            RESULTS.update(zip(names, got))


def ends(result: dict, way: str = "in", block: int = 0) -> dict[str, dict]:
    """The machines and addresses at one side of a machine by name, and those that are joined by how many they are."""
    return {x.get("name") or f'{x["machines"]} {x["cls"]}': x for x in result["map"]["blocks"][block][way]}


def lines(end: dict) -> dict[str, dict]:
    return {x.get("who") or f'{x["accounts"]} {x["cls"]}': x for x in end["lines"]}


def labels(result: dict, width: str = "wide") -> list[str]:
    return [p["label"] for p in result[width]["parts"]]


@unittest.skipUnless(NODE, "Node is not installed")
class EveryMapTests(unittest.TestCase):
    """What has to hold for every map there is."""

    def test_a_part_shows_the_number_of_records_that_pressing_it_leaves(self):
        for name, got in RESULTS.items():
            self.assertTrue(got["pressed"], name)
            for part in got["pressed"]:
                with self.subTest(f'{name}: {part["id"]!r}'):
                    self.assertEqual(part["want"], part["got"])
                    self.assertEqual(part["last"], 0, "the last time on the map is that of the newest record")
                    self.assertTrue(part["label"], "the filter says in words what it is")
                    self.assertFalse(part["moved"], "the map stays as it is when a part of it is pressed")

    def test_the_map_changes_no_finding_and_no_row(self):
        for name, got in RESULTS.items():
            with self.subTest(name):
                self.assertTrue(got["same"] and got["draws"])

    def test_every_record_is_on_the_map_or_said_beside_it(self):
        for name, got in RESULTS.items():
            with self.subTest(name):
                map_ = got["map"]
                on = [x for b in map_["blocks"] for x in (*b["in"], *b["out"])] + [x for x in (map_["here"], map_["more"]) if x]
                self.assertEqual(sum(x["n"] + x["failed"] for x in on) + map_["apart"], got["total"])
                # The dates and every other filter of the list hold for the map as well.
                self.assertEqual(got["day"]["on"], got["day"]["total"])
                self.assertFalse(got["day"]["early"])
                self.assertLess(got["day"]["total"], got["total"] + (name in ("exported", "renamed", "asked", "links", "written", "console", "far", "names")))

    def test_no_words_are_over_others_or_outside_the_picture(self):
        for name, got in RESULTS.items():
            for width in WIDTHS:
                with self.subTest(f"{name}, {width}"):
                    self.assertEqual((got[width]["over"], got[width]["outside"]), ([], []))
                    self.assertLessEqual(got[width]["width"], {"wide": 1100, "middle": 800, "phone": 340}[width])

    def test_every_part_can_be_pressed_with_the_mouse_and_the_keys(self):
        for name, got in RESULTS.items():
            known, rest = {p["id"] for p in got["pressed"]}, {x["id"] for x in (got["map"]["more"], got["map"]["here"]) if x}
            for width in WIDTHS:
                with self.subTest(f"{name}, {width}"):
                    parts = got[width]["parts"]
                    self.assertTrue(got[width]["byKeys"])
                    self.assertTrue(all(p["pressed"] == "true" and p["lit"] and not p["left"] for p in parts))
                    drawn = {p["id"] for p in parts if not p["id"].startswith("block\n")}
                    self.assertLessEqual(drawn, known)
                    self.assertEqual(known - drawn, rest & known, "only what is said under the map is not a part of it")

    def test_a_name_is_only_ever_text(self):
        tags = {"a", "b", "button", "canvas", "circle", "div", "g", "p", "path", "rect", "span", "svg", "text"}
        for name, got in RESULTS.items():
            for width in WIDTHS:
                with self.subTest(f"{name}, {width}"):
                    self.assertLessEqual(set(got[width]["tags"]), tags)
                    self.assertEqual(got[width]["styled"], 0, "the page's policy allows no inline styles")
        self.assertIn("<img src=x onerror=alert(1)>", RESULTS["names"]["wide"]["words"])
        self.assertIn("EXAMPLE\\<b>j</b>", RESULTS["names"]["phone"]["words"])


@unittest.skipUnless(NODE, "Node is not installed")
class StoryTests(unittest.TestCase):
    """What somebody sees at a glance."""

    def test_a_break_in_shows_the_way_in_and_the_way_on(self):
        got = RESULTS["rdp"]
        came_in, went_on = ends(got), ends(got, "out")
        self.assertEqual([n for n, x in {**came_in, **went_on}.items() if x["cls"] == "first"], ["203.0.113.50"])
        door = lines(came_in["203.0.113.50"])
        self.assertEqual(door["FS01\\support"]["title"], "Remote Desktop sign-in from an internet address")
        self.assertTrue(door["FS01\\support"]["n"] and door["FS01\\support"]["failed"])
        self.assertEqual((door["5 failed"]["n"], door["5 failed"]["cls"]), (0, "failed"))
        # The account that came in from there is the one that went on.
        self.assertEqual(set(went_on), {"WS01", "10.0.0.31"})
        for end in went_on.values():
            self.assertEqual([x["after"] for x in end["lines"]], [door["FS01\\support"]["id"]])
        self.assertEqual(went_on["WS01"]["lines"][0]["used"], ["WS01\\svc_backup"])
        self.assertTrue(got["wide"]["say"].startswith("Look first at 203.0.113.50."))
        for width in WIDTHS:
            self.assertEqual(sum("The same account had come in here from 203.0.113.50." in x for x in labels(got, width)), 2)
        self.assertEqual(got["phone"]["words"].count("had come in from 203.0.113.50"), 2)
        self.assertIn("support as WS01\\svc_backup", got["wide"]["words"])

    def test_what_somebody_marked_counts(self):
        marks = RESULTS["rdp"]["marks"]
        self.assertEqual((marks["aside"]["first"], marks["aside"]["worth"]), (0, 0), "a finding that was set aside flags nothing")
        self.assertGreater(marks["relevant"]["first"], marks["none"]["first"], "one that is marked relevant flags every address it was made from")
        self.assertEqual(marks["none"], RESULTS["rdp"]["map"]["ends"])

    def test_an_ordinary_machine_looks_calm(self):
        for name in ("quiet", "busyit"):
            with self.subTest(name):
                got = RESULTS[name]
                self.assertEqual((got["map"]["ends"]["first"], got["map"]["ends"]["knocked"]), (0, 0))
                self.assertFalse([x for x in labels(got) if "Look at this first" in x])
                self.assertTrue(got["wide"]["say"].startswith("Nothing on this map has a finding to look at first."))
                self.assertNotIn("to look at first", got["wide"]["keys"])
                self.assertFalse(got["map"]["blocks"][0]["out"])

    def test_a_tunnel_is_drawn_and_what_the_machine_does_by_itself_is_not(self):
        got = RESULTS["full"]
        self.assertEqual(ends(got)["127.0.0.1"]["cls"], "first")
        self.assertIn("itself, as through a tunnel", got["wide"]["words"])
        self.assertGreater(got["map"]["here"]["n"], 0)
        self.assertIn("are of somebody at the machine itself, or of its own tasks.", got["wide"]["foot"])

    def test_an_address_that_only_knocked_is_kept_apart_from_one_that_got_in(self):
        got = ends(RESULTS["roller"])
        self.assertEqual({n: x["cls"] for n, x in got.items()}, {"203.0.113.44": "worth", "10.0.0.5": "plain", "198.51.100.23": "knocked"})
        self.assertEqual((got["198.51.100.23"]["n"], got["198.51.100.23"]["met"]), (0, [0, 0]))

    def test_what_a_machine_is_called_stands_beside_its_address(self):
        self.assertEqual(ends(RESULTS["gpo"])["10.0.0.31"]["says"], ["WS01", "ws01.example.com"])

    def test_the_ai_export_names_no_machine_and_no_account(self):
        for name, hidden in {"rdp": ("WS01", "FS01", "svc_backup", "10.0.0.31", "203.0.113.50"), "gpo": ("WS01", "ws15", "10.0.0.31"),
                             "servers": ("kestrel", "heron", "osprey", "j.example", "s.sample", "10.0.0.21", "203.0.113.250"), "exported": ("KESTREL", "HERON", "example.test", "j.example", "s.sample", "203.0.113.7"),
                             "written": ("KESTREL", "HERON", "OLDNAME", "FARAWAY", "mail.one", "j.example", "admin.sample", "203.0.113.9")}.items():
            text = RESULTS[name]["ai"].lower()
            self.assertGreater(len(text), 1000)
            for word in hidden:
                with self.subTest(f"{name}: {word}"):
                    self.assertNotIn(word.lower(), text)


@unittest.skipUnless(NODE, "Node is not installed")
class LogTests(unittest.TestCase):
    """Made-up logs, for what no story has."""

    def test_hundreds_of_addresses_are_joined_and_counted(self):
        got = RESULTS["many"]
        self.assertEqual(got["total"], 2101)
        self.assertEqual(set(ends(got)), {"203.0.113.250", "14 plain", "640 knocked"})
        crowd = ends(got)["640 knocked"]
        self.assertEqual((crowd["n"], crowd["failed"], crowd["accounts"], crowd["internet"]), (0, 1920, 6, 640))
        door = ends(got)["203.0.113.250"]
        self.assertEqual((door["cls"], door["n"], door["failed"], door["title"]), ("first", 1, 40, "Someone signed in after many wrong tries from the same address"))
        self.assertTrue({"640 addresses", "14 machines", "203.0.113.250"} <= set(got["phone"]["words"]))
        self.assertLess(got["wide"]["height"], 300)

    def test_a_log_server_has_a_part_for_each_machine(self):
        got = RESULTS["servers"]
        self.assertEqual([b["name"] for b in got["map"]["blocks"]], ["kestrel", "heron", "osprey"], "the one to look at first is at the top")
        self.assertEqual(ends(got)["203.0.113.250"]["cls"], "first")
        # Where somebody came from can be another part of the same map, and that is said.
        self.assertTrue(ends(got, block=1)["kestrel"]["here"])
        self.assertIn("has a part of this map too", got["wide"]["words"])
        self.assertIn("the records of these machines", got["wide"]["foot"])
        whole = [p for p in got["wide"]["parts"] if p["id"].startswith("block\n")]
        self.assertEqual([p["label"] for p in whole], [f"{n}. Everything on this machine" for n in ("kestrel", "heron", "osprey")])

    def test_only_so_many_machines_are_drawn_and_the_rest_is_said(self):
        got = RESULTS["fleet"]
        self.assertEqual((len(got["map"]["blocks"]), got["map"]["more"]["machines"], got["map"]["more"]["n"]), (7, 5, 10))
        self.assertIn("box05", [b["name"] for b in got["map"]["blocks"]])
        self.assertIn("5 more machines have sign-ins too.", got["wide"]["foot"])

    def test_a_time_with_no_time_zone_is_never_called_utc(self):
        got = RESULTS["loose"]
        self.assertTrue(got["map"]["loose"] and all(x["loose"] for x in ends(got).values()))
        for width in WIDTHS:
            told = got[width]
            self.assertNotIn("UTC", " ".join([*told["words"], *labels(got, width), told["say"], told["keys"], told["foot"]]))
            self.assertIn("Times are the machine's own: its log does not say which time zone they are in.", told["foot"])
            self.assertTrue(all("in the machine's own time" in x for x in labels(got, width)))
        self.assertTrue(any("does not say which time zone" in x for x in got["notes"]))

    def test_among_times_in_utc_the_others_say_so(self):
        got = RESULTS["half"]
        self.assertEqual({n: x["loose"] for n, x in ends(got).items()}, {"10.0.0.21": True, "10.0.0.22": False, "203.0.113.9": True})
        self.assertIn("Times are UTC, apart from those that say \u201cown time\u201d", got["wide"]["foot"])
        self.assertEqual(sum("(own time)" in x for x in got["wide"]["words"]), 2)
        self.assertFalse([x for x in labels(got) if "10.0.0.22" in x and "own time" in x])

    def test_an_exported_log_is_from_the_machine_that_wrote_it(self):
        got = RESULTS["exported"]
        self.assertEqual([b["name"] for b in got["map"]["blocks"]], ["HERON.example.test", "KESTREL.example.test"])
        self.assertEqual({n: x["cls"] for n, x in ends(got).items()}, {"203.0.113.7": "first", "10.0.0.21": "worth"})

    def test_a_machine_that_was_given_a_new_name_is_still_one(self):
        got = RESULTS["renamed"]
        self.assertEqual(len(got["map"]["blocks"]), 1)
        self.assertEqual(ends(got)["10.0.0.21"]["n"], 2)

    def test_other_credentials_are_a_way_on_only_when_they_name_a_machine(self):
        got = RESULTS["asked"]
        self.assertEqual(got["what"], {"Signed in with other credentials": 4})
        self.assertEqual(set(ends(got, "out")), {"HERON.example.test", "OSPREY"})
        self.assertEqual([x["used"] for x in ends(got, "out")["OSPREY"]["lines"]], [["EXAMPLE\\admin.sample"]])
        self.assertEqual((got["map"]["here"]["n"], got["map"]["blocks"][0]["in"]), (2, []))

    def test_remote_desktop_from_a_shortcut_or_a_jump_list(self):
        got = RESULTS["links"]
        self.assertEqual(got["total"], 3, "notepad signs in nowhere, whatever it is told")
        went_on = ends(got, "out")
        self.assertEqual({n: (x["n"], x["cls"]) for n, x in went_on.items()}, {"HERON": (1, "plain"), "10.0.0.44": (2, "plain")}, "with a port it is the same machine")
        self.assertEqual(went_on["10.0.0.44"]["lines"][0]["saved"], 1)
        self.assertTrue(any("1 record of a connection saved as a file, which does not show that it was used." in x for x in labels(got)))

    def test_one_account_written_in_several_ways_is_one_line(self):
        got = RESULTS["written"]
        came_in = ends(got)
        self.assertEqual([(x["who"], x["n"], x["failed"], x["also"]) for x in came_in["203.0.113.9"]["lines"]], [("EXAMPLE\\Administrator", 2, 30, ["Administrator", "EXAMPLE.TEST\\administrator"])])
        self.assertTrue(any("Also written as Administrator and EXAMPLE.TEST\\administrator." in x for x in labels(got)))
        self.assertEqual(came_in["203.0.113.9"]["says"], [], "NULL is no name")
        # Two accounts have this name here, so nobody can say whose wrong password it was.
        self.assertEqual({n: (x["n"], x["failed"]) for n, x in lines(came_in["10.0.0.21"]).items()}, {"EXAMPLE\\sample": (1, 0), "KESTREL\\sample": (1, 0), "sample": (0, 1)})

    def test_one_machine_written_with_its_domain_and_without_is_one(self):
        went_on = ends(RESULTS["written"], "out")
        self.assertEqual({n: (x["n"], x["says"]) for n, x in went_on.items()}, {"HERON": (2, ["HERON.example.test"]), "mail.one.example": (1, []), "mail.two.example": (1, []), "mail": (1, [])})

    def test_a_short_name_comes_before_one_that_is_cut(self):
        got = RESULTS["far"]
        self.assertFalse([x for w in WIDTHS for x in got[w]["words"] if "\u2026" in x])
        self.assertTrue({"KESTREL", LONG} <= set(got["phone"]["words"]))
        self.assertTrue(any(x.startswith(f"A-RATHER-LONG-DOMAIN\\{LONG} from 10.0.0.21") for x in labels(got, "phone")), "the box has all of it")

    def test_somebody_at_the_machine_itself_came_from_nowhere(self):
        got = RESULTS["written"]
        self.assertEqual(got["map"]["here"]["n"], 3, "two sign-ins under the name it had before, and its own account")
        self.assertEqual(set(ends(got)), {"203.0.113.9", "10.0.0.21", "10.0.0.15", "127.0.0.1"}, "a session taken up from an address did come from somewhere")
        got = RESULTS["console"]
        self.assertEqual((got["map"]["here"]["failed"], set(ends(got))), (1, {"10.0.0.21"}))
        self.assertIn("1 record is of somebody at the machine itself", got["wide"]["foot"])
        self.assertEqual(ends(got)["10.0.0.21"]["lines"][0]["by"], ["SSH"], "wtmp has the same sign-in, and cannot say that it was SSH")


class PageTests(unittest.TestCase):
    """What the files say."""

    @classmethod
    def setUpClass(cls):
        read = lambda name: (ROOT / name).read_text(encoding="utf-8")
        cls.draws, cls.explorer, cls.css, cls.colours = read("docs/signmap.js"), read("web/explorer.js"), read("web/toolkit.css"), read("web/explorer.css")

    def test_every_colour_is_a_variable(self):
        rules = [m.group(0) for m in re.finditer(r"[^{}]+\{[^{}]*\}", self.css) if re.search(r"\.sm(?:-|\b)", m.group(0).split("{")[0])]
        self.assertGreater(len(rules), 20)
        for rule in rules:
            with self.subTest(rule.strip()[:60]):
                self.assertNotRegex(rule, r"#[0-9a-fA-F]{3,8}\b|\b(?:rgba?|hsla?|oklch)\(")
                for name in re.findall(r"var\((--[\w-]+)", rule):
                    self.assertRegex(self.colours + self.css, re.escape(name) + r"\s*:")

    def test_the_drawing_asks_nothing_of_the_page_that_it_may_not(self):
        self.assertNotRegex(self.draws, r"innerHTML|outerHTML|insertAdjacentHTML|\.style\b|\bfetch\(|XMLHttpRequest|\"style\"|#[0-9a-fA-F]{6}\b")

    def test_a_refresh_keeps_the_map_and_no_name(self):
        kept = json.loads(re.search(r"const KEPT = (\[.*?\])", self.explorer).group(1))
        self.assertIn("as", kept)
        self.assertNotIn("filters", kept)
        self.assertNotIn("map", json.loads(re.search(r"KEPT_FILTERS = (\[.*?\])", self.explorer).group(1)), "a part of the map is known by names")

    def test_the_page_loads_it_and_a_kept_copy_has_it(self):
        self.assertIn('<script src="signmap.js"></script>', (ROOT / "docs" / "index.html").read_text(encoding="utf-8"))
        self.assertIn("signmap.js", (ROOT / "docs" / "sw.js").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
