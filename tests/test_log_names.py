"""Windows event logs whatever their files are called: which log a file is comes from what is in it, and a log that has the
events of several computers keeps them apart. Every log here is made up (docs/evidence/evtx.make.js), and the worker is run
in Node (tests/worker_lognames.js)."""
from __future__ import annotations

import json
import shutil
import subprocess
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NODE = shutil.which("node")
T = 1773445260  # 2026-03-13 23:41 UTC
BLOCK, HEAD = 65536, 4096
FS, DC, WS = "FS01.example.test", "DC01.example.test", "WS07.example.test"
OURS = "C/Windows/System32/winevt/Logs/"
SCRIPTS, TASKS = "Microsoft-Windows-PowerShell/Operational", "Microsoft-Windows-TaskScheduler/Operational"
AWAY, NEAR = "203.0.113.7", "10.0.0.21"
UP = r"C:\ProgramData\up.exe"
READS = " It reads Security, System, Application, PowerShell, Remote Desktop, Defender, Task Scheduler, Sysmon and some others."
GOT: dict[str, dict] = {}


# ---- made-up events and logs

def event(number: int, t: int, provider: str = "Microsoft-Windows-Security-Auditing", **data) -> dict:
    return {"id": number, "t": T + t, "provider": provider, "data": data}


def signed(t: int, who: str, where: str, number: int = 4624, way: int = 10) -> dict:
    return event(number, t, TargetUserName=who, TargetDomainName="EXAMPLE", LogonType=way, IpAddress=where, WorkstationName="", TargetLogonId={"type": "hex64", "value": 4096 + t})


def missed(t: int, n: int, who: str = "admin.sample", where: str = AWAY) -> list[dict]:
    return [signed(t + i, who, where, 4625) for i in range(n)]


def started(t: int, path: str, who: str = "j.example") -> dict:
    return event(4688, t, SubjectUserName=who, SubjectDomainName="EXAMPLE", NewProcessName=path, CommandLine=path, ParentProcessName=r"C:\Windows\explorer.exe")


def service(t: int, name: str, path: str) -> dict:
    return event(7045, t, "Service Control Manager", ServiceName=name, ImagePath=path, ServiceType="user mode service", StartType="auto start", AccountName="LocalSystem")


def cleared(t: int, who: str) -> dict:
    return {"id": 1102, "t": T + t, "provider": "Microsoft-Windows-Eventlog", "user": "LogFileCleared", "xmlns": "http://manifests.microsoft.com/win/2004/08/windows/eventlog", "data": {"SubjectUserName": who, "SubjectDomainName": "EXAMPLE"}}


def script(t: int, text: str) -> dict:
    return event(4104, t, "Microsoft-Windows-PowerShell", MessageNumber=1, MessageTotal=1, ScriptBlockText=text, ScriptBlockId="{11111111-2222-3333-4444-555555555555}", Path="")


def log(channel: str, computer: str, *events: dict, first: int = 1) -> dict:
    """One computer's log. Its records are numbered from ``first``."""
    return {"channel": channel, "computer": computer, "events": [{"record": first + i, **e} for i, e in enumerate(events)]}


def forwarded(*logs: dict) -> dict:
    """The log of the machine that other computers send their events to: all of these, in the order of their times."""
    rows = [{**e, "channel": one["channel"], "computer": one["computer"], "sent": "An event in words."} for one in logs for e in one["events"]]
    return {"channel": "ForwardedEvents", "computer": "WEC01.example.test", "events": sorted(rows, key=lambda e: e["t"])}


def file(path: str, made: dict | str, gz: bool = False) -> dict:
    return {"path": path, **({"text": made} if isinstance(made, str) else {"log": made}), "gz": gz}


def named(channel: str) -> str:
    return channel.replace("/", "%4") + ".evtx"


SECURITY = log("Security", DC, *missed(0, 12), signed(60, "admin.sample", AWAY), started(90, UP), cleared(200, "admin.sample"), first=501)
SYSTEM = log("System", DC, service(120, "Updater", UP), {**event(104, 210, "Microsoft-Windows-Eventlog"), "user": "LogFileCleared", "data": {"SubjectUserName": "admin.sample", "SubjectDomainName": "EXAMPLE", "Channel": "Application"}}, first=71)
POWERSHELL = log(SCRIPTS, DC, script(150, "Get-ChildItem C:\\Reports -Recurse | Measure-Object"), first=9)
PRINTER = log("Example-Company-Printer/Operational", DC, *(event(5, i, "Example", a="b" * 60) for i in range(5)))
LONG = log("Example-Company-Printer/Operational", DC, *(event(5, i, "Example", a=f"{i} " + "b" * 400) for i in range(2000)))
NOTE = "Dear all, this is a letter and no log at all.\r\n" * 60

# Three computers. The same address tries passwords on two of them, and gets in on two: on one after its tries there, on the other at once.
SENT = [log("Security", FS, *missed(0, 25), first=5001), log("Security", DC, signed(300, "admin.sample", AWAY, way=3), cleared(400, "admin.sample"), first=9001),
        log("Security", WS, *missed(500, 14), signed(520, "admin.sample", AWAY, way=3), started(530, UP), first=5001), log("System", DC, service(330, "Updater", UP), first=301), log(SCRIPTS, WS, script(560, "Get-Date"), first=7)]
MFT = "EntryNumber,SequenceNumber,InUse,ParentEntryNumber,ParentPath,FileName,FileSize,IsDirectory,IsAds,Created0x10,LastModified0x10\r\n" + "".join(
    f"{40 + i},1,True,{30 + i},{path},False,False,2026-03-10 10:00:00,2026-03-10 10:00:00\r\n" for i, path in enumerate((r".\ProgramData,up.exe,1234", r".\Users\j.example,notes.txt,10")))
HERE = [file("mft.csv", MFT), file(OURS + "Security.evtx", log("Security", "PC09.example.test", signed(20, "j.example", NEAR), started(25, UP), cleared(700, "j.example"), first=11))]

NAMES = ["Security.evtx", "dc01-security.evtx", "Something.evtx", "DC01 Security 2026-03.EVTX", "security.evtx.bak", "export"]
RULE = "title: A program in ProgramData\nid: aaaaaaaa-0000-4000-8000-000000000001\nlevel: high\nlogsource:\n    product: windows\n    category: process_creation\ndetection:\n    s:\n        Image|endswith: '\\up.exe'\n    condition: s\n"
# What another tool found in the same logs. The third gives the time of one computer's event and the name of another.
THEIRS = [{"rule": "Example: a service", "channel": "Sys", "event": 7045, "record": 301, "t": T + 330, "computer": DC, "fields": {"Svc": "Updater", "Path": UP}},
          {"rule": "Example: a program there", "event": 4688, "record": 5016, "t": T + 530, "computer": "WS07", "fields": {"Cmdline": UP, "Proc": UP}},
          {"rule": "Example: a number that two have", "event": 4625, "record": 5001, "t": T, "computer": WS, "fields": {"TgtUser": "admin.sample"}},
          {"rule": "Example: a program here", "event": 4688, "record": 12, "t": T + 25, "computer": "PC09.example.test", "fields": {"Cmdline": UP, "Proc": UP}}]
HUNTS = ["tool", {"tool": "hunts", "limit": 500}]
MAP, UNREAD, LOGS = ["tool", {"tool": "signins", "as": "map", "limit": 500}], ["tool", {"tool": "unread", "limit": 500}], ["tool", {"tool": "logs", "limit": 500}]
AI, PLAN, SIGMA = ["aiExport", {"hide": True, "size": "all"}], ["respond", {}], ["sigmaRun", {"files": [{"name": "up.yml", "text": RULE}]}]

GROUPS: list[dict[str, dict]] = [
    {f"name {n}": {"files": [file(n, SECURITY)]} for n in NAMES} | {"name packed": {"files": [file("security.evtx.gz", SECURITY, gz=True)]}},
    {
        "windows' names": {"files": [file(OURS + named(x["channel"]), x) for x in (SECURITY, SYSTEM, POWERSHELL)]},
        "own names": {"files": [file(f"dc01/dc01_{x['channel'].split('/')[0].split('-')[-1].lower()}.evtx", x) for x in (SECURITY, SYSTEM, POWERSHELL)], "asks": [PLAN]},
        "sent alone": {"files": [file("ForwardedEvents.evtx", forwarded(SECURITY, SYSTEM, POWERSHELL))]},
        "PowerShell 7": {"files": [file(OURS + named(x["channel"]), x) for x in (SECURITY, {**POWERSHELL, "channel": "PowerShellCore/Operational"})], "asks": [LOGS]},
        # Windows gave this machine a name before somebody chose one, and its records go on counting under the new one.
        "renamed": {"files": [file("dc.evtx", {**SECURITY, "events": [{**e, "computer": "WIN-0A1B2C3D4E5"} if i < 5 else e for i, e in enumerate(SECURITY["events"])]})]},
        "renamed, saved": {"files": [file("dc.evtx", {**SECURITY, "saved": True, "events": [{**e, "computer": "WIN-0A1B2C3D4E5"} if i < 5 else e for i, e in enumerate(SECURITY["events"])]})]},
        # Numbers that do not go on from one name to the next are two computers' own.
        "two in one": {"files": [file("two.evtx", {**SECURITY, "saved": True, "events": [{**e, "computer": WS, "record": 40 + i} for i, e in enumerate(missed(0, 25))] + SECURITY["events"][12:]})]},
    },
    {
        "three": {"files": [file("ForwardedEvents.evtx", forwarded(*SENT))], "asks": [MAP, PLAN, AI, LOGS, SIGMA, ["findings", {}]]},
        "three files": {"files": [file(f"{i}.evtx", one) for i, one in enumerate(SENT)]},
        "three files, turned round": {"files": [file(f"{i}.evtx", one) for i, one in enumerate(SENT)][::-1]},
    },
    {
        "here": {"files": HERE},
        "here and there": {"files": [*HERE, file("evidence/ForwardedEvents.evtx", forwarded(*SENT))], "asks": [PLAN]},
        # The collector has a copy of what this machine wrote, and of what others did. And a file with some events saved from it.
        "twice": {"files": [*HERE, file("evidence/wec.evtx", forwarded(HERE[1]["log"], *SENT)), file("evidence/saved.evtx", {**SENT[2], "events": SENT[2]["events"][2:]})], "asks": [SIGMA]},
        "another tool": {"files": [*HERE, file("evidence/ForwardedEvents.evtx", forwarded(*SENT)), {"path": "evidence/timeline.csv", "hunt": THEIRS, "gz": False}], "asks": [PLAN, HUNTS]},
        # Two halves of a log, with tries in the same second on both sides of where it was cut.
        "halves": {"files": [file("a.evtx", log("Security", DC, *[signed(0, "admin.sample", AWAY, 4625)] * 18, first=1)), file("b.evtx", log("Security", DC, *[signed(0, "admin.sample", AWAY, 4625)] * 15, first=19))]},
    },
    {
        # Windows' own names, which do not say whose a log is: a folder for each computer, or the whole path of each.
        "a folder for each": {"files": [file(f"{one['computer'].split('.')[0]}/{named(one['channel'])}", one) for one in SENT]},
        "a tree for each": {"files": [file(f"{one['computer'].split('.')[0]}/{OURS[2:]}{named(one['channel'])}", one) for one in SENT]},
        "two of one name": {"files": [file("Security.evtx", SENT[0]), file("Security.evtx", SENT[2])]},
        "one with its own name": {"files": [file("Security.evtx", SENT[0]), file("ws07.evtx", SENT[2])]},
        # The log beside the file list, or in Windows' own folder, is this machine's.
        "beside the list": {"files": [HERE[0], file("Security.evtx", HERE[1]["log"]), file("WS07/Security.evtx", SENT[2])]},
        "dropped on a case": {"files": [file("C/mft.csv", MFT), HERE[1], file("Security.evtx", SENT[2])]},
        "either": {"files": [*HERE, file("Security.evtx", SENT[2])]},
        "an older Windows": {"files": [file("C/mft.csv", MFT), HERE[1], file("C/Windows.old/" + OURS[2:] + "Security.evtx", {**SENT[0], "computer": "OLD-PC"})]},
        "one computer, two folders": {"files": [file("a/Security.evtx", SECURITY), file("b/System.evtx", SYSTEM), file(f"c/{named(SCRIPTS)}", POWERSHELL)], "asks": [LOGS]},
        "put aside in folders": {"files": [file(f"{who}/Archive-Security-2026-03-{1 + i // 20:02d}-{i % 20:02d}-10-33-512.evtx", log("Security", on, signed(i * 60, f"user{i}", NEAR), first=1 + i))
                                           for who, on in (("dc01", DC), ("fs01", FS)) for i in range(42 if who == "dc01" else 3)], "asks": [UNREAD, LOGS]},
    },
    {
        "unknown": {"files": [file("printer.evtx", PRINTER)]},
        "unknown, Windows' name": {"files": [file(named(PRINTER["channel"]), PRINTER)]},
        "two unknown": {"files": [file("logs/a.evtx", PRINTER), file("logs/b.evtx", PRINTER)]},
        "two logs in one": {"files": [file("a.evtx", {**PRINTER, "events": [*PRINTER["events"], {**event(6, 9, "Example", a="b"), "channel": "Example-Company-Scanner/Admin"}]})]},
        "no log": {"files": [file("report.evtx", NOTE)]},
        "no log, Windows' name": {"files": [file("Security.evtx", NOTE)]},
        "no log, twice": {"files": [file("logs/a.evtx", NOTE), file("logs/Security.evtx", NOTE)]},
        "empty file": {"files": [file("report.evtx", "")]},
        "no events": {"files": [file("Security.evtx", log("Security", DC))]},
        "no events, own name": {"files": [file("x.evtx", log("Security", DC))]},
        "one of each": {"files": [file("logs/a.evtx", PRINTER), file("logs/b.evtx", NOTE), file("logs/c.evtx", ""), file("logs/d.evtx", log("Security", DC))]},
        "a note beside it": {"files": [file("logs/a.evtx", PRINTER), file("logs/note.txt", "a note")]},
        "a list with columns left out": {"files": [file("mft.csv", MFT.replace("IsAds", "Ads")), file("logs/a.evtx", PRINTER)]},
        "a list and logs": {"files": [file("mft.csv", MFT), file("logs/a.evtx", PRINTER), file("logs/b.evtx", NOTE), file("logs/c.evtx", log("Security", DC))], "asks": [UNREAD]},
        # Another log comes after two thousand events of one that nobody asks about.
        "further on": {"files": [file("merged.evtx", {**LONG, "events": [*LONG["events"], *({**e, "channel": "Security"} for e in SECURITY["events"])]})]},
    },
    {
        "a whole machine": {"files": [file(OURS + "Security.evtx", SECURITY), *(file(f"{OURS}Microsoft-Windows-Example{i}%4Operational.evtx", LONG) for i in range(60)), file("dc01-printer.evtx", LONG)], "asks": [UNREAD]},
        "put aside": {"files": [file(f"{who} Archive-Security-2026-03-{1 + i // 20:02d}-{i % 20:02d}-10-33-512.evtx", log("Security", on, signed(i * 60, f"user{i}", NEAR), first=1 + i))
                                for who, on in (("dc01", DC), ("fs01", FS)) for i in range(42 if who == "dc01" else 3)], "asks": [UNREAD, LOGS]},
    },
]


def run(cases: list[dict]) -> list[dict]:
    done = subprocess.run([NODE, str(ROOT / "tests" / "worker_lognames.js"), str(ROOT)], input=json.dumps(cases), capture_output=True, text=True, encoding="utf-8", timeout=180)
    if done.returncode == 3:
        raise unittest.SkipTest("Node is older than 20")
    if done.returncode:
        raise AssertionError(done.stderr[-3000:])
    return json.loads(done.stdout)


def setUpModule():
    if NODE:
        with ThreadPoolExecutor(3) as pool:
            for group, got in zip(GROUPS, pool.map(lambda g: run(list(g.values())), GROUPS)):
                GOT.update(zip(group, got))


KEPT = ("rule", "key", "folder", "name", "when", "first", "calm", "what", "who", "detail", "n")


def found(name: str, *fields: str) -> list:
    """A case's findings, in an order of their own."""
    return sorted((tuple(f[k] for k in fields or KEPT) for f in GOT[name]["findings"]), key=str)


def rows(table: dict) -> list:
    return [r["cells"] for r in table["rows"]]


@unittest.skipUnless(NODE, "Node is not installed")
class LogNameTests(unittest.TestCase):
    maxDiff = None

    # ---- a log is what is in it

    def test_one_log_whatever_its_file_is_called(self):
        ours = found("name Security.evtx")
        self.assertEqual([f[0] for f in ours], ["ev-log-cleared", "ev-rdp-outside", "odd-program"])
        for name in [f"name {n}" for n in NAMES[1:]] + ["name packed"]:
            self.assertEqual(found(name), ours, name)  # the same findings with the same keys, so marks and saved reviews fit
            self.assertEqual({f["machine"] for f in GOT[name]["findings"]}, {""}, name)

    def test_says_which_log_it_was_when_the_name_does_not(self):
        where = lambda name: sorted(f["from"] for f in GOT[name]["findings"] if f["from"])
        self.assertEqual(where("name Security.evtx"), ["Security.evtx, event 1102", "Security.evtx, event 4624"])
        self.assertEqual(where("name Something.evtx"), ["Something.evtx (Security), event 1102", "Something.evtx (Security), event 4624"])
        self.assertEqual(where("name export"), ["export (Security), event 1102", "export (Security), event 4624"])

    def test_all_logs_of_one_machine_with_its_name_in_front(self):
        # The files themselves are findings too, by Windows' names and folder. All others are the same.
        ours = [f for f in found("windows' names") if f[0] not in ("event-logs", "ps-logs")]
        self.assertEqual([f[0] for f in ours], ["ev-log-cleared", "ev-log-cleared", "ev-rdp-outside", "ev-service", "odd-program"])
        self.assertEqual(found("own names"), ours)
        self.assertEqual(found("sent alone"), ours)  # sent to a collector, and nobody else's events with them
        self.assertEqual({f["machine"] for n in ("own names", "sent alone") for f in GOT[n]["findings"]}, {""})

    def test_the_log_of_powershell_7(self):
        # Its name does not begin with Microsoft-Windows, and it is Windows' own all the same.
        logs = GOT["PowerShell 7"]["answers"][0]
        self.assertIn(["PowerShell script ran", "PowerShellCore%4Operational.evtx, event 4104"], [[r["cells"][1], r["more"][-1]["value"]] for r in logs["rows"]])
        self.assertNotIn("on", [f["id"] for f in logs["filters"]])

    def test_a_log_that_begins_with_another(self):
        self.assertEqual(found("further on"), found("name Security.evtx"))

    # ---- whose log it is

    def test_a_computer_that_was_renamed_is_one(self):
        for name in ("renamed", "renamed, saved"):
            self.assertEqual(found(name), found("name Security.evtx"), name)
            self.assertEqual({f["machine"] for f in GOT[name]["findings"]}, {""}, name)

    def test_two_computers_in_a_saved_log_are_two(self):
        self.assertEqual(found("two in one", "machine", "rule", "n", "detail"), [
            (DC, "ev-log-cleared", 1, f"On {DC}"), (DC, "ev-rdp-outside", 1, f"On {DC}. From {AWAY}"), (DC, "odd-program", 0, ""), (WS, "ev-logon-failed", 25, f"On {WS}. From {AWAY}")])

    def test_events_that_many_sent_are_kept_apart(self):
        self.assertEqual(found("three", "machine", "rule", "name", "n", "detail", "from"), [
            (DC, "ev-log-cleared", "", 1, f"On {DC}", "ForwardedEvents.evtx (Security), event 1102"),
            # What was tried on the others says nothing about this one.
            (DC, "ev-net-outside", "", 1, f"On {DC}. From {AWAY}", "ForwardedEvents.evtx (Security), event 4624"),
            (DC, "ev-service", "up.exe", 1, f"On {DC}. Updater, runs as LocalSystem, auto start, user mode service", "ForwardedEvents.evtx (System), event 7045"),
            (DC, "odd-program", "up.exe", 0, "", ""),
            (FS, "ev-logon-failed", "", 25, f"On {FS}. From {AWAY}", "ForwardedEvents.evtx (Security), event 4625"),
            (WS, "ev-net-outside", "", 1, f"On {WS}. From {AWAY}. The same address also had 14 failed sign-ins.", "ForwardedEvents.evtx (Security), event 4624"),
            (WS, "odd-program", "up.exe", 0, "", "")])
        keys = [f["key"] for f in GOT["three"]["findings"]]
        self.assertEqual(len(keys), len(set(keys)))

    def test_sent_together_or_each_in_a_file(self):
        with_machine = [*KEPT, "machine"]
        self.assertEqual(found("three files", *with_machine), found("three", *with_machine))
        self.assertEqual([{**f, "from": ""} for f in GOT["three files, turned round"]["findings"]], [{**f, "from": ""} for f in GOT["three files"]["findings"]])  # nor does their order matter

    def test_a_folder_for_each_computer(self):
        whole = [*KEPT, "machine"]
        self.assertEqual(found("a folder for each", *whole), found("three", *whole))
        self.assertEqual([f for f in found("a tree for each", *whole) if f[0] not in ("event-logs", "ps-logs")], found("three", *whole))  # the files are findings too there
        self.assertEqual({f["from"] for f in GOT["a folder for each"]["findings"] if f["rule"] == "ev-logon-failed"}, {"Security.evtx, event 4625"})
        tries = [(FS, "ev-logon-failed", 25), (WS, "ev-net-outside", 1), (WS, "odd-program", 0)]
        self.assertEqual(found("two of one name", "machine", "rule", "n"), tries)
        self.assertEqual(found("one with its own name", "machine", "rule", "n"), tries)

    def test_the_log_beside_this_machines_records_is_this_machines(self):
        for name in ("beside the list", "dropped on a case"):
            both = GOT[name]["findings"]
            self.assertEqual([f for f in both if not f["machine"]], GOT["here"]["findings"], name)
            self.assertEqual([(f["machine"], f["rule"]) for f in both if f["machine"]], [(WS, "odd-program"), (WS, "ev-net-outside")], name)
        # Nothing says which of the two the list is of. So each is named, and neither is held against the files.
        self.assertEqual({(f["rule"], f["machine"]) for f in GOT["either"]["findings"]},
            {("odd-program", ""), ("odd-program", "PC09.example.test"), ("odd-program", WS), ("ev-net-outside", WS), ("ev-log-cleared", "PC09.example.test")} | {(f["rule"], "PC09.example.test") for f in GOT["here"]["findings"] if f["rule"].startswith("ev-")})

    def test_one_computers_logs_in_several_folders_are_one_computers(self):
        self.assertEqual(found("one computer, two folders"), found("own names"))
        self.assertEqual({f["machine"] for n in ("one computer, two folders", "an older Windows") for f in GOT[n]["findings"]}, {""})
        self.assertNotIn("on", [f["id"] for f in GOT["one computer, two folders"]["answers"][0]["filters"]])

    def test_another_computers_log_changes_nothing_here(self):
        both = GOT["here and there"]["findings"]
        self.assertEqual([f for f in both if not f["machine"]], GOT["here"]["findings"])
        self.assertEqual(sorted((f["rule"], f["key"], f["machine"]) for f in both if f["machine"]), found("three", "rule", "key", "machine"))

    def test_a_file_there_is_not_the_file_here(self):
        # The same path on three computers. This machine's log is about the file in this machine's list, and theirs are not.
        files = {f["machine"]: f for f in GOT["here and there"]["findings"] if f["rule"] == "odd-program"}
        self.assertEqual(set(files), {"", DC, WS})
        self.assertEqual((files[""]["source"], len(files[""]["said"])), ("", 1))
        self.assertIn("Security.evtx, event 4688", files[""]["said"][0])
        for on, said in ((DC, f"On {DC}. Updater, runs as LocalSystem"), (WS, f"On {WS}. Started by")):
            self.assertEqual((files[on]["source"], len(files[on]["said"])), ("record", 1))
            self.assertIn(said, files[on]["said"][0])

    def test_the_same_event_in_two_files_counts_once(self):
        whole = [*KEPT, "machine"]
        self.assertEqual(found("twice", *whole), found("here and there", *whole))
        # In the log with Windows' own name, when it is in that.
        self.assertEqual({f["from"].split(",")[0] for f in GOT["twice"]["findings"] if f["from"] and not f["machine"]}, {"Security.evtx"})

    def test_what_another_tool_found_is_held_against_the_right_computer(self):
        got = GOT["another tool"]["findings"]
        self.assertEqual(sorted((f["rule"], f["machine"], *f["others"]) for f in got if f["others"]), [
            ("ev-service", DC, "Example: a service"), ("odd-program", "", "Example: a program here"), ("odd-program", DC, "Example: a service"), ("odd-program", WS, "Example: a program there")])
        theirs, away = [f for f in got if "on" in f], "which is not the machine this collection is from."
        self.assertEqual(sorted((*f["on"], f["again"], f["says"][1].split(", ", 1)[-1] == away) for f in theirs), [("", True, False), (DC, True, True), (WS, False, True), (WS, True, True)])
        # Trawl's own findings and keys are what they are without it.
        self.assertEqual([(f["rule"], f["key"], f["machine"]) for f in got if "on" not in f], [(f["rule"], f["key"], f["machine"]) for f in GOT["here and there"]["findings"]])
        plan, hunts = GOT["another tool"]["answers"]
        self.assertEqual({row[3]: bool(row[8]) for row in rows(hunts)}, {one["rule"]: one["rule"] != "Example: a number that two have" for one in THEIRS})
        self.assertEqual({r["cells"][3] for r in hunts["rows"] if r.get("name")}, {"Example: a program here"})  # the others are no files of this drive
        [cut] = [x for p in plan["phases"] for x in p["steps"] if x["id"] == "isolate"]
        self.assertEqual([(i["name"], i["note"].split()[0]) for i in cut["items"]], [("This machine", "1"), (DC, "2"), (WS, "2")])

    def test_alike_is_not_the_same(self):
        # 33 tries in one second, some at the end of one file and some at the start of the next.
        self.assertEqual(found("halves", "rule", "n"), [("ev-logon-failed", 33)])

    # ---- the pages

    def test_the_map_has_a_part_for_each(self):
        got = GOT["three"]["answers"][0]["map"]
        self.assertEqual([(b["name"], [(end["name"], end["n"], end["failed"]) for end in b["in"]]) for b in got["blocks"]], [(FS, [(AWAY, 0, 25)]), (DC, [(AWAY, 1, 0)]), (WS, [(AWAY, 1, 14)])])
        self.assertIsNone(got["here"])  # none of them is said to be the machine in hand

    def test_the_plan_names_each(self):
        there = [(h["name"], h["n"], h["how"]) for h in GOT["three"]["answers"][1]["hosts"]]
        self.assertEqual(there, [(DC, 4, "Its own log has findings"), (WS, 2, "Its own log has findings"), (FS, 1, "Its own log has findings")])
        self.assertEqual([(h["name"], h["n"]) for h in GOT["here and there"]["answers"][0]["hosts"]], [(DC, 4), (WS, 2), (FS, 1)])  # and not this one

    def test_the_plan_says_which_machines_to_cut_off(self):
        steps = lambda plan: {x["id"]: x for p in plan["phases"] for x in p["steps"]}
        there = steps(GOT["three"]["answers"][1])
        self.assertEqual((there["isolate"]["title"], [(i["name"], i["note"]) for i in there["isolate"]["items"]]), (
            "Take each of these machines off the network, and leave it switched on", [(DC, "2 findings to look at first"), (WS, "1 finding to look at first")]))
        self.assertEqual(there["others"]["title"], "Look at the other machines too")
        # One machine's own logs are about that machine, whatever they are called.
        alone = steps(GOT["own names"]["answers"][0])["isolate"]
        self.assertEqual((alone["title"], alone["items"]), ("Take this machine off the network, and leave it switched on", []))

    def test_no_name_is_given_to_an_ai(self):
        for name in ("FS01", "DC01", "WS07", "WEC01", "example.test", "admin.sample", "j.example", AWAY):
            self.assertNotIn(name, GOT["three"]["answers"][2]["text"])
        self.assertIn("On COMPUTER-", GOT["three"]["answers"][2]["text"])

    def test_the_list_of_events_can_be_filtered_by_computer(self):
        logs = GOT["three"]["answers"][3]
        self.assertEqual([(o["value"], o["n"]) for f in logs["filters"] if f["id"] == "on" for o in f["options"]], [(FS, 25), (WS, 17), (DC, 3)])
        self.assertEqual(logs["rows"][0]["more"][0], {"label": "On", "value": WS})

    def test_somebodys_own_rules_read_them_too(self):
        said, findings = GOT["three"]["answers"][4:6]
        self.assertEqual((said["logs"], said["events"], said["matched"]), (1, 45, 1))
        [f] = [f for f in findings["findings"] if f["rule"].startswith("sigma-")]
        self.assertEqual((f["event"]["machine"], f["event"]["n"], f["event"]["from"], f["event"]["detail"].split(":")[0]), (WS, 1, "ForwardedEvents.evtx, event 4688", f"On {WS}. Program started"))
        # Three files have it, or two of them the same event: here it ran on this machine and on one other.
        self.assertEqual([g["rows"][0]["n"] for g in GOT["twice"]["answers"][0]["groups"] if g["id"] == "matched"], [2])

    # ---- what is not read

    def test_the_other_logs_of_a_machine_stay_closed(self):
        read = GOT["a whole machine"]["read"]
        closed = [n for path, n in read.items() if "Example" in path]
        self.assertEqual((len(closed), sum(closed)), (60, 60 * 512))  # as of any file: whether it is an archive
        # A name that says nothing costs a look at the start, and at eight blocks more when that is a log nobody asks about.
        self.assertEqual(read["dc01-printer.evtx"], 512 + HEAD + 9 * BLOCK)
        why = {row[0]: row[2] for row in rows(GOT["a whole machine"]["answers"][0])}
        self.assertEqual(why["Microsoft-Windows-Example7%4Operational.evtx"], "Trawl looks for nothing in this log. It can be opened.")
        self.assertEqual(why["dc01-printer.evtx"], "Trawl looks for nothing in this log (Example-Company-Printer/Operational). It can be opened.")

    def test_only_the_newest_logs_that_were_put_aside(self):
        # Of each machine, whose name stands in front.
        unread, logs = GOT["put aside"]["answers"]
        self.assertEqual(sorted(row[0] for row in rows(unread)), [f"dc01 Archive-Security-2026-03-01-0{i}-10-33-512.evtx" for i in (0, 1)])
        self.assertEqual({row[2] for row in rows(unread)}, {"Not read: Windows put this log aside when it was full, and only the 40 newest of those are read."})
        self.assertEqual([(o["value"], o["n"]) for f in logs["filters"] if f["id"] == "on" for o in f["options"]], [(DC, 40), (FS, 3)])
        unread, logs = GOT["put aside in folders"]["answers"]
        self.assertEqual(len(rows(unread)), 2)
        self.assertEqual([(o["value"], o["n"]) for f in logs["filters"] if f["id"] == "on" for o in f["options"]], [(DC, 40), (FS, 3)])

    def test_says_in_plain_words_why_nothing_was_read(self):
        printer, damaged = "Example-Company-Printer/Operational", " It may be damaged, or packed by another program."
        for name, words in {
            "unknown": f'printer.evtx is the event log "{printer}", and Trawl looks for nothing in that one.' + READS,
            "unknown, Windows' name": f'Example-Company-Printer%4Operational.evtx is the event log "{printer}", and Trawl looks for nothing in that one.' + READS,
            "two unknown": f"Trawl looks for nothing in these 2 event logs ({printer})." + READS,
            "two logs in one": f"a.evtx has events of 2 logs ({printer}, Example-Company-Scanner/Admin), and Trawl looks for nothing in them." + READS,
            "no log": "report.evtx is not an event log, although its name says so." + damaged,
            "no log, Windows' name": "Security.evtx is not an event log, although its name says so." + damaged,
            "no log, twice": "None of these 2 files is an event log, although their names say so. They may be damaged, or packed by another program.",
            "empty file": "report.evtx is empty.",
            "no events": "Security.evtx is an event log, but it has no events in it that can be read.",
            "no events, own name": "x.evtx is an event log, but it has no events in it that can be read.",
            "one of each": f"Trawl found nothing to read in these 4 files. 1 is an event log it looks for nothing in ({printer}). 1 is an event log with no events. 1 is not an event log, although its name says so. 1 is empty." + READS,
            "a list with columns left out": "This looks like an MFTECmd CSV but has no IsAds column.",  # that is what somebody can put right
            "a note beside it": f'a.evtx is the event log "{printer}", and Trawl looks for nothing in that one.' + READS,
        }.items():
            self.assertEqual(GOT[name].get("error"), words, name)

    def test_beside_a_list_it_is_said_on_the_page(self):
        self.assertEqual({row[0]: row[2] for row in rows(GOT["a list and logs"]["answers"][0])}, {
            "a.evtx": "Trawl looks for nothing in this log (Example-Company-Printer/Operational). It can be opened.", "b.evtx": "It is not an event log, although its name says so.", "c.evtx": "It is an event log with no events in it."})


if __name__ == "__main__":
    unittest.main()
