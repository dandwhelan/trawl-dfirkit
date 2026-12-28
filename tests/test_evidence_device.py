"""The reader of firewalls' tech support files and settings backups, docs/evidence/device.js, run in Node."""

import json
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SECRET = "S3CR3T-NEVER-SHOWN"


def node_ready():
    node = shutil.which("node")
    if not node:
        return False
    out = subprocess.run([node, "--version"], capture_output=True, text=True).stdout
    return int(out.lstrip("v").split(".")[0] or 0) >= 20


def run(part):
    done = subprocess.run(["node", str(ROOT / "tests" / "evidence_device.js"), str(ROOT), part],
                          capture_output=True, text=True, encoding="utf-8", timeout=300)
    if done.returncode:
        raise AssertionError(done.stderr[-3000:])
    return json.loads(done.stdout)


def rows(got, title):
    return [r for l in got.get("lists", []) if l["title"] == title for r in l["rows"]]


def flagged(got, title=None):
    return [r for l in got.get("lists", []) if title in (None, l["title"]) for r in l["rows"] if r["note"]]


def loud(got):
    return [e for e in got.get("events", []) if e["level"] != "low"]


def fact(got, label):
    return next((f["value"] for f in got.get("machine", []) if f["label"] == label), "")


@unittest.skipUnless(node_ready(), "needs Node 20 or later")
class Read(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.all = run("read")

    def got(self, name):
        return self.all[name]["got"]

    def assert_marked(self, got, title, *words):
        text = " | ".join(r["text"] + " :: " + r["note"] for r in flagged(got, title))
        for word in words:
            self.assertIn(word, text, title)

    def test_every_format_is_known_and_reads_the_same_in_pieces(self):
        for name, one in self.all.items():
            if name.endswith((".bad", ".ok")):
                with self.subTest(name):
                    # An ordinary gpsvc.log is only told by its name.
                    self.assertEqual(one["mine"], name != "panlog.ok")
                    self.assertTrue(one["same"])
                    self.assertTrue(one["got"]["what"])
                    self.assertGreater(one["got"]["records"], 0)

    def test_ordinary_settings_have_nothing_marked(self):
        for name, one in self.all.items():
            if name.endswith(".ok"):
                with self.subTest(name):
                    self.assertEqual(flagged(one["got"]), [])
                    self.assertEqual(loud(one["got"]), [])

    def test_no_secret_comes_out(self):
        self.assertNotIn(SECRET, json.dumps(self.all))
        self.assertNotIn("MADEUP-SECRET", json.dumps(self.all))

    def test_fortigate(self):
        got = self.got("fortigate.bad")
        self.assertEqual(got["what"], "FortiGate settings")
        self.assertEqual(fact(got, "Version"), "FortiOS 7.0.12, build 0523")
        self.assertEqual(fact(got, "Host name"), "FW-EXAMPLE")
        self.assert_marked(got, "Administrators", "Ed8x4k", "FG-IR-24-535", "fortigate-tech-support")
        self.assertNotIn("admin:", " ".join(r["text"] for r in flagged(got, "Administrators") if r["text"].startswith("admin:")))
        self.assert_marked(got, "Rules that let the internet in", "Rule 9", "anything from anywhere")
        self.assertEqual(len(flagged(got, "Rules that let the internet in")), 1)
        self.assert_marked(got, "Port forwards", "Remote Desktop", "desk")
        self.assert_marked(got, "Sign-in pages open to the internet", "wan1")
        self.assert_marked(got, "Scripts and scheduled tasks", "sync")
        self.assert_marked(got, "Logging that is switched off", "system event log")
        self.assert_marked(got, "Firmware version", "CVE-2024-55591", "FG-IR-24-535")
        ok = self.got("fortigate.ok")
        self.assertEqual(len(rows(ok, "Administrators")), 1)
        self.assertIn("IPsec tunnel branch to 203.0.113.20", rows(ok, "VPN settings and tunnels")[0]["text"])
        seen = {s["ip"]: s["note"] for s in got["seen"]}
        self.assertEqual(seen["203.0.113.20"], "VPN peer")
        self.assertEqual(seen["203.0.113.99"], "Log server")
        self.assertIn("198.51.100.10", seen)
        self.assertNotIn("192.168.1.1", seen)
        self.assertNotIn("255.255.255.0", seen)

    def test_fortios_versions(self):
        self.assertEqual(self.all["forti"], {"6.4.14": 0, "7.0.6": 2, "7.0.16": 1, "7.0.17": 0, "7.2.1": 1, "7.2.2": 0, "7.4.3": 0})

    def test_debug_report(self):
        got = self.got("tac.bad")
        self.assertEqual(got["what"], "FortiGate debug report")
        self.assertEqual(fact(got, "Serial number"), "FGT6…0001")
        self.assertEqual([e["level"] for e in got["events"]], ["low", "high"])
        self.assertEqual(got["events"][1]["kind"], "device-bypass")
        self.assertEqual([e["kind"] for e in self.got("tac.ok")["events"]], ["device-crash"])

    def test_windows_line_ends_and_utf16(self):
        for name in ("windows", "utf16"):
            self.assertEqual(self.all[name]["lists"], self.got("fortigate.bad")["lists"], name)

    def test_cisco_ios(self):
        got = self.got("cisco.bad")
        self.assert_marked(got, "Administrators", "cisco_support")
        self.assert_marked(got, "Port forwards", "Remote Desktop")
        self.assert_marked(got, "Scripts and scheduled tasks", "backup")
        self.assert_marked(got, "Logging that is switched off", "switched off")
        changed = [e for e in got["events"] if e["what"] == "Settings were last changed"][0]
        self.assertEqual((changed["who"], changed["level"], changed["t"]), ("cisco_tac_admin", "high", 1697546096))
        self.assertEqual(loud(self.got("cisco.ok")), [])
        self.assertIn("203.0.113.44", {s["ip"] for s in got["seen"]})

    def test_show_tech(self):
        got = self.got("showtech.bad")
        self.assertEqual(got["what"], "Cisco show tech-support")
        self.assertEqual(fact(got, "Version"), "Cisco IOS XE 17.9.3")
        self.assertEqual(fact(got, "Uptime"), "5 weeks, 2 days, 1 hour")
        self.assert_marked(got, "Firmware version", "CVE-2023-20198")
        self.assert_marked(got, "Other things to check", "firmware_update.log")
        kinds = {e["kind"]: e["level"] for e in got["events"] if e["level"] == "high"}
        self.assertEqual(set(kinds), {"device-config", "device-signin", "device-install"})
        signin = [e for e in got["events"] if e["kind"] == "device-signin"][0]
        self.assertEqual((signin["who"], signin["host"], signin["t"]), ("cisco_tac_admin", "203.0.113.5", 1697540700))
        ok = self.got("showtech.ok")
        self.assertEqual(fact(ok, "Version"), "Cisco IOS XE 17.9.4a")
        self.assertEqual({e["level"] for e in ok["events"]}, {"low"})

    def test_asa(self):
        got = self.got("asa.bad")
        self.assert_marked(got, "Rules that let the internet in", "anything from anywhere", "Remote Desktop")
        self.assert_marked(got, "Sign-in pages open to the internet", "ssh")
        self.assertEqual(fact(got, "Version"), "Cisco ASA 9.16(4)")
        self.assertEqual(got["events"][0]["who"], "enable_15")

    def test_sonicwall(self):
        got = self.got("sonicexp.bad")
        self.assertEqual(got["what"], "SonicWall settings export")
        self.assert_marked(got, "Rules that let the internet in", "anything from anywhere")
        self.assert_marked(got, "Firmware version", "SNWLID-2024-0015")
        self.assertEqual(got["events"][0]["what"], "A local user account was made")
        self.assertEqual(got["events"][0]["t"], 1700000000)
        self.assertEqual(self.all["plain"]["lists"], got["lists"])
        self.assert_marked(self.got("tsr.bad"), "Firmware version", "CVE-2024-40766")
        self.assertEqual(fact(self.got("tsr.ok"), "Version"), "SonicOS Enhanced 7.1.2-7019")

    def test_sophos(self):
        got = self.got("sophos.bad")
        self.assert_marked(got, "Rules that let the internet in", "anything from anywhere", "RDP")
        self.assertEqual(rows(got, "Administrators")[0]["text"], "admin: Administrator")

    def test_watchguard(self):
        got = self.got("watchguard.bad")
        self.assert_marked(got, "Rules that let the internet in", "rdp-in")
        self.assert_marked(got, "Sign-in pages open to the internet", "manage")
        self.assertEqual(len(flagged(got)), 3)  # the forward to Remote Desktop is in both lists

    def test_palo_alto(self):
        got = self.got("paloalto.bad")
        self.assert_marked(got, "Rules that let the internet in", "all", "anything from anywhere")
        self.assertEqual(flagged(got, "Firmware version"), [])
        event = self.got("panlog.bad")["events"][0]
        self.assertEqual((event["kind"], event["level"]), ("device-exploit", "high"))
        self.assertNotIn("events", self.got("panlog.ok"))
        self.assertEqual({k for k, v in self.all["versions"].items() if v}, {"10.2.9", "10.2.8-h2", "11.1.2"})

    def test_pfsense_and_opnsense(self):
        for got in (self.got("pfsense.bad"), self.all["opnsense"]):
            self.assert_marked(got, "Rules that let the internet in", "anything from anywhere")
            self.assert_marked(got, "Sign-in pages open to the internet", "firewall itself")
            self.assert_marked(got, "Port forwards", "Remote Desktop")
            self.assert_marked(got, "Scripts and scheduled tasks", "/tmp/.x")
            self.assertIn("helpdesk: full rights", " ".join(r["text"] for r in rows(got, "Administrators")))
            self.assertEqual((got["events"][0]["who"], got["events"][0]["host"]), ("admin", "203.0.113.5"))

    def test_mikrotik(self):
        got = self.got("routeros.bad")
        self.assert_marked(got, "Administrators", "ops")
        self.assert_marked(got, "Other things to check", "SOCKS")
        self.assert_marked(got, "VPN settings and tunnels", "lvpn")
        self.assert_marked(got, "Scripts and scheduled tasks", "upd", "Script a")
        self.assert_marked(got, "Port forwards", "Remote Desktop")
        self.assert_marked(got, "Sign-in pages open to the internet", "8291")
        self.assert_marked(got, "Firmware version", "CVE-2018-14847")
        self.assertEqual(fact(got, "Serial number"), "HC00…0001")

    def test_junos_edgeos_gaia_zyxel_and_set_form(self):
        self.assert_marked(self.got("junos.bad"), "Sign-in pages open to the internet", "https in the zone untrust")
        self.assert_marked(self.got("junos.bad"), "Rules that let the internet in", "anything from anywhere")
        self.assert_marked(self.got("junos.bad"), "Port forwards", "Remote Desktop")
        self.assert_marked(self.got("junos.bad"), "Scripts and scheduled tasks", "file copy")
        self.assert_marked(self.got("edgeos.bad"), "Sign-in pages open to the internet", "port 22")
        self.assert_marked(self.got("edgeos.bad"), "Port forwards", "Remote Desktop")
        self.assert_marked(self.got("edgeos.bad"), "Scripts and scheduled tasks", "/tmp/.x")
        self.assert_marked(self.got("unifi.bad"), "Port forwards", "Remote Desktop")
        self.assert_marked(self.got("gaia.bad"), "Scripts and scheduled tasks", "198.51.100.9")
        self.assert_marked(self.got("zyxel.bad"), "Port forwards", "Remote Desktop")
        self.assert_marked(self.got("panset.bad"), "Rules that let the internet in", "ms-rdp")
        servers = [r["text"] for r in rows(self.got("gaia.ok"), "DNS and log servers")]
        self.assertEqual(servers, ["DNS server 192.0.2.53"])

    def test_switches(self):
        nxos = self.got("nxos.bad")
        self.assertEqual((fact(nxos, "Version"), fact(nxos, "Host name")), ("Cisco NX-OS 10.4(5)", "NX-EXAMPLE"))
        self.assertEqual([r["text"] for r in rows(nxos, "Administrators")], ["admin: full rights (role network-admin)", "viewer: role network-operator"])
        self.assert_marked(nxos, "Scripts and scheduled tasks", "copy-out")
        other = " | ".join(r["text"] for r in rows(nxos, "Other things to check"))
        for word in ("Telnet", "plain HTTP", "1 set up, 1 of them able to change settings), beside version 3"):
            self.assertIn(word, other)
        cx = self.got("aoscx.bad")
        self.assertEqual(fact(cx, "Version"), "Aruba AOS-CX FL.10.13.1101")
        self.assertIn("admin: full rights (group administrators)", [r["text"] for r in rows(cx, "Administrators")])
        aoss = self.got("aoss.bad")
        self.assertEqual((fact(aoss, "Version"), fact(aoss, "Model")), ("Aruba AOS-S YA.16.02.0012", "J9773A"))
        self.assertEqual({r["text"] for r in rows(aoss, "Administrators")}, {"viewer: read only (operator)", "admin: full rights (manager)", "backup: group backup"})
        self.assertNotIn("Telnet", json.dumps(self.got("aoss.ok")["lists"]))
        comware = self.got("comware.bad")
        self.assertEqual(fact(comware, "Version"), "HPE Comware 7.1.070, Release 6126P15")
        self.assertEqual(rows(comware, "Administrators")[0]["text"], "admin: may use ssh, terminal, full rights (role network-admin)")
        self.assertEqual(rows(comware, "VPN and local accounts and groups")[0]["text"], "Network access account remote: may use sslvpn")
        self.assert_marked(comware, "Logging that is switched off", "switched off")
        self.assert_marked(self.got("netgear.bad"), "Other things to check", "community string")
        tp = self.got("tplink.bad")
        self.assertEqual(rows(tp, "Administrators")[0]["text"], "admin: full rights (privilege admin)")
        self.assertIn("Telnet", json.dumps(tp["lists"]))
        self.assertNotIn("Telnet", json.dumps(self.got("tplink.ok")["lists"]))

    def test_show_version_ftd_and_product_info(self):
        ios = self.got("iosversion.ok")
        self.assertEqual((ios["what"], fact(ios, "Version"), fact(ios, "Model")), ("Cisco show version", "Cisco IOS XE 17.9.4a", "C9300-24P"))
        self.assertEqual(fact(self.got("ftdversion.ok"), "Version"), "Cisco Firepower Threat Defense 7.0.1, build 84")
        ftd = self.got("ftd.bad")
        self.assertEqual(fact(ftd, "Version"), "Cisco Firepower Threat Defense 7.0.1")
        self.assert_marked(ftd, "Sign-in pages open to the internet", "ssh")
        pf = self.got("pfinfo.ok")
        self.assertEqual((fact(pf, "Version"), fact(pf, "Serial number")), ("pfSense 2.7.2-RELEASE", "1234…90AB"))

    def test_other_files_are_left_alone(self):
        for other in self.all["others"]:
            with self.subTest(other["s"][:40]):
                self.assertFalse(other["mine"])
                self.assertIsNone(other["read"])

    def test_names_and_bundles(self):
        self.assertEqual([v for _, v in self.all["knows"]], [True, True, True, True, False, False, False, False])
        ctr, pan = "Sophos troubleshooting report (CTR)", "Palo Alto tech support file"
        self.assertEqual(self.all["bundle"], [ctr, ctr, pan, "", "", ""])


@unittest.skipUnless(node_ready(), "needs Node 20 or later")
class Fixes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = run("fixes")

    def test_no_password_of_a_command_line(self):
        self.assertEqual(self.out["shown"], [])
        self.assertEqual(self.out["changed"], [])

    def test_switched_off_is_listed_and_not_warned_about(self):
        noted, off = self.out["junos"]
        self.assertEqual([t.split(":")[0] for t in noted], ["Rule live"])
        self.assertEqual([(t.split(":")[0], note) for t, note in off], [("Rule old, switched off", "")])
        self.assertEqual(self.out["braces"], [0, 1, 1])
        for got in (self.out["tikOff"], self.out["vip"]):
            self.assertEqual([note for _, note in got], [""])

    def test_every_interface_but_the_internet_one(self):
        self.assertEqual(self.out["tik"], [0, 0, 1, 1])

    def test_a_lock_file_is_not_run(self):
        self.assertEqual(self.out["lock"], [0, 1])

    def test_sonicos_versions(self):
        self.assertEqual(self.out["sonic"], {"5.9.2.14-12o": 1, "5.9.2.14-13o": 0, "6.5.4.4-44n": 1, "6.5.4.14-109n": 1, "6.5.4.15-116n": 0, "7.0.1-5035": 1, "7.0.1-5036": 0, "7.1.2-7019": 0})


@unittest.skipUnless(node_ready(), "needs Node 20 or later")
class Open(unittest.TestCase):
    def test_look_shows_settings_without_secrets(self):
        out = run("look")
        self.assertIsNone(out.pop("none"))
        odd = json.dumps(out.pop("odd"))
        self.assertNotIn("SECRET", odd)
        for kind, view in out.items():
            with self.subTest(kind):
                self.assertTrue(view["title"])
                self.assertNotIn(SECRET, view["text"])
        self.assertIn("set accprofile", out["fortigate"]["text"])
        self.assertIn("(hidden)", out["fortigate"]["text"])
        self.assertIn("<hostname>PF-EXAMPLE</hostname>".replace("PF", "PA"), out["paloalto"]["text"])
        self.assertIn("userObjId_0", out["sonicexp"]["text"])

    def test_damaged_files(self):
        out = run("damaged")
        self.assertEqual(out["threw"], [])
        self.assertGreater(out["ran"], 500)
        self.assertLess(out["seconds"], 60)

    def test_a_large_file_in_pieces(self):
        out = run("large")
        self.assertGreater(out["size"], 40 * 1024 ** 2)
        self.assertLess(out["seconds"], 40)
        self.assertGreater(out["events"], 3)


if __name__ == "__main__":
    unittest.main()
