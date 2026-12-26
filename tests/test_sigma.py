"""Sigma rules: docs/sigma.js, run in Node by tests/sigma.js. The rules and events are all made up."""
from __future__ import annotations

import base64
import json
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NODE = shutil.which("node")
NEW = bool(NODE) and int(subprocess.run([NODE, "--version"], capture_output=True, text=True, encoding="utf-8").stdout.strip().lstrip("v").split(".")[0]) >= 20
SYSMON, SECURITY = "Microsoft-Windows-Sysmon/Operational", "Security"


def node(*jobs):
    done = subprocess.run([NODE, str(ROOT / "tests" / "sigma.js"), str(ROOT)], input=json.dumps(jobs), capture_output=True, text=True, encoding="utf-8", timeout=300)
    if done.returncode:
        raise AssertionError(done.stderr[-4000:])
    return json.loads(done.stdout)


def rule(detection, logsource="{product: windows, service: security}", condition="sel", title="r"):
    """A rule as text. detection is the YAML under it, already indented by two."""
    said = "" if condition is None else f"  condition: {condition}\n"
    return f"title: {title}\nlogsource: {logsource}\ndetection:\n{detection}\n{said}"


def sel(line, **more):
    return rule("  sel:\n    " + line, **more)


def event(values, id=1, channel=SECURITY, provider="p"):
    flat = []
    for name, value in values.items() if isinstance(values, dict) else values:
        for one in value if isinstance(value, list) else [value]:
            flat += [name, one]
    return {"id": id, "channel": channel, "provider": provider, "computer": "PC.example.test", "values": flat}


def run(rules, events, **more):
    return {"do": "run", "rules": [rules] if isinstance(rules, str) else rules, "events": events, **more}


def b64(text):
    return base64.b64encode(text.encode()).decode()


# What a rule's one line asks, values it must match and values it must not.
MODIFIERS = [
    ("F: abc", ["abc", "ABC"], ["abcd", "xabc", ""]),
    ("F: [one, two]", ["two", "One"], ["three"]),
    ("F|contains: bc", ["abcd", "BC"], ["b c"]),
    ("F|startswith: ab", ["abc", "AB"], ["cab"]),
    ("F|endswith: bc", ["abc", "BC"], ["bcd"]),
    ("F|contains|all: [aa, bb]", ["bbxaa"], ["aa", "bb"]),
    ("F|cased: Abc", ["Abc"], ["abc", "ABC"]),
    ("F|contains|cased: bC", ["abCd"], ["abcd"]),
    ("F|neq: abc", ["abd"], ["ABC"]),
    ("F|contains|neq: [a, b]", ["xyz"], ["xbx"]),
    ("F|windash|contains: ' -ec '", ["x -ec y", "x /ec y", "x \u2013ec y", "x \u2014ec y", "x \u2015ec y"], ["x +ec y", "x-ec y"]),
    ("F|windash|contains: 'a-b'", ["a-b"], ["a/b"]),
    ("F|contains|windash: '/x'", ["run -x", "run /x"], ["run x"]),
    ("F|re: 'a[0-9]{2}b$'", ["xxa12b"], ["A12B", "a1b", "a12bc"]),
    ("F|re|i: '^a.c'", ["ABC", "abc"], ["xabc", "a\nc"]),
    ("F|re|s: 'a.c'", ["a\nc"], ["ac"]),
    ("F|re|m: '^b$'", ["a\nb\nc"], ["abc"]),
    ("F|re: ['^x', 'y$']", ["xa", "ay"], ["axya"]),
    ("F|re|i|all: ['a', 'b']", ["BA"], ["a"]),
    ("F|cidr: 10.0.0.0/8", ["10.1.2.3", "::ffff:10.9.9.9"], ["11.0.0.1", "10.1.2", "-"]),
    ("F|cidr: [192.168.1.7/32, 'fe80::/10']", ["192.168.1.7", "fe80::1%12"], ["192.168.1.8", "fec0::1"]),
    ("F|cidr: '::1/128'", ["0:0:0:0:0:0:0:1"], ["::2", "127.0.0.1"]),
    ("F|base64: 'hello'", [b64("hello").upper(), b64("hello")], ["hello"]),
    ("F|base64offset|contains: 'http://'", [b64("http://x.test"), b64("a http://x.test"), b64("ab http://x.test"), b64("abc http://x.test")], [b64("https://x.test"), "http://"]),
    ("F|wide|base64offset|contains: 'ping'", [base64.b64encode("x ping y".encode("utf-16le")).decode()], [b64("x ping y")]),
    ("F|utf16le|base64: 'ab'", [base64.b64encode("ab".encode("utf-16le")).decode()], [b64("ab")]),
    ("F|utf16be|base64: 'ab'", [base64.b64encode("ab".encode("utf-16be")).decode()], [base64.b64encode("ab".encode("utf-16le")).decode()]),
    ("F|utf16|base64: 'ab'", [base64.b64encode(b"\xff\xfea\x00b\x00").decode()], [base64.b64encode("ab".encode("utf-16le")).decode()]),
    ("F|lt: 5", ["4", "0x4"], ["5", "x", ""]),
    ("F|lte: 5", ["5"], ["6"]),
    ("F|gt: 5", ["6", "0x10"], ["5"]),
    ("F|gte: 1000", ["1000", "2.5e3"], ["999"]),
    ("F: 23", ["23", "0x17"], ["24", "230"]),
    ("F: 0x17", ["0x17", "23"], ["17"]),
    ("F: '23'", ["23"], ["0x17"]),
    ("F: true", ["true", "TRUE"], ["false"]),
    ("F: ''", [""], ["x"]),
    ("F: null", [""], ["x"]),
    # Wildcards and backslashes, as the specification has them.
    ("F: 'a*c'", ["ac", "abbbc", "a\nc"], ["ab"]),
    ("F: 'a?c'", ["abc"], ["ac", "abbc"]),
    ("F: 'a*b*c'", ["a-b-c", "abc"], ["acb"]),
    ("F: 'ab*ab'", ["abab"], ["ab", "aba"]),
    (r"F: 'a\*c'", ["a*c"], ["abc", r"a\*c"]),
    (r"F: 'a\?c'", ["a?c"], ["abc"]),
    (r"F: 'a\\*'", ["a\\", "a\\b"], ["a*"]),
    (r"F: 'a\\\*'", ["a\\*"], ["a\\b", "a*"]),
    (r"F: 'a\b'", [r"a\b"], [r"a\\b"]),
    (r"F: 'a\\b'", [r"a\b"], [r"a\\b"]),
    (r"F: '\\\\srv'", [r"\\srv"], [r"\srv"]),
    (r"F: '\\\srv'", [r"\\srv"], [r"\srv"]),
    ("F|contains: '['", ["a[b"], ["ab"]),
    ("F|contains: 'a?.'", ["ax."], ["axy"]),
]

CONDITIONS = [
    # the condition, and which of the events "a", "b", "c", "ab", "ac", "abc", "" it matches
    ("a or b and c", ["a", "ab", "ac", "abc"]),
    ("(a or b) and c", ["ac", "abc"]),
    ("not a and b", ["b"]),
    ("not (a and b)", ["a", "b", "c", "ac", ""]),
    ("a and not b or c", ["a", "c", "ac", "abc"]),
    ("not not a", ["a", "ab", "ac", "abc"]),
    ("1 of them", ["a", "b", "c", "ab", "ac", "abc"]),
    ("all of them", ["abc"]),
    ("any of them", ["a", "b", "c", "ab", "ac", "abc"]),
    ("1 of s* and not 1 of t*", ["a", "b", "ab"]),
    ("all of s* or t_c", ["c", "ab", "ac", "abc"]),
    ("not 1 of s*", ["c", ""]),
]


@unittest.skipUnless(NEW, "Node 20 or newer is not installed")
class Yaml(unittest.TestCase):
    def test_reads_what_sigma_files_use(self):
        text = """%s
title: 'It''s "quoted"'   # a comment
other: "tab\\there \\x41\\u00e9"
plain: one two
  three

  four
list:
- a
- b: 1
  c: [x, 'y, z', {k: v}]
- - nested
  - on: no
folded: >
  one
  two

  three
    more
  end
literal: |-
  a # not a comment
    b
keep: |+
  k

numbers: [0x1F, 017, 1.5, -2, null, ~, True, "5", 2024-01-02]
empty:
---
second: {a: [1,
  2]}
...
""" % "---"
        docs = node({"do": "yaml", "text": text})[0]["docs"]
        self.assertEqual(len(docs), 2)
        first = docs[0]
        self.assertEqual(first["title"], 'It\'s "quoted"')
        self.assertEqual(first["other"], "tab\there A\u00e9")
        self.assertEqual(first["plain"], "one two three\nfour")
        self.assertEqual(first["list"][:2], ["a", {"b": 1, "c": ["x", "y, z", {"k": "v"}]}])
        self.assertEqual(first["list"][2], ["nested", {"on": "no"}])
        self.assertEqual(first["folded"], "one two\nthree\n  more\nend\n")
        self.assertEqual(first["literal"], "a # not a comment\n  b")
        self.assertEqual(first["keep"], "k\n\n")
        self.assertEqual(first["numbers"], [31, 17, 1.5, -2, None, None, True, "5", "2024-01-02"])
        self.assertIsNone(first["empty"])
        self.assertEqual(docs[1], {"second": {"a": [1, 2]}})

    def test_refuses_the_rest_with_its_line(self):
        for text, part in [
            ("a: &x 1", "anchor"), ("a: *x", "alias"), ("a: !!str 1", "tag"), ("? a\n: b", "? key"), ("a: 1\nb: 2\na: 3", "there twice"),
            ("a: {b: 1, b: 2}", "there twice"), ("<<: {a: 1}", "merge"), ("a:\n\tb: 1", "tab"), ("a: 'x", "never closed"), ("a: [1, 2", "never closed"),
            ("a: b: c", "no quotes"), ("a: - b", "line of its key"), ('a: "\\q"', "escape"), ("%YAML 1.2\n---\na: 1", "directive"),
            ("a: 1\n  b: 2", ""), ("  a: 1\nb: 2", "second value"), ("a: @b", "cannot start"), ("a: \x00", "control"),
        ]:
            with self.subTest(text=text):
                why = node({"do": "read", "text": text})[0]["skipped"][0]["why"]
                self.assertIn("Not valid YAML", why)
                self.assertIn(part, why)
                self.assertRegex(why, r"\(line \d+\)|control")


@unittest.skipUnless(NEW, "Node 20 or newer is not installed")
class Matching(unittest.TestCase):
    def test_every_modifier(self):
        jobs = [run(sel(line), [event({"F": v}) for v in yes + no]) for line, yes, no in MODIFIERS]
        for (line, yes, no), out in zip(MODIFIERS, node(*jobs)):
            with self.subTest(line=line):
                self.assertEqual(out["skipped"], [])
                self.assertEqual([v for v, seen in zip(yes + no, out["seen"]) if seen], yes)

    def test_fields(self):
        one = run([
            sel("A|fieldref: B", title="same"), sel("A|fieldref|startswith: B", title="starts"), sel("A|fieldref|neq: B", title="differs"),
            sel("A|exists: true", title="there"), sel("A|exists: false", title="not there"), sel("A: null", title="nothing"), sel("A: ''", title="empty"),
            sel("a: X", title="name in small letters"), sel("EventID: 7\n    Channel: security\n    Provider_Name: P\n    Computer|startswith: pc.", title="system"),
        ], [event({"A": "x", "B": "X"}), event({"A": "xy", "B": "x"}), event({"B": "x"}, id=7), event({"A": ""})])
        self.assertEqual(node(one)[0]["seen"], [
            ["same", "starts", "there", "name in small letters"], ["starts", "differs", "there"], ["differs", "not there", "nothing", "system"],
            ["differs", "there", "nothing", "empty"],
        ])

    def test_lists_maps_and_keywords(self):
        rules = [
            rule("  sel:\n    - A: 1\n    - B: 2\n      C: 3", title="maps"),
            rule("  sel:\n    - evil\n    - 'bad*thing'", title="words"),
            rule("  sel:\n    '|all':\n      - evil\n      - 4444", title="all words"),
            rule("  sel:\n    Data|contains|all: [HostName=ConsoleHost, Available]", title="unnamed"),
            rule("  sel:\n    NewValue|contains: x\n    SAMUserAccount: y", title="spaces"),
        ]
        out = node(run(rules, [
            event({"A": "1"}), event({"B": "2"}), event({"B": "2", "C": "3"}), event({"Z": "an EVIL one"}), event({"Z": "bad old thing"}),
            event({"Z": "evil", "Y": "port 4444"}), event([(None, "Available"), (None, "HostName=ConsoleHost")]),
            event({"New Value": "x", "SAM User Account": "y"}),
        ]))[0]
        self.assertEqual(out["seen"], [["maps"], [], ["maps"], ["words"], ["words"], ["words", "all words"], ["unnamed"], ["spaces"]])

    def test_conditions(self):
        plain = "  a: {F|contains: a}\n  b: {F|contains: b}\n  c: {F|contains: c}\n  _not: {F|contains: z}"
        ab = "  s_a: {F|contains: a}\n  s_b: {F|contains: b}\n  t_c: {F|contains: c}"
        values = ["a", "b", "c", "ab", "ac", "abc", ""]
        jobs = [run(rule(ab if "s*" in c or "t_c" in c else plain, condition=c), [event({"F": v}) for v in values]) for c, _ in CONDITIONS]
        for (condition, want), out in zip(CONDITIONS, node(*jobs)):
            with self.subTest(condition=condition):
                self.assertEqual(out["skipped"], [])
                self.assertEqual([v for v, seen in zip(values, out["seen"]) if seen], want)
        either = node(run(rule("  a: {F: 1}\n  b: {F: 2}", condition="\n    - a\n    - b"), [event({"F": v}) for v in "123"]))[0]
        self.assertEqual(either["seen"], [["r"], ["r"], []])


@unittest.skipUnless(NEW, "Node 20 or newer is not installed")
class Sources(unittest.TestCase):
    def test_process_creation(self):
        rules = [
            sel("Image|endswith: '\\cmd.exe'\n    ParentImage|endswith: '\\w.exe'\n    CommandLine|contains: whoami\n    ProcessId: 4660\n    ParentProcessId: 100",
                logsource="{product: windows, category: process_creation}", title="both"),
            sel("User: 'FS01\\ann'\n    IntegrityLevel: High\n    LogonId: '0x3e9'", logsource="{category: process_creation, product: windows}", title="who"),
            sel("User: 'NT AUTHORITY\\SYSTEM'", logsource="{product: windows, category: process_creation}", title="system"),
            sel("NewProcessName|endswith: '\\cmd.exe'\n    ProcessId: '0x64'", title="raw"),
        ]
        four = {"SubjectUserSid": "S-1-5-21-1-2-3-1001", "SubjectUserName": "ann", "SubjectDomainName": "FS01", "SubjectLogonId": "0x3e9",
                "NewProcessId": "0x1234", "NewProcessName": "C:\\Windows\\System32\\cmd.exe", "ProcessId": "0x64", "ParentProcessName": "C:\\x\\w.exe",
                "CommandLine": "cmd /c whoami", "MandatoryLabel": "S-1-16-12288", "TargetUserName": "-", "TargetUserSid": "S-1-0-0"}
        one = {"Image": "C:\\Windows\\System32\\cmd.exe", "ParentImage": "C:\\x\\w.exe", "CommandLine": "cmd /c whoami", "ProcessId": "4660",
               "ParentProcessId": "100", "User": "FS01\\ann", "IntegrityLevel": "High", "LogonId": "0x3e9"}
        by_system = {**four, "SubjectUserSid": "S-1-5-18", "SubjectUserName": "FS01$", "SubjectDomainName": "WORKGROUP", "CommandLine": "x"}
        out = node(run(rules, [event(four, id=4688), event(one, channel=SYSMON), event(by_system, id=4688), event(one, id=2, channel=SYSMON)]))[0]
        self.assertEqual(out["seen"], [["both", "who", "raw"], ["both", "who"], ["system", "raw"], []])

    def test_registry(self):
        def of(category, line="TargetObject|endswith: '\\Services\\x\\Start'"):
            return sel(line, logsource=f"{{product: windows, category: {category}}}", title=category)
        rules = [of("registry_event"), of("registry_set"), of("registry_add"), of("registry_delete"), of("registry_rename"),
                 of("registry_set", "TargetObject|startswith: 'HKLM\\System\\CurrentControlSet\\'\n    Details: 'DWORD (0x00000004)'\n    Image|endswith: reg.exe")]
        rules[-1] = rules[-1].replace("title: registry_set", "title: details")
        four = lambda op: event({"ObjectName": "\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\Services\\x", "ObjectValueName": "Start", "OperationType": op,
                                 "NewValueType": "%%1876", "NewValue": "4", "ProcessName": "C:\\Windows\\reg.exe"}, id=4657)
        sys = lambda id, kind: event({"EventType": kind, "TargetObject": "HKLM\\System\\CurrentControlSet\\Services\\x\\Start"}, id=id, channel=SYSMON)
        out = node(run(rules, [four("%%1904"), four("%%1905"), four("%%1906"), sys(13, "SetValue"), sys(12, "CreateKey"), sys(12, "DeleteKey"), sys(14, "RenameKey")]))[0]
        self.assertEqual(out["seen"], [
            ["registry_event", "registry_set", "registry_add", "details"], ["registry_event", "registry_set", "details"], ["registry_event", "registry_delete"],
            ["registry_event", "registry_set"], ["registry_event", "registry_add"], ["registry_event", "registry_delete"], ["registry_event", "registry_rename"],
        ])

    def test_network_and_powershell(self):
        rules = [
            sel("Image|endswith: '\\a.exe'\n    DestinationIp: 203.0.113.9\n    DestinationPort: 443\n    Initiated: 'true'\n    Protocol: tcp", logsource="{product: windows, category: network_connection}", title="net"),
            sel("ScriptBlockText|contains: x", logsource="{product: windows, category: ps_script}", title="script"),
            sel("Payload|contains: x", logsource="{product: windows, category: ps_module}", title="module"),
            sel("Data|contains: x", logsource="{product: windows, category: ps_classic_start}", title="start"),
            sel("Data|contains: x", logsource="{product: windows, category: ps_classic_provider_start}", title="provider"),
            sel("Data|contains: x", logsource="{product: windows, service: powershell-classic}", title="classic"),
            rule("  sel: [x]", logsource="{product: windows}", title="any"),
            # The kernel's name for a drive is taken to be C:, so that a rule's own paths and exceptions can fit.
            sel("Image: 'C:\\a.exe'", logsource="{product: windows, category: network_connection}", title="drive"),
        ]
        net = event({"Application": "\\device\\harddiskvolume2\\a.exe", "Direction": "%%14593", "DestAddress": "203.0.113.9", "DestPort": "443", "Protocol": "6"}, id=5156)
        script = event({"ScriptBlockText": "x"}, id=4104, channel="Microsoft-Windows-PowerShell/Operational")
        core = {**script, "channel": "PowerShellCore/Operational"}
        module = event({"Payload": "x"}, id=4103, channel="Microsoft-Windows-PowerShell/Operational")
        start = event([(None, "x")], id=400, channel="Windows PowerShell")
        provider = event([(None, "x")], id=600, channel="Windows PowerShell")
        out = node(run(rules, [net, script, core, module, start, provider], wants=[["Security", 5156], ["Nothing", 1]]))[0]
        self.assertEqual(out["seen"], [["net", "any", "drive"], ["script", "any"], ["script", "any"], ["module", "any"], ["start", "classic", "any"], ["provider", "classic", "any"]])
        self.assertEqual(out["wants"], [True, True])


@unittest.skipUnless(NEW, "Node 20 or newer is not installed")
class Skipped(unittest.TestCase):
    def test_why_a_rule_is_not_run(self):
        cases = [
            (sel("F: x", logsource="{product: linux, service: auth}"), "other-log", "another kind of log: linux"),
            (sel("F: x", logsource="{category: proxy}"), "other-log", "another kind of log"),
            (sel("F: x", logsource="{product: windows, category: file_access}"), "other-log", "tracing of files"),
            (sel("F: x", logsource="{product: windows, service: nothing}"), "unknown", "does not know which events"),
            (sel("F: x", logsource="{product: windows, category: nothing}"), "unknown", "does not know which events"),
            (sel("F|expand: '%servers%'"), "unknown", "placeholder"),
            (sel("F|sounds_like: x"), "unknown", "modifier that Trawl does not know"),
            (sel("F|minute: 5"), "unknown", "modifier that Trawl does not know"),
            (sel("F: x", condition="sel | count() > 5"), "unknown", "counts events"),
            (rule("  sel: {F: 1}\n  timeframe: 5m"), "unknown", "within a time"),
            ("title: c\ncorrelation: {type: event_count}\n", "unknown", "correlation"),
            ("title: f\nfilter: {condition: x}\nlogsource: {product: windows}\n", "unknown", "filter"),
            ("action: global\ntitle: g\n---\ndetection: {}\n", "unknown", "collection"),
            (sel("F: x", condition="nothing"), "invalid", "not there"),
            (sel("F: x", condition="1 of filter*"), "invalid", "not there"),
            (sel("F: x", condition="sel and (sel"), "invalid", "bracket"),
            (sel("F: x", condition="sel sel"), "invalid", "should not"),
            (rule("  sel: {F: 1}", condition=None), "invalid", "no condition"),
            ("title: t\nlogsource: {product: windows}\n", "invalid", "no detection"),
            (rule("  sel: {}"), "invalid", "empty search"),
            (sel("F: []"), "invalid", "empty list"),
            (sel("F: {a: b}"), "invalid", "list or a map"),
            (sel("F|contains|base64: 'a*'"), "invalid", "wildcards"),
            (sel("F|contains|re: x"), "invalid", "cannot go"),
            (sel("F|i: x"), "invalid", "without |re"),
            (sel("F|cidr: ten"), "invalid", "not an internet address"),
            (sel("F|gt: many"), "invalid", "not a number"),
            (sel("F|re: '(?=a)'"), "regex", "cannot do"),
            (sel("F|re: '(a)\\1'"), "regex", "refers back"),
            (sel("F|re: 'a*+'"), "regex", "never gives back"),
            (sel("F|re: '(((a{900}){900}){900})'"), "regex", "too large"),
            (sel("F|re: '" + "a" * 4100 + "'"), "regex", "longer than"),
            (sel("F: '" + "a" * 9000 + "'"), "limit", "longer than"),
            (sel("F|contains: '?" + "a" * 2000 + "'"), "limit", "longer than"),
            (sel("F: [" + ",".join("a" for _ in range(20001)) + "]"), "limit", "more than 20,000 values"),
            (sel("F: x", condition="sel" + " or sel" * 700), "limit", "longer than 4,000"),
            (sel("F: x", condition="(" * 80 + "sel" + ")" * 80), "invalid", "brackets inside"),
            ("a: " + "[" * 100, "yaml", "too many levels"),
            ("x" * 2000001, "limit", "larger than"),
            ("", "invalid", "no rule"),
        ]
        for (text, kind, part), out in zip(cases, node(*[{"do": "read", "text": t} for t, _, _ in cases])):
            with self.subTest(part=part):
                self.assertEqual(out["rules"], [])
                self.assertEqual(out["skipped"][0]["kind"], kind)
                self.assertIn(part, out["skipped"][0]["why"])

    def test_a_file_of_several_rules(self):
        text = sel("F: x", title="one") + "id: abc\nlevel: High\nauthor: A. Person\nfalsepositives: [Backups]\ntags: [attack.t1059]\n---\n" + sel("F|expand: x", title="two") + "---\n"
        out = node({"do": "read", "name": "my.yml", "text": text})[0]
        self.assertEqual([(r["title"], r["id"], r["level"], r["author"], r["falsepositives"], r["tags"], r["file"]) for r in out["rules"]],
                         [("one", "abc", "high", "A. Person", ["Backups"], ["attack.t1059"], "my.yml")])
        self.assertEqual([(s["name"], s["title"]) for s in out["skipped"]], [("my.yml", "two")])


@unittest.skipUnless(NEW, "Node 20 or newer is not installed")
class Answers(unittest.TestCase):
    """What a rule that found nothing is said to have done."""

    def test_no_log_cannot_partly_and_no_match(self):
        process = "{product: windows, category: process_creation}"
        four = event({"NewProcessName": "C:\\a.exe", "CommandLine": "", "SubjectUserName": "ann"}, id=4688)
        rules = [
            sel("Image|endswith: '\\b.exe'", logsource=process, title="plain"),
            sel("OriginalFileName: b.exe", logsource=process, title="cannot"),
            sel("CommandLine|contains: x", logsource=process, title="no command line"),
            rule("  sel:\n    - Image|endswith: '\\b.exe'\n    - OriginalFileName: b.exe", logsource=process, title="partly"),
            rule("  sel: {Image|endswith: '\\b.exe'}\n  f: {ParentCommandLine: x}", condition="sel and not f", logsource=process, title="exception"),
            sel("Image|endswith: '\\a.exe'", logsource=process, title="matched"),
            sel("Image: x", logsource="{product: windows, category: image_load}", title="no sysmon"),
            sel("EventID: 4625", title="no such event"),
            sel("EventID: 1102", logsource="{product: windows, service: system}", title="no system log"),
            sel("Image|fieldref: ParentImage", logsource=process, title="nothing to compare"),
            sel("EventID: 4624", logsource=process, title="never"),
        ]
        out = node(run(rules, [four, four]))[0]
        by = {t["status"] for t in out["stats"]}
        self.assertEqual(by, {"no match", "cannot", "partly", "matched", "no log"})
        said = dict(zip(["plain", "cannot", "line", "partly", "exception", "matched", "sysmon", "event", "system", "compare", "never"], out["stats"]))
        self.assertEqual((said["plain"]["status"], said["plain"]["looked"], said["plain"]["why"]), ("no match", 2, ""))
        self.assertEqual((said["cannot"]["status"], said["cannot"]["missing"], said["cannot"]["able"]), ("cannot", ["OriginalFileName"], 0))
        self.assertIn("none of the 2 events records OriginalFileName", said["cannot"]["why"])
        self.assertIn("Sysmon's log (event 1) or the Security log (event 4688)", said["cannot"]["why"])
        self.assertEqual((said["line"]["status"], said["line"]["missing"]), ("cannot", ["CommandLine"]))
        self.assertEqual((said["partly"]["status"], said["partly"]["missing"], said["partly"]["able"]), ("partly", ["OriginalFileName"], 2))
        self.assertIn("No match, but", said["partly"]["why"])
        self.assertEqual((said["exception"]["status"], said["exception"]["unfiltered"]), ("no match", ["ParentCommandLine"]))
        self.assertEqual((said["matched"]["status"], said["matched"]["matched"]), ("matched", 2))
        self.assertEqual(said["sysmon"]["status"], "no log")
        self.assertIn("needs Sysmon's log (event 7), which is not in this case", said["sysmon"]["why"])
        self.assertEqual(said["event"]["status"], "no log")
        self.assertIn("has the Security log but no such event", said["event"]["why"])
        self.assertIn("needs the System log (event 1102), which is not in this case", said["system"]["why"])
        self.assertEqual(said["compare"]["status"], "cannot")
        self.assertEqual(said["never"]["status"], "cannot")

    def test_a_logs_own_name_is_not_what_a_rule_waits_for(self):
        # Converted rules name their log, which every event of it has. A rule that also asks for other text is only
        # tried where that text is: one that is never tried cannot be stopped as slow, as one tried on all would be.
        both = rule("  sel:\n    Channel: Security\n    Provider_Name: Microsoft-Windows-Security-Auditing\n    CommandLine|contains: zz", title="named")
        only = sel("Channel: Security", title="only the name")
        events = [event({"CommandLine": "abc"}, provider="Microsoft-Windows-Security-Auditing") for _ in range(20)]
        events.append(event({"CommandLine": "a zz b"}, provider="Microsoft-Windows-Security-Auditing"))
        named = node(run(both, events, tick=1000, budget=3000))[0]
        self.assertEqual((named["stats"][0]["status"], named["stats"][0]["matched"]), ("matched", 1))
        self.assertEqual(node(run(only, events))[0]["stats"][0]["matched"], 21)

    def test_only_some_events_record_it(self):
        process = sel("OriginalFileName: b.exe", logsource="{product: windows, category: process_creation}")
        out = node(run(process, [event({"Image": "a", "OriginalFileName": "a"}, channel=SYSMON), event({"NewProcessName": "a"}, id=4688)]))[0]["stats"][0]
        self.assertEqual((out["status"], out["looked"], out["able"], out["lacking"]), ("partly", 2, 1, [{"field": "OriginalFileName", "events": 1}]))

    def test_cut_text_is_said(self):
        out = node(run(sel("F|re: 'end$'"), [event({"F": "x" * 200000 + "end"}), event({"F": "end" + "x" * 200000})]))[0]
        self.assertEqual(out["seen"], [[], []])
        self.assertEqual((out["stats"][0]["status"], out["stats"][0]["cut"]), ("partly", 2))
        self.assertIn("too long", out["stats"][0]["why"])

    def test_too_slow_is_stopped_and_said(self):
        rules = [sel("F|contains: [" + ",".join(f"q{i}" for i in range(2000)) + "]\n    G|re: 'x'", title="slow"), sel("F|contains: q1", title="quick")]
        events = [event({"F": "q1999", "G": "x"}) for _ in range(20)]
        out = node(run(rules, events, tick=1000, budget=3000))[0]
        slow, quick = out["stats"]
        self.assertEqual(slow["status"], "stopped")
        self.assertIn("too slow", slow["why"])
        self.assertLess(slow["matched"], 20)
        self.assertNotIn("slow", out["seen"][-1])
        self.assertIn(quick["status"], ("matched", "stopped"))


@unittest.skipUnless(NEW, "Node 20 or newer is not installed")
class Hostile(unittest.TestCase):
    def test_patterns_that_would_hang_another_engine(self):
        long = "a" * 100000 + "!"
        cases = [[p, "", long] for p in ("(a+)+$", "(a|a)*c", "(a|aa)+b", ".*.*.*.*=.*", r"(\w+\s?)*$", "([a-z]+)*9")]
        cases += [["(((){1000}){1000}){1000}", "", "x"], [".{1000,}", "", "a" * 999], [".{1000,}", "", "a" * 1000], ["(?i)ab(?-i)c", "", "ABc"]]
        self.assertEqual(node({"do": "regex", "cases": cases})[0], [False, False, False, False, True, False, True, False, True, True])

    def test_same_answers_as_the_browser(self):
        out = node({"do": "regexes", "seed": 11, "patterns": 2500})[0]
        self.assertGreater(out["compared"], 15000)
        self.assertEqual(out["different"], [])

    def test_names_that_javascript_keeps_for_itself(self):
        rules = [rule("  __proto__: {__proto__: x}\n  constructor: {constructor|contains: y, toString: null}", condition="__proto__ and constructor", title="__proto__"),
                 sel("hasOwnProperty|exists: true")]
        out = node(run(rules, [event({"__proto__": "x", "constructor": "y"}), event({"a": "x"})]))[0]
        self.assertEqual((out["skipped"], out["seen"]), ([], [["__proto__"], []]))
        read = node({"do": "read", "text": "__proto__: {a: 1}\ntitle: t\n"}, {"do": "read", "text": sel("F: x", condition="toString")})
        self.assertIn("no detection", read[0]["skipped"][0]["why"])
        self.assertIn("not there", read[1]["skipped"][0]["why"])

    def test_cut_and_changed_files(self):
        text = rule("  sel:\n    Image|endswith: ['\\a.exe', '\\b.exe']\n    CommandLine|contains|windash|all:\n      - ' -x '\n      - \"y\"\n  f:\n    - DestinationIp|cidr: 10.0.0.0/8\n    - Hashes|re|i: 'a(b|c)*[0-9]{2}'\n    - >\n      word",
                    logsource="{product: windows, category: process_creation}", condition="1 of sel* and not all of f*")
        self.assertEqual(node({"do": "read", "text": text})[0]["skipped"], [])
        self.assertEqual(node({"do": "fuzz", "seed": 5, "times": 4000, "text": text})[0]["odd"], [])


@unittest.skipUnless(NEW, "Node 20 or newer is not installed")
class FromALog(unittest.TestCase):
    def test_events_as_the_reader_gives_them(self):
        log = {"channel": SECURITY, "computer": "FS01.example.test", "events": [
            {"id": 4688, "t": 1773445260, "provider": "Microsoft-Windows-Security-Auditing", "data": {
                "NewProcessName": "C:\\Users\\Public\\tool.exe", "CommandLine": "tool.exe --password hunter2", "TokenElevationType": "%%1937"}},
            {"id": 1102, "t": 1773445261, "provider": "Microsoft-Windows-Eventlog", "user": "LogFileCleared",
             "xmlns": "http://manifests.microsoft.com/win/2004/08/windows/eventlog", "data": {"SubjectUserName": "ann"}},
        ]}
        rules = [sel("CommandLine|contains: hunter2\n    TokenElevationType: '%%1937'", logsource="{product: windows, category: process_creation}", title="raw text"),
                 sel("EventID: 1102\n    SubjectUserName: ann\n    Channel: Security", title="cleared")]
        out = node(run(rules, [], log=log))[0]
        self.assertEqual(out["seen"], [["raw text"], ["cleared"]])
        self.assertNotIn("hunter2", json.dumps(out["stats"]))


if __name__ == "__main__":
    unittest.main()
