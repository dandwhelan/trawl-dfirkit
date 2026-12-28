// Runs docs/evidence/antivirus.js on made-up logs. tests/test_evidence_antivirus.py runs this and checks what it says.
"use strict";
const [repo, part] = process.argv.slice(2);
if (+process.versions.node.split(".")[0] < 20) process.exit(3);
const path = require("path");
global.window = {};
require(path.resolve(repo, "docs/evidence/antivirus.js"));
require(path.resolve(repo, "docs/evidence/antivirus.make.js"));
const reader = window.TRAWL_READERS.antivirus;
// The reader has to stand alone: it is put into the worker as text.
const R = new Function("return (" + reader.toString() + ")()")();
const make = window.TRAWL_MAKERS.antivirus();

const T0 = Date.parse("2026-03-07T00:00:00Z") / 1000;
const SHA = "ab".repeat(32), SHA1 = "cd".repeat(20);
const where = (name) => ({ path: "logs\\" + name, folder: "logs", name, size: 0, user: "", created: 0, modified: T0 + 86400 });
const read = (bytes, name) => R.read(bytes, where(name || "a.log"));
const win = "C:\\Users\\sam\\Downloads\\sample.exe", nix = "/home/sam/sample.bin";

const WRITERS = ["symantec", "symantecSecurity", "symantecManager", "sophos", "mcafee", "endpointSecurity", "trend", "clamscan", "clamd", "removalTool", "virlog", "malwarebytes", "eset", "sophosCentral", "bitdefender", "trellix", "trellixXml", "crowdstrike", "sentinel", "cortex", "carbonBlack", "cisco", "visionOne", "cylance", "withsecure"];

function formats() {
  const out = {};
  for (const w of WRITERS) {
    const file = /^clam/.test(w) ? nix : win;
    const given = (done, t) => [{ t: t || "12:00:00", name: "Trojan.Example", file, done, hash: w === "virlog" || w === "sentinel" ? SHA1 : SHA }];
    const one = {};
    for (const done of ["stopped", "left", ""]) {
      const bytes = make[w](given(done));
      const r = read(bytes, w);
      one[done || "unsaid"] = r && r.events.map((e) => ({ kind: e.kind, name: e.name, file: e.file, done: e.done, level: e.level, what: e.what, hash: e.hash, local: !!e.local, t: e.t - T0, count: e.count }));
      if (done === "stopped") one.mine = R.mine(bytes.subarray(0, 65536));
    }
    // An ordinary day.
    const quiet = w === "trend" || w === "virlog" || w === "malwarebytes" || w === "cortex" ? null : read(make[w]([]), w);
    one.quiet = quiet ? quiet.events.length : 0;
    out[w] = one;
  }
  return out;
}

function more() {
  const out = {};
  // The same threat in several files of one folder is one matter; one left among them makes it left.
  const r = read(make.clamd([{ t: "01:00:00", name: "Win.Trojan.Example-1", file: "/srv/a/one" }, { t: "01:05:00", name: "Win.Trojan.Example-1", file: "/srv/a/two" }, { t: "02:00:00", name: "Win.Trojan.Example-1", file: "/srv/b/one" }]), "clamd.log");
  out.folders = r.events.map((e) => [e.file, e.count, e.first - T0, e.t - T0, e.detail]);
  const mixed = read(make.eset([{ t: "01:00:00", file: "C:\\a\\one.exe", done: "stopped" }, { t: "01:01:00", file: "C:\\a\\two.exe", done: "left" }]), "eset.log");
  out.mixed = mixed.events.map((e) => [e.done, e.count]);
  const levels = ["HackTool:Win32/Mimikatz", "Ransom.Example", "Backdoor.Example", "PHP.Webshell-1", "Trojan.Gen.2", "PUA.Win.Example", "Adware.Example", "Eicar-Test-Signature", "Tracking Cookie"];
  out.levels = levels.map((name) => read(make.eset([{ name }]), "eset.log").events.find((e) => e.kind === "av-found").level);
  const off = {};
  for (const w of ["symantec", "sophos", "sophosCentral", "bitdefender", "sentinel", "withsecure"]) off[w] = read(make[w]([{ off: true, who: "sam" }]), w).events.map((e) => e.kind);
  out.off = off;
  const signin = {};
  for (const w of ["symantecManager", "eset", "trellix", "crowdstrike", "sentinel", "carbonBlack", "visionOne", "cylance"]) signin[w] = read(make[w]([{ t: "03:00:00", signin: "failed", who: "admin" }]), w).events.map((e) => [e.kind, e.what, e.who, e.level]);
  out.signin = signin;
  out.action = read(make.crowdstrike([{ action: true, who: "admin" }]), "c.json").events.map((e) => [e.kind, e.machine]);
  const attack = read(make.symantecSecurity([{ name: "Web Attack: Example", host: "203.0.113.66" }]), "seclog.log");
  out.attack = { events: attack.events.map((e) => [e.kind, e.name, e.host, e.done]), seen: attack.seen.map((s) => [s.ip, s.refused]) };
  const sav = read(make.sophos([{ t: "04:00:00" }]), "SAV.txt");
  out.facts = sav.machine.map((m) => m.value);
  out.notes = sav.notes;
  return out;
}

function secrets() {
  const said = ["password=hunter2secret", "token: abcd1234efgh", "https://sam:p4ssw0rd@example.com/x?key=qqqqsecret", "net user backup Summer2026! /add", "licence key ABCDE-FGHIJ-KLMNO-PQRST-UVWXY", '"api_key": "zzzzsecretzzzz"'].join(" ");
  const NEEDLES = ["hunter2secret", "abcd1234efgh", "p4ssw0rd", "qqqqsecret", "Summer2026!", "FGHIJ-KLMNO", "zzzzsecretzzzz"];
  const files = [
    ["crowdstrike", new TextEncoder().encode(JSON.stringify({ metadata: { eventType: "DetectionSummaryEvent", eventCreationTime: T0 * 1000 }, event: { DetectName: "Example", ComputerName: "PC", CommandLine: "cmd.exe /c " + said, DetectDescription: said, FileName: "cmd.exe", password: "hunter2secret" } }) + "\n")],
    ["sophos", make.sophos([{ name: "Troj/Example", file: "C:\\x\\a.exe " }])],
    ["mcafee", make.mcafee([{ who: "sam", name: "Example " + said.replace(/"/g, "") }])],
    ["symantecManager", make.symantecManager([{ who: said.replace(/,/g, " "), name: "Example" }])],
  ];
  const out = [];
  for (const [w, bytes] of files) {
    const extra = new TextEncoder().encode("password=hunter2secret token: abcd1234efgh\n");
    const all = w === "sophos" ? bytes : new Uint8Array([...bytes, ...extra]);
    const r = read(all, w), v = R.look(all, where(w)).view({ limit: 1000 });
    const text = JSON.stringify(r) + JSON.stringify(v);
    out.push([w, NEEDLES.filter((n) => text.includes(n))]);
  }
  return out;
}

// The same log as a British and an American machine writes it.
function dates() {
  const line = (day) => `${day}\t9:12:44\tDeleted \tEXAMPLE\\sam\tC:\\Windows\\explorer.exe\tC:\\Temp\\one-${day.replace(/\W/g, "")}.exe\tExample.One (Trojan)`;
  const told = (...days) => { const r = read(new TextEncoder().encode(days.map(line).join("\r\n") + "\r\n"), "OnAccessScanLog.txt"); return [r.events.map((e) => new Date(e.t * 1000).toISOString().slice(0, 10)).pop(), r.notes.filter((n) => /day first/.test(n)).length]; };
  return { over: told("28/02/2026", "04/03/2026"), american: told("02/28/2026", "03/04/2026"), order: told("09/03/2026", "10/03/2026", "01/04/2026"), american_order: told("03/09/2026", "03/10/2026", "04/01/2026"), nothing: told("03/04/2026"), dots: told("03.04.2026") };
}

function look() {
  const bytes = make.eset([{ t: "01:00:00", name: "Trojan.One", done: "stopped" }, { t: "02:00:00", name: "Trojan.Two", done: "left", file: "C:\\b\\two.exe" }]);
  const v = R.look(bytes, where("eset.log"));
  const all = v.view({});
  return { columns: all.columns.map((c) => c.id), total: all.total, first: all.rows[0].cells.slice(1, 6), found: v.view({ q: "trojan.two" }).total,
    left: v.view({ filters: { done: ["left"] } }).rows.map((r) => r.cells[3]), filters: all.filters.map((f) => f.id), up: v.view({ sort: "name", desc: false, filters: { kind: ["found"] } }).rows.map((r) => r.cells[3]) };
}

function damaged() {
  const out = { threw: [], pieces: [], claimed: [], knows: [], slow: [] };
  const tries = [new Uint8Array(0), new Uint8Array([0]), new Uint8Array(70000), Uint8Array.from({ length: 70000 }, (_, i) => (i * 7919) & 255)];
  const hostile = ["{".repeat(200000), '{"a":'.repeat(50000), "[" + "{},".repeat(50000), ",".repeat(300000), "<;>".repeat(100000), "A".repeat(500000), "000000000000,5,2,1,".repeat(20000), "CEF:0|Bitdefender|" + "a=".repeat(100000), "<EPOEvent>" + "<a>".repeat(100000), "Event Type: " + ", A: ".repeat(100000), "password=".repeat(20000), "/".repeat(100000) + ": x FOUND", "Symantec Risk name: ".repeat(20000), "\t".repeat(100000), "-> ".repeat(100000), "a-".repeat(100000) + "password"];
  for (const h of hostile) tries.push(new TextEncoder().encode(h + "\n"));
  for (const w of WRITERS) { const b = make[w]([{}]); tries.push(b.subarray(0, b.length >> 1), b.subarray(b.length >> 2)); }
  tries.forEach((b, n) => {
    const at = Date.now();
    try { R.read(b, where("x.log")); R.mine(b.subarray(0, 65536)); const v = R.look(b, where("x.log")); if (v) v.view({ q: "x" }); } catch (e) { out.threw.push(n + " " + e.message); }
    if (Date.now() - at > 5000) out.slow.push([n, Date.now() - at]);
  });
  for (const w of WRITERS) {
    const b = make[w]([{ t: "05:00:00", name: "Trojan.Example", file: /^clam/.test(w) ? nix : win }]);
    const whole = JSON.stringify(R.read(b, where("x.log")));
    for (const size of [1, 7, 100, 4096]) {
      const log = R.open(where("x.log")), piece = new Uint8Array(size);
      // The same piece is used again, as a caller may.
      for (let i = 0; i < b.length; i += size) { const n = Math.min(size, b.length - i); piece.set(b.subarray(i, i + n)); log.push(piece.subarray(0, n)); }
      if (JSON.stringify(log.end()) !== whole) out.pieces.push(w + " " + size);
    }
  }
  const others = [
    "Mar  7 10:00:00 host sshd[100]: Accepted password for sam from 198.51.100.4 port 50000 ssh2\n",
    '10.0.0.5 - - [07/Mar/2026:10:00:00 +0000] "GET /x HTTP/1.1" 200 100\n',
    "#Software: Microsoft Internet Information Services 10.0\n#Fields: date time s-ip cs-method\n",
    "date=2026-03-07 time=10:00:00 devname=fw type=traffic srcip=10.0.0.5 dstip=203.0.113.4 action=accept\n",
    '{"timestamp":"2026-03-07T10:00:00","event_type":"alert","src_ip":"10.0.0.5","alert":{"signature":"ET MALWARE Example"}}\n',
    '{"eventVersion":"1.08","eventSource":"signin.amazonaws.com","eventName":"ConsoleLogin"}\n',
    "03/07-10:00:00.000001  [**] [1:1:1] Example [**] [Priority: 1] {TCP} 10.0.0.5:1 -> 203.0.113.4:443\n",
    "2026-03-07 10:00:00 ERROR something failed: path /var/lib/x not found\n",
    "name,threat,file\nnobody,none,nothing\n",
  ];
  others.forEach((o, n) => { if (R.mine(new TextEncoder().encode(o))) out.claimed.push(n); });
  const yes = ["C:\\ProgramData\\Sophos\\Sophos Anti-Virus\\Logs\\SAV.txt", "sav.txt", "x\\OnAccessScanLog.txt", "AccessProtectionLog.txt", "a\\ThreatPrevention_Activity.log", "pccnt35.log", "C:\\Windows\\Debug\\mrt.log", "virlog.dat", "var\\log\\clamav\\clamav.log", "ProgramData\\Symantec\\Symantec Endpoint Protection\\14\\Data\\Logs\\AV\\03072026.Log", "ProgramData\\Malwarebytes\\MBAMService\\ScanResults\\a.json"];
  const no = ["auth.log", "syslog.log", "seclog.log", "03072026.log", "x\\scanresults\\a.json", "activity.log", "notes.txt", "my-sav.txt.bak", "Logs\\tralog.log"];
  out.knows = [yes.filter((p) => !R.knows(p.toLowerCase())), no.filter((p) => R.knows(p.toLowerCase()))];
  return out;
}

// A log with the newest line first, read by the order its lines go in.
function newest() {
  const line = (day) => `${day}\t9:12:44\tDeleted \tEXAMPLE\\sam\tC:\\Windows\\explorer.exe\tC:\\Temp\\${day.replace(/\W/g, "")}\\one.exe\tExample.One (Trojan)`;
  const told = (...days) => read(new TextEncoder().encode(days.map(line).join("\r\n") + "\r\n"), "OnAccessScanLog.txt").events.map((e) => new Date(e.t * 1000).toISOString().slice(0, 10)).sort();
  return { day: told("02/04/2026", "12/03/2026", "11/03/2026", "10/03/2026"), month: told("04/02/2026", "03/12/2026", "03/11/2026", "03/10/2026") };
}

const parts = { newest, formats, more, dates, secrets, look, damaged };
const text = JSON.stringify(parts[part]());
process.stdout.write(text, () => process.exit(0));
