// Runs docs/evidence/anylog.js on made-up logs for tests/test_evidence_anylog.py.
//   node tests/evidence_anylog.js <the repository> <part>
// Everything here is made up. Outside addresses are from the ranges kept for documents.
"use strict";
const path = require("path");
if (+process.versions.node.split(".")[0] < 20) process.exit(3);
const [root, part] = process.argv.slice(2);
require(path.resolve(root, "docs", "evidence", "anylog.js"));
// The worker gets the reader as text, so it is built that way here too.
const R = new Function("return (" + globalThis.TRAWL_READERS.anylog.toString() + ")()")();

const utf8 = (s) => new TextEncoder().encode(s);
const latin = (s) => Uint8Array.from(s, (c) => c.charCodeAt(0));
const utf16 = (s, mark) => {
  const out = new Uint8Array((s.length + (mark ? 1 : 0)) * 2);
  let p = 0;
  if (mark) { out[p++] = 0xff; out[p++] = 0xfe; }
  for (let i = 0; i < s.length; i++) { out[p++] = s.charCodeAt(i) & 255; out[p++] = s.charCodeAt(i) >> 8; }
  return out;
};
const two = (n) => String(n).padStart(2, "0");
const lines = (...l) => l.join("\n") + "\n";
const WHERE = { name: "made-up.log", path: "made-up.log", folder: "", modified: Date.UTC(2024, 2, 20) / 1000 };
const A = "203.0.113.9", B = "198.51.100.77", C = "2001:db8::5";

const CASES = {
  iso: lines(`2024-03-13 10:00:00,123 INFO Service started on 10.0.0.5`, `2024-03-13 10:00:05,500 ERROR Connection from ${A} failed`,
    "java.lang.IllegalStateException: made up", "    at example.Thing.run(Thing.java:10)", `2024-03-13 10:00:09,000 WARN Retrying ${A}`),
  isoZone: lines(`2024-03-13T10:00:00.5+02:00 one`, `2024-03-13T10:00:01Z two`),
  syslog: lines(`Mar 13 10:00:00 web01 sshd[1201]: Failed password for invalid user admin from ${A} port 50000 ssh2`,
    `Mar 13 10:00:02 web01 sshd[1201]: Accepted password for j.example from ${B} port 50001 ssh2`,
    `Mar 13 10:00:09 web01 kernel: something happened to device 4`, `Mar 14 09:00:00 db01 CRON[88]: (root) CMD (/opt/made-up/backup.sh)`),
  turn: lines("Dec 30 23:00:00 h app: a", "Dec 31 23:59:59 h app: b", "Jan  1 00:00:01 h app: c", "Jan  2 10:00:00 h app: d"),
  s5424: lines(`<34>1 2024-03-13T10:00:00.000Z host7 myapp 4321 ID47 - something went wrong with ${C}`, `<30>1 2024-03-13T10:00:01Z host7 other 1 - - all is well`),
  priority: lines(`<187>Mar 13 10:00:00 fw01 gate: blocked ${A}`, `<190>Mar 13 10:00:01 fw01 gate: allowed ${B}`),
  dmy: lines("05/03/2024 10:00:00 a", "25/03/2024 11:00:00 b"),
  mdy: lines("03/05/2024 10:00:00 a", "03/25/2024 11:00:00 b"),
  unsure: lines("03/05/2024 10:00:00 a", "03/06/2024 11:00:00 b", "03/07/2024 11:00:00 c"),
  half: lines("3/25/2024 1:05:00 PM a", "3/25/2024 12:00:00 AM b"),
  dotted: lines("05.03.2024 10:00:00 a", "06.03.2024 10:00:00 b"),
  named: lines("13-Mar-2024 10:00:00 one", "14-Mar-2024 10:00:00 two"),
  ctime: lines("Wed Mar 13 10:00:00 2024 one", "Thu Mar 14 10:00:00 2024 two"),
  bracket: lines(`${A} - - [13/Mar/2024:10:00:00 +0100] "GET /index.php HTTP/1.1" 200 12`, `${A} - - [13/Mar/2024:10:00:01 +0100] "GET /a HTTP/1.1" 404 12`),
  epoch: lines("1710324000 one thing", "1710324001.250 another thing"),
  millis: lines("1710324000123 one thing", "1710324001999 another thing"),
  audit: lines("type=USER_LOGIN msg=audit(1710324000.123:45): pid=1 uid=0 res=success", "type=USER_END msg=audit(1710324060.000:46): pid=1 uid=0 res=success"),
  filetime: lines("133547976000000000 one", "133547976100000000 two", "133547976200000000 three"),
  noTime: lines("the first thing that happened", `then ${A} came`, "and then it stopped"),
  csv: lines("TimeCreated,EventId,Computer,UserName,SourceIp,Message", `2024-03-13T10:00:00Z,4625,PC1,admin,${A},"Failed, with a comma`, `and a second line"`,
    `2024-03-13T10:05:00Z,4624,PC1,j.example,${B},"Said ""hello"""`),
  tsv: "time\tuser\taction\n2024-03-13 10:00:00\tbob\tlogin\n2024-03-13 10:01:00\tann\tlogout\n",
  semicolons: lines("Datum time;Benutzer;Action", "13.03.2024 10:00:00;bob;login", "14.03.2024 10:00:00;ann;logout"),
  twoColumns: lines("Date,Time,Action,Client IP", `2024-03-13,10:00:00,ALLOW,${A}`, `2024-03-13,10:00:30,BLOCK,${B}`),
  utcColumn: lines("UtcTime,Image,User", "2024-03-13 10:00:00.000,C:\\made\\up.exe,bob", "2024-03-13 10:00:01.000,C:\\made\\two.exe,bob"),
  jsonl: lines(JSON.stringify({ timestamp: "2024-03-13T10:00:00Z", level: "error", host: { name: "srv1" }, client_ip: A, msg: "boom" }),
    JSON.stringify({ timestamp: "2024-03-13T10:00:01Z", level: "info", host: { name: "srv1" }, client_ip: B, msg: "fine" }), "{ this one is damaged"),
  jsonArray: JSON.stringify([{ time: 1710324000, user: "a", action: "x" }, { time: 1710324060, user: "b", action: "y" }]),
  jsonPretty: JSON.stringify([{ time: "2024-03-13T10:00:00Z", action: "a {brace} in text" }, { time: "2024-03-13T11:00:00Z", action: "b" }], null, 2),
  records: JSON.stringify({ Records: [{ eventTime: "2024-03-13T10:00:00Z", eventName: "ConsoleLogin", sourceIPAddress: A, userIdentity: { userName: "bob", arns: ["a", "b"] } },
    { eventTime: "2024-03-13T10:02:00Z", eventName: "CreateUser", sourceIPAddress: A, userIdentity: { userName: "bob" }, requestParameters: { list: [{ k: 1 }] } }] }),
  kv: lines(`date=2024-03-13 time=10:00:00 tz="+0100" devname="FW1" type="traffic" srcip=10.0.0.4 dstip=${A} action="accept"`,
    `date=2024-03-13 time=10:00:05 tz="+0100" devname="FW1" type="traffic" srcip=10.0.0.5 dstip=${B} action="deny" msg="a \\"quoted\\" thing"`),
  logfmt: lines(`ts=2024-03-13T10:00:00Z level=warn component=api msg="slow answer" client=${A}`, `ts=2024-03-13T10:00:01Z level=info component=api msg="ok" client=${B}`),
  w3c: lines("#Version: 1.5", "#Time Format: Local", "#Fields: date time action protocol src-ip dst-ip src-port dst-port", "",
    `2024-03-13 10:00:00 DROP TCP ${A} 10.0.0.2 4444 445`, `2024-03-13 10:00:02 ALLOW TCP 10.0.0.2 ${B} 50000 443`),
  compact: lines("20240313 10:00:00.183 3316 CFAD one", "20240313 10:00:01.000 3316 ADWR two"),
  dhcp: lines("\t\tMicrosoft DHCP Service Activity Log", "", "Event ID  Meaning", "00\tThe log was started.", "10\tA new IP address was leased to a client.", "", "ID,Date,Time,Description,IP Address,Host Name,MAC Address",
    "10,02/05/24,00:00:04,Assign,10.0.0.9,pc.example.test,001122334455", "11,02/05/24,09:10:04,Renew,10.0.0.9,pc.example.test,001122334455"),
  esxi: lines("2024-03-13T10:00:00.000Z In(14) hostd[2100]: all is well", "2024-03-13T10:00:01.000Z Er(163) vpxa[2101]: could not reach it"),
  w3cUtc: lines("#Software: made up", "#Fields: date time c-ip cs-method cs-uri-stem sc-status", `2024-03-13 10:00:00 ${A} GET /a 200`),
};

const summary = (r) => r && { what: r.what, records: r.records, from: r.from, to: r.to, notes: r.notes, events: r.events, lists: r.lists, seen: r.seen, names: r.names };
function whole(text, where, encode) {
  const bytes = (encode || utf8)(text), w = { ...WHERE, ...(where || {}) };
  const r = R.read(bytes, w), looked = R.look(bytes, w);
  return { mine: R.mine(bytes), result: summary(r), view: looked && looked.view({ limit: 100, desc: false }) };
}

const out = {};
if (part === "layouts") {
  for (const [name, text] of Object.entries(CASES)) out[name] = whole(text);
  out.utf16 = whole(CASES.syslog, {}, (s) => utf16(s, true));
  out.utf16Plain = whole(CASES.syslog, {}, (s) => utf16(s, false));
  out.latin = whole(lines("2024-03-13 10:00:00 caf\u00e9 ouvert", "2024-03-13 10:00:01 fin"), {}, latin);
  out.noDate = whole(CASES.syslog, { modified: 0 });
} else if (part === "mine") {
  const not = {
    readme: lines("# A project", "", "It does things. Read on.", "", "## Changes", "2024-03-13 first release, with love", "- one", "- two"),
    shopping: lines("milk", "eggs, two boxes", "bread"),
    shoppingCsv: lines("item,quantity", "milk,2", "eggs,12"),
    dir: lines(" Volume in drive C has no label.", " Directory of C:\\made-up", "", "13/03/2024  10:00    <DIR>          .", "13/03/2024  10:00             1,234 a.txt", "13/03/2024  10:00             5,678 b.exe"),
    dirBare: lines("13/03/2024  10:00             1,234 a.txt", "13/03/2024  10:00             5,678 b.exe", "13/03/2024  10:00    <DIR>          x"),
    ls: lines("total 8", "-rw-r--r-- 1 root root 12 Mar 13 10:00 a", "-rw-r--r-- 1 root root 12 Mar 13 10:00 b"),
    paths: lines("C:\\Users\\a\\one.txt", "C:\\Users\\a\\two.txt", "C:\\Users\\a\\three.txt"),
    fileCsv: lines("Name,Size,Modified", "a.txt,12,2024-03-13 10:00:00", "b.txt,13,2024-03-13 10:00:00"),
    fullName: lines("FullName,Length,LastWriteTime,CreationTime", "C:\\a,1,2024-03-13 10:00:00,2024-03-13 10:00:00", "C:\\b,2,2024-03-13 10:00:00,2024-03-13 10:00:00"),
    mft: lines("EntryNumber,SequenceNumber,InUse,ParentPath,FileName,FileSize,Created0x10,LastModified0x10", "1,1,True,.\\a,b.txt,3,2024-03-13 10:00:00,2024-03-13 10:00:00"),
    body: lines("0|/etc/passwd|12|r/rrw-r--r--|0|0|100|1710324000|1710324000|1710324000|0", "0|/etc/group|13|r/rrw-r--r--|0|0|100|1710324000|1710324000|1710324000|0"),
    source: lines("import os", "def main():", "    started = '2024-03-13 10:00:00'", "    return started", "main()"),
    sql: lines("INSERT INTO t VALUES (1, '2024-03-13 10:00:00');", "INSERT INTO t VALUES (2, '2024-03-13 10:00:01');"),
    ini: lines("[section]", "name=value", "port=80", "path=/tmp/x", "when=never"),
    env: lines("HOST=a", "PORT=1", "USER=b", "MODE=c"),
    html: lines("<!DOCTYPE html>", "<html><body>2024-03-13 10:00:00</body></html>"),
    xml: lines('<?xml version="1.0"?>', "<a>", "<b>2024-03-13 10:00:00</b>", "</a>"),
    packageJson: JSON.stringify({ name: "x", version: "1.0.0", dependencies: { a: "1" } }, null, 2),
    jsonSettings: JSON.stringify([{ name: "a", enabled: true }, { name: "b", enabled: false }]),
    jsonFiles: JSON.stringify([{ name: "a", size: 1, modified: "2024-03-13T10:00:00Z" }, { name: "b", size: 2, modified: "2024-03-13T10:00:00Z" }]),
    oneRecord: JSON.stringify({ name: "x", created: "2024-03-13T10:00:00Z" }),
    prose: lines("Dear all, the meeting went well, and we agreed on a plan.", "Please send your notes, thank you.", "Regards, a colleague"),
    empty: "",
  };
  out.no = Object.fromEntries(Object.entries(not).map(([k, v]) => [k, R.mine(utf8(v))]));
  out.forced = Object.fromEntries(Object.entries(not).map(([k, v]) => [k, R.mine(utf8(v), true)]));
  const binary = Uint8Array.from({ length: 4000 }, (_, i) => (i * 7919 + (i >> 3)) & 255);
  out.binary = [R.mine(binary), R.mine(binary, true), R.read(binary, WHERE), R.look(binary, WHERE)];
  out.yes = Object.fromEntries(Object.entries(CASES).map(([k, v]) => [k, R.mine(utf8(v))]));
} else if (part === "secrets") {
  const secret = (i) => "Zq9" + "xWv" + i + "Kp";
  const S = Array.from({ length: 16 }, (_, i) => secret(i));
  const text = lines(
    `2024-03-13 10:00:00 app: login password=${S[0]} from ${A}`,
    `2024-03-13 10:00:01 app: Authorization: Bearer ${S[1]}abcdef123456`,
    `2024-03-13 10:00:02 app: Cookie: sid=${S[2]}; other=${S[3]}`,
    `2024-03-13 10:00:03 app: Server=db1;User Id=sa;Password=${S[4]};`,
    `2024-03-13 10:00:04 app: fetching https://bob:${S[5]}@example.test/x?access_token=${S[6]}&a=1`,
    `2024-03-13 10:00:05 app: the password is ${S[7]} today`,
    `2024-03-13 10:00:06 app: {"client_secret":"${S[8]}","api_key": "${S[9]}"}`,
    `2024-03-13 10:00:07 app: tool --password ${S[10]} --verbose`,
    `2024-03-13 10:00:08 app: -----BEGIN PRIVATE KEY-----`, `${S[11]}AAAA`, "-----END PRIVATE KEY-----",
    `2024-03-13 10:00:09 app: password=${"0123456789abcdef".repeat(2)} token=deadbeef${S[12]}.exe`);
  const csv = lines("time,user,password,note", `2024-03-13T10:00:00Z,bob,${S[13]},ok`, `2024-03-13T10:00:01Z,ann,${S[14]},ok`);
  const json = JSON.stringify([{ time: "2024-03-13T10:00:00Z", auth: { token: S[15] }, fields: [{ name: "password", value: S[0] }], action: "x" }]);
  const kv = lines(`ts=2024-03-13T10:00:00Z user=bob password="${S[1]} and ${S[2]}" action=login`, `ts=2024-03-13T10:00:01Z user=bob pwd=${S[3]} action=login`);
  const leaks = [];
  for (const [name, body] of Object.entries({ text, csv, json, kv })) {
    const w = { ...WHERE, name: name + ".log" }, r = R.read(utf8(body), w), looked = R.look(utf8(body), w), view = looked.view({ limit: 100 });
    const all = JSON.stringify([r, view]);
    for (const s of S.concat("0123456789abcdef0123456789abcdef")) if (all.includes(s)) leaks.push([name, s, all.slice(Math.max(0, all.indexOf(s) - 120), all.indexOf(s) + 40)]);
  }
  out.leaks = leaks;
  out.kept = R.look(utf8(text), WHERE).view({ limit: 100, desc: false }).rows.map((r) => r.cells[r.cells.length - 1]);
} else if (part === "seen") {
  out.r = whole(lines(
    `2024-03-13 10:00:00 a from ${A} and ${A} again, inside 10.1.2.3, 192.168.0.9, 172.20.1.1, 127.0.0.1, fe80::1, fd00::2`,
    `2024-03-13 10:00:01 version 1.2.3.4 build 5.6.7.8 Chrome/120.0.6099.130 OS 10.0.19041.1 oid 1.3.6.1.4.1.311`,
    `2024-03-13 10:00:02 to [${C}]:443 and ${B}:8080 and ::ffff:${B}`,
    `2024-03-13 10:00:03 ran C:\\made\\tool.exe then helper.PS1 and lib.dll, see www.example.com at 10:00:03`,
    `2024-03-13 10:00:04 MD5 ${"a1b2c3d4".repeat(4)} SHA1 ${"a1b2c3d4".repeat(5)} SHA256 ${"a1b2c3d4".repeat(8)} long ${"a1b2c3d4".repeat(9)}`,
    `2024-03-13 09:00:00 late line ${A} tool.exe`)).result;
} else if (part === "gaps") {
  const make = (extra) => {
    const out = [];
    let t = Date.UTC(2024, 2, 1) / 1000;
    for (let i = 0; i < 600; i++) {
      t += 60 + (extra ? extra(i) : 0);
      out.push(new Date(t * 1000).toISOString().replace(".000", "") + " app: tick " + i);
    }
    return out.join("\n") + "\n";
  };
  const gaps = (t) => R.read(utf8(t), WHERE).events;
  out.steady = gaps(make());
  out.one = gaps(make((i) => (i === 300 ? 3 * 86400 : 0)));
  out.two = gaps(make((i) => (i === 200 ? 2 * 86400 : i === 400 ? 3 * 86400 : 0)));
  out.nightly = gaps(make((i) => (i % 50 === 0 ? 12 * 3600 : 0)));
  out.short = gaps(make((i) => (i === 300 ? 3600 : 0)));
} else if (part === "view") {
  const look = R.look(utf8(CASES.syslog), WHERE);
  const ask = (a) => look.view(a);
  out.all = ask({});
  out.asc = ask({ desc: false }).rows.map((r) => r.cells[0]);
  out.q = ask({ q: "FAILED password" }).total;
  out.host = ask({ filters: { host: ["db01"] } }).total;
  out.program = ask({ filters: { program: ["sshd"] } }).total;
  out.address = ask({ filters: { address: [A] } }).total;
  out.range = ask({ from: Date.UTC(2024, 2, 13, 10, 0, 2) / 1000, to: Date.UTC(2024, 2, 13, 10, 0, 9) / 1000 }).total;
  out.sorted = out.all.columns.map((c) => ask({ sort: c.id, desc: false }).total);
  out.byMessage = ask({ sort: "msg", desc: false }).rows.map((r) => r.cells[r.cells.length - 1][0]);
  out.page = ask({ offset: 1, limit: 2 }).rows.length;
  const csv = R.look(utf8(CASES.csv), WHERE);
  out.csv = { q: csv.view({ q: "second line" }).total, sort: csv.view({ sort: "f1", desc: false }).rows.map((r) => r.cells[1]), none: csv.view({ q: "nothing like this" }).total };
  out.accent = R.look(latin(lines("2024-03-13 10:00:00 caf\u00e9", "2024-03-13 10:00:01 b")), WHERE).view({ q: "caf\u00e9" }).total;
} else if (part === "pieces") {
  const bad = [];
  const cut = (bytes, size) => {
    const log = R.open(WHERE), buffer = new Uint8Array(size);
    // The same buffer is given again and again, as a caller may.
    for (let i = 0; i < bytes.length; i += size) {
      const n = Math.min(size, bytes.length - i);
      buffer.set(bytes.subarray(i, i + n));
      log.push(buffer.subarray(0, n));
    }
    return JSON.stringify(log.end());
  };
  const long = (head, body) => { let s = head; for (let i = 0; i < 1200; i++) s += body(i); return s; };
  const big = {
    bigSyslog: long("", (i) => `Mar 13 10:${two((i / 60) | 0)}:${two(i % 60)} h${i % 3} app[1]: message ${i} from ${A} caf\u00e9\n  and more\n`),
    bigCsv: long("time,action,note\n", (i) => `2024-03-13T10:00:${two(i % 60)}Z,x,"line one ${i}\nline two, with ""quotes"""\n`),
    bigArray: "[" + Array.from({ length: 900 }, (_, i) => JSON.stringify({ time: "2024-03-13T10:00:00Z", action: "a" + i, text: "\u00fc }{ ][ \\\"".repeat(6) })).join(",\n") + "]",
    bigRecords: JSON.stringify({ Records: Array.from({ length: 900 }, (_, i) => ({ eventTime: "2024-03-13T10:00:00Z", eventName: "n" + i, more: { a: [1, 2], b: "x".repeat(80) } })) }),
  };
  const all = { ...CASES, ...big };
  for (const [name, text] of Object.entries(all)) {
    for (const [how, bytes] of [["utf8", utf8(text)], ["utf16", utf16(text, true)]]) {
      const want = JSON.stringify(R.read(bytes, WHERE));
      for (const size of name.startsWith("big") ? [7, 333, 65536, 65537] : [1, 2, 3, 7, 64]) if (cut(bytes, size) !== want) bad.push([name, how, size]);
    }
  }
  out.bad = bad;
  out.big = Object.fromEntries(Object.entries(big).map(([k, v]) => [k, R.read(utf8(v), WHERE).records]));
} else if (part === "damage") {
  let seed = 7;
  const random = (n) => { seed = (seed * 48271) % 2147483647; return seed % n; };
  const odd = ["[", "]", "{", "}", '"', "\\", ",", "\n", " ", "=", "#", "<", ":", "-", ".", "1", "2", "T", "Z", "a"];
  let tried = 0;
  const failed = [];
  const run = (bytes, note) => {
    tried++;
    try {
      R.mine(bytes); R.mine(bytes, true); R.read(bytes, WHERE);
      const l = R.look(bytes, WHERE);
      if (l) for (const c of l.view({}).columns) l.view({ sort: c.id, q: "a" });
    } catch (e) { failed.push([note, String((e && e.stack) || e).slice(0, 400)]); }
  };
  for (const [name, text] of Object.entries(CASES)) {
    const bytes = utf8(text);
    for (let k = 0; k < 40; k++) {
      const cut = bytes.slice(0, 1 + random(bytes.length));
      run(cut, name + " cut");
      const hurt = bytes.slice();
      for (let j = 1 + random(12); j > 0; j--) hurt[random(hurt.length)] = random(2) ? odd[random(odd.length)].charCodeAt(0) : random(256);
      run(hurt, name + " hurt");
    }
  }
  for (let k = 0; k < 100; k++) run(Uint8Array.from({ length: 1 + random(3000) }, () => (random(10) ? odd[random(odd.length)].charCodeAt(0) : random(256))), "noise " + k);
  // Very long lines and very deep nesting.
  const t0 = Date.now();
  for (const piece of ["a", "a=", "password=", "1.", ":", "a.exe ", '"', "[", "{", '{"a":', "0123456789abcdef", "2024-03-13 ", " -p ", "x@", "://", "Mar 13 ", "<", "\\\"", "net use ", "curl -u "]) {
    const long = piece.repeat(Math.ceil(400000 / piece.length));
    run(utf8("2024-03-13 10:00:00 " + long + "\n2024-03-13 10:00:01 b\n"), "long " + piece);
    run(utf8("time,a\n2024-03-13 10:00:00," + long + "\n2024-03-13 10:00:01,b\n"), "long csv " + piece);
    run(utf8('[{"time":"2024-03-13T10:00:00Z","a":1},' + long), "long json " + piece);
  }
  out.tried = tried; out.failed = failed; out.seconds = (Date.now() - t0) / 1000;
  const open = R.read(utf8(lines("time,action,note", '2024-03-13T10:00:00Z,a,"never closed', "2024-03-13T10:00:01Z,b,c", "2024-03-13T10:00:02Z,d,e")), WHERE);
  out.openQuote = open.records;
} else if (part === "secret") {
  const columns = ["Password", "client_secret", "api_token", "api_key", "pin", "password_hash", "hash", "session_cookie"];
  const shown = (text, name) => {
    const bytes = utf8(text), where = { ...WHERE, name, path: name };
    const l = R.look(bytes, where), v = l.view({}), all = JSON.stringify([R.read(bytes, where), v, ...v.columns.map((c) => l.view({ sort: c.id }))]);
    return { shown: all.includes("Hunter2pw"), found: l.view({ q: "Hunter2" }).total, ordinary: l.view({ q: "bob" }).total };
  };
  out.cases = [];
  for (const c of columns) {
    const rows = [0, 1, 2];
    out.cases.push([c, "csv", shown(`timestamp,user,source_ip,status,${c}\n` + rows.map((i) => `2024-03-13 10:0${i}:00,bob,203.0.113.5,fail,Hunter2pw\n`).join(""), "a.csv")]);
    out.cases.push([c, "json", shown(rows.map((i) => JSON.stringify({ time: `2024-03-13T10:0${i}:00Z`, user: "bob", ip: "203.0.113.5", auth_data: { [c]: "Hunter2pw" } }) + "\n").join(""), "a.json")]);
    out.cases.push([c, "kv", shown(rows.map((i) => `time=2024-03-13T10:0${i}:00Z user=bob src=203.0.113.5 ${c}=Hunter2pw\n`).join(""), "a.log")]);
  }
  const plain = utf8("timestamp,user,file_hash,registry_key,key\n" + [0, 1].map((i) => `2024-03-13 10:0${i}:00,bob,0123456789abcdef0123456789abcdef,HKLM\\Software\\Example,${i + 1}\n`).join(""));
  out.kept = R.look(plain, WHERE).view({}).rows[0].cells.slice(1);
  const said = (l) => { const bytes = utf8(`timestamp,user,message\n2024-03-13 10:00:00,bob,"${l}"\n2024-03-13 10:00:01,bob,"${l}"\n`); return JSON.stringify([R.read(bytes, WHERE), R.look(bytes, WHERE).view({})]); };
  out.passwords = ["curl -ubackup:Hunter2pw https://example.com/", "curl backup:Hunter2pw@files.example.com/a", "ftpput -u backup -p Hunter2pw 192.0.2.5 a b", "smbclient -U backup%Hunter2pw //192.0.2.5/share", "echo Hunter2pw | sudo -S true"].filter((l) => said(l).includes("Hunter2"));
  out.address = said("mail SMTP:someone@example.com; date -u +%H:%M").includes("hidden");
} else if (part === "speed") {
  const MB = +process.argv[4] || 20, chunk = [];
  for (let i = 0; i < 2000; i++) chunk.push(i % 3 ? `Mar 13 10:${two((i / 60) | 0)}:${two(i % 60)} web01 sshd[${i}]: Failed password for invalid user admin from 203.0.113.${i % 250} port ${50000 + i} ssh2` : `Mar 13 10:${two((i / 60) | 0)}:${two(i % 60)} web01 app[1]: ran /opt/made-up/job${i}.sh and the answer was fine`);
  const block = utf8(chunk.join("\n") + "\n"), times = Math.ceil((MB * 1e6) / block.length), bytes = new Uint8Array(block.length * times);
  for (let i = 0; i < times; i++) bytes.set(block, i * block.length);
  let t = Date.now();
  const r = R.read(bytes, WHERE);
  out.read = (Date.now() - t) / 1000;
  t = Date.now();
  const l = R.look(bytes, WHERE);
  l.view({});
  out.look = (Date.now() - t) / 1000;
  t = Date.now();
  l.view({ q: "answer was fine", filters: { program: ["app"] } });
  out.search = (Date.now() - t) / 1000;
  out.records = r.records; out.lines = 2000 * times; out.mb = bytes.length / 1e6;
}
process.stdout.write(JSON.stringify(out), () => process.exit(0));
