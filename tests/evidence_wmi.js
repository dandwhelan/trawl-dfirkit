// Runs docs/evidence/wmi.js in Node. Usage: node evidence_wmi.js <repo> <folder to write a made-up file to>
"use strict";
const assert = require("assert");
const fs = require("fs"), path = require("path"), [root, to] = process.argv.slice(2), docs = path.resolve(root, "docs", "evidence");
require(path.join(docs, "wmi.js"));
require(path.join(docs, "wmi.make.js"));
const source = globalThis.TRAWL_READERS.wmi;
const reader = new Function("return (" + source.toString() + ")()")(); // as the worker gets it
const make = globalThis.TRAWL_MAKERS.wmi();

const when = "SELECT * FROM __InstanceModificationEvent WITHIN 60 WHERE TargetInstance ISA \"Win32_LocalTime\" AND TargetInstance.Hour = 1";
const subs = [
  { filter: "Example Nightly", query: when, type: "CommandLineEventConsumer", name: "Example Backup", template: "\"C:\\Program Files\\Example Backup\\backup.exe\" /nightly", directory: "C:\\Program Files\\Example Backup", t: 1700000000 },
  { filter: "Example Script Filter", query: when, type: "ActiveScriptEventConsumer", name: "Example Script", engine: "VBScript", script: "WScript.Echo \"Example backup finished\"", t: 1700000100 },
  { filter: "Example Log Filter", query: when, type: "LogFileEventConsumer", name: "Example Log", file: "C:\\Example\\backup.log", text: "done", t: 1700000200 },
  { filter: "Example Mail Filter", query: when, type: "SMTPEventConsumer", name: "Example Mail", server: "mail.example.test", to: "ops@example.test", subject: "Backup", t: 1700000300 },
  { filter: "SCM Event Log Filter", query: "select * from MSFT_SCMEventLogEvent", type: "NTEventLogEventConsumer", name: "SCM Event Log Consumer", source: "Service Control Manager", t: 1600000000 },
  { filter: "Example Alone", query: when, only: ["filter"], type: "CommandLineEventConsumer", name: "x" },
];
const file = make.repository(subs);
const out = reader.read(file, {});
assert(out, "read");
assert.strictEqual(out.standing.length, 5);
const by = Object.fromEntries(out.standing.map((s) => [s.name, s]));
assert.strictEqual(by["Example Backup"].command, subs[0].template);
assert.strictEqual(by["Example Backup"].directory, subs[0].directory);
assert.strictEqual(by["Example Backup"].query, when);
assert.strictEqual(by["Example Backup"].t, 1700000000);
assert.strictEqual(by["Example Backup"].live, null);
assert.strictEqual(by["Example Script"].script, subs[1].script);
assert(by["Example Log"].says.includes("backup.log") && by["Example Mail"].says.includes("ops@example.test"));
assert.strictEqual(by["SCM Event Log Consumer"].own, true);
assert.strictEqual(out.standing.filter((s) => s.own).length, 1);
assert.strictEqual(out.events.length, 4);
assert.strictEqual(out.lists[0].rows.length, 6);
assert(out.events.every((e) => e.kind === "wmi" && e.t > 0 && e.who.startsWith("S-1-5-21-")));

// Windows' own name with something else behind it is not Windows' own
const fake = reader.read(make.repository([{ ...subs[4], source: "Example Source" }]), {});
assert.strictEqual(fake.standing[0].own, false);

// XP hashes, letters outside Latin-1, a leftover, and a password that must not come out
assert.strictEqual(reader.read(make.repository(subs, { xp: true }), {}).standing.length, 5);
assert.strictEqual(reader.read(make.repository([{ ...subs[0], name: "Exemple 例" }]), {}).standing[0].name, "Exemple 例");
assert.strictEqual(reader.read(make.repository([{ ...subs[0], unlisted: true }]), {}).standing[0].live, false);
const secret = reader.read(make.repository([{ ...subs[0], template: "backup.exe --password=Hunter2example" }]), {});
assert(!JSON.stringify(secret).includes("Hunter2example"));

// a script over several pages, and one cut off by a page of its own kind
const long = make.repository([{ ...subs[1], script: "' example line\r\n".repeat(2000) }]);
const big = reader.read(long, {});
assert.strictEqual(big.standing[0].script.length, 4001);
assert(big.notes.some((n) => n.includes("more than one page")));

// in pieces
function pieces(bytes, size) {
  const r = reader.open({});
  for (let i = 0; i < bytes.length; i += size) r.push(bytes.slice(i, i + size));
  return r.end();
}
for (const size of [1, 7, 4095, 8191, 8193, 100003]) assert.deepStrictEqual(pieces(file, size), out, "pieces of " + size);
// past the point where open() starts letting go of what it has read
const wideFile = new Uint8Array(12 << 20);
wideFile.set(file, 0);
for (let p = 1; p < 6; p++) wideFile.set(make.repository([{ ...subs[0], name: "Far " + p, filter: "Far filter " + p }]), p * (1 << 20) * 2 - 8192);
const whole = reader.read(wideFile, {});
assert.strictEqual(whole.standing.length, 10);
for (const size of [65537, 1000003, 5 << 20]) assert.deepStrictEqual(pieces(wideFile, size), whole, "large, pieces of " + size);

// look
const view = reader.look(file, {}).view({});
assert.strictEqual(view.total, 16);
assert.strictEqual(reader.look(file, {}).view({ filters: { kind: ["Binding"] } }).total, 5);
assert.strictEqual(reader.look(file, {}).view({ q: "backup.log" }).total, 1);

// cut off anywhere, damaged, random
for (let n = 0; n <= file.length; n += 97) { reader.read(file.subarray(0, n), {}); }
let seed = 7;
const rnd = () => (seed = (Math.imul(seed, 48271) >>> 0) % 2147483647);
for (let i = 0; i < 400; i++) {
  const bad = file.slice();
  for (let k = 0; k < 200; k++) bad[rnd() % bad.length] = rnd() & 255;
  for (let k = 0; k < 8; k++) { const at = rnd() % (bad.length - 4); bad.fill(255, at, at + 4); }
  reader.read(bad, {});
}
const noise = new Uint8Array(1 << 20);
for (let i = 0; i < noise.length; i++) noise[i] = rnd() >> 7;
assert.strictEqual(reader.read(noise, {}), null);
assert.strictEqual(pieces(noise, 12345), null);
assert.strictEqual(reader.look(noise, {}), null);
for (const n of [0, 1, 100, 8192]) assert.strictEqual(reader.read(new Uint8Array(n), {}), null);

// time on 100 MB: a repository repeated, then letters and zeros, the worst case for the search
function time(label, bytes) {
  const t0 = Date.now();
  reader.read(bytes, {});
  console.log(label, Date.now() - t0, "ms");
}
const huge = new Uint8Array(100 << 20);
for (let p = 0; p + file.length <= huge.length; p += 1 << 20) huge.set(file, p);
time("100 MB, mostly empty with 100 copies:", huge);
for (let i = 0; i < huge.length; i += 2) { huge[i] = 65; huge[i + 1] = 0; }
time("100 MB of UTF-16 letters:", huge);
for (let i = 0; i < huge.length; i++) huge[i] = (i * 2654435761) >>> 24;
time("100 MB of mixed bytes:", huge);
console.log("all passed");

fs.writeFileSync(path.join(to, "OBJECTS.DATA"), file);
fs.writeFileSync(path.join(to, "own.DATA"), make.repository([subs[4]]));
