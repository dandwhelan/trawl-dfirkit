// Runs docs/evidence/defender.js in Node. Usage: node evidence_defender.js <repo> <folder to write the made-up files to>
// Made-up records written by defender.make.js and read back by defender.js, then cut, broken and random bytes.
"use strict";
const assert = require("assert");
const fs = require("fs"), path = require("path"), [root, to] = process.argv.slice(2), docs = path.resolve(root, "docs", "evidence");
require(path.join(docs, "defender.js"));
require(path.join(docs, "defender.make.js"));
require(path.join(docs, "evtx.js"));
require(path.join(docs, "evtx.make.js"));
const source = globalThis.TRAWL_READERS.defender;
const D = new Function("return (" + source.toString() + ")()")(); // as the worker gets it
const make = globalThis.TRAWL_MAKERS.defender();

const ID = "11111111-2222-3333-4444-555555555555", SHA = "ab".repeat(32), FOUND = 1773358800;
const file = "C:\\Users\\j.example\\Downloads\\madeup.exe";
const spec = {
  id: ID, threat: 2147000001, name: "Example:Win32/Madeup.A", severity: 5, category: 37, status: 3, found: FOUND, changed: FOUND + 20,
  user: "WS01\\j.example", process: "C:\\Windows\\explorer.exe", source: 3, origin: 1, execution: 1,
  things: [{ kind: "file", where: file, sha256: SHA, sha1: "cd".repeat(20), md5: "ef".repeat(16), size: 51200 },
    { kind: "runkey", where: "HKCU@S-1-5-21-1-2-3-1001\\SOFTWARE\\EXAMPLE\\RUN\\\\madeup" }],
};
const where = (size) => ({ path: "x/" + ID, folder: "x", name: ID, size, user: "", created: 0, modified: 0 });
const bytes = make.detection(spec);
assert.deepStrictEqual(make.detection(spec), bytes);

// ---- round trip
const r = D.read(bytes, where(bytes.length));
assert.strictEqual(r.what, "Defender detection record");
assert.ok(!r.notes, String(r.notes));
assert.strictEqual(r.events.length, 2);
const [found, acted] = r.events;
assert.deepStrictEqual([found.t, found.kind, found.what, found.who, found.path, found.ref], [FOUND, "defender-found", "Defender found a threat", "WS01\\j.example", file, "{" + ID + "}"]);
assert.deepStrictEqual([acted.t, acted.what], [FOUND + 20, "Defender acted on a threat"]);
assert.ok(found.detail.startsWith("Example:Win32/Madeup.A, Severe, Trojan Dropper, by C:\\Windows\\explorer.exe, set to run by HKCU@"), found.detail);
assert.ok(found.detail.endsWith("SHA-256 " + SHA), found.detail);
assert.ok(acted.detail.includes("action: Quarantine"), acted.detail);
assert.deepStrictEqual([r.from, r.to], [FOUND, FOUND + 20]);

const view = D.look(bytes, where(bytes.length)).view({});
const said = Object.fromEntries(view.rows.map((x) => [x.cells[0], x.cells[1]]));
assert.strictEqual(said.Status, "Quarantined");
assert.strictEqual(said["Detected: file"], file);
assert.ok(view.rows.find((x) => x.cells[0] === "Detected: file").more.some((m) => m.label === "MD5" && m.value === "ef".repeat(16)));
assert.strictEqual(D.look(bytes, where(1)).view({ q: "madeup.exe" }).total, 1);

// A number with no word is given as it is, and no action is claimed for it.
const odd = D.read(make.detection({ ...spec, severity: 9, category: 99, status: 77 }), where(0));
assert.strictEqual(odd.events.length, 1);
assert.ok(/severity 9, category 99, status 77/.test(odd.events[0].detail), odd.events[0].detail);
// Allowed is something that was done, and a failure is told as one.
const second = (status) => { const e = D.read(make.detection({ ...spec, status }), where(0)).events[1]; return e && e.what + "|" + /action: [^,]+/.exec(e.detail)[0]; };
assert.deepStrictEqual([1, 5, 103].map(second), [undefined, "Defender acted on a threat|action: Allow", "Defender could not act on a threat|action: Quarantine"]);

// A behaviour has no file: the process is the path. An archive gives the archive and what was inside.
const behaved = D.read(make.detection({ ...spec, things: [{ kind: "behavior", where: "pid:4242:100", context: { entities: [{ type: 1, pid: 4242, imagepath: "C:\\Temp\\madeup.exe" }] } }] }), where(0));
assert.strictEqual(behaved.events[0].path, "C:\\Windows\\explorer.exe");
const packed = D.read(make.detection({ ...spec, things: [{ kind: "containerfile", where: "C:\\Temp\\a.zip" }, { kind: "file", where: "C:\\Temp\\a.zip->b.exe" }] }), where(0));
assert.strictEqual(packed.events[0].path, "C:\\Temp\\a.zip");
assert.ok(packed.events[0].detail.includes("inside it: b.exe"), packed.events[0].detail);

// A password in a command line is not given back.
const secret = make.detection({ ...spec, things: [{ kind: "cmdline", where: "C:\\Tools\\madeup.exe -password Sw0rdfish-example" }] });
assert.ok(!JSON.stringify(D.read(secret, where(0))).includes("Sw0rdfish"));
assert.ok(!JSON.stringify(D.look(secret, where(0)).view({})).includes("Sw0rdfish"));

// ---- other bytes, cut files, broken files, random bytes
assert.strictEqual(D.read(new Uint8Array(0), where(0)), null);
assert.strictEqual(D.read(new TextEncoder().encode("MZ".repeat(200)), where(400)), null);

const plain = (e) => e instanceof Error && e.constructor === Error && /^[A-Z][^\n]*\.$/.test(e.message);
let slowest = 0, tried = 0;
function attempt(b) {
  const began = Date.now();
  tried++;
  let out = null;
  try {
    out = D.read(b, where(b.length));
    const l = D.look(b, where(b.length));
    if (l) l.view({ q: "a", sort: "value", desc: true });
  } catch (e) { assert.ok(plain(e), e.stack); }
  slowest = Math.max(slowest, Date.now() - began);
  if (out) for (const e of out.events) assert.ok(e.t > 0 && e.kind === "defender-found" && e.what);
  return out;
}
const rich = make.detection({ ...spec, things: [...spec.things, { kind: "behavior", where: "pid:1:2", context: { entities: [{ type: 1, pid: 1, imagepath: "C:\\x.exe" }] } }] });
for (let n = 0; n < rich.length; n++) {
  const out = attempt(rich.slice(0, n));
  if (out && n < rich.length - 112) assert.ok(out.notes, "a cut file at " + n + " says nothing");
}
let seed = 12345;
const next = () => (seed = (Math.imul(seed, 1103515245) + 12345) >>> 0) >>> 8;
for (let i = 0; i < 2000; i++) attempt(Uint8Array.from({ length: next() % 4000 }, () => next() & 255));
for (let i = 0; i < 2000; i++) { const b = Uint8Array.from(rich); for (let k = 0; k < 1 + (next() % 8); k++) b[0x54 + (next() % (b.length - 0x54))] = [0, 1, 255, 127, next() & 255][next() % 5]; attempt(b); }
for (let i = 0; i < 500; i++) { const b = Uint8Array.from(rich); for (let o = 0x54 + (next() % 800); o < b.length; o++) b[o] = next() & 255; attempt(b); }
for (let o = 0x54; o + 4 <= rich.length; o += 4) { const b = Uint8Array.from(rich); b.set([255, 255, 255, 255], o); attempt(b); }
// A very large file of the same value over and over ends quickly.
const big = new Uint8Array(20 * 1024 * 1024);
big.set(rich.subarray(0, 0x58 + 80));
attempt(big);
assert.ok(slowest < 2000, "slowest " + slowest + " ms");
console.log("all passed:", tried, "damaged or random inputs, slowest", slowest, "ms");

// Files for the page's own worker: two detections, and Defender's event log with the first of them.
const GUARD = "Microsoft-Windows-Windows Defender", OTHER = "99999999-2222-3333-4444-555555555555";
fs.writeFileSync(path.join(to, ID), bytes);
fs.writeFileSync(path.join(to, OTHER), make.detection({ ...spec, id: OTHER, name: "Example:Win32/Other.B", found: FOUND + 900, changed: FOUND + 910, status: 103, things: [{ kind: "file", where: "C:\\Temp\\other.exe" }] }));
const event = (id, t, more) => ({ id, t, provider: GUARD, level: 3, sid: "S-1-5-18", data: { "Product Name": "Microsoft Defender Antivirus", "Detection ID": "{" + ID + "}", "Threat Name": spec.name, "Severity Name": "Severe", "Category Name": "Trojan Dropper", Path: "file:_" + file, "Detection User": spec.user, "Process Name": spec.process, ...more } });
fs.writeFileSync(path.join(to, "guard.evtx"), globalThis.TRAWL_MAKERS.evtx().log({ channel: GUARD + "/Operational", computer: "WS01", events: [event(1116, FOUND, { "Action Name": "Not Applicable" }), event(1117, FOUND + 20, { "Action Name": "Quarantine" })] }));
