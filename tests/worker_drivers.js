// Drivers known by their hash, tried on made-up registry hives and a Sysmon log written in the real formats. Usage: node
// worker_drivers.js <repo> [without|off|later|again]: "without" leaves the list out, as the offline page does, "off" has it
// switched off in Settings from the start, "later" once everything is read, and "again" switches it back on after that. Every driver that tells
// something has an ordinary one beside it. The files themselves are nowhere here: only the hashes that LOLDrivers lists.
const path = require("path"), root = process.argv[2], without = process.argv[3] === "without";
global.window = {}; global.self = global;
for (const n of ["patterns.js", "hashes.js", "worker.js"]) require(path.join(root, "docs", n));
for (const kind of ["evtx", "registry"]) for (const n of [kind + ".js", kind + ".make.js"]) require(path.join(root, "docs", "evidence", n));
if (!without) global.TRAWL_HASHES = window.TRAWL_HASHES;
global.TRAWL_READ = {};
for (const [k, r] of Object.entries(window.TRAWL_READERS)) global.TRAWL_READ[k] = new Function("return (" + r.toString() + ")()")();
const make = (kind) => new Function("return (" + window.TRAWL_MAKERS[kind].toString() + ")()")(), evtx = make("evtx"), reg = make("registry");
const T = 1773445260, DRIVERS = "Root\\InventoryDriverBinary\\", FILES = "Root\\InventoryApplicationFile\\", SYSMON = "Microsoft-Windows-Sysmon/Operational";
// The list has the start of each hash; the rest does not matter to it.
const start = (level, names, i = 0) => window.TRAWL_HASHES[level][names].split(" ")[i] + "0".repeat(24);
const WEAK = "f6f11ad2cd2b0cf95ed42324876bee1d83e01775"; // an old RTCore64.sys, whole
const HARMFUL = start("harmful", "mimidrv.sys"), OTHER = start("weak", "gdrv.sys"), KSLD = start("weak", "KslD.sys|MpKslDrv.sys"), AFD = start("weak", "Afd.sys"), NAMELESS = start("harmful", "");
const AUTHENTI = "10e15ba8ff8ed926ddd3636cec66a0f08c9860a4"; // LOLDrivers has it as a driver's Authentihash
const PLAIN = "3f9c1be07a52d8e6b4410c97de215fa86c3b7d10";
const driver = (sha1, values = {}) => ({ t: T, values: { DriverId: "0000" + sha1, DriverSigned: "1", DriverInBox: "0", DriverIsKernelMode: "1", ImageSize: 57344, ...values } });
const keys = {
  "c:/windows/temp/nvhlp64.sys": driver(WEAK, { DriverName: "nvhlp64.sys", Service: "nvhlp64", DriverLastWriteTime: "03/13/2026 23:40:02", DriverTimeStamp: 1474300000 }),
  "c:/windows/system32/drivers/storahci.sys": driver(PLAIN, { DriverInBox: "1", DriverCompany: "Microsoft Corporation" }),
  // Its own name in its own program's folder is ordinary; another weak driver put there under that name is not.
  "c:/program files (x86)/msi afterburner/rtcore64.sys": driver(WEAK), "c:/program files (x86)/msi afterburner/rtcore32.sys": driver(OTHER),
  "c:/users/public/msi afterburner/rtcore64.sys": driver(WEAK), "c:/windows/system32/drivers/rtcore64.sys": driver(WEAK),
  "c:/windows/system32/drivers/wd/ksld.sys": driver(KSLD), "c:/windows/system32/drivers/ksld.sys": driver(KSLD), "c:/windows/system32/drivers/afd.sys": driver(AFD),
  "c:/windows/system32/drivers/mimidrv.sys": driver(HARMFUL), "c:/windows/system32/drivers/a1b2.sys": driver(NAMELESS), "c:/windows/temp/cert.sys": driver(AUTHENTI),
  // Over 30 MB only the first part was hashed. The values can be text too.
  "c:/windows/temp/big.sys": driver(WEAK, { ImageSize: 31457281 }), "c:/windows/temp/large.sys": driver(WEAK, { ImageSize: "40000000", DriverSigned: 1 }),
  // Some versions of Windows name the entry after the hash and keep no folder. The one Sysmon saw has its folder from there.
  ["0000" + OTHER]: { t: T, values: { DriverName: "gdrv.sys", DriverId: "0000" + OTHER } }, ["0000" + HARMFUL]: { t: T, values: { DriverName: "seen.sys" } },
  // Damaged: a hash that is short, long or no hash, and nothing at all.
  "c:/windows/temp/short.sys": driver(WEAK.slice(0, 39)), "c:/windows/temp/long.sys": driver(WEAK + "0"), "c:/windows/temp/no.sys": { t: T, values: { DriverId: "0000" + "z".repeat(40), ImageSize: "many" } },
  "c:/windows/temp/bare.sys": { t: T, values: {} }, "0000": { t: T, values: {} }, "/": { t: T, values: { DriverId: 7 } },
  // By its hash only: the key's time is not one to believe.
  "c:/windows/temp/undated.sys": { ...driver(WEAK), t: 1 },
};
const files = [
  ["C/Windows/AppCompat/Programs/Amcache.hve", reg.hive({ keys: { ...Object.fromEntries(Object.entries(keys).map(([k, v]) => [DRIVERS + k, v])),
    [FILES + "tool.sys|1"]: { t: T, values: { LowerCaseLongPath: "c:\\windows\\temp\\tool.sys", Name: "tool.sys", FileId: "0000" + WEAK, Size: 14024 } },
    // A name the file rules know keeps the finding they give it, whatever its hash.
    [FILES + "truesight.sys|1"]: { t: T, values: { LowerCaseLongPath: "c:\\windows\\temp\\truesight.sys", Name: "truesight.sys", FileId: "0000" + OTHER, Size: 14024 } } } })],
  ["D/Windows/AppCompat/Programs/Amcache.hve", reg.hive({ keys: { "Root\\File\\{a}\\100": { t: T, values: { 15: "C:\\Windows\\Temp\\old.sys", 101: "0000" + WEAK } }, "Root\\Programs": {} } })],
];
const hashes = (sha1, more = "") => `MD5=${"A".repeat(32)},SHA1=${sha1.toUpperCase()}${more},SHA256=${"B".repeat(64)},IMPHASH=${"C".repeat(32)}`;
const loaded = (t, ImageLoaded, Hashes) => ({ id: 6, t, data: { UtcTime: "", ImageLoaded, Hashes, Signed: "true", Signature: "Example Hardware" } });
const events = [
  loaded(T + 5, "C:\\Windows\\Temp\\nvhlp64.sys", hashes(WEAK)), loaded(T + 90000, "C:\\Windows\\Temp\\nvhlp64.sys", hashes(WEAK)), loaded(T + 50000, "C:\\Windows\\Temp\\nvhlp64.sys", hashes(WEAK)),
  loaded(T + 6, "C:\\Windows\\Temp\\seen.sys", "SHA1=" + HARMFUL), loaded(T + 7, "C:\\Windows\\System32\\drivers\\tcpip.sys", hashes(PLAIN)),
  loaded(T + 8, "C:\\Windows\\Temp\\only256.sys", "SHA256=" + "B".repeat(64)), loaded(T + 9, "C:\\Windows\\Temp\\longer.sys", hashes(WEAK, "0")), loaded(T + 10, "C:\\Windows\\Temp\\none.sys", ""), loaded(T + 11, "", hashes(WEAK)),
  { id: 1, t: T + 20, data: { Image: "C:\\Users\\Public\\run.exe", CommandLine: "run.exe", User: "WKS7\\j.example", Hashes: hashes(OTHER), ParentImage: "C:\\Windows\\explorer.exe" } },
  { id: 29, t: T + 1, data: { Image: "C:\\Users\\j.example\\run.exe", TargetFilename: "C:\\Program Files (x86)\\MSI Afterburner\\RTCore64.sys", User: "WKS7\\j.example", Hashes: hashes(OTHER) } },
  { id: 23, t: T + 100, data: { Image: "C:\\Windows\\System32\\cmd.exe", TargetFilename: "C:\\Users\\Public\\gone.sys", User: "WKS7\\j.example", Hashes: hashes(OTHER) } },
  { id: 26, t: T + 101, data: { Image: "C:\\Windows\\System32\\cmd.exe", TargetFilename: "C:\\Users\\Public\\notes.txt", User: "WKS7\\j.example", Hashes: hashes(PLAIN) } },
];
files.push(["C/Windows/System32/winevt/Logs/Microsoft-Windows-Sysmon%4Operational.evtx", evtx.log({ channel: SYSMON, provider: "Microsoft-Windows-Sysmon", computer: "WKS7", events })]);

let id = 0;
const waiting = new Map(), ask = (type, args = {}) => new Promise((done, fail) => { waiting.set(++id, [done, fail]); global.onmessage({ data: { ...args, type, id } }); });
const stop = (message) => { console.error(message); process.exit(1); };
global.postMessage = async (d) => {
  if (d.type === "error") stop(d.message);
  if (d.id) { const [done, fail] = waiting.get(d.id); return d.error ? fail(new Error(d.error)) : done(d.result); }
  if (d.type !== "done") return;
  try {
    if (process.argv[3] === "later" || process.argv[3] === "again") await ask("lists", { off: ["drivers"] });
    if (process.argv[3] === "again") await ask("lists", { off: [] });
    const got = await ask("findings"), held = await ask("evidence"), table = await ask("tool", { tool: "amcache", limit: 100 });
    const lines = (await (await ask("csv", { kind: "timeline" })).text()).split("\r\n").slice(1).filter(Boolean);
    const report = await (await ask("report", { name: "A case" })).text(), ai = (await ask("aiExport", { size: "all", hide: true })).text;
    process.stdout.write(JSON.stringify({ report, ai, hashes: { WEAK, HARMFUL }, rules: got.catalogue.rules.map((r) => r.id), lines, table, amcache: held.more.files.filter((f) => /Amcache/i.test(f.name)).map((f) => f.notes),
      found: got.findings.map((f) => ({ rule: f.rule, key: f.key, path: (f.folder ? f.folder + "\\" : "") + f.name, calm: f.calm, when: f.when, first: f.first, source: f.source, said: (f.said || []).map((s) => s.what), ...(f.event || {}) })) }), () => process.exit(0));
  } catch (e) { stop(e.stack); }
};
window.JEB_WORKER();
global.onmessage({ data: { type: "load", rules: { ...window.JEB_RULES, off: process.argv[3] === "off" ? ["drivers"] : [] }, includeDeleted: false, files: files.map(([p, b]) => ({ path: p, file: new File([b], p.split("/").pop(), { lastModified: T * 1000 }) })) } });
