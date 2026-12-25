// Runs docs/worker.js in Node on the collector's list of what is still set to run, given by itself and beside other
// files, and prints what the page would be given, as JSON. Everything here is made up. tests/test_still.py reads it.
// Usage: node worker_still.js <repo> <case>
const path = require("path"), fs = require("fs");
const [root, wanted] = process.argv.slice(2);
if (typeof File === "undefined") process.exit(3); // needs Node 20 or later
global.window = {};
global.self = global;
for (const name of ["patterns.js", "worker.js"]) require(path.join(root, "docs", name));
require(path.join(root, "docs", "evidence", "text.js"));
global.TRAWL_READ = {};
for (const [kind, reader] of Object.entries(window.TRAWL_READERS || {})) global.TRAWL_READ[kind] = new Function("return (" + reader.toString() + ")()")();
const HEAD = "Rank,Kind,Name,Runs,Where,Account,SetUpUtc,Signed,Running,Why,TurnOff", run = "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", services = "HKLM\\SYSTEM\\CurrentControlSet\\Services";
const list = [HEAD,
  `ordinary,Service,Spooler,C:\\Windows\\System32\\spoolsv.exe,${services}\\Spooler,SYSTEM,2025-01-02T03:04:05Z,yes: Microsoft Windows,yes,,`,
  `look,Start-up entry,Helper,"C:\\ProgramData\\h.exe --token Zx9-made-up-Q7",${run},,2026-03-07T09:00:00Z,no,,"Not signed, and new","reg.exe delete ""${run}"" /v ""Helper"""`,
  `first,Service,'=cmd|calc,'-enc AAAA,${services}\\=cmd|calc,,2026-03-07T09:00:00Z,no,,Made up,`,
  `ordinary,Scheduled task,\\Example\\Nightly,C:\\Program Files\\Example\\n.exe,C:\\Windows\\System32\\Tasks\\Example\\Nightly,,,yes,,,`,
  `ordinary,Startup folder,Tool.lnk,C:\\Program Files\\Example\\t.exe,C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\Tool.lnk,,,yes,,,`,
  "ordinary,Set-up command,Themes,/UserInstall,HKLM\\SOFTWARE\\Microsoft\\Active Setup\\Installed Components\\{2C7339CF-2B09-4501-B3F3-F3508C9228ED},,,,,,"].join("\r\n") + "\r\n";
const file = (name, body, at = name) => ({ path: at, file: new File([body], name) }), beside = file("PC1_20260307-090000Z-still-running.csv", "\ufeff" + list);
const cases = {
  alone: [beside],
  renamed: [file("autoruns from reception.csv", list.replace(HEAD, HEAD.split(",").map((x) => `"${x}"`).join(",")))],
  both: [beside, file("persistence.csv", list, "Live/persistence.csv"), file("collection.json", JSON.stringify({ tool: "trawl-collect" }))],
  two: [beside, file("PC2-still-running.csv", list.replaceAll("Helper", "Other"))],
  drives: ["C", "D"].map((d) => file("collection.json", JSON.stringify({ tool: "trawl-collect", parameters: { drive: d } }), `HOST_1Z_${d}/collection.json`)),
  sameDrive: [beside, ...["trawl-collect", "Collect-Trawl.ps1"].map((tool, i) => file("collection.json", JSON.stringify({ tool, parameters: { drive: "C" } }), `HOST_${i}Z/collection.json`))],
  copied: [beside, file("collection.json", JSON.stringify({ tool: "trawl-collect", parameters: { drive: "C" } })), file("collection.json", JSON.stringify({ tool: "trawl-collect", parameters: { drive: "D" } }), "C/Users/Public/collection.json")],
  empty: [file("PC1-still-running.csv", HEAD + "\r\n")],
  listing: [file("persistence.csv", "Path,Size\r\nC:\\a\\rank.docx,12\r\n")],
};
let id = 0;
const waiting = new Map(), stop = (message) => { console.error(message); process.exit(1); };
const ask = (type, args) => new Promise((done, fail) => { waiting.set(++id, [done, fail]); global.onmessage({ data: { ...args, type, id } }); });
global.postMessage = async (data) => {
  if (data.type === "error") return wanted === "drives" ? process.stdout.write(JSON.stringify({ refused: data.message }), () => process.exit(0)) : stop(data.message);
  if (data.id) { const [done, fail] = waiting.get(data.id); return data.error ? fail(new Error(data.error)) : done(data.result); }
  if (data.type !== "done") return;
  try {
    const ev = data.summary.evidence ? await ask("evidence", {}) : {}, tool = data.summary.evidence ? await ask("tool", { tool: "still" }) : null;
    const out = { summary: data.summary, still: ev.still || null, failed: ev.failed || [], tool };
    process.stdout.write(JSON.stringify(out), () => process.exit(0));
  } catch (e) { stop(String(e && e.stack || e)); }
};
window.JEB_WORKER();
global.onmessage({ data: { type: "load", files: cases[wanted], rules: { ...window.JEB_RULES, patterns: [], detectors: [], folderDetectors: [] }, includeDeleted: false } });
