// A made-up case kept as plain records in a JSON file, so that anybody, or any model, can write one without writing
// code. NEW-CASES.md says what goes in it.
//   node tools/ai_test/case.js check <file.json>...      says what is wrong with it, and what Trawl makes of it
"use strict";
const path = require("path"), fs = require("fs"), root = path.join(__dirname, "..", ".."), CASES = path.join(__dirname, "cases");

// What each kind of record needs, and what it may have as well.
const KINDS = {
  "file": [["path"], ["size", "changed", "deleted"]],
  "program": [["who", "path"], ["command", "parent", "logged"]],
  "powershell": [["who", "text"], []],
  "typed-history": [["who", "lines"], []],
  "run-box": [["who", "text"], []],
  "sign-in": [["who", "how"], ["address", "machine", "until"]],
  "failed-sign-ins": [["who", "address"], ["times", "every"]],
  "remote-desktop-to": [["who", "machine"], ["as"]],
  "shared-folder": [["who", "share"], []],
  "teamviewer": [["id", "name", "until"], ["who"]],
  "web-visit": [["who", "url", "title"], []],
  "web-search": [["who", "words"], []],
  "download": [["who", "url", "size"], []],
  "name-lookup": [["who", "path", "name"], ["address"]],
  "connection": [["who", "path", "address", "port"], ["name"]],
  "sent": [["who", "path", "until", "out", "in"], []],
  "web-request": [["address", "page"], ["method", "status", "agent", "times", "every", "sent"]],
  "service": [["who", "name", "command"], []],
  "task": [["who", "name", "command"], ["args", "trigger", "hidden"]],
  "run-key": [["name", "command"], ["who"]],
  "account-made": [["who", "by"], ["group"]],
  "installed": [["name", "version", "publisher", "folder"], ["who"]],
  "usb": [["vendor", "product", "serial", "until"], []],
  "opened": [["who", "path"], []],
  "defender-found": [["who", "threat", "path"], []],
  "defender-off": [[], []],
  "defender-skip": [["path"], []],
  "firewall-open": [["who", "name", "port"], []],
  "port-forward": [["port", "to", "to_port"], []],
  "log-cleared": [["who"], []],
  "encrypted": [["folders", "every", "ending", "note"], []],
};
const STAFF = ["j.example", "s.sample", "m.madeup", "Administrator", "svc_backup"], MADE = ["support", "svc_ldap", "backup_DA", "backup_EA"];
const HOW = { desktop: 2, network: 3, service: 4, unlock: 7, "remote desktop": 10 }, TIME = /^2026-03-(\d\d) ([01]\d|2[0-3]):[0-5]\d:[0-5]\d$/;
const TIMES = ["until", "changed", "deleted"], NUMBERS = ["size", "out", "in", "port", "to_port", "times", "every", "status", "sent"];
const TOP = ["file", "id", "about", "why_new", "records", "facts", "ordinary"], NAMED = ["HR", "Payroll", "Finance", "Customers", "Legal", "Marketing", "Projects", "IT"];
const INSIDE = /^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|127\.)/, EXAMPLES = /^(?:192\.0\.2|198\.51\.100|203\.0\.113)\./;
const leafOf = (p) => p.slice(p.lastIndexOf("\\") + 1), folderOf = (p) => p.slice(3, Math.max(3, p.lastIndexOf("\\")));

// Every fault in a case, in words that say how to put it right. ``warn`` gets what is only odd.
function faults(c, warn = []) {
  const bad = [];
  if (!c || typeof c !== "object" || Array.isArray(c)) return ["The file has to be one JSON object."];
  for (const k of Object.keys(c)) if (!TOP.includes(k)) bad.push(`There is no "${k}" at the top of a case. There is: ${TOP.join(", ")}.`);
  if (c.file !== "trawl-case/1") bad.push('"file" has to be "trawl-case/1".');
  if (!/^[a-z][a-z0-9]{2,19}$/.test(c.id || "")) bad.push('"id" has to be 3 to 20 small letters and digits, starting with a letter.');
  if (!Array.isArray(c.records) || !c.records.length) return [...bad, '"records" has to be a list with something in it.'];
  if (c.records.length > 400) bad.push("400 records are the most.");
  const left = /"(<[^"<>]*>|\.\.\.|TODO)"/i.exec(JSON.stringify(c));
  if (left) bad.push(`"${left[1]}" was left where something real belongs. Write the case out in full.`);
  const made = new Set(c.records.filter((r) => r && r.kind === "account-made").map((r) => r.who)), files = new Set();
  for (const r of c.records) if (r && typeof r.path === "string" && r.kind === "file") files.add(r.path.toLowerCase());
  c.records.forEach((r, i) => {
    const say = (words) => bad.push(`Record ${i + 1} (${(r && r.kind) || "no kind"}): ${words}`);
    if (!r || typeof r !== "object" || !KINDS[r.kind]) return say(`there is no such kind. There is: ${Object.keys(KINDS).join(", ")}.`);
    const [need, may] = KINDS[r.kind];
    for (const k of need) if (r[k] === undefined || r[k] === "") say(`"${k}" is missing.`);
    for (const k of Object.keys(r)) if (!["kind", "t", ...need, ...may].includes(k)) say(`it has no "${k}". It can have: t, ${[...need, ...may].join(", ")}.`);
    for (const [k, v] of Object.entries(r)) {
      if (NUMBERS.includes(k)) { if (typeof v !== "number" || !(v >= 0) || v > 1e12) say(`"${k}" has to be a number.`); }
      else if (k === "lines" || k === "folders") { if (!Array.isArray(v) || !v.length || v.some((x) => typeof x !== "string")) say(`"${k}" has to be a list of texts.`); }
      else if (k === "hidden" || k === "logged") { if (typeof v !== "boolean") say(`"${k}" has to be true or false.`); }
      else if (typeof v !== "string" || v.length > 2000) say(`"${k}" has to be a text.`);
    }
    const old = r.kind === "file" && /^202[0-6]-\d\d-\d\d \d\d:\d\d:\d\d$/.test(r.t || "") && r.t < "2026-03-01";
    const day = TIME.exec(r.t || "");
    if (!old && (!day || +day[1] < 2 || +day[1] > 26)) say('"t" has to be a time from 2026-03-02 to 2026-03-26, like "2026-03-14 22:05:10".' + (r.kind === "file" ? " A file that was there before can have an earlier one, from 2020 on." : ""));
    for (const k of TIMES) if (r[k] !== undefined && (!TIME.test(r[k]) || r[k] < r.t || r[k] > "2026-03-26 23:59:59")) say(`"${k}" has to be a time like "t", not before it, and not after 2026-03-26.`);
    for (const k of ["who", "by"]) if (r[k] && !STAFF.includes(r[k]) && r[k] !== "SYSTEM" && !(MADE.includes(r[k]) && made.has(r[k]))) if (r.kind !== "failed-sign-ins") say(`"${r[k]}" is not an account here. There is: ${STAFF.join(", ")}, SYSTEM, and, with a record "account-made": ${MADE.join(", ")}.`);
    if (r.kind === "account-made" && !MADE.includes(r.who)) say(`only these can be made: ${MADE.join(", ")}.`);
    if (r.trigger && !["daily", "logon", "boot"].includes(r.trigger)) say('"trigger" is daily, logon or boot.');
    if (r.kind === "sign-in" && !HOW[r.how]) say(`"how" is one of: ${Object.keys(HOW).join(", ")}.`);
    if (r.kind === "sign-in" && r.how === "remote desktop" && !(r.until && r.address)) say('a sign-in by remote desktop needs "address" and "until".');
    if (r.path && !(r.kind === "opened" ? /^[A-Z]:\\/ : /^C:\\/).test(r.path)) say('"path" has to be a whole path, like C:\\\\Users\\\\Public\\\\a.exe.');
    if (r.kind === "opened" && r.path && /^C:/.test(r.path) && !(r.path.toLowerCase().startsWith("c:\\example ltd\\"))) say("only folders and files under C:\\\\Example Ltd, or on another drive such as E:, can be opened this way.");
    if (r.kind === "encrypted") for (const f of r.folders || []) if (!NAMED.includes(f)) say(`the folders are: ${NAMED.join(", ")}.`);
    if (r.kind === "program" && r.path && /^C:\\/.test(r.path) && !/^C:\\Windows\\/i.test(r.path) && !files.has(r.path.toLowerCase()) && !c.records.some((x) => x.kind === "download" && `c:\\users\\${x.who}\\downloads\\${String(x.url).split("/").pop()}`.toLowerCase() === r.path.toLowerCase()))
      warn.push(`Record ${i + 1}: ${r.path} has no "file" record, so it is taken to have been there since 2024. If the intruder brought it, add one.`);
  });
  // Nothing in a case may be anybody's.
  const text = JSON.stringify([c.records, c.facts, c.ordinary, c.about]).replace(/\\\\\./g, ".").replace(/\\\\/g, "\\");
  for (const ip of new Set(text.match(/(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])/g) || [])) if (!INSIDE.test(ip) && !EXAMPLES.test(ip) && !c.records.some((r) => r.version === ip || String(r.agent || "").includes(ip) || String(r.path || "").includes(ip) || String(r.url || "").includes("_" + ip))) bad.push(`${ip} could be somebody's. Outside addresses come from 192.0.2.*, 198.51.100.* and 203.0.113.*, inside ones from 10.0.0.*.`);
  for (const name of new Set(text.toLowerCase().match(/\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|co|uk|de|fr|eu|us|nz|sh|ru|cn|top|xyz|info|biz|site|online|cloud|app|dev|me|cc|onion)\b/g) || [])) if (!/(?:^|\.)example\.(?:com|net|org)$/.test(name)) bad.push(`${name} could be a real site. Names end in .example.com, .example.net, .example.org or .example.`);
  if (/\u2014/.test(text)) warn.push("There is a long dash in it. Use a comma or a full stop.");
  // What should be found, and what should not be taken for an attack.
  for (const [k, least, most] of [["facts", 4, 8], ["ordinary", 1, 8]]) {
    if (!Array.isArray(c[k])) { bad.push(`"${k}" has to be a list. In a case where nothing bad happened "facts" is [].`); continue; }
    if (c[k].length > most || (c[k].length < least && !(k === "facts" && !c[k].length))) bad.push(`"${k}" needs ${least} to ${most}${k === "facts" ? ", or none in a case where nothing bad happened" : ""}.`);
    c[k].forEach((f, i) => {
      const say = (words) => bad.push(`${k} ${i + 1}: ${words}`);
      if (!f || typeof f.fact !== "string" || !Array.isArray(f.words) || !f.words.length) return say('it needs "fact", "when" and "words", a list.');
      if (f.when !== null && !/^2026-03-\d\d \d\d:\d\d$/.test(f.when || "")) say('"when" is a time without seconds, or null.');
      for (const w of f.words) {
        let re;
        try { re = new RegExp(w, "i"); } catch (e) { say(`"${w}" is not a regular expression.`); continue; }
        if (re.test("") || String(w).replace(/\\[bsdwSDW]|[^a-z0-9]/gi, "").length < 3) say(`"${w}" would match almost anything.`);
      }
      const records = JSON.stringify(c.records).replace(/\\\\/g, "\\");
      if (k === "facts" && !f.words.some((w) => { try { return new RegExp(w, "i").test(records); } catch (e) { return false; } })) warn.push(`facts ${i + 1}: none of its words is in the records themselves. That is right only for words a person would use for it.`);
    });
  }
  return bad;
}

// The case as docs/sample.js wants a story: ``tell`` writes the list of files, ``left`` what Windows recorded.
function story(c, kit) {
  const { add, ran, ranAt, profile, home, local, roam, seconds, stampOf } = kit, all = [...c.records].sort((a, b) => (a.t < b.t ? -1 : a.t > b.t ? 1 : 0)), of = (kind) => all.filter((r) => r.kind === kind), at = (r, k = "t") => seconds(r[k]);
  const lastDay = Math.max(...all.flatMap((r) => [r.t, ...TIMES.map((k) => r[k] || "")]).filter((t) => TIME.test(t)).map((t) => +TIME.exec(t)[1])), firstDay = Math.min(...all.filter((r) => TIME.test(r.t)).map((r) => +TIME.exec(r.t)[1]));
  const programs = of("program"), first = new Map(), last = new Map(), actor = (() => { const n = new Map(); for (const r of all) if (r.who && r.who !== "SYSTEM") n.set(r.who, (n.get(r.who) || 0) + 1); return [...n].sort((a, b) => b[1] - a[1]).map((x) => x[0])[0] || "Administrator"; })();
  for (const r of programs) { const k = r.path.toLowerCase(); if (!first.has(k)) first.set(k, r); last.set(k, r); }
  const people = new Set(all.map((r) => r.who).filter((w) => w && w !== "SYSTEM")), histories = of("typed-history"), opened = of("opened"), cleared = of("log-cleared").pop(), viewers = of("teamviewer"), requests = of("web-request");
  return {
    id: c.id, days: `${firstDay} to ${lastDay} March`,
    tell() {
      const typed = histories.filter((r) => r.who === "Administrator").pop();
      kit.server({ end: lastDay + 1, cleared: cleared ? cleared.t : "", saved: cleared ? `2026-03-${String(Math.max(1, +TIME.exec(cleared.t)[1] - 1)).padStart(2, "0")} 18:05:00` : "", typed: typed ? typed.t : "", web: [lastDay, {}],
        support: viewers.length ? [viewers.at(-1).until, viewers.at(-1).until, viewers.at(-1).t] : null });
      for (const who of people) if (!["j.example", "s.sample", "Administrator", "svc_backup"].includes(who)) {
        const mine = all.filter((r) => r.who === who);
        profile(who, MADE.includes(who) ? mine[0].t : "2023-04-04 09:00:00", mine.at(-1).t);
      }
      for (const r of of("file")) add(folderOf(r.path), leafOf(r.path), r.size === undefined ? 5e4 : r.size, r.t, r.deleted || r.changed || r.t, "", r.deleted ? "gone" : "", r.deleted ? stampOf(at(r, "deleted") + 5) : "");
      const there = new Set([...of("file").map((r) => r.path.toLowerCase()), ...of("download").map((r) => `C:\\${home(r.who)}\\Downloads\\${r.url.split("/").pop()}`.toLowerCase())]);
      for (const r of of("download")) add(home(r.who) + "\\Downloads", r.url.split("/").pop(), r.size, r.t);
      for (const [k, r] of first) {
        const folder = folderOf(r.path), exe = leafOf(r.path), windows = /^windows\\/i.test(folder);
        if (!windows && !there.has(k) && !kit.PLACES[exe.toLowerCase()]) add(folder, exe, 8e5, "2024-06-10 09:30:00");
        // What every Windows machine runs now and then has a Prefetch file from long ago.
        const began = /^(?:cmd|powershell|rundll32|conhost|net|net1|whoami|ipconfig|schtasks|reg|svchost|wmiprvse|msiexec|regsvr32|mmc|sc)\.exe$/i.test(exe) && /^windows\\(?:system32|syswow64)/i.test(folder) ? "2023-01-01 10:02:00" : r.t;
        if (windows) ran(exe, began, last.get(k).t); else ranAt(folder, exe, began, last.get(k).t);
      }
      for (const r of of("task")) { const cut = r.name.lastIndexOf("\\"); add("Windows\\System32\\Tasks" + (cut < 0 ? "" : "\\" + r.name.slice(0, cut)), r.name.slice(cut + 1), 3300, r.t); }
      for (const who of new Set(histories.map((r) => r.who))) if (!["Administrator", "svc_backup"].includes(who)) add(roam(who) + "\\Microsoft\\Windows\\PowerShell\\PSReadLine", "ConsoleHost_history.txt", 900, "2024-04-04 12:00:00", histories.filter((r) => r.who === who).pop().t);
      for (const who of new Set(all.filter((r) => ["web-visit", "web-search", "download"].includes(r.kind)).map((r) => r.who))) if (!["j.example", "s.sample"].includes(who)) add(local(who) + "\\Google\\Chrome\\User Data\\Default", "History", 4e5, "2024-02-02 10:00:00", all.filter((r) => r.who === who && /^web-|^download/.test(r.kind)).pop().t);
      for (const who of new Set(opened.map((r) => r.who))) {
        const mine = opened.filter((r) => r.who === who), recent = roam(who) + "\\Microsoft\\Windows\\Recent";
        for (const r of mine) if (r.path.startsWith("C:")) add(recent, leafOf(r.path) + ".lnk", 900, r.t);
        add(recent + "\\AutomaticDestinations", kit.RECENT_LIST, 3e4, "2023-04-04 09:10:00", stampOf(at(mine.at(-1)) + 60));
      }
      for (const r of of("encrypted")) kit.lock(+TIME.exec(r.t)[1], r.t.slice(11), new RegExp("\\\\Example Ltd\\\\(?:" + r.folders.join("|") + ")\\\\"), Math.max(1, Math.round(r.every)), r.ending, r.note);
    },
    left(x) {
      x.actor = actor;
      for (const r of programs) {
        x.owners[leafOf(r.path).toLowerCase()] = r.who;
        if (r.logged !== false) x.process(at(r), r.who, r.path, r.command || `"${r.path}"`, r.parent || "C:\\Windows\\System32\\cmd.exe");
        if (r.who !== "SYSTEM" && /\\explorer\.exe$/i.test(r.parent || "") && !x.user(r.who).hand.includes(leafOf(r.path).toLowerCase())) x.user(r.who).hand.push(leafOf(r.path).toLowerCase());
      }
      for (const who of new Set(histories.map((r) => r.who))) x.history(who, histories.filter((r) => r.who === who).flatMap((r) => r.lines));
      for (let day = Math.max(1, firstDay - 3); day <= lastDay; day++) {
        const mine = requests.filter((r) => +TIME.exec(r.t)[1] === day);
        x.served(day, mine.map((r) => ({ t: r.t.slice(11), ip: r.address, method: r.method || "GET", page: r.page, status: r.status || 200, ...(r.agent ? { ua: r.agent } : {}), ...(r.times ? { times: r.times, every: r.every || 5 } : {}), ...(r.sent ? { sent: r.sent } : {}) })), 2500);
      }
      const does = {
        "powershell": (r) => x.shell(at(r), r.who, r.text),
        "run-box": (r) => x.typed(r.who, at(r), r.text),
        "sign-in": (r) => { x.signIn(at(r), r.who, HOW[r.how], r.address || "127.0.0.1", r.machine || (r.address ? "-" : "FS01")); if (r.how === "remote desktop") x.session(r.who, at(r) + 2, at(r, "until"), r.address); },
        "failed-sign-ins": (r) => { for (let i = 0; i < Math.min(400, r.times || 1); i++) x.failed(at(r) + i * (r.every || 3), r.who, r.address); },
        "remote-desktop-to": (r) => x.wentTo(r.who, r.machine, at(r), r.as),
        "shared-folder": (r) => x.shared(r.who, r.share, at(r)),
        "teamviewer": (r) => x.viewer.push({ id: r.id, name: r.name, t: at(r), end: at(r, "until"), account: r.who || "Administrator", sort: "RemoteControl" }),
        "web-visit": (r) => x.visit(r.who, at(r), r.url, r.title),
        "web-search": (r) => x.search(r.who, at(r), r.words),
        "download": (r) => x.got(r.who, at(r), r.url, r.size),
        "name-lookup": (r) => x.looks(at(r), r.who, r.path, r.name, r.address ? r.address + ";" : ""),
        "connection": (r) => x.connected(at(r), r.who, r.path, r.address, r.port, r.name || ""),
        "sent": (r) => x.sent(r.path, r.who, at(r), Math.max(at(r) + 1, at(r, "until")), r.out, r.in),
        "service": (r) => x.service(r.name, r.command, at(r), r.who, 2),
        "task": (r) => x.task(r.name, { who: r.who, command: r.command, args: r.args || "", trigger: { boot: "startup" }[r.trigger] || r.trigger || "daily", hidden: r.hidden }),
        "run-key": (r) => x.starts(r.who || "", r.name, r.command, at(r)),
        "account-made": (r) => { if (r.who === "support") x.newAccount(r.who, r.by, at(r)); else x.domainAccount(r.who, r.by, at(r), r.group || "Domain Users", { "Domain Admins": 512, "Enterprise Admins": 519 }[r.group] || 1180, r.group === "Enterprise Admins" ? 4756 : 4728); },
        "installed": (r) => x.installed(r.name, r.version, r.publisher, at(r), r.folder, r.who),
        "usb": (r) => x.usb(r.vendor, r.product, r.serial, { first: at(r), last: at(r), out: at(r, "until") }),
        "opened": (r) => { if (!r.path.startsWith("C:")) x.opened.push({ path: r.path, t: at(r) }); },
        "defender-found": (r) => x.caught(at(r), r.who, r.threat, r.path),
        "defender-off": (r) => x.defenderOff(at(r)),
        "defender-skip": (r) => x.skipped(r.path, at(r)),
        "firewall-open": (r) => x.letIn(at(r), r.who, r.name, r.port),
        "port-forward": (r) => x.forward(at(r), r.port, r.to, r.to_port),
        "log-cleared": (r) => x.cleared(r.who, at(r)),
      };
      for (const r of all) if (does[r.kind]) does[r.kind](r);
    },
  };
}

const read = (file) => JSON.parse(fs.readFileSync(file, "utf8").replace(/^\uFEFF/, ""));
const files = (folder = CASES) => (fs.existsSync(folder) ? fs.readdirSync(folder).filter((f) => f.endsWith(".json")).sort().map((f) => path.join(folder, f)) : []);
// Puts the case called ``id`` beside the made-up ones, if it is one of the files.
function put(sample, id, file = [...files(), ...files(path.join(CASES, "known"))].find((f) => path.basename(f, ".json") === id)) {
  if (!file) return null;
  const c = read(file), bad = faults(c);
  if (bad.length) throw new Error(`${path.basename(file)}: ${bad.join(" ")}`);
  sample.beside((kit) => story(c, kit));
  return c;
}
module.exports = { faults, put, read, files, KINDS };

// What Trawl makes of a case, by its own rules alone: no model is asked, and which records a model would be shown is not said.
async function opened(file) {
  global.window = {}; global.self = global;
  for (const n of ["patterns.js", "worker.js", "sample.js"]) require(path.join(root, "docs", n));
  const readers = path.join(root, "docs", "evidence");
  for (const f of fs.readdirSync(readers).sort()) if (f.endsWith(".js")) require(path.join(readers, f));
  global.TRAWL_READ = {};
  for (const [k, r] of Object.entries(window.TRAWL_READERS || {})) global.TRAWL_READ[k] = new Function("return (" + r.toString() + ")()")();
  const R = window.JEB_RULES, on = new Set(R.defaultRegions), keep = (x) => !x.region || on.has(x.region), warned = [];
  const c = put(window.JEB_SAMPLE, null, file);
  console.warn = (...a) => warned.push(a.map(String).join(" "));
  await new Promise((ok, no) => {
    global.postMessage = (d) => { if (d.type === "error") no(new Error(d.message)); if (d.type === "done") ok(); };
    window.JEB_WORKER();
    global.onmessage({ data: { type: "load", files: window.JEB_SAMPLE.collection(c.id), rules: { ...R, patterns: R.patterns.filter(keep), detectors: R.detectors.filter(keep), folderDetectors: R.folderDetectors.filter(keep) }, includeDeleted: false } });
  });
  const found = await new Promise((ok, no) => { global.postMessage = (d) => { if (d.id === 1) d.error ? no(new Error(d.error)) : ok(d.result); }; global.onmessage({ data: { type: "findings", id: 1 } }); });
  return { warned, n: found.findings.length };
}

if (require.main === module) (async () => {
  const [what, ...given] = process.argv.slice(2);
  if (what === "one") { const got = await opened(given[0]); process.stdout.write(JSON.stringify(got), () => process.exit(0)); return; }
  if (what !== "check" || !given.length) { console.log("node tools/ai_test/case.js check <file.json>..."); process.exit(2); }
  let wrong = 0;
  for (const file of given) {
    const warn = [];
    let bad, c;
    try { c = read(file); bad = faults(c, warn); } catch (e) { bad = ["It is not JSON: " + e.message]; }
    if (!bad.length) try {  // the worker holds one case, so each has a program of its own
      const got = JSON.parse(require("child_process").execFileSync(process.execPath, [__filename, "one", file], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }));
      warn.push(...got.warned);
      console.log(`${file}: ${c.records.length} records, ${c.facts.length} facts. Trawl opened it and has ${got.n} findings, counting the ordinary ones that every one of these machines has.`);
    } catch (e) { bad.push("Trawl could not open it: " + String(e.stderr || e.message).split("\n").filter((x) => /Error/.test(x))[0]); }
    for (const x of bad) console.log(`${file}: WRONG: ${x}`);
    for (const x of warn) console.log(`${file}: look at this: ${x}`);
    if (bad.length) wrong++;
  }
  process.exit(wrong ? 1 : 0);
})().catch((e) => { process.stderr.write("Error: " + (e.stack || e)); process.exit(1); });
