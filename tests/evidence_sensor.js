// Runs docs/evidence/sensor.js in Node on made-up logs and prints what it read, as JSON.
// tests/test_evidence_sensor.py reads it. Every name and address here is made up.
// Usage: node evidence_sensor.js <repo> formats   each format with the same story
//        node evidence_sensor.js <repo> signs     each kind of event, beside what must give none
//        node evidence_sensor.js <repo> look      the log viewer
//        node evidence_sensor.js <repo> damaged   cut short, scrambled and hostile files, and pieces of every size
const path = require("path");
const [root, what] = process.argv.slice(2);
if (+process.versions.node.split(".")[0] < 20) process.exit(3);
global.window = {};
require(path.resolve(root, "docs", "evidence", "sensor.js"));
require(path.resolve(root, "docs", "evidence", "sensor.make.js"));
// As the worker gets them: from their text alone.
const alone = (f) => new Function("return (" + f.toString() + ")()")();
const R = alone(window.TRAWL_READERS.sensor), M = alone(window.TRAWL_MAKERS.sensor);

const enc = new TextEncoder(), S = "S3CR3TS3CR3T";
const NOW = Date.parse("2026-03-09T00:00:00Z") / 1000;
const where = (name) => ({ path: name, folder: "", name, size: 0, user: "", created: 0, modified: NOW });
const out = (v) => { const text = JSON.stringify(v); process.stdout.write(text, () => process.exit(0)); };
const brief = (r) => r && r.events.map((e) => ({ kind: e.kind, sign: e.sign, level: e.level, host: e.host, count: e.count, t: e.t, first: e.first, detail: e.detail, from: e.from, local: !!e.local }));
const read = (bytes, name) => R.read(bytes, where(name || "x.log"));

const BAD = "203.0.113.66", PC = "10.0.0.5";
const alert = (msg, cls, src, dst, more) => ({ t: "02:00:00", src, dst, alert: { msg, cls, ...more } });
const ALERTS = [alert("ET MALWARE Example CnC Checkin", "trojan", PC, BAD), alert("ET SCAN Example scan", "scan", "198.51.100.7", "10.0.0.9"), alert("ET WEB_SERVER Example attack", "web", "198.51.100.8", "10.0.0.9", { blocked: true })];
const HTTP = [{ t: "03:00:00", src: PC, dst: BAD, dport: 80, http: { host: BAD, url: `/tool.exe?token=${S}`, mime: "application/x-dosexec", rcvd: 90000 } },
  { t: "03:01:00", src: PC, dst: "198.51.100.20", dport: 80, http: { host: "www.example.com", url: "/setup.exe" } }];
const DNS = [{ t: "04:00:00", src: PC, dst: "10.0.0.1", dport: 53, times: 150, dns: { name: "{n}.t.example.com", type: "TXT" } },
  { t: "04:00:00", src: PC, dst: "10.0.0.1", dport: 53, times: 150, dns: { name: "{n}.cloudfront.net" } },
  { t: "05:00:00", src: PC, dst: "10.0.0.1", dport: 53, times: 150, dns: { name: "www.example.com" } }];

const FORMATS = {
  alerts: ["snortFast", "snortFull", "snortSyslog", "snortCsv", "snortJson", "suricataFast", "eve"],
  http: ["squid", "proxysg", "zscaler", "sophos", "eve", "zeek", "zeekJson"],
  dns: ["windowsDns", "coredns", "infoblox", "eve", "zeek", "zeekJson"],
};

if (what === "formats") {
  const all = {};
  for (const [kind, writers] of Object.entries(FORMATS)) {
    const items = { alerts: ALERTS, http: HTTP, dns: DNS }[kind];
    for (const w of writers) {
      const bytes = w === "zeek" || w === "zeekJson" ? M[w](items, kind) : M[w](items);
      const r = read(bytes), table = R.look(bytes, where("x.log")), view = table.view({ limit: 1000 });
      all[`${kind} ${w}`] = { what: r.what, records: r.records, from: r.from, events: brief(r), mine: R.mine(bytes.subarray(0, 65536)), found: view.total, seen: r.seen.map((s) => [s.ip, s.note]), secret: JSON.stringify([r, view]).includes(S) };
    }
  }
  const lease = M.dhcp([{ t: "01:00:00", src: "10.0.0.20" }, { t: "01:05:00", src: "10.0.0.21" }]), r = read(lease, "DhcpSrvLog-Sat.log");
  all.dhcp = { what: r.what, records: r.records, events: brief(r), mine: R.mine(lease), lists: r.lists };
  out(all);
} else if (what === "signs") {
  const eve = (items) => brief(read(M.eve(items), "eve.json")) || [];
  const zeek = (items, p) => brief(read(M.zeek(items, p), p + ".log")) || [];
  const beat = { t: "01:00:00", src: PC, dst: BAD, times: 30, every: 600 };
  out({
    success: eve([alert("ET ATTACK_RESPONSE id check returned root", "policy", BAD, PC)]),
    won: eve([alert("Example alert", "success", BAD, PC)]),
    callback: eve([alert("ET MALWARE Example Checkin", "trojan", PC, BAD)]),
    stopped: eve([alert("ET MALWARE Example Checkin", "trojan", PC, BAD, { blocked: true })]),
    attempt: eve([alert("ET EXPLOIT Example", "exploit", BAD, PC)]),
    background: eve(Array.from({ length: 30 }, (_, i) => alert("ET EXPLOIT Example", "exploit", `198.51.100.${i + 1}`, PC))),
    scanIn: eve([{ ...alert("ET SCAN Example", "scan", BAD, PC), times: 500 }]),
    policy: eve([alert("ET POLICY Example", "policy", PC, BAD)]),
    beacon: eve([beat]),
    beaconShared: eve([beat, { ...beat, src: "10.0.0.6" }, { ...beat, src: "10.0.0.7" }]),
    beaconShort: eve([{ ...beat, times: 8 }]),
    beaconUneven: eve(Array.from({ length: 30 }, (_, i) => ({ t: Date.parse("2026-03-07T01:00:00Z") / 1000 + i * 600 + (i * i * 137) % 500, src: PC, dst: BAD }))),
    big: eve([{ src: PC, dst: BAD, conn: { sent: 2e9 } }, ...Array.from({ length: 8 }, (_, i) => ({ src: PC, dst: `198.51.100.${i + 1}`, conn: { sent: 1e6 } }))]),
    bigDown: eve([{ src: PC, dst: BAD, conn: { rcvd: 2e9 } }]),
    inside: zeek([{ src: PC, dst: "10.0.1.1", dport: 445, hosts: 30 }], "conn"),
    insideFew: zeek([{ src: PC, dst: "10.0.1.1", dport: 445, hosts: 5 }, { src: PC, dst: "10.0.1.1", dport: 443, hosts: 40 }], "conn"),
    dns: eve(DNS),
    download: eve(HTTP),
    downloadNot: eve([{ src: PC, dst: BAD, dport: 80, http: { host: BAD, url: "/index.html" } }, { src: PC, dst: BAD, dport: 80, http: { host: BAD, url: "/a.exe", status: 404 } }, { src: PC, dst: "10.0.0.9", dport: 80, http: { host: "10.0.0.9", url: "/a.exe" } }]),
    ssh: zeek([{ src: BAD, dst: PC, dport: 22, signin: { how: "ssh", ok: true } }], "ssh"),
    sshGuessed: zeek([{ t: "01:00:00", src: BAD, dst: PC, times: 6, signin: { how: "ssh", ok: false } }, { t: "02:00:00", src: BAD, dst: PC, signin: { how: "ssh", ok: true } }], "ssh"),
    sshNot: zeek([{ src: BAD, dst: PC, signin: { how: "ssh", ok: false } }, { src: "10.0.0.9", dst: PC, signin: { how: "ssh", ok: true } }], "ssh"),
    rdp: zeek([{ src: BAD, dst: PC, signin: { how: "rdp", ok: true } }], "rdp"),
    rdpUnsure: zeek([{ src: BAD, dst: PC, signin: { how: "rdp", ok: false } }], "rdp"),
    quiet: eve(Array.from({ length: 500 }, (_, i) => ({ t: Date.parse("2026-03-07T09:00:00Z") / 1000 + i * 7 + (i * i) % 100, src: `10.0.0.${i % 30 + 2}`, dst: `198.51.100.${i % 50 + 1}` }))),
  });
} else if (what === "look") {
  const bytes = M.eve([...ALERTS, ...HTTP]), t = R.look(bytes, where("eve.json"));
  const all = t.view({});
  const zeek = R.look(M.zeek(HTTP, "http"), where("http.log")).view({});
  const full = R.look(M.snortFull(ALERTS), where("alert")).view({ q: "Classification", sort: "t", desc: false });
  out({
    total: all.total, columns: all.columns.map((c) => c.id), filters: all.filters.map((f) => f.id), first: all.rows[0].cells,
    q: t.view({ q: "setup.exe" }).total, port: t.view({ filters: { port: ["80"] } }).total, src: t.view({ filters: { src: [PC] }, sort: "src" }).total,
    secret: [all, zeek].some((v) => JSON.stringify(v).includes(S)), hidden: JSON.stringify(zeek).includes("(hidden)"),
    full: { total: full.total, more: full.rows[0].more },
  });
} else if (what === "damaged") {
  const good = M.eve([...ALERTS, ...HTTP, ...DNS]), whole = JSON.stringify(read(good, "eve.json"));
  const pieces = [1, 7, 100, 4096].every((n) => { const log = R.open(where("eve.json")); for (let i = 0; i < good.length; i += n) log.push(good.subarray(i, i + n)); return JSON.stringify(log.end()) === whole; });
  const noise = new Uint8Array(200000);
  for (let i = 0, x = 7; i < noise.length; i++) { x = (Math.imul(x, 1103515245) + 12345) >>> 0; noise[i] = x >>> 16; }
  const texts = ["", "\n\n\n", "{", "[\n{", "#separator \\x09\n#fields\tts\n1\n", "[**] [1:1:1] x [**]\n", "a".repeat(2e6), "snort: [1:1:1] ".repeat(20000), "{\"events\":[null,1]}", "{\n\"events\": [null, 1]}", "03/07-01:00:00.1 ,1,2,3,\"".repeat(10), "[".repeat(100000)];
  const tried = [noise, ...texts.map((t) => enc.encode(t)), ...[0.1, 0.5, 0.9].map((f) => good.subarray(0, Math.floor(good.length * f)))];
  for (const w of ["snortFull", "zeek", "windowsDns", "squid"]) { const b = M[w]([...ALERTS, ...HTTP, ...DNS], w === "zeek" ? "dns" : undefined).slice(); for (let i = 5; i < b.length; i += 37) b[i] = 34; tried.push(b); }
  for (const b of tried) { R.mine(b.subarray(0, 65536)); read(b); const t = R.look(b, where("x.log")); if (t) t.view({ q: "a", sort: "what" }); }
  const others = ["<html><body>[INFO] hello</body></html>\n", "name,size,path\nreport.docx,100,C:\\x\n", "Mar  7 10:00:00 host sshd[1]: Accepted password for a from 10.0.0.1 port 2 ssh2\n", "Mar  7 10:00:00 host named[1]: client 10.0.0.1#5 (example.com): query: example.com IN A + (10.0.0.2)\n",
    "203.0.113.1 - - [07/Mar/2026:10:00:00 +0000] \"GET / HTTP/1.1\" 200 5\n", "#Software: Microsoft Internet Information Services 10.0\n#Fields: date time s-ip cs-method\n2026-03-07 10:00:00 10.0.0.1 GET\n", "alert tcp any any -> any 80 (msg:\"x\"; sid:1;)\n", "{\"timestamp\": \"2026-03-07\", \"level\": \"info\"}\n"];
  out({ pieces, claimed: others.filter((t) => R.mine(enc.encode(t))), knows: { yes: ["var\\log\\suricata\\eve.json", "zeek\\logs\\conn.log", "opt\\zeek\\2026-03-07\\dns.01:00:00-02:00:00.log", "alert_fast.txt", "var\\log\\squid\\access.log"].filter((n) => !R.knows(n)), no: ["var\\log\\apache2\\access.log", "dns.log", "files.log", "windows\\logs\\ssh.log", "alerts.json", "fast.log"].filter((n) => R.knows(n)) } });
}
