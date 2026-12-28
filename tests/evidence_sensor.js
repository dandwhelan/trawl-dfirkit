// Runs docs/evidence/sensor.js in Node on made-up logs and prints what it read, as JSON.
// tests/test_evidence_sensor.py reads it. Every name and address here is made up.
// Usage: node evidence_sensor.js <repo> formats   each format with the same story
//        node evidence_sensor.js <repo> signs     each kind of event, beside what must give none
//        node evidence_sensor.js <repo> look      the log viewer
//        node evidence_sensor.js <repo> servers   RADIUS servers, Umbrella, Forcepoint and mail gateways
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
  dns: ["route53", "windowsDns", "coredns", "infoblox", "eve", "zeek", "zeekJson"],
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
} else if (what === "fixes") {
  const zhead = ["#separator \\x09", "#path\tssh", "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tauth_success\tauth_attempts\tdirection"];
  const z = (t, ok) => `${t}\tC${t}\t${BAD}\t5000\t${PC}\t22\t${ok}\t0\tINBOUND`;
  const T = NOW - 10 * 86400, five = (ok, step, from) => [0, 1, 2, 3, 4].map((i) => z(from + i * step, ok));
  const ssh = (rows) => brief(read(enc.encode(zhead.concat(rows).join("\n") + "\n"), "ssh.log"));
  const al = (src, times) => ({ t: "02:00:00", src, dst: "10.0.0.9", times, alert: { msg: "ET EXPLOIT Example", cls: "exploit" } });
  const noisy = [1, 2, 3, 4, 5, 6, 7, 8].map((i) => al(`198.51.100.${i}`, 5));
  const alerts = (items) => brief(read(M.eve(items), "eve.json"));
  const dns = (d, i) => `${d} 09:00:0${i} 0E4C PACKET  0000000001 UDP Rcv 10.0.0.7 00a${i}   Q [0001   D   NOERROR] A      (3)www(7)example(3)com(0)`;
  const days = (dates) => { const r = read(enc.encode(dates.map(dns).join("\n") + "\n"), "dns.log"); return [r.from, r.to, r.notes.filter((n) => /day first|month first/i.test(n)).length]; };
  const nps = (d) => `10.0.0.2,backup,${d},09:00:00,IAS,RAD1,31,${BAD},4136,2,4142,0`;
  const radius = (dates) => { const r = read(enc.encode(dates.map(nps).join("\n") + "\n"), "IN2603.log"); return [r.from, r.to]; };
  out({
    unsaid: ssh(five("-", 1, T).concat(z(T + 10, "T"))), old: ssh(five("F", 7 * 86400, T - 90 * 86400).concat(z(T, "T"))), guessed: ssh(five("F", 1, T).concat(z(T + 10, "T"))),
    inside: alerts(noisy.concat(al("10.0.0.66", 2))), noise: alerts(noisy),
    dayFirst: days(["01/03/2026", "12/03/2026", "13/03/2026"]), monthFirst: days(["03/01/2026", "03/12/2026", "03/13/2026"]), unsure: days(["03/01/2026", "03/02/2026"]),
    radiusDay: radius(["01/03/2026", "13/03/2026"]), radiusMonth: radius(["03/01/2026", "03/13/2026"]),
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
} else if (what === "servers") {
  // Each layout: a telling day, and an ordinary one that gives nothing.
  const j = JSON.stringify, lines = (a) => a.join("\n") + "\n";
  const AWAY = "198.51.100.7", HOME = "10.0.0.50", NAS = "10.0.0.2", MAC = "AA-BB-CC-00-11-22";
  const sec = (i) => String(i).padStart(2, "0");
  const tries = (make, from) => lines([...Array.from({ length: 6 }, (_, i) => make(i, false, from)), make(6, true, from)]);
  const calm = (make) => lines([make(1, false, HOME), make(2, true, HOME), make(3, true, MAC)]);
  const dts = (i, ok, from) => `<Event><Timestamp data_type="4">03/02/2026 09:00:${sec(i)}.100</Timestamp><Computer-Name data_type="1">RAD1</Computer-Name><User-Name data_type="1">EXAMPLE\\backup</User-Name><SAM-Account-Name data_type="1">EXAMPLE\\backup</SAM-Account-Name><Calling-Station-Id data_type="1">${from}</Calling-Station-Id><NAS-IP-Address data_type="3">${NAS}</NAS-IP-Address><Client-Friendly-Name data_type="1">vpn1</Client-Friendly-Name><Packet-Type data_type="0">${ok ? 2 : 3}</Packet-Type><Reason-Code data_type="0">${ok ? 0 : 16}</Reason-Code></Event>`;
  const odbc = (i, ok, from) => ['"RAD1"', '"IAS"', "03/02/2026", "09:00:" + sec(i), ok ? 2 : 3, '"backup"', '""', "", `"${from}"`, "", "", "", `"${NAS}"`, 1, 9, `"${NAS}"`, '"vpn1"', "", "", "", "", "", "", 4, '"VPN users"', ok ? 0 : 16].join(",");
  const ias = (i, ok, from) => `${NAS},backup,03/02/2026,09:00:${sec(i)},IAS,RAD1,31,${from},4,${NAS},4128,vpn1,4136,${ok ? 2 : 3},4142,${ok ? 0 : 16}`;
  const ise = (i, ok, from) => `<181>Mar 2 09:00:${sec(i)} ise1 CISE_${ok ? "Passed_Authentications" : "Failed_Attempts"} 00000${70000 + i} 1 0 2026-03-02 09:00:${sec(i)}.000 +00:00 00000${80000 + i} ${ok ? "5200 NOTICE Passed-Authentication: Authentication succeeded" : "5400 NOTICE Failed-Attempt: Authentication failed"}, ConfigVersionId=1, Device IP Address=${NAS}, UserName=backup, NetworkDeviceName=vpn1, Calling-Station-ID=${from}${ok ? "" : ", FailureReason=22040 Wrong password or invalid shared secret"}, Step=11001,`;
  const rad = (i, ok, from) => `Mon Mar  2 09:00:${sec(i)} 2026 : Auth: (${i}) ${ok ? "Login OK: [backup]" : `Login incorrect (pap: bad): [backup/${S}]`} (from client vpn1 port 0 cli ${from})`;
  const det = (i, ok, from) => `Mon Mar  2 09:00:${sec(i)} 2026\n\tPacket-Type = Access-${ok ? "Accept" : "Reject"}\n\tUser-Name = "backup"\n\tUser-Password = "${S}"\n\tCalling-Station-Id = "${from}"\n\tNAS-IP-Address = ${NAS}\n\tTimestamp = ${Date.parse("2026-03-02T09:00:00Z") / 1000 + i}\n`;
  const RADIUS = { dts, odbc, ias, ise, radiuslog: rad, detail: det };

  const umbDns = (action, domain, cats) => `"2026-03-02 09:00:00","backup-pc","backup-pc","${HOME}","203.0.113.9","${action}","1 (A)","NOERROR","${domain}.","${cats}","Roaming Computers","Roaming Computers",""`;
  const umbProxy = (action, virus) => ['2026-03-02 09:00:00', "backup-pc", HOME, "203.0.113.9", "203.0.113.66", "application/zip", action, `http://files.example.com/a.zip?k=${S}`, "", "agent", "200", "10", "2000", "2000", "a".repeat(64), "", virus, "", "", "", "", "Roaming Computers", "", "backup-pc", "Roaming Computers", "GET", "", "", "a.zip"].map((v) => `"${v}"`).join(",");
  const umbIp = (cat) => `"2026-03-02 09:00:00","backup-pc","${HOME}","5000","203.0.113.66","443","${cat}"`;
  const umbAudit = `"","2026-03-02 09:00:00","admin@example.com","","settings","update","198.51.100.7","a: 1\nb: 2","a: 3"`;
  const force = (action, threat) => `"02/03/2026","09:00:00","backup","Not available","News","${action}","None","Default","www.example.com:443/x?k=${S}","203.0.113.9","203.0.113.66","${HOME}","None","${threat}","agent","200","Get"`;

  const esa = (bad) => lines(["New SMTP ICID 5 interface Data 1 (10.0.0.3) address 198.51.100.7 reverse dns host mail.example.net verified yes", "Start MID 9 ICID 5", "MID 9 ICID 5 From: <bad@example.net>", "MID 9 ICID 5 RID 0 To: <backup@example.com>", "MID 9 ICID 5 RID 1 To: <two@example.com>", 'MID 9 Subject "Invoice"', bad ? "MID 9 antivirus positive 'Example-Test-Virus'" : "MID 9 interim AV verdict using Sophos CLEAN", "Message done DCID 8 MID 9 to RID [0, 1]"].map((l, i) => `<166>Mar  2 09:00:${sec(i)} mail_logs: Info: ${l}`));
  const cef = (bad) => `<166>Mar  2 09:00:00 consolidated_event: CEF:0|Cisco|C100V Email Security Virtual Appliance|14.0|ESA_CONSOLIDATED_LOG_EVENT|Consolidated Log Event|5|ESAMID=11 ESAAMPVerdict=${bad ? "MALICIOUS" : "UNKNOWN"} ESAAVVerdict=NEGATIVE endTime=Mon Mar 2 09:00:00 2026 ESAAttachmentDetails={'a.zip': {'AMP': {'Verdict': '${bad ? "MALICIOUS" : "UNKNOWN"}', 'fileHash': '${"b".repeat(64)}'}}} act=DELIVERED suser=bad@example.net duser=backup@example.com sourceAddress=198.51.100.7 msg='Invoice'\n`;
  const forti = (bad) => `<187>date=2026-03-02,time=09:00:00,device_id=FEVM020000000001,log_id=0200025843,type=statistics,pri=information,session_id="s1-s1",client_ip="198.51.100.7",from="bad@example.net",to="backup@example.com",subject="Invoice",virus="${bad ? "Example-Test-Virus" : ""}",disposition="${bad ? "System Quarantine" : "Accept"}",classifier="${bad ? "Virus Signature" : "Not Spam"}"\n`;
  const amavis = (bad) => `Mar  2 09:00:00 mx1 amavis[10]: (00010-01) Passed ${bad ? "INFECTED (Example-Test-Virus)" : "CLEAN"}, [198.51.100.7] [198.51.100.7] <bad@example.net> -> <backup@example.com>, Queue-ID: ABC123, mail_id: xyz1, Hits: -, size: 100\n`;
  const rspamd = (bad) => `2026-03-02 09:00:00 #5(rspamd_proxy) <a1>; proxy; rspamd_task_write_log: id: <m1@example.net>, qid: <ABC123>, ip: 198.51.100.7, from: <bad@example.net>, (default: F (${bad ? "reject" : "no action"}): [1.00/15.00] [${bad ? "CLAM_VIRUS(0.00){Example-Test-Virus;}" : "R_SPF_ALLOW(-0.20){+ip4;}"}]), len: 100, time: 10ms, rcpt: <backup@example.com>\n`;
  const exim = (bad) => bad ? "2026-03-02 09:00:00 1abcde-000001-AB H=(x) [198.51.100.7] F=<bad@example.net> rejected after DATA: This message contains malware (Example-Test-Virus)\n"
    : '2026-03-02 09:00:00 1abcde-000002-AB <= a@example.net H=(x) [198.51.100.7] P=esmtps S=100 T="Minutes"\n2026-03-02 09:00:01 1abcde-000002-AB => backup@example.com R=local_user T=local_delivery\n2026-03-02 09:00:01 1abcde-000002-AB Completed\n';
  const cuda = (bad) => `Mar  2 09:00:00 cuda scan[10]: 1772442000-0001-0-0 1772442000 1772442001 SCAN - bad@example.net backup@example.com - ${bad ? "2 1 Example-Test-Virus" : "0 0 -"} SZ:100 SUBJ:Invoice\n`;
  const tapOne = (bad) => ({ GUID: "g1", messageTime: "2026-03-02T09:00:00.000Z", threatsInfoMap: bad ? [{ threatID: "t1", classification: "malware", threatType: "attachment", threat: "x" }] : [{ threatID: "t2", classification: "spam", threatType: "url", threat: "http://ads.example.net/a" }], sender: "bad@example.net", recipient: ["backup@example.com"], subject: "Invoice", senderIP: "198.51.100.7", messageParts: [{ disposition: "attached", filename: "a.zip", sha256: "c".repeat(64), sandboxStatus: bad ? "threat" : "clean" }] });
  const tap = (bad) => j({ queryEndTime: "2026-03-02T10:00:00Z", messagesDelivered: [tapOne(bad)], messagesBlocked: [], clicksPermitted: [], clicksBlocked: [] }) + "\n";
  const pod = (bad) => j({ connection: { ip: "198.51.100.7" }, envelope: { from: "bad@example.net", rcpts: ["backup@example.com"] }, filter: { disposition: "accept", modules: { av: bad ? { virusNames: ["Example-Test-Virus"] } : {} } }, guid: "g2", msg: { header: { subject: ["Invoice"] } }, msgParts: [{ disposition: "attached", detectedName: "a.zip", sha256: "d".repeat(64) }], ts: "2026-03-02T09:00:00.000000+0000" }) + "\n";
  const mime = (bad) => lines([j({ acc: "A1", MsgId: "<m1@example.net>", Sender: "bad@example.net", Recipient: "backup@example.com", Subject: "Invoice", IP: "198.51.100.7", fileName: "a.zip", datetime: "2026-03-02T09:00:00+0000", ...(bad ? { Virus: "Example-Test-Virus" } : {}) }), j({ acc: "A1", MsgId: "<m1@example.net>", Rcpt: "backup@example.com", Delivered: true, datetime: "2026-03-02T09:00:05+0000" })]);
  const mime2 = (bad) => lines([j({ accountId: "A1", processingId: "p1", messageId: "<m2@example.net>", type: "av", senderEnvelope: "bad@example.net", recipients: "backup@example.com", subject: "Invoice", senderIp: "198.51.100.7", fileName: "a.zip", virusFound: bad ? "Malware detected by AV Scan policy: Example-Test-Virus" : null, timestamp: 1772442000000 })]);
  const MAIL = { esa, cef, forti, amavis, rspamd, exim, cuda, tap, pod, mime, mime2 };

  const one = (text, name) => {
    const bytes = enc.encode(text), r = read(bytes, name), table = r && R.look(bytes, where(name)), view = table && table.view({ sort: "t", desc: false, limit: 100 });
    return { mine: R.mine(bytes), what: r && r.what, records: r && r.records, from: r && r.from, events: (r && r.events) || [], row: view ? Object.fromEntries(view.columns.map((c, i) => [c.id, view.rows[0].cells[i]])) : null, secret: j([r, view]).includes(S), seen: ((r && r.seen) || []).map((s) => [s.ip, s.allowed, s.refused]) };
  };
  const all = {};
  for (const [name, make] of Object.entries(RADIUS)) {
    all[name] = { told: one(tries(make, AWAY), name + ".log"), ordinary: one(calm(make), name + ".log"), inside: one(tries(make, MAC), name + ".log").events };
  }
  all.umbDns = { told: one(lines([umbDns("Allowed", "bad.example.net", "Malware")]), "dns.csv"), ordinary: one(lines([umbDns("Allowed", "www.example.com", "News"), umbDns("Blocked", "chat.example.com", "Chat")]), "dns.csv") };
  all.umbProxy = { told: one(lines([umbProxy("ALLOWED", "Example-Test-Virus")]), "proxy.csv"), ordinary: one(lines([umbProxy("ALLOWED", "")]), "proxy.csv") };
  all.umbIp = { told: one(lines([umbIp("Command and Control")]), "ip.csv"), ordinary: one(lines([umbIp("News")]), "ip.csv") };
  all.umbAudit = { ordinary: one(lines([umbAudit, umbAudit]), "audit.csv") };
  all.forcepoint = { told: one(lines([force("Allowed", "Example-Test-Virus")]), "web.csv"), ordinary: one(lines([force("Allowed", "None")]), "web.csv") };
  for (const [name, make] of Object.entries(MAIL)) all[name] = { told: one(make(true), name + ".log"), ordinary: one(make(false), name + ".log") };
  out(all);
} else if (what === "damaged") {
  const good = M.eve([...ALERTS, ...HTTP, ...DNS]), whole = JSON.stringify(read(good, "eve.json"));
  const pieces = [1, 7, 100, 4096].every((n) => { const log = R.open(where("eve.json")); for (let i = 0; i < good.length; i += n) log.push(good.subarray(i, i + n)); return JSON.stringify(log.end()) === whole; });
  const noise = new Uint8Array(200000);
  for (let i = 0, x = 7; i < noise.length; i++) { x = (Math.imul(x, 1103515245) + 12345) >>> 0; noise[i] = x >>> 16; }
  const texts = ["CISE_Passed_Authentications 0000000001 1 0 ".repeat(5000), "Login OK: [".repeat(20000), "<Event><Timestamp data_type=\"4\">".repeat(5000), "Mon Mar  2 10:00:00 2026\n\tUser-Name = \"a\"\n", "\"1\",\"2026-03-02 10:00:00\",\"a\",\"b\",\"c\",\"update\",\"10.0.0.1\",\"open\n".repeat(500), "Info: MID 1 ".repeat(100000), "device_id=FE type=virus " + "a=".repeat(100000), "a@".repeat(100000), "", "\n\n\n", "{", "[\n{", "#separator \\x09\n#fields\tts\n1\n", "[**] [1:1:1] x [**]\n", "a".repeat(2e6), "snort: [1:1:1] ".repeat(20000), "{\"events\":[null,1]}", "{\n\"events\": [null, 1]}", "03/07-01:00:00.1 ,1,2,3,\"".repeat(10), "[".repeat(100000)];
  const tried = [noise, ...texts.map((t) => enc.encode(t)), ...[0.1, 0.5, 0.9].map((f) => good.subarray(0, Math.floor(good.length * f)))];
  for (const w of ["snortFull", "zeek", "windowsDns", "squid"]) { const b = M[w]([...ALERTS, ...HTTP, ...DNS], w === "zeek" ? "dns" : undefined).slice(); for (let i = 5; i < b.length; i += 37) b[i] = 34; tried.push(b); }
  for (const b of tried) { R.mine(b.subarray(0, 65536)); read(b); const t = R.look(b, where("x.log")); if (t) t.view({ q: "a", sort: "what" }); }
  const others = ["<html><body>[INFO] hello</body></html>\n", "name,size,path\nreport.docx,100,C:\\x\n", "Mar  7 10:00:00 host sshd[1]: Accepted password for a from 10.0.0.1 port 2 ssh2\n", "Mar  7 10:00:00 host named[1]: client 10.0.0.1#5 (example.com): query: example.com IN A + (10.0.0.2)\n",
    "203.0.113.1 - - [07/Mar/2026:10:00:00 +0000] \"GET / HTTP/1.1\" 200 5\n", "#Software: Microsoft Internet Information Services 10.0\n#Fields: date time s-ip cs-method\n2026-03-07 10:00:00 10.0.0.1 GET\n", "alert tcp any any -> any 80 (msg:\"x\"; sid:1;)\n", "{\"timestamp\": \"2026-03-07\", \"level\": \"info\"}\n"];
  out({ pieces, claimed: others.filter((t) => R.mine(enc.encode(t))), knows: { yes: ["var\\log\\suricata\\eve.json", "zeek\\logs\\conn.log", "opt\\zeek\\2026-03-07\\dns.01:00:00-02:00:00.log", "alert_fast.txt", "var\\log\\squid\\access.log"].filter((n) => !R.knows(n)), no: ["var\\log\\apache2\\access.log", "dns.log", "files.log", "windows\\logs\\ssh.log", "alerts.json", "fast.log"].filter((n) => R.knows(n)) } });
}
