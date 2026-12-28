// Writes made-up logs of storage boxes, for the demo and the tests. docs/evidence/nas.js reads them.
// Each returns a Uint8Array. Times are Unix seconds, and are written as UTC.
// The SQLite ones need the writer of browser.make.js handed over, so that there is only one:
//
//   const make = TRAWL_MAKERS.nas(), sqlite = TRAWL_MAKERS.browser().sqlite;
//   make.synoConn([{ t, level: "info", user: "admin", ip: "203.0.113.7", protocol: "DSM", msg: "User [admin] from [203.0.113.7] logged in successfully via [DSM]." }], sqlite)  // .SYNOCONNDB
//   make.synoSystem([{ t, user: "admin", msg: "User [backup2] was created." }], sqlite)                  // .SYNOSYSDB
//   make.synoTransfers([{ t, ip: "192.168.1.20", user: "j.example", cmd: "delete", file: "/photo/a.jpg" }], sqlite)   // .SMBXFERDB
//   make.qnapEvents([{ t, type: 0, user: "admin", ip: "203.0.113.7", msg: "[Users] Created user \"x\"." }], sqlite)   // etc/logs/event.log
//   make.qnapConnections([{ t, user: "admin", ip: "203.0.113.7", service: 3, action: 10, resource: "Administration" }], sqlite)   // etc/logs/conn.log
//   make.qnapCsv([{ t, user, ip, proto: "HTTP", resource: "Administration", action: "Login Success" }])   // an exported connection log
//   make.logCenterCsv([{ t, level: "Information", log: "Connection", user: "admin", event: "..." }])      // an export of Synology's Log Center
//   make.logCenterHtml([...the same])
//   make.synoVersion({ version: "7.2.1", build: "69057" })      // etc.defaults/VERSION
//   make.synoInfo({ model: "DS920+" })                          // etc.defaults/synoinfo.conf
//   make.qnapSettings({ model: "TS-453D", version: "5.1.0", build: "20230101", host: "NAS01", serial: "Q000X00001" })   // etc/config/uLinux.conf
//   make.lines(["..."])                                          // autorun.sh, a crontab, any file of lines
//   make.journal([{ t, host: "nas01", prog: "sshd", msg: "..." }])   // systemd-journal.log of a ReadyNAS
//   make.ontapAudit([{ t, user: "admin", ip: "203.0.113.7", command: "volume snapshot delete ...", status: "Success" }])
//   make.ontapEms([{ t, node: "node1", name: "callhome.arw.activity.seen", severity: "alert", msg: "..." }])
//   make.truenas([{ t, user: "root", ip: "203.0.113.7", event: "AUTHENTICATION", data: {}, success: true }])
(function (root) {
  "use strict";
  function maker() {
    const utf8 = new TextEncoder();
    const lines = (list) => utf8.encode(list.join("\n") + "\n");
    const iso = (t) => new Date(t * 1000).toISOString();
    const day = (t) => iso(t).slice(0, 10), clock = (t) => iso(t).slice(11, 19), when = (t) => day(t) + " " + clock(t);
    const MONTH = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], DAYS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const syslog = (t) => { const d = new Date(t * 1000); return MONTH[d.getUTCMonth()] + " " + String(d.getUTCDate()).padStart(2, " ") + " " + clock(t); };
    const ctime = (t) => { const d = new Date(t * 1000); return DAYS[d.getUTCDay()] + " " + MONTH[d.getUTCMonth()] + " " + String(d.getUTCDate()).padStart(2, "0") + " " + d.getUTCFullYear() + " " + clock(t); };
    const quote = (v) => '"' + String(v === undefined ? "" : v).replace(/"/g, '""') + '"';
    const csv = (head, rows) => lines([head.map(quote).join(",")].concat(rows.map((r) => r.map(quote).join(","))));
    const html = (v) => String(v === undefined ? "" : v).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
    const table = (sqlite, name, columns, rows) => sqlite([{ sql: `CREATE TABLE ${name}(${columns})`, rows }]);
    const or = (v, d) => (v === undefined ? d : v);
    return {
      lines,
      synoSystem: (rows, sqlite) => table(sqlite, "logs", "id INTEGER PRIMARY KEY, time INTEGER, level TEXT, username TEXT, msg TEXT",
        rows.map((r, i) => [i + 1, r.t, r.level || "info", r.user || "SYSTEM", r.msg])),
      synoConn: (rows, sqlite) => table(sqlite, "logs", "id INTEGER PRIMARY KEY, time INTEGER, level TEXT, username TEXT, msg TEXT, user TEXT, uid INTEGER, ip TEXT, protocol TEXT, token TEXT, useragent TEXT",
        rows.map((r, i) => [i + 1, r.t, r.level || "info", r.user || "", r.msg || "", r.user || "", 1026, r.ip || "", r.protocol || "", r.token || "", r.agent || ""])),
      synoTransfers: (rows, sqlite) => table(sqlite, "logs", "id INTEGER PRIMARY KEY, time INTEGER, ip TEXT, username TEXT, cmd TEXT, filesize INTEGER, filename TEXT, isdir INTEGER DEFAULT 0",
        rows.map((r, i) => [i + 1, r.t, r.ip || "", r.user || "", r.cmd, r.size || 0, r.file, 0])),
      qnapEvents: (rows, sqlite) => table(sqlite, "NASLOG_EVENT", "event_id INTEGER PRIMARY KEY, event_type INTEGER, event_date TEXT, event_time TEXT, event_user TEXT, event_ip TEXT, event_comp TEXT, event_desc TEXT",
        rows.map((r, i) => [i + 1, r.type || 0, day(r.t), clock(r.t), r.user || "System", r.ip || "127.0.0.1", "localhost", r.msg])),
      qnapConnections: (rows, sqlite) => table(sqlite, "NASLOG_CONN", "conn_id INTEGER PRIMARY KEY, conn_type INTEGER, conn_date TEXT, conn_time TEXT, conn_user TEXT, conn_ip TEXT, conn_comp TEXT, conn_res TEXT, conn_serv INTEGER, conn_action INTEGER",
        rows.map((r, i) => [i + 1, 0, day(r.t), clock(r.t), r.user || "", r.ip || "", "---", r.resource || "", r.service, r.action])),
      qnapCsv: (rows) => csv(["Type", "Date", "Time", "Users", "Source IP", "Computer name", "Connection type", "Accessed resources", "Action"],
        rows.map((r) => ["Information", day(r.t).replace(/-/g, "/"), clock(r.t), r.user, r.ip, "---", r.proto, r.resource || "Administration", r.action])),
      logCenterCsv: (rows) => csv(["Level", "Log", "Time", "User", "Event"], rows.map((r) => [r.level || "Information", r.log || "Connection", when(r.t).replace(/-/g, "/"), r.user, r.event])),
      logCenterHtml: (rows) => utf8.encode("<html><head><meta charset=\"utf-8\"></head><body><table><tr><th>Level</th><th>Log</th><th>Time</th><th>User</th><th>Event</th></tr>"
        + rows.map((r) => "<tr>" + [r.level || "Information", r.log || "Connection", when(r.t), r.user, r.event].map((v) => "<td>" + html(v) + "</td>").join("") + "</tr>\n").join("") + "</table></body></html>"),
      synoVersion: (g) => lines(["majorversion=\"7\"", "minorversion=\"2\"", `productversion="${g.version}"`, `buildnumber="${g.build}"`, `smallfixnumber="${or(g.fix, 0)}"`]),
      synoInfo: (g) => lines([`unique="synology_example_920+"`, `upnpmodelname="${g.model}"`, `secretkey="${or(g.secret, "")}"`]),
      qnapSettings: (g) => lines(["[System]", `Model = ${g.model}`, `Version = ${g.version}`, `Build Number = ${g.build}`, `Server Name = ${g.host}`, `Serial Number = ${or(g.serial, "")}`, "[Misc]", "Configured = TRUE"]),
      journal: (rows) => lines(rows.map((r) => `${syslog(r.t)} ${r.host || "nas01"} ${r.prog}[${1000 + (r.t % 9000)}]: ${r.msg}`)),
      ontapAudit: (rows) => lines(rows.map((r) => `${ctime(r.t)} +00:00 [kern_audit:info:2000] 8503e80000000001:8503e80000000002 :: cluster1:ssh :: ${r.ip}:52100 :: cluster1:${r.user} :: ${r.command} :: ${r.status || "Success"}`)),
      ontapEms: (rows) => lines(rows.map((r) => `${ctime(r.t)} +0000 [${r.node || "node1"}:${r.name}:${r.severity || "error"}]: ${r.msg}`)),
      truenas: (rows) => lines(rows.map((r) => `${syslog(r.t)} truenas TNAUDIT_SMB[900]: @cee:` + JSON.stringify({ TNAUDIT: { aid: "00000000-0000-4000-8000-000000000001", vers: { major: 0, minor: 1 }, addr: r.ip, user: r.user, sess: "1",
        time: when(r.t) + ".000000", svc: r.svc || "SMB", svc_data: "{}", event: r.event, event_data: JSON.stringify(r.data || {}), success: r.success !== false } }))),
    };
  }
  (root.TRAWL_MAKERS || (root.TRAWL_MAKERS = {})).nas = maker;
})(typeof window !== "undefined" ? window : globalThis);
