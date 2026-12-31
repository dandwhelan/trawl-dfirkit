// Writes made-up results of Hayabusa, Chainsaw and THOR the way those tools write them, for the tests. docs/evidence/hunt.js
// reads them. Each returns a Uint8Array: an ordinary day (what a tool calls informational or low, and what THOR says of its
// own scan) with what you give added. Every rule, name, account and machine is made up.
//
//   const make = TRAWL_MAKERS.hunt();
//   make.hayabusa([{ t: "09:14:02", rule: "Example: log cleared", level: "high", event: 1102, record: 41, fields: { User: "sam" } }], { form: "jsonl" })
//
// An item: t (Unix seconds, or "HH:MM:SS" on 2026-03-07), rule, level, author, id, tags, tactics, computer.
//   hayabusa(list, { form: "csv" | "json" | "jsonl", profile, time, whole, lines })
//       also event, record, channel, fields, extra, status, file, evtx. profile is one of PROFILES, time one of TIMES, whole
//       writes levels as whole words, and lines puts each field on a line of its own.
//   chainsaw(list, { form: "csv" | "json" | "jsonl", pretty })
//       also event, record, channel, provider, fields, log (the file it read), group, refs, source, rules (more titles for the
//       same event, which only the CSV puts in one line), of (the events of a rule that counts several) and mft (a path in the file table).
//   thor(list, { form: "text" | "rfc3339" | "keyval" | "json1" | "json2" | "json3" | "csv", open, version })
//       level is "Alert", "Warning" or "Notice". Also module, message, score, file, made, changed, md5, sha256, owner, keys
//       (more of the line's own keys, in capitals), subject (what version 3 has in place of a file) and reasons, a list of
//       { rule, about, score, author, tags, ref, kind, said }. open leaves the closing line out.
//   flagged(list)   THOR's list of flagged files: md5, file, score.
(function (root) {
  "use strict";
  (root.TRAWL_MAKERS || (root.TRAWL_MAKERS = {})).hunt = function maker() {
    const MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(" "), DAYS = "Sun Mon Tue Wed Thu Fri Sat".split(" ");
    const two = (n) => String(n).padStart(2, "0"), start = Date.parse("2026-03-07T00:00:00Z") / 1000;
    const at = (t) => (typeof t === "string" ? Date.parse("2026-03-07T" + t + "Z") / 1000 : t === undefined ? start + 43200 : t);
    const d = (t) => new Date(t * 1000), iso = (t) => d(t).toISOString().slice(0, 19), clock = (t) => iso(t).slice(11), year = (t) => d(t).getUTCFullYear(), month = (t) => MONTHS[d(t).getUTCMonth()], date = (t) => d(t).getUTCDate();
    const bytes = (s) => new TextEncoder().encode(s), inOrder = (list) => list.map((x) => ({ computer: "WKS-7", ...x, t: at(x.t) })).sort((a, b) => a.t - b.t);
    const MADE_UP = { rule: "Example: something odd", level: "high", author: "A. Writer", id: "0a1b2c3d-0000-4000-8000-000000000001", tags: [], tactics: [] };

    // ---- Hayabusa: times as its own source writes them
    const TIMES = {
      standard: (t) => iso(t).replace("T", " ") + ".123 +00:00",
      local: (t) => iso(t + 3600).replace("T", " ") + ".123 +01:00",
      iso: (t) => iso(t) + ".123456Z",
      rfc2822: (t) => `${DAYS[d(t).getUTCDay()]}, ${String(date(t)).padStart(2, " ")} ${month(t)} ${year(t)} ${clock(t)} +00:00`,
      rfc3339: (t) => iso(t).replace("T", " ") + ".123456+00:00",
      us: (t) => { const h = d(t).getUTCHours(); return `${two(d(t).getUTCMonth() + 1)}-${two(date(t))}-${year(t)} ${two(h % 12 || 12)}${clock(t).slice(2)}.123 ${h < 12 ? "AM" : "PM"} +00:00`; },
      usMilitary: (t) => `${two(d(t).getUTCMonth() + 1)}-${two(date(t))}-${year(t)} ${clock(t)}.123 +00:00`,
      european: (t) => `${two(date(t))}-${two(d(t).getUTCMonth() + 1)}-${year(t)} ${clock(t)}.123 +00:00`,
    };
    const HEAD = "Timestamp RuleTitle Level Computer Channel EventID ", SKETCH = "datetime timestamp_desc message Level Computer Channel EventID MitreTactics MitreTags OtherTags RecordID Details ";
    const PROFILES = {
      minimal: HEAD + "RecordID Details", standard: HEAD + "RecordID Details ExtraFieldInfo RuleID", verbose: HEAD + "MitreTactics MitreTags OtherTags RecordID Details ExtraFieldInfo RuleFile RuleID EvtxFile",
      "all-field-info": HEAD + "RecordID AllFieldInfo RuleFile RuleID EvtxFile", "all-field-info-verbose": HEAD + "MitreTactics MitreTags OtherTags RecordID AllFieldInfo RuleFile RuleID EvtxFile",
      "super-verbose": HEAD + "RuleAuthor RuleModifiedDate Status RecordID Details ExtraFieldInfo MitreTactics MitreTags OtherTags Provider RuleCreationDate RuleFile RuleID EvtxFile",
      "timesketch-minimal": SKETCH + "RuleFile RuleID EvtxFile", "timesketch-verbose": SKETCH + "ExtraFieldInfo RuleFile RuleID EvtxFile",
    };
    const SHORT = { emergency: "emer", critical: "crit", high: "high", medium: "med", low: "low", informational: "info" };
    const QUIET = [{ t: "06:00:01", rule: "Example: somebody signed in", level: "informational", event: 4624, record: 11, fields: { Type: 2, TgtUser: "sam", SrcComp: "WKS-7", LID: "0x1a2b" } },
      { t: "06:00:09", rule: "Example: a program started", level: "low", event: 4688, record: 12, fields: { Cmdline: "C:\\Windows\\notepad.exe", Proc: "C:\\Windows\\notepad.exe", User: "sam" } }];
    function hayabusa(list, how = {}) {
      const time = TIMES[how.time || "standard"], names = PROFILES[how.profile || "standard"].split(" "), json = /^json/.test(how.form || "");
      const rows = inOrder([...(how.bare ? [] : QUIET), ...(list || [])]).map((x) => ({ ...MADE_UP, channel: "Sec", event: 4688, record: 40, fields: {}, extra: {}, status: "test", file: "example.yml", evtx: "logs/Security.evtx", ...x }));
      const fields = (o) => (json ? o : Object.entries(o).map(([k, v]) => `${k}: ${v}`).join(how.lines ? "\r\n" : " \u00a6 ")), many = (l) => (json ? l : l.join(" \u00a6 "));
      const valueOf = (x) => ({ Timestamp: time(x.t), datetime: time(x.t), timestamp_desc: "hayabusa", message: x.rule, RuleTitle: x.rule, Level: how.whole ? x.level : SHORT[x.level] || x.level, Computer: x.computer, Channel: x.channel, EventID: x.event, RecordID: x.record,
        Details: fields(x.fields), ExtraFieldInfo: fields(x.extra), AllFieldInfo: fields({ ...x.fields, ...x.extra }), RuleAuthor: x.author, RuleModifiedDate: "2026-01-05", RuleCreationDate: "2025-11-02", Status: x.status, MitreTactics: many(x.tactics), MitreTags: many(x.tags), OtherTags: many([]),
        Provider: "Example-Provider", RuleFile: x.file, RuleID: x.id, EvtxFile: x.evtx });
      if (json) return bytes(rows.map((x) => { const v = valueOf(x), o = Object.fromEntries(names.map((n) => [n, v[n]])); return how.form === "jsonl" ? JSON.stringify(o) : JSON.stringify(o, null, 4); }).join("\n") + "\n");
      const cell = (v) => (typeof v === "number" ? String(v) : '"' + v.replace(/"/g, '""') + '"');
      return bytes([names.map(cell).join(","), ...rows.map((x) => { const v = valueOf(x); return names.map((n) => cell(v[n])).join(","); })].join("\n") + "\n");
    }

    // ---- Chainsaw
    const SECURITY = "Microsoft-Windows-Security-Auditing", exact = (t) => iso(t) + ".123456+00:00";
    const evtx = (x) => ({ kind: "evtx", path: x.log, data: { Event: { EventData: x.fields, System: { EventID: x.event, Level: 4, Provider_attributes: { Name: x.provider, Guid: "00000000-0000-4000-8000-000000000002" }, TimeCreated_attributes: { SystemTime: iso(x.t) + ".123456Z" }, EventRecordID: x.record, Channel: x.channel, Computer: x.computer } },
      Event_attributes: { xmlns: "http://schemas.microsoft.com/win/2004/08/events/event" } } });
    // A value of the event data, as YAML has it.
    const yaml = (v) => (typeof v === "number" ? String(v) : v === "" ? "''" : v.includes("\n") ? "|-\n" + v.split("\n").map((l) => "  " + l).join("\n") : /^[\s'"{}[\]*&!%@`#|>,-]|: |^(?:true|false|null|yes|no|~|\d[\d.]*)$/i.test(v) ? "'" + v.replace(/'/g, "''") + "'" : v);
    function chainsaw(list, how = {}) {
      const json = /^json/.test(how.form || ""), quiet = json ? [{ ...QUIET[0], fields: { LogonType: 2, TargetUserName: "sam", TargetDomainName: "WKS-7" } }, { ...QUIET[1], fields: { CommandLine: "C:\\Windows\\notepad.exe", NewProcessName: "C:\\Windows\\notepad.exe", SubjectUserName: "sam" } }] : [];
      const full = (x) => ({ ...MADE_UP, group: "Sigma", source: "sigma", status: "test", refs: [], channel: "Security", provider: SECURITY, log: "logs/Security.evtx", event: 4688, record: 40, fields: {}, rules: [], ...x, t: at(x.t) }), rows = inOrder([...quiet, ...(list || [])]).map(full);
      if (json) {
        const all = rows.map((x) => {
          const docs = x.of ? x.of.map((e) => evtx(full({ computer: x.computer, ...e }))) : null, one = x.mft ? { kind: "mft", path: "$MFT", data: { Signature: "FILE", EntryId: 4711, FileSize: 1024, IsADirectory: false, FullPath: x.mft } } : evtx(x);
          return { group: x.group, kind: docs ? "aggregate" : "individual", ...(docs ? { documents: docs } : { document: one }), name: x.rule, timestamp: exact(x.t), authors: [].concat(x.author), level: x.level === "informational" ? "info" : x.level, source: x.source, status: x.status,
            ...(x.source === "sigma" ? { id: x.id, logsource: { category: "process_creation", product: "windows" }, falsepositives: ["Unknown"], references: x.refs, tags: x.tags } : {}) };
        });
        return bytes(how.form === "jsonl" ? all.map((o) => JSON.stringify(o)).join("\n") + "\n" : JSON.stringify(all, null, how.pretty ? 2 : 0));
      }
      const cell = (v) => (/[",\r\n]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v);
      return bytes(["timestamp,detections,path,count,Event.System.Provider,Event ID,Record ID,Computer,Event Data,",
        ...rows.map((x) => [exact(x.t), [x.rule, ...x.rules].join(";"), x.log, String(x.n || 1), x.provider, String(x.event), String(x.record), x.computer, Object.entries(x.fields).map(([k, v]) => `${k}: ${yaml(v)}\n`).join(""), ""].map(cell).join(","))].join("\n") + "\n");
    }

    // ---- THOR. The times inside a line are the machine's own and say no time zone; version 3 writes one.
    const ansi = (t) => `${DAYS[d(t).getUTCDay()]} ${month(t)} ${String(date(t)).padStart(2, " ")} ${clock(t)}.123 ${year(t)}`, SCAN = "S-ExampleScan1";
    const NOTICE = { t: "08:59:00", level: "Notice", message: "Noteworthy file found", score: 45, file: "C:\\Program Files\\Example App\\helper.exe", made: "05:00:00", md5: "0".repeat(32), reasons: [{ rule: "Example_Packed_Program", about: "A packed program", score: 45, author: "A. Writer" }] };
    function thor(list, how = {}) {
      const form = how.form || "text", three = form === "json3", rows = inOrder([...(how.bare ? [] : [NOTICE]), ...(list || [])]).map((x) => ({ level: "Alert", module: "Filescan", message: "Malware file found", score: 0, reasons: [], keys: {}, ...x }));
      const counted = (level) => rows.filter((x) => x.level === level).length, first = at("08:00:00"), last = Math.max(...rows.map((x) => x.t), first) + 60;
      const said = [{ t: first, level: "Info", module: "Init", message: "License file found", keys: { LICENSE_OWNER: "Example Licence Holder", LICENSE_TYPE: "Workstation" }, status: true }, { t: first, level: "Info", module: "Startup", message: "Thor Version: " + (how.version || (three ? "11.0.2" : "10.7.32")), keys: {}, status: true }];
      const end = how.open ? [] : [{ t: last, level: "Info", module: "Report", message: three ? "Assessments" : "Results", keys: { ALERTS: counted("Alert"), WARNINGS: counted("Warning"), NOTICES: counted("Notice"), ERRORS: 0 }, status: true }];
      const all = [...said, ...rows, ...end], reasonText = (r) => r.said || (r.kind && r.kind !== "YARA Rule" ? r.rule : `YARA rule ${r.rule}${r.about ? " / " + r.about : ""}`);
      // The keys of a line, in the order THOR has them.
      const keysOf = (x) => {
        const k = { MODULE: x.module, MESSAGE: x.message, SCANID: SCAN };
        if (!x.status) k.SCORE = x.score;
        if (x.file) Object.assign(k, { FILE: x.file, EXT: "." + x.file.split(".").pop(), SIZE: 73802 });
        if (x.md5) k.MD5 = x.md5;
        if (x.sha256) k.SHA256 = x.sha256;
        if (x.made !== undefined) k.CREATED = ansi(at(x.made));
        if (x.changed !== undefined) k.MODIFIED = ansi(at(x.changed));
        if (x.owner) k.OWNER = x.owner;
        Object.assign(k, x.keys);
        (x.reasons || []).forEach((r, i) => {
          const n = "_" + (i + 1), ioc = / IOC$/.test(r.kind || "");
          Object.assign(k, { ["REASON" + n]: reasonText(r), ["SUBSCORE" + n]: r.score, ["REF" + n]: r.ref || "not set", ["SIGTYPE" + n]: "internal", ["SIGCLASS" + n]: r.kind || "YARA Rule", ["MATCHED" + n]: 'Str1: "example" at 0x1f' });
          if (!ioc) Object.assign(k, { ["RULEDATE" + n]: "2026-01-05", ["TAGS" + n]: (r.tags || []).join(", "), ["RULENAME" + n]: r.rule, ["AUTHOR" + n]: r.author || "unknown" });
        });
        if (x.reasons && x.reasons.length) k.REASONS_COUNT = x.reasons.length;
        return k;
      };
      if (/^json/.test(form)) {
        const when = (t) => iso(t) + (three ? ".2077+00:00" : "Z"), stamp = (t) => iso(at(t)) + ".123Z";
        return bytes(all.map((x) => {
          if (three) {
            const meta = { time: when(x.t), level: x.level, module: x.module, scan_id: SCAN, hostname: x.computer || "WKS-7" };
            if (x.status) return { type: "THOR message", meta, message: x.message, fields: Object.fromEntries(Object.entries(x.keys).map(([k, v]) => [k.toLowerCase(), v])), log_version: "v3.0.0" };
            const file = { type: "file", path: x.file, exists: "yes", hashes: { md5: x.md5, sha256: x.sha256 }, file_times: { created: x.made === undefined ? undefined : stamp(x.made), modified: x.changed === undefined ? undefined : stamp(x.changed) }, owner: x.owner, size: 73802 };
            return { type: "THOR assessment", meta, message: x.message, score: x.score, subject: x.subject || file, reasons: x.reasons.map((r) => ({ type: "reason", summary: reasonText(r), signature: { score: r.score, reference: r.ref ? [r.ref] : [], origin: "internal", kind: r.kind || "YARA Rule", rule_name: / IOC$/.test(r.kind || "") ? undefined : r.rule, description: r.about, author: r.author, tags: r.tags || [] }, matched: [{ data: { data: "example", encoding: "plain" }, offset: 31 }] })), reason_count: x.reasons.length, ancestors: null, derivatives: null, log_version: "v3.0.0" };
          }
          const k = keysOf(x), low = Object.fromEntries(Object.entries(k).filter(([n]) => !["MODULE", "MESSAGE", "SCANID"].includes(n)).map(([n, v]) => [n.toLowerCase(), v])), head = { time: when(x.t), hostname: x.computer || "WKS-7", level: x.level, module: x.module, message: x.message, scanid: SCAN };
          if (form === "json1" || x.status) return { ...head, ...low, log_version: form === "json1" ? "v1.0.0" : "v2.0.0" };
          const { file, ext, size, md5, sha256, created, modified, owner, ...rest } = low;
          return { ...head, score: x.score, ...(file ? { file: { path: file, ext, size, md5, sha256, created, modified, owner } } : { created, owner }), ...Object.fromEntries(Object.entries(rest).filter(([n]) => !/_\d+$|^score$/.test(n))),
            reasons: x.reasons.map((r) => ({ name: reasonText(r), score: r.score, signature: { rulename: / IOC$/.test(r.kind || "") ? undefined : r.rule, ref: r.ref ? [r.ref] : [], tags: r.tags || [], author: r.author, description: r.about }, matched: [{ data: "example", offset: 31 }], sigtype: "internal", sigclass: r.kind || "YARA Rule" })), log_version: "v2.0.0" };
        }).map((o) => JSON.stringify(o)).join("\n") + "\n");
      }
      if (form === "csv") {
        // What THOR Util's logconvert makes is not documented: this has the log's own keys as columns.
        const names = [...new Set(all.flatMap((x) => Object.keys(keysOf(x))))], cell = (v) => (/[",\r\n]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v);
        return bytes([["TIME", "HOSTNAME", "LEVEL", ...names].map((n) => n.toLowerCase()).join(","), ...all.map((x) => { const k = keysOf(x); return [iso(x.t) + "Z", x.computer || "WKS-7", x.level, ...names.map((n) => (k[n] === undefined ? "" : String(k[n])))].map(cell).join(","); })].join("\n") + "\n");
      }
      // In the text a value that looks like more keys is written in quotes, as the Go language has them.
      const value = (v) => (/[A-Z_0-9]+: |^"|[\r\n]/.test(v) ? JSON.stringify(v) : v), pairs = (k) => Object.entries(k).map(([n, v]) => (form === "keyval" ? `${n}='${String(v).replace(/\\/g, "\\\\").replace(/'/g, "\\'")}'` : `${n}: ${n === "MESSAGE" ? v : value(String(v))}`)).join(" ");
      return bytes(all.map((x) => `${form === "rfc3339" ? iso(x.t) + "Z" : `${month(x.t)} ${String(date(x.t)).padStart(2, " ")} ${clock(x.t)}`} ${x.computer || "WKS-7"}/10.0.0.7 THOR: ${x.level}: ${pairs(keysOf(x))}`).join("\r\n") + "\r\n");
    }
    const flagged = (list) => bytes([NOTICE, ...(list || [])].map((x) => `${x.md5},${/,/.test(x.file) ? '"' + x.file + '"' : x.file},${x.score}`).join("\r\n") + "\r\n");
    return { hayabusa, chainsaw, thor, flagged, TIMES: Object.keys(TIMES), PROFILES: Object.keys(PROFILES) };
  };
})(typeof window !== "undefined" ? window : globalThis);
