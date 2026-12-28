// Reads what antivirus and other protection programs wrote down, and says what they found, what was switched off and
// what somebody did from their console. docs/evidence/README.md has the contract. Microsoft Defender's records are
// read by defender.js and evtx.js, not here.
//
//   TRAWL_READERS.antivirus().read(bytes, where)    the whole result
//   TRAWL_READERS.antivirus().open(where)           { push(bytes), end() } for a log too large to hold whole
//   TRAWL_READERS.antivirus().look(bytes, where)    { view(ask) }: one log as a table to search, filter and sort
//   TRAWL_READERS.antivirus().mine(head)            whether the start of a file is one of these logs
//   TRAWL_READERS.antivirus().knows(at)             whether a name is one of these logs and nothing else's
//
// Files on the machine: Symantec (AV logs, security log, system log), Sophos (SAV.txt), McAfee (VirusScan and Endpoint
// Security logs), Trend Micro (pccnt35.log and the web reputation log), ClamAV, Microsoft's Malicious Software Removal
// Tool and Safety Scanner, Malwarebytes (scan results) and ESET (virlog.dat).
// Console exports: Symantec, ESET PROTECT, Sophos Central, Bitdefender GravityZone, Trend Micro Vision One and Deep
// Security, Trellix ePO, CrowdStrike Falcon, SentinelOne, Cortex XDR, Carbon Black Cloud, Cisco Secure Endpoint,
// Cylance and WithSecure.
//
// An event is one matter: `t` is the last time, `first` the first, `count` how many records.
//   av-found    a threat was found. Records of one threat in one folder by one product are one event
//   av-off      a part of the protection was switched off or removed, or told to leave something alone
//   av-action   a console did something to a machine: isolated it, or opened a shell or ran a command on it
//   av-signin   a sign-in to the console, or an administrator of it made or changed
// `done` is "stopped", "left" or "" when the log does not say (DONE below). `level` is "high", "medium" or "low"
// (levelOf below). `hash` is the file's own hash as bare hexadecimal: its length says which sort it is.
// Passwords, keys, tokens, licence keys and the part of a web address after "?" are never returned.
(function (root) {
  "use strict";
  function reader() {
    const MOST = { head: 65536, block: 1 << 20, line: 200000, carry: 1 << 19, whole: 1 << 25, keys: 50000, files: 2000, events: 200000, seen: 100000, rows: 200000, cell: 300, raw: 4000, exclusions: 200 };
    const HIDDEN = "(hidden)";
    const count = (n) => String(n).replace(/\B(?=(\d{3})+$)/g, ",");
    const plural = (n, one, many) => count(n) + " " + (n === 1 ? one : many || one + "s");
    const cut = (s, most) => (s.length > most ? s.slice(0, most) + "…" : s);
    // A piece of a longer text keeps the whole of it in memory. This makes a copy that stands alone.
    const own = (s) => (s.length < 13 ? s : ("~" + s).slice(1));
    const text = (v) => (typeof v === "string" ? v : typeof v === "number" || typeof v === "boolean" ? String(v) : "");

    // ---- what is safe to show
    const HIDE_JSON = /"([\w.-]{0,40}?(?:password|passwd|pwd|passphrase|secret|token|api_?key|licen[cs]e_?(?:key|serial)(?:_?number)?|serial_?key|authorization|cookie|session_?id|private_?key))"(\s*:\s*)"(?:[^"\\]|\\.)*"?/gi;
    // The same inside a JSON text that holds JSON.
    const HIDE_DEEP = /(\\"[\w.-]{0,40}?(?:password|passwd|pwd|passphrase|secret|token|api_?key|licen[cs]e_?key|authorization|cookie|session_?id|private_?key)\\"\s*:\s*\\")(?:[^\\"]|\\\\(?!"))*/gi;
    const HIDE_SAID = /\b((?:[\w.-]{0,30}?)(?:password|passwd|pwd|passphrase|secret|token|api[-_ ]?key|licen[cs]e[-_ ]?(?:key|serial)(?:[-_ ]?number)?|product[-_ ]?key|serial[-_ ]?key|authorization|sessionid))(\s?=\s?|: ?)("[^"]*"?|(?:basic |bearer )?[^\s,;&"'\]]+)/gi;
    const HIDE_SWITCH = /(\s(?:-p|\/p:|-pw|-pass|--pass(?:word)?[= ]|--token[= ]|-password)[= ]?\s?)("[^"]*"?|'[^']*'?|[^\s"',]+)/gi;
    const HIDE_NET = /(\bnet1?(?:\.exe)?"?\s+(?:user|use\s+\S+)\s+(?:\/user:\S+\s+)?[^\s\/"]+\s+)(?![\/*])("[^"]*"|[^\s"]+)/gi;
    const HIDE_KEY = /\b[A-Z0-9]{4,5}(?:-[A-Z0-9]{4,5}){3,6}\b/g;
    function mask(s) {
      let v = String(s);
      if (!v) return v;
      v = v.replace(HIDE_DEEP, "$1" + HIDDEN);
      v = v.replace(HIDE_JSON, (_, name, mid) => '"' + name + '"' + mid + '"' + HIDDEN + '"');
      v = v.replace(/:(\\?\/\\?\/)[^\s/@?#"]{1,200}@/g, ":$1" + HIDDEN + "@");
      v = v.replace(/(https?:[^\s"'?|<>]{1,2000})\?[^\s"'|<>]+/gi, "$1?" + HIDDEN);
      return v.replace(HIDE_SAID, (_, name, mid) => name + mid + HIDDEN).replace(HIDE_SWITCH, "$1" + HIDDEN).replace(HIDE_NET, "$1" + HIDDEN).replace(HIDE_KEY, HIDDEN);
    }
    const clean = (s) => String(s === undefined || s === null ? "" : s).replace(/[\u0000-\u001f\u007f-\u009f]+/g, " ").trim();
    const tidy = (s, most) => typeof s === "object" ? "" : own(cut(mask(cut(clean(s), MOST.raw)), most || MOST.cell));
    // A path is matched with the file list, so it is kept as it was written, without quotes and what a program puts in front.
    function pathOf(s) {
      if (typeof s === "object" && !Array.isArray(s)) return "";
      let p = clean(s).replace(/^["']+|["']+$/g, "");
      if (!p || /^(?:n\/?a|none|null|unknown|-)$/i.test(p)) return "";
      if (/^file:\/\/\//i.test(p)) { p = p.slice(8); if (/^[a-z]:|^[a-z]%3a/i.test(p)) p = p.replace(/\//g, "\\"); else p = "/" + p; try { p = decodeURIComponent(p); } catch (e) { /* as it is */ } }
      p = p.replace(/^\\\\\?\\(?=[a-z]:)/i, "").replace(/^\\Device\\HarddiskVolume\d+(?=\\)/i, "");
      if (/^https?:/i.test(p)) p = p.replace(/[?#].*$/, "").replace(/:\/\/[^\s/@]{1,200}@/, "://");
      return own(cut(p, 1000));
    }

    // ---- addresses
    const INSIDE = /^(?:10\.|127\.|169\.254\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|0\.|::1?$|fe[89ab][0-9a-f]:|f[cd][0-9a-f]{2}:|22[4-9]\.|23\d\.|255\.|ff[0-9a-f]{2}:)/i;
    function address(s) {
      let a = clean(Array.isArray(s) ? s[0] : s).replace(/^[[(]|[\])]$/g, "").replace(/^\//, "");
      if (a.startsWith("::ffff:") && a.indexOf(".") > 0) a = a.slice(7);
      if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(a)) return a.split(".").every((n) => +n < 256) ? a : "";
      return a.length <= 45 && a.indexOf(":") >= 0 && /^[0-9a-f]{0,4}:[0-9a-f:.]{1,44}$/i.test(a) ? a.toLowerCase() : "";
    }
    const outsideOf = (ip) => !!ip && !INSIDE.test(ip);
    function hashOf(...given) {
      for (const g of given) {
        const h = clean(Array.isArray(g) ? g[0] : g);
        if ((h.length === 64 || h.length === 40 || h.length === 32) && /^[0-9a-f]+$/i.test(h) && !/^0+$/.test(h)) return h.toLowerCase();
      }
      return "";
    }

    // ---- times. A time with no zone is kept as if it were UTC and marked local.
    const MONTHS = { jan: 0, feb: 1, mar: 2, apr: 3, may: 4, jun: 5, jul: 6, aug: 7, sep: 8, oct: 9, nov: 10, dec: 11 };
    function time(y, mo, d, h, mi, s) {
      if (!(y >= 1990 && y < 2200 && mo >= 0 && mo < 12 && d >= 1 && d <= 31 && h >= 0 && h < 24 && mi >= 0 && mi < 60 && s >= 0 && s < 61)) return 0;
      return Date.UTC(y, mo, d, h, mi, s) / 1000;
    }
    const NONE = { t: 0, local: false };
    const offset = (z) => { const m = /^([+-])(\d\d):?(\d\d)$/.exec(z || ""); return m ? (m[1] === "+" ? 1 : -1) * (m[2] * 3600 + m[3] * 60) : 0; };
    // 03/04/2026 is April in Britain and March in America, and these programs write it the way the machine is set. The whole
    // file says which: a number over 12 settles it, and if there is none, the order in which the lines never go back in time.
    let dayFirst = false;
    function orderOf(text) {
      const rx = /(?:^|[\t ,;"])(\d{1,2})([/.])(\d{1,2})\2(\d{4})(?=[\t ,;"]|$)/gm;
      let first = 0, second = 0, dots = 0, n = 0;
      // How often the lines go forward and back in time under each reading. A log can be newest first or oldest first.
      const dm = { up: 0, down: 0, was: 0 }, md = { up: 0, down: 0, was: 0 };
      const step = (way, v) => { if (way.was && v > way.was) way.up++; else if (way.was && v < way.was) way.down++; way.was = v; };
      for (let m; n < 200000 && (m = rx.exec(text));) {
        const a = +m[1], b = +m[3], y = m[4] * 10000;
        if (!a || !b || a > 31 || b > 31 || (a > 12 && b > 12)) continue;
        n++;
        if (m[2] === ".") dots++;
        if (a > 12) first++; else if (b > 12) second++;
        step(dm, y + b * 100 + a);
        step(md, y + a * 100 + b);
      }
      if (!n) return { day: false, note: "" };
      if (first || second) return { day: first > second, note: first && second ? "Some dates in this log have the day first and some the month, so dates in it can be wrong." : "" };
      const x = Math.min(dm.up, dm.down), y = Math.min(md.up, md.down);
      if (x !== y) return { day: x < y, note: `The dates in this log could be read day first or month first. ${x < y ? "Day" : "Month"} first is taken, because the lines are in order of time that way.` };
      return { day: dots * 2 > n, note: "The dates in this log could be read day first or month first, and nothing in it says which. " + (dots * 2 > n ? "Day" : "Month") + " first is taken, so check one against another record." };
    }
    // Whatever way a program writes a time. `zoneless` says whether one with no zone is local time or UTC.
    function when(v, zoneless) {
      if (v === undefined || v === null || v === "") return NONE;
      const local = zoneless !== "utc";
      if (typeof v === "number" || /^\d{9,13}(?:\.\d+)?$/.test(v)) {
        let n = +v;
        if (n > 1e11) n /= 1000;
        return n > 631152000 && n < 7e9 ? { t: Math.floor(n), local: false } : NONE;
      }
      const s = String(v).trim();
      let m = /^(\d{4})-(\d\d)-(\d\d)[T ](\d{1,2}):(\d\d):(\d\d)(?:\.\d+)? ?(Z|UTC|GMT|[+-]\d\d:?\d\d)?/i.exec(s);
      if (m) { const t = time(+m[1], m[2] - 1, +m[3], +m[4], +m[5], +m[6]); return t ? { t: t - offset(m[7]), local: m[7] ? false : local } : NONE; }
      m = /^(\d\d?)-([A-Z][a-z]{2})-(\d{4}) (\d\d):(\d\d):(\d\d)/.exec(s);
      if (m) return { t: time(+m[3], MONTHS[m[2].toLowerCase()], +m[1], +m[4], +m[5], +m[6]), local };
      // "Tue Jul 30 23:34:49 2013"
      m = /^(?:[A-Z][a-z]{2},? )?([A-Z][a-z]{2}) +(\d{1,2}) (\d\d):(\d\d):(\d\d) (\d{4})/.exec(s);
      if (m) return { t: time(+m[6], MONTHS[m[1].toLowerCase()], +m[2], +m[3], +m[4], +m[5]), local };
      // "7/30/2013 10:22:48 AM", or with the day first (orderOf).
      m = /^(\d{1,2})[/.](\d{1,2})[/.](\d{4}),? +(\d{1,2}):(\d\d):(\d\d)(?: ?([AP])\.?M\.?)?/i.exec(s);
      if (m) {
        const day = +m[1] > 12 || (+m[2] <= 12 && dayFirst);
        const h = m[7] ? (+m[4] % 12) + (m[7].toUpperCase() === "P" ? 12 : 0) : +m[4];
        return { t: time(+m[3], (day ? +m[2] : +m[1]) - 1, day ? +m[1] : +m[2], h, +m[5], +m[6]), local };
      }
      return NONE;
    }

    // ---- what a program did about it. Only words and numbers a maker's document, or a public parser, gives a
    // meaning to. Anything else is "": the log does not say.
    const table = (stopped, left) => { const t = new Map(); for (const w of stopped.split("|")) if (w) t.set(w, "stopped"); for (const w of left.split("|")) if (w) t.set(w, "left"); return t; };
    const DONE = {
      // The "actual action" number of the AV log. Broadcom TECH100099, and SEPparser (helpers/enums.py, ll_action).
      symantecCode: table("1|3|5|6|19|20", "4|17|22|23|102"),
      // "Actual action" in Endpoint Protection Manager's exports. Broadcom article 151266, "Action field values".
      symantec: table("cleaned|cleaned by deletion|cleaned by delete|quarantined|deleted|access denied|blocked", "left alone|all actions failed|allowed|excluded|no repair available"),
      // VirusScan Enterprise product guide: the action column of the scan logs.
      mcafee: table("deleted|cleaned|moved|quarantined|blocked|script execution blocked|access denied|denied access", "delete failed|clean failed|move failed|continued scanning|would be blocked|would block"),
      // Trellix ePO's "Threat Action Taken", as its exports write it.
      trellix: table("blocked|deleted|cleaned|moved|quarantined|denied|denied access|ids_alert_act_tak_blk|ids_alert_act_tak_del|ids_alert_act_tak_cle|ids_alert_act_tak_qua|ids_alert_act_tak_den|ids_action_blocked", "allowed|none|would block|ids_action_would_block|ids_threat_action_allow|ids_alert_act_tak_non"),
      // The result number of pccnt35.log. plaso (formatters/antivirus.yaml) from Trend's OfficeScan documents.
      trendCode: table("0|1|2|3|4|10|11|12|13", "5|6|7|8|14|15|16|25"),
      // Vision One's actResult.
      trend: table("quarantined successfully|cleaned successfully|deleted successfully|blocked|clean|quarantine|delete|block|quarantined|cleaned|deleted", "unable to clean file|unable to quarantine file|unable to delete file|not blocked|passed|pass|log"),
      // ClamAV's clamscan and clamd: what follows a FOUND line.
      clam: table("removed|moved", "copied"),
      // ESET PROTECT's action_taken.
      eset: table("deleted|cleaned|cleaned by deleting|cleaned by quarantining|quarantined|blocked|connection terminated", "retained|allowed|none|unable to clean|left"),
      // Bitdefender GravityZone event reference: final_status of an antimalware event, act in its CEF.
      bitdefender: table("deleted|disinfected|quarantined|blocked|kill|killed|avc_blocked|aph_blocked|uc_blocked|portscan_blocked|data_protection_blocked|denied", "still present|ignored|allowed|report|reported|detected|no action"),
      // SentinelOne's mitigationStatus of a threat.
      sentinel: table("mitigated|blocked", "not_mitigated|active"),
      // Cortex XDR alert fields: action and action_pretty.
      cortex: table("blocked|prevented|prevented (blocked)|block|prevented (on write)|prevented (post detected)|detected_blocked", "detected|detected (reported)|detected (allowed)|detected (scanned)|reported|allow"),
      // Carbon Black Cloud alerts: sensor_action.
      carbon: table("deny|terminate|denied|terminated", "allow|allow_and_log"),
      // Cylance's threat events: Status.
      cylance: table("quarantined|removed|cleared", "allowed|unsafe|abnormal|waived"),
      // WithSecure Elements security events: action.
      withsecure: table("blocked|quarantined|deleted|cleaned|disinfected|renamed", "reported|allowed|failed|none"),
    };
    const done = (table_, v) => DONE[table_].get(clean(v).toLowerCase()) || "";

    // ---- how much it matters, from the threat's name and class. One table for every product.
    const TEST = /eicar|\btest[ ._-]?(?:file|string|signature|virus)\b|teststring|testfile|^test$/i;
    const HIGH = /ransom|hack[ ._-]?tool|hktl|credential|mimikatz|lazagne|password[ ._-]?steal|info[ ._-]?steal|stealer|spy[ ._-]?agent|keylog|back[ ._-]?door|web[ ._-]?shell|remote[ ._-]?(?:access|admin|control)|\brat\b|riskware\.remote|exploit|root[ ._-]?kit|cobalt|meterpreter|metasploit|beacon|command.?and.?control|\bc2\b|sonar|behaviou?r|suspicious[ ._-]?activity|\batc[./]|\batp\/|lateral|process[ ._-]?inject|\bcrypt(?:o)?(?:locker|wall)|lockbit/i;
    const LOW = /\bpu[ap]\b|pu[ap][._:\/-]|potentially[ ._-]?(?:unwanted|unsafe)|unwanted|adware|cookie|tracking|\bjoke\b|grayware/i;
    function levelOf(name, cls) {
      const s = name + " " + cls;
      if (TEST.test(s)) return "low";
      if (HIGH.test(s)) return "high";
      return LOW.test(s) ? "low" : "medium";
    }
    const RANK = { low: 1, medium: 2, high: 3 };

    // ---- the records of one file. One line or one object is told to `take`.
    function parser(put) {
      // put(record). r = { k: "found"|"off"|"action"|"signin"|"", p, t, local, name, cls, file, hash, proc, who,
      //   machine, host, done, what, detail, thing, level }
      let clamWaiting = [], clamLast = null, mrt = null;
      const rec = (k, p, w, more) => ({ k, p, t: w.t, local: w.local, name: "", cls: "", file: "", hash: "", proc: "", who: "", machine: "", host: "", done: "", what: "", detail: "", thing: "", level: "", ...more });
      const found = (p, w, more) => put(rec("found", p, w, more));
      const other = (k, p, w, what, more) => put(rec(k, p, w, { what, ...more }));

      function csv(line, most) {
        const out = [];
        for (let i = 0; i <= line.length && out.length < (most || 100);) {
          if (line.charCodeAt(i) !== 34) { let e = line.indexOf(",", i); if (e < 0) e = line.length; out.push(line.slice(i, e)); i = e + 1; continue; }
          let e = i + 1, part = "";
          for (;;) { const k = line.indexOf('"', e); if (k < 0) { part += line.slice(e); e = line.length; break; } part += line.slice(e, k); if (line.charCodeAt(k + 1) !== 34) { e = k + 1; break; } part += '"'; e = k + 2; }
          out.push(part);
          i = e + 1;
        }
        return out;
      }

      // ---- Symantec's AV log: a time in six hexadecimal pairs, in local time, then comma separated fields.
      const SEP = "Symantec";
      const SEP_VIRUS_TYPE = { 48: "Heuristic", 64: "Reputation", 80: "Hack Tools", 96: "Spyware", 112: "Trackware", 128: "Dialers", 144: "Remote Access", 160: "Adware", 176: "Joke Programs", 224: "Heuristic Application" };
      // Event numbers, from Broadcom TECH100099. 5 infection, 46 anomaly start, 47 action taken, 50 remediated, 51 finish.
      const SEP_FOUND = { 5: 1, 46: 1, 47: 1, 51: 1 };
      const SEP_OFF = { 57: "Symantec Endpoint Protection was uninstalled", 78: "Symantec's behaviour detection was switched off", 89: "Symantec's early launch protection was switched off", 92: "Symantec's tamper protection was switched off" };
      function symantecAv(line, start) {
        const f = csv(line.slice(start));
        const x = f[0], w = { t: time(1970 + parseInt(x.slice(0, 2), 16), parseInt(x.slice(2, 4), 16), parseInt(x.slice(4, 6), 16), parseInt(x.slice(6, 8), 16), parseInt(x.slice(8, 10), 16), parseInt(x.slice(10, 12), 16)), local: true };
        const id = +f[1], machine = tidy(f[4], 100), who = tidy(f[5], 100), version = /^\d+\.\d+\.\d+/.test(f[38] || "") ? tidy(f[38], 40) : "";
        if (version) put({ k: "fact", p: SEP + " Endpoint Protection", version });
        if (machine) put({ k: "computer", name: machine });
        const sig = /New virus definition file loaded\. Version: ([\w.]{1,20})/i.exec(f[13] || "");
        if (sig) put({ k: "fact", p: SEP + " Endpoint Protection", signatures: sig[1], t: w.t });
        if (SEP_FOUND[id] && clean(f[6])) {
          const cls = SEP_VIRUS_TYPE[+f[11]] || "";
          found(SEP, w, { name: tidy(f[6], 200), cls, file: pathOf(f[7]), who, done: done("symantecCode", f[10]) });
        } else if (SEP_OFF[id]) other("off", SEP, w, SEP_OFF[id], { who });
        else if (id === 2 && /Scan Complete/i.test(f[13] || "")) put({ k: "scan", p: SEP, t: w.t, what: tidy(f[13], 200) });
        return "Symantec AV log";
      }

      // ---- Symantec's security and system logs: tab separated, with a time as a Windows FILETIME in UTC.
      const filetime = (h) => { const n = parseInt(h.slice(0, 8), 16) * 4294967296 + parseInt(h.slice(8, 16), 16); const t = Math.floor(n / 1e7) - 11644473600; return t > 631152000 && t < 7e9 ? t : 0; };
      // An address in these is four bytes, last first.
      const backwards = (h) => (/^[0-9a-f]{1,8}$/i.test(h) && +("0x" + h) ? [0, 8, 16, 24].map((s) => (parseInt(h, 16) >>> s) & 255).join(".") : "");
      // Events 206 (intrusion prevention) and 250, 251 (memory exploit mitigation). SEPparser and its wiki have the fields.
      function symantecHex(line) {
        const f = line.replace(/^[\s\u0000]+/, "").split("\t");
        const w = { t: filetime(f[1]), local: false }, id = parseInt(f[2], 16);
        if (f.length > 30 && (id === 206 || id === 250 || id === 251)) {
          const said = clean(f[13]), name = clean(f[30]) || said.replace(/^\[SID: \d+\] /, "").replace(/ (?:attack |was )?(?:blocked|detected)\b.*$/i, "");
          const how = /detected but not blocked/i.test(said) || id === 251 ? "left" : /\bblocked\b/i.test(said) || id === 250 ? "stopped" : "";
          let hash = "";
          for (let i = 36; i < Math.min(f.length, 44) && !hash; i++) if (f[i].length === 64) hash = hashOf(f[i]);
          found(SEP, w, { name: tidy(name, 200), cls: "Intrusion prevention", level: levelOf(name, "exploit"), thing: "an attack", proc: pathOf(f[15]), host: address(backwards(f[5])), who: tidy(f[20], 100), done: how, detail: tidy(said, 300), hash });
        }
        return "Symantec security or system log";
      }

      // ---- what Endpoint Protection Manager sends out: "Key: value" between commas.
      const SEPM_KEY = /^([A-Z][A-Za-z0-9 ()/_-]{1,40}): ?(.*)$/s;
      const SEPM_MARK = /(?:^|,)(?:Security risk found|Virus found|Potential risk found|Compressed File|Forced proactive detection)\b,|,Actual action: |,CIDS Signature ID: |,Risk name: |\bSymantecServer: |,Intrusion ID: \d|,Administrator +log on |,Admin: [^,]*,|(?:^|,)Scan ID: \d|^Site: [^,]*,Server: |,Local Host IP: |,Event time: |^[^,]*,Category: \d+,| - Caller MD5=|,Application: [^,]*,.*,Action: /;
      function symantecManager(line) {
        const head = /^(?:<\d{1,3}>)?(?:\d )?(?:(\d{4}-\d\d-\d\dT\S+) \S+ \S+ \S+ \S+ \S+ |([A-Z][a-z]{2} +\d{1,2} \d\d:\d\d:\d\d) \S+ SymantecServer: |(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d),[A-Za-z]+,)?/.exec(line);
        const body = line.slice(head[0].length).replace(/^SymantecServer: /, "");
        const f = csv(body, 120), m = new Map(), bare = [];
        for (const part of f) { const k = SEPM_KEY.exec(part); if (k) { if (!m.has(k[1].toLowerCase())) m.set(k[1].toLowerCase(), k[2].trim()); } else bare.push(part); }
        const g = (...keys) => { for (const k of keys) { const v = m.get(k); if (v) return v; } return ""; };
        const w = [g("event time", "begin"), head[3], head[1]].map((v) => when(v)).find((x) => x.t) || NONE;
        const machine = tidy(g("computer name", "computer") || (/^(?:Site|Scan ID|Security|Virus|Potential)\b|:/.test(f[0]) ? "" : f[0]), 100), who = tidy(g("user", "user name", "user1"), 100);
        const name = g("risk name", "virus name") || (/^Potential risk found/.test(body) ? g("application name") : "");
        if (name && /^(?:Security risk|Virus|Potential risk|Compressed|Forced)/i.test(f[0])) {
          let file = "";
          for (let i = 0; i < f.length - 1; i++) if (/^Occurrences: /.test(f[i])) { file = f[i + 1]; break; }
          if (!/^[a-z]:|^\\\\|^\//i.test(file)) file = bare.find((x) => /^[a-z]:[\\/]|^\\\\/i.test(x)) || g("file path");
          found(SEP, w, { name: tidy(name, 200), cls: tidy([g("risk type"), g("category type"), g("detection type")].filter((x) => x && !/^\d+$/.test(x)).join(", "), 100), file: pathOf(file), machine, who, done: done("symantec", g("actual action")), hash: hashOf(g("application hash", "sha-256")), host: address(g("source ip")) });
        } else if (g("cids signature string") || /attack (?:blocked|detected)/i.test(g("event description"))) {
          const said = g("event description"), sig = g("cids signature string") || said.replace(/^\[SID: \d+\] /, "").replace(/ (?:attack )?(?:blocked|detected)\b.*$/i, "");
          const how = /detected but not blocked/i.test(said) ? "left" : /attack blocked|has been blocked/i.test(said) ? "stopped" : "";
          const scan = /port ?scan|arp cache|denial of service|audit:/i.test(sig);
          found(SEP, w, { name: tidy(sig, 200), cls: "Intrusion prevention", level: scan ? "low" : levelOf(sig, "exploit"), thing: "an attack", proc: pathOf(g("application", "application path")), host: address(g("remote host ip")), machine, who, done: how, detail: tidy(said, 300), hash: hashOf(g("sha-256")) });
        } else if (/ - Caller MD5=|^[^,]*,[\d.a-f:]*,(?:Blocked|Continue)/.test(body) && /^Blocked$/i.test(f[2] || "")) {
          const rule = g("rule") || f[3] || "";
          found(SEP, w, { name: tidy(rule.replace(/ - Caller MD5=[0-9a-f]+/i, ""), 200), cls: "Application control rule", level: "low", thing: "something a rule forbids", proc: pathOf(f[8]), file: pathOf(bare.slice(6).find((x) => /^[a-z]:[\\/]/i.test(x) && x !== f[8]) || ""), machine, who: tidy(g("user", "user name"), 100), done: "stopped" });
        } else if (g("admin")) {
          const said = bare.concat(g("event description")).join(" ");
          const admin = tidy(g("admin"), 100);
          if (/Administrator +log ?on (?:succeeded|failed)/i.test(body)) other("signin", SEP, w, /failed/i.test(body) ? "A sign-in to the Symantec console failed" : "A sign-in to the Symantec console", { who: admin, machine: tidy(g("server"), 100) });
          else if (/administrator .{0,40}(?:added|created|modified)/i.test(said)) other("signin", SEP, w, "An administrator of the Symantec console was made or changed", { who: admin, detail: tidy(said, 200) });
          else if (/Policy has been (?:edited|added|deleted)[^,]{0,80}exception/i.test(body)) other("off", SEP, w, "Symantec's list of exceptions was changed", { who: admin, detail: tidy(g("event description"), 200) });
        } else if (g("scan id") && /Completed/i.test(body)) put({ k: "scan", p: SEP, t: w.t, what: tidy(bare.find((x) => /Scan Complete/i.test(x)) || "Scan completed", 200) });
        return "Symantec console log";
      }

      // ---- Sophos Anti-Virus, SAV.txt: "YYYYMMDD HHMMSS message", in local time. The phrases are those of Sophos's own
      // messages, as in plaso's test log.
      const SAV = /^(\d{4})(\d\d)(\d\d) (\d\d)(\d\d)(\d\d) +(.*)$/;
      const SAV_THREAT = /(?:virus\/spyware|adware\/pua|adware or pua|controlled application|suspicious behaviou?r|suspicious file) '([^']{1,200})'/i;
      function sophos(m) {
        const w = { t: time(+m[1], m[2] - 1, +m[3], +m[4], +m[5], +m[6]), local: true }, said = m[7];
        const threat = SAV_THREAT.exec(said);
        if (threat) {
          const cls = /^suspicious behav/i.test(threat[0]) ? "Suspicious behaviour" : /^(?:adware|controlled)/i.test(threat[0]) ? "Adware or PUA" : "";
          const at = /(?:^File "|detected in ['"]|^The file "|Infected file ")([^"']{1,1000})["']/i.exec(said) || /(?:detected in|File) '(.{1,1000}?)'\.(?: |$)/i.exec(said);
          const how = /cleaning impossible|could not|failed|unable|not (?:been )?(?:cleaned|deleted|removed)/i.test(said) ? "left" : /\b(?:was|has been|have been) (?:cleaned up|cleaned|deleted|removed|blocked|moved|quarantined)\b|\bmoved (?:in|to) /i.test(said) ? "stopped" : "";
          const r = rec("found", "Sophos", w, { name: tidy(threat[1], 200), cls, file: pathOf(at ? at[1] : ""), done: how });
          // "was deleted" with no path is about the files the threat was found in before.
          put(!r.file && how === "stopped" ? { k: "after", p: r.p, name: r.name, t: w.t, done: how, otherwise: r } : r);
        } else {
          const moved = /^(?:The file|Infected file) "([^"]{1,1000})" (?:was (cleaned|deleted)|moved (in|to) )/i.exec(said);
          if (moved) put({ k: "after", p: "Sophos", file: pathOf(moved[1]), t: w.t, done: "stopped" });
          else if (/on-access (?:scanning|scanner) (?:has been |was |is )?(?:disabled|stopped)/i.test(said)) other("off", "Sophos", w, "Sophos on-access scanning was switched off");
          const v = /^Running version ([\d.]{1,20}) of data detection|^Using detection data version ([\w.]{1,20})/i.exec(said);
          if (v) put({ k: "fact", p: "Sophos Anti-Virus", signatures: v[1] || v[2], t: w.t });
        }
        return "Sophos SAV.txt";
      }

      // ---- McAfee VirusScan Enterprise: tab separated, "date time", action, account, then what and what about.
      const VSE = /^(\d{1,2}[/.]\d{1,2}[/.]\d{4}|\d{4}-\d\d-\d\d)\t(\d{1,2}:\d\d:\d\d(?: [AP]\.?M\.?)?) *\t(.*)$/i;
      const VSE_CLASS = /^(.{1,200}?) +\(((?:Trojan|Virus|Potentially Unwanted Program|Program|Joke|Worm|Application|Exploit|Buffer Overflow|Test file|Virus Test File)[^()]{0,40})\)$/i;
      const PATHISH = /^(?:[a-z]:[\\/]|\\\\|\\REGISTRY\\|\/)/i;
      function mcafee(m) {
        const w = when(`${m[1]} ${m[2]}`), f = m[3].split("\t").map((x) => x.trim()), action = (f[0] || "").toLowerCase();
        const version = /(?:engine|dat) version[^=\t]{0,20}=?\s*([\d.]{3,20})/i.exec(m[3]);
        if (version) { put({ k: "fact", p: "McAfee VirusScan Enterprise", [/engine/i.test(version[0]) ? "engine" : "signatures"]: version[1], t: w.t }); return "McAfee log"; }
        if (/by (?:access protection rule|port blocking rule)/i.test(action)) {
          if (/^would be /i.test(action)) return "McAfee log"; // a rule that only reports: it stopped nothing and fires all day
          const port = /port blocking/i.test(action);
          const at = port ? { proc: f[1], rule: f[2], target: f[3] } : { proc: f[2], rule: f[4], target: f[3], who: f[1] };
          const tamper = /prevent termination of mcafee|prevent .{0,30}mcafee .{0,30}(?:being )?(?:modif|delet|stopp)|protect mcafee/i.test(at.rule || "");
          found("McAfee", w, { name: tidy(at.rule, 200), cls: port ? "Port blocking rule" : "Access protection rule", level: tamper ? "medium" : "low", thing: "something a rule forbids", proc: pathOf(at.proc), who: tidy(at.who, 100), done: "stopped", detail: tidy([at.target, f[f.length - 1]].filter(Boolean).join(", "), 300) });
          return "McAfee log";
        }
        const c = VSE_CLASS.exec(f[f.length - 1] || "");
        if (c && f.length >= 3) {
          const paths = f.slice(1, -1).filter((x) => PATHISH.test(x));
          const who = f.slice(1, -1).find((x) => !PATHISH.test(x)) || "";
          found("McAfee", w, { name: tidy(c[1], 200), cls: tidy(c[2], 60), file: pathOf(paths[paths.length - 1]), proc: paths.length > 1 ? pathOf(paths[0]) : "", who: tidy(who, 100), done: done("mcafee", action.replace(/\s*\(.*$/, "")) });
          return "McAfee log";
        }
        return "McAfee log";
      }
      // ---- McAfee / Trellix Endpoint Security, *_Activity.log: "time |Activity|module |process |pid|tid|category|source| message".
      function endpointSecurity(line) {
        const f = line.split("|"), w = when(f[0].trim()), said = f.slice(8).join("|").trim();
        let m = /\bThe ([A-Za-z -]{2,40}?) named (.{1,200}?) was detected and (\w[\w ]{2,30}?)\.?$/.exec(said);
        if (m) {
          const ran = /^(.{0,100}?) ran (.{1,500}?), which attempted to (?:access|write to|read|execute) (.{1,1000}?)\. The /.exec(said);
          found("McAfee", w, { name: tidy(m[2], 200), cls: tidy(m[1], 60), who: ran ? tidy(ran[1], 100) : "", proc: ran ? pathOf(ran[2]) : "", file: ran ? pathOf(ran[3]) : "", done: done("mcafee", m[3]) });
          return "McAfee Endpoint Security log";
        }
        m = /Detection Name: ([^,]{1,200})/.exec(said);
        if (m) {
          const file = /\bFile: ([^,]{1,1000})/.exec(said), action = /ActionTaken: ([A-Za-z ]{2,30}?)(?: {2}| Rule| *,|$)/.exec(said);
          found("McAfee", w, { name: tidy(m[1].trim(), 200), cls: "Adaptive threat protection", file: pathOf(file ? file[1].trim() : ""), done: done("mcafee", action ? action[1] : "") });
        }
        return "McAfee Endpoint Security log";
      }

      // ---- Trend Micro OfficeScan and Apex One: fields parted by <;>. plaso has both layouts.
      function trend(line) {
        const f = line.split("<;>");
        if (!/^\d{8}$/.test(f[0])) return "";
        const hm = f[1].padStart(4, "0"), local = { t: time(+f[0].slice(0, 4), f[0].slice(4, 6) - 1, +f[0].slice(6), +hm.slice(0, 2), +hm.slice(2), 0), local: true };
        if (/^[01]$/.test(f[2]) && /[./]/.test(f[3] || "")) { // web reputation: a web address it stopped
          const w = when(f[12]).t ? when(f[12]) : local, url = pathOf(/^[a-z]+:\/\//i.test(f[3]) ? f[3] : "http://" + f[3]);
          found("Trend Micro", w, { name: tidy(f[5] || "Blocked web address", 200), cls: "Web reputation", level: "low", thing: "a web address it blocks", proc: pathOf(f[8]), host: address(f[10]), done: "stopped", detail: tidy(url, 200) });
          return "Trend Micro web reputation log";
        }
        const w = when(f[9]).t ? when(f[9]) : local, folder = f[6] || "", name = f[7] || "";
        found("Trend Micro", w, { name: tidy(f[2], 200), file: pathOf(folder + (folder && !/[\\/]$/.test(folder) ? "\\" : "") + name), done: done("trendCode", f[3]) });
        return "Trend Micro virus log";
      }

      // ---- ClamAV: "path: Name FOUND", with a date in front in clamd's log when LogTime is on (ClamAV documentation).
      const CLAM_FOUND = /^(?:(?:[A-Z][a-z]{2} [A-Z][a-z]{2} +\d{1,2} \d\d:\d\d:\d\d \d{4}) -> |[^/\\]{0,120}?\bclam(?:d|onacc|av-milter)?(?:\[\d+\])?: (?:[A-Z][a-z]{2} [A-Z][a-z]{2} +\d{1,2} \d\d:\d\d:\d\d \d{4} -> )?)?((?:\/|[A-Za-z]:\\).{0,2000}?): ([\w.\/+-]{3,200}?)(?:\(([0-9a-f]{32,64}):\d+\))? FOUND$/;
      function clam(line) {
        let m = CLAM_FOUND.exec(line);
        if (m) {
          const stamp = /([A-Z][a-z]{2} [A-Z][a-z]{2} +\d{1,2} \d\d:\d\d:\d\d \d{4}) -> /.exec(line.slice(0, 160));
          const w = stamp ? when(stamp[1]) : syslogTime(line);
          const r = rec("found", "ClamAV", w, { name: tidy(m[2], 200), file: pathOf(m[1]), hash: hashOf(m[3]), thing: /^PUA\./.test(m[2]) ? "an unwanted program" : "" });
          // clamscan says what it did on the next line, so a found file waits for one line, and for the date at the end.
          clamFlush();
          clamLast = r;
          return "ClamAV";
        }
        if (clamLast) {
          const after = /^((?:\/|[A-Za-z]:\\).{0,2000}?): (Removed\.?|moved to '|copied to ')/.exec(line);
          if (after && pathOf(after[1]) === clamLast.file) { clamLast.done = done("clam", after[2].split(/[ .]/)[0]); clamHold(); return "ClamAV"; }
        }
        m = /^(?:Start|End) Date: (\d{4}):(\d\d):(\d\d) (\d\d):(\d\d):(\d\d)/.exec(line);
        if (m) {
          clamHold();
          const t = time(+m[1], m[2] - 1, +m[3], +m[4], +m[5], +m[6]);
          for (const r of clamWaiting) if (!r.t) { r.t = t; r.local = true; }
          clamRelease();
          put({ k: "scan", p: "ClamAV", t, what: "clamscan finished" });
          return "ClamAV";
        }
        if (line.indexOf("SCAN SUMMARY") >= 0) { clamHold(); return "ClamAV"; }
        m = /(?:Known viruses|Engine version|Infected files|Scanned files|Scanned directories|Data scanned|Data read|Time): /.exec(line);
        if (m && m.index === 0) { const v = /^Engine version: ([\d.]{3,20})/.exec(line); if (v) put({ k: "fact", p: "ClamAV", engine: v[1] }); return "ClamAV"; }
        m = /(?:daily\.c[vl]d|database)\b.{0,60}?\bversion:? (\d{2,9})\b/.exec(line);
        if (m) { put({ k: "fact", p: "ClamAV", signatures: m[1] }); return "ClamAV"; }
        return /\b(?:clamd|freshclam|clamonacc|ClamAV)\b|^(?:\/|[A-Za-z]:\\).{0,2000}: (?:OK|Empty file|Excluded)$|-> (?:SelfCheck|Reading databases|Database)/.test(line) ? "ClamAV" : "";
      }
      const syslogTime = (line) => { const m = /^(?:<\d{1,3}>)?(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?)/.exec(line); return m ? when(m[1]) : NONE; };
      const clamHold = () => { if (clamLast) { clamWaiting.push(clamLast); clamLast = null; } if (clamWaiting.length > MOST.files) clamRelease(); };
      const clamRelease = () => { for (const r of clamWaiting) put(r); clamWaiting = []; };
      const clamFlush = () => clamHold();

      // ---- Microsoft's Malicious Software Removal Tool (mrt.log) and Safety Scanner (msert.log), in local time.
      // Microsoft KB891716 gives the layout and the words.
      function removal(line) {
        let m = /^Microsoft (?:Windows )?(Malicious Software Removal Tool|Safety Scanner) v([\d.]+)/.exec(line);
        if (m) { removalEnd(); mrt = { p: "Microsoft " + m[1], w: NONE, threat: null, any: false, scan: "" }; put({ k: "fact", p: mrt.p, version: m[2] }); return mrt.p; }
        if (!mrt) return "";
        if ((m = /^Started On (.+)$/.exec(line))) mrt.w = when(m[1]);
        else if ((m = /^Signatures: ([\d.]{3,30})$/.exec(line))) put({ k: "fact", p: mrt.p, signatures: m[1], t: mrt.w.t });
        else if ((m = /^(Quick|Full|Extended|Customized) Scan Results/i.exec(line))) mrt.scan = m[1].toLowerCase();
        else if ((m = /^(?:->)?Threat [Dd]etected: ([^,]{1,200}?)(,? (?:and |partially |not )?[^,]{0,60})?[.!]?$/.exec(line)) || (!mrt.any && (m = /^Found ([\w!.:\/-]{3,200})(,? (?:and |partially |not )?[^,]{0,60})?[.!]?$/.exec(line)))) {
          removalThreat();
          const tail = (m[2] || "").toLowerCase();
          mrt.threat = { name: tidy(m[1].replace(/ and Removed!?$/i, ""), 200), done: /partially|not removed|fail/.test(tail) ? "left" : /removed/.test(tail) || / and removed/i.test(line) ? "stopped" : "", files: [] };
        } else if (mrt.threat && (m = /^(?:containerfile|file):\/\/(.{1,1000}?)(?:->.*)?$/.exec(line.trim()))) { if (mrt.threat.files.length < 100) mrt.threat.files.push(pathOf(m[1])); }
        else if (mrt.threat && (m = /^\s*Action: \w[\w ]{0,30}, Result: (0x[0-9A-Fa-f]{8})/.exec(line))) { if (+m[1]) mrt.threat.done = "left"; }
        else if (/^Results Summary|^Return code:|Finished On /.test(line)) {
          removalThreat();
          const end = /Finished On (.+)$/.exec(line);
          if (end) put({ k: "scan", p: mrt.p, t: when(end[1]).t || mrt.w.t, full: mrt.scan === "full" || mrt.scan === "extended", what: (mrt.scan ? mrt.scan[0].toUpperCase() + mrt.scan.slice(1) + " scan" : "Scan") + " finished" });
        }
        return mrt.p;
      }
      function removalThreat() {
        const x = mrt && mrt.threat;
        if (!x) return;
        mrt.threat = null;
        mrt.any = true;
        const files = x.files.length ? [...new Set(x.files)] : [""];
        for (const file of files) found(mrt.p, mrt.w, { name: x.name, file, done: x.done });
      }
      const removalEnd = () => removalThreat();

      // ---- CEF, from Bitdefender GravityZone and Trend Micro Deep Security.
      function cef(line, at) {
        const parts = [];
        let from = at + 4, i = from;
        for (; i < line.length && parts.length < 7; i++) { if (line.charCodeAt(i) === 92) i++; else if (line.charCodeAt(i) === 124) { parts.push(line.slice(from, i)); from = i + 1; } }
        if (parts.length < 7) return "";
        const vendor = parts[1];
        if (!/^(?:Bitdefender|Trend Micro)$/.test(vendor)) return "";
        const ext = line.slice(from), keys = [], re = /(?:^| )([A-Za-z][A-Za-z0-9_]{0,60})=/g, m = new Map();
        for (let k = re.exec(ext); k && keys.length < 100; k = re.exec(ext)) keys.push({ key: k[1], start: re.lastIndex, at: k.index });
        keys.forEach((k, n) => m.set(k.key, ext.slice(k.start, n + 1 < keys.length ? keys[n + 1].at : ext.length).replace(/\\+([=\\|])/g, "$1")));
        const g = (...names) => { for (const n of names) { const v = m.get(n); if (v) return v; } return ""; };
        const head = /^(?:<\d{1,3}>)?(?:\d )?(?:(\d{4}-\d\d-\d\dT\S+))?/.exec(line);
        if (vendor === "Bitdefender") {
          const o = { module: g("BitdefenderGZModule"), computer_name: g("dvchost"), computer_ip: g("dvc"), malware_name: g("BitdefenderGZMalwareName", "BitdefenderGZDetectionName"), file_path: g("filePath"), hash: g("fileHash", "BitdefenderGZSha256"), final_status: g("act"), exploit_type: g("BitdefenderGZExploitType"), timestamp: g("BitdefenderGZDetectionTime", "end", "start"), username: g("suser"), url: g("request"), reason: g("reason"), source_ip: g("src"), modules: {} };
          for (const [k, v] of m) if (/^BitdefenderGZ.*ModuleStatus$/.test(k)) o.modules[k.replace(/^BitdefenderGZ|ModuleStatus$/g, "")] = v;
          if (!o.timestamp && head[1]) o.timestamp = head[1];
          bitdefender(o);
          return "Bitdefender GravityZone";
        }
        const id = +parts[4];
        const w = [g("rt"), head[1]].map((v) => when(v, "utc")).find((x) => x.t) || NONE;
        if (id >= 4000000 && id < 5000000) { // Deep Security's anti-malware events: the name is the malware's
          const act = g("act", "result");
          found("Trend Micro", w, { name: tidy(parts[5], 200), file: pathOf(g("filePath")), machine: tidy(g("dvchost", "shost"), 100), hash: hashOf(g("fileHash")), done: /quarantined|deleted|cleaned/i.test(g("cn2Label")) && !/failed|unable/i.test(g("cn2Label")) ? "stopped" : done("trend", act) });
        }
        return "Trend Micro Deep Security";
      }

      // ---- Cylance's syslog: "... CylancePROTECT ... Event Type: Threat, Event Name: ..., Key: value, ..."
      function cylance(line) {
        const at = line.indexOf("Event Type: ");
        if (at < 0) return "";
        const m = new Map();
        for (const part of line.slice(at).split(/, (?=[A-Z][A-Za-z0-9 ]{1,30}: )/)) { const k = /^([A-Za-z0-9 ]{2,30}): (.*)$/.exec(part); if (k) m.set(k[1], k[2].trim()); }
        const g = (k) => m.get(k) || "";
        const iso = /\b(\d{4})-(\d\d?)-(\d\d?)T(\d\d?):(\d\d):(\d\d)/.exec(line);
        const w = iso ? { t: time(+iso[1], iso[2] - 1, +iso[3], +iso[4], +iso[5], +iso[6]), local: true } : NONE;
        const type = g("Event Type"), event = g("Event Name"), who = tidy(g("User").replace(/\)?$/, ""), 100);
        if (type === "Threat" && /^threat_/i.test(event)) {
          const file = g("File Name"), folder = g("Path");
          found("Cylance", w, { name: tidy(g("Threat Classification") || file || "Threat", 200), cls: tidy(g("File Type"), 40), file: pathOf(folder && file && !folder.endsWith(file) ? folder.replace(/[\\/]?$/, "\\") + file : folder || file), hash: hashOf(g("SHA256"), g("MD5")), machine: tidy(g("Device Name"), 100), host: address(g("IP Address")), done: done("cylance", event.replace(/^threat_/i, "")) || done("cylance", g("Status")) });
        } else if (type === "AuditLog" && /^Login/.test(event)) other("signin", "Cylance", w, /fail/i.test(event) ? "A sign-in to the Cylance console failed" : "A sign-in to the Cylance console", { who });
        return "Cylance";
      }

      // ---- exports as JSON. One object is one record, or holds some.
      function object(o, depth) {
        if (typeof o === "string") { const at = o.indexOf("CEF:0|"); return at >= 0 && at < 200 && o.length <= MOST.line ? cef(o, at) : ""; }
        if (!o || typeof o !== "object" || depth > 4) return "";
        if (Array.isArray(o)) { let kind = ""; for (const x of o) kind = object(x, depth + 1) || kind; return kind; }
        // What only wraps the record.
        if (typeof o.message === "string" && o.message.charCodeAt(0) === 123) { try { return object(JSON.parse(o.message), depth + 1); } catch (e) { return ""; } }
        if (o.events && Array.isArray(o.events)) return object(o.events, depth + 1);
        if (o.params && o.params.events) return object(o.params.events, depth + 1);
        if (o.json && o.json.event) return object(o.json.event, depth + 1);
        if (typeof o.cef === "string" && o.events) return "";
        if (o.data && o.data.event_type_id !== undefined) return cisco(o.data);
        if (o.event_type_id !== undefined && o.computer) return cisco(o);
        if (o.metadata && o.metadata.eventType && o.event) return falconStream(o.metadata, o.event);
        if (o.event && typeof o.event === "object" && !Array.isArray(o.event) && Object.keys(o).length <= 3) return object(o.event, depth + 1);
        if (o.result && typeof o.result === "object" && Object.keys(o).length <= 3) return object(o.result, depth + 1);
        if (o.EPOEvent) return trellix(o.EPOEvent);
        if (o["EPOEvents.ThreatName"] !== undefined || o["EPOEvents.ThreatEventID"] !== undefined) return trellix(o);
        if (o.type === "MVEvents" && o.attributes) return trellix(o.attributes);
        if (o["OrionAuditLog.CmdName"] !== undefined) return trellixAudit(o);
        if (o.ThreatName !== undefined && o.DetectedUTC !== undefined) return trellix(o);
        if (typeof o.event_type === "string" && /_Event$/.test(o.event_type)) return esetExport(o);
        if (typeof o.category === "string" && o.category.startsWith("DETECTION_CATEGORY_")) return esetDetection(o);
        if (typeof o.type === "string" && o.type.startsWith("Event::")) return sophosCentral(o);
        if (typeof o.module === "string" && (o.computer_name !== undefined || o.companyId !== undefined || o.computer_fqdn !== undefined)) { bitdefender(o); return "Bitdefender GravityZone"; }
        if (o.threatInfo && o.threatInfo.threatName !== undefined) return sentinelThreat(o);
        if (o.activityType !== undefined && o.primaryDescription !== undefined) return sentinelActivity(o);
        if (o.alertInfo && o.alertInfo.alertId !== undefined) return sentinelAlert(o);
        if (o.falcon_host_link !== undefined || (o.composite_id !== undefined && o.cid !== undefined)) return falconAlert(o);
        if (o.alert_id !== undefined && o.severity !== undefined && (o.action_pretty !== undefined || o.agent_os_type !== undefined || o.host_name !== undefined)) return cortex(o);
        if (o.agent_os_type !== undefined && o.action !== undefined) return cortex(o);
        if (o.org_key !== undefined && (o.reason !== undefined || o.alert_url !== undefined) && o.type !== undefined) return carbonAlert(o);
        if (o.orgName !== undefined && o.loginName !== undefined && o.description !== undefined) return carbonAudit(o);
        if (o.endpointHostName !== undefined && (o.malName !== undefined || o.eventName !== undefined || o.actResult !== undefined)) return visionOne(o);
        if (o.loggedUser !== undefined && o.category !== undefined && o.activity !== undefined) return visionAudit(o);
        if (o.threats && Array.isArray(o.threats) && o.threats.some((x) => x && x.threatName && (x.objectPath || (x.mainTrace && x.mainTrace.objectPath)))) return malwarebytes(o);
        if (o.threatsDetected !== undefined && o.threats !== undefined) return "Malwarebytes";
        if (o.engine !== undefined && o.persistenceTimestamp !== undefined && o.details) return withsecure(o);
        return "";
      }

      // Malwarebytes: only the fields a public script and the makers' forum show. Nothing says what was done.
      function malwarebytes(o) {
        const w = when(o.detectionDateTime || o.scanStartTime, "utc");
        for (const x of o.threats.slice(0, 1000)) {
          if (!x || !x.threatName) continue;
          const main = x.mainTrace || x;
          found("Malwarebytes", w, { name: tidy(x.threatName, 200), file: pathOf(main.objectPath), hash: hashOf(main.objectSha256, main.objectMD5), who: tidy(o.loggedOnUserName, 100) });
        }
        if (o.applicationVersion) put({ k: "fact", p: "Malwarebytes", version: tidy(o.applicationVersion, 40) });
        return "Malwarebytes";
      }

      function esetExport(o) {
        const w = when(o.occured || o.occurred, "utc"), machine = tidy(o.hostname, 100), who = tidy(o.username || o.user, 100), type = o.event_type;
        if (type === "Threat_Event") found("ESET", w, { name: tidy(o.threat_name, 200), cls: tidy(o.threat_type, 60), file: pathOf(o.object_uri), proc: pathOf(o.processname), hash: hashOf(o.hash), machine, who, done: done("eset", o.action_taken) || (o.threat_handled === false ? "left" : "") });
        else if (type === "HipsAggregated_Event") found("ESET", w, { name: tidy(o.rule_name || o.rule_id || o.operation, 200), cls: "Intrusion prevention rule", thing: "something a rule forbids", proc: pathOf(o.application), file: pathOf(o.target), machine, who, done: done("eset", o.action_taken || o.action), detail: tidy(o.operation, 200) });
        else if (type === "FirewallAggregated_Event") found("ESET", w, { name: tidy(o.threat_name || o.event, 200), cls: "Network attack", level: levelOf(text(o.threat_name), text(o.event)), thing: "an attack", proc: pathOf(o.process_name || o.processname), host: address(o.source_address), machine, who, done: done("eset", o.action) });
        else if (type === "FilteredWebsites_Event") found("ESET", w, { name: "Blocked web address", cls: "Web filter", level: "low", thing: "a web address it blocks", proc: pathOf(o.processname), host: address(o.target_address), machine, who, hash: hashOf(o.hash), done: done("eset", o.action_taken), detail: tidy(o.object_uri, 200) });
        else if (type === "EnterpriseInspectorAlert_Event") found("ESET", w, { name: tidy(o.rulename, 200), cls: "ESET Inspect rule", thing: "something a rule watches for", proc: pathOf(o.processname), machine, who });
        else if (type === "Audit_Event") {
          if (/log ?in/i.test(text(o.action))) other("signin", "ESET", w, /fail/i.test(text(o.result)) ? "A sign-in to the ESET console failed" : "A sign-in to the ESET console", { who: tidy(o.target || o.user, 100), machine, detail: tidy(o.domain, 100) });
          else if (/user|permission/i.test(text(o.domain)) && /creat|modif/i.test(text(o.action))) other("signin", "ESET", w, "An administrator of the ESET console was made or changed", { who: tidy(o.user, 100), detail: tidy(o.detail, 200) });
        }
        return "ESET PROTECT";
      }
      function esetDetection(o) {
        const c = o.context || {}, type = clean(o.typeName), kind = /: (.{1,200})$/.exec(clean(c.circumstances));
        const net = o.networkCommunication || {};
        found("ESET", when(o.occurTime, "utc"), { name: tidy(kind ? kind[1] : type || o.category.slice(19), 200), cls: tidy(type, 80), file: pathOf(o.objectUrl), proc: pathOf(c.process && c.process.path), who: tidy(c.userName, 100), hash: hashOf(o.objectHashSha1), host: address(net.remoteIpAddress) });
        return "ESET PROTECT";
      }

      function sophosCentral(o) {
        const t = o.type, w = when(o.when || o.raisedAt || o.created_at, "utc");
        const machine = tidy(o.location, 100), who = tidy(o.source, 100), threat = clean(o.threat) || (/'([^']{1,200})'/.exec(clean(o.name || o.description)) || [])[1] || "";
        if (/^Event::Endpoint::(?:Threat::|CoreOutbreak|CoreDetection|Amsi|Ips|Hmpa|CryptoGuard)/i.test(t) && threat) {
          const said = t.slice(t.lastIndexOf("::") + 2), at = / at '(.{1,1000})'/.exec(clean(o.name || o.description));
          found("Sophos", w, { name: tidy(threat, 200), cls: /^pua/i.test(said) ? "PUA" : "", file: pathOf(at ? at[1] : ""), machine, who, done: /CleanupFailed|NotCleanable|CleanupRequired|Failed/i.test(said) ? "left" : /CleanedUp|Cleaned|Blocked|Deleted|Quarantined/i.test(said) ? "stopped" : "" });
        } else if (/^Event::Endpoint::(?:SavDisabled|SavScanningDisabled|OutOfDateDisabled|Tamper(?:Protection)?Disabled)$/i.test(t)) other("off", "Sophos", w, "A part of Sophos was switched off", { machine, who, detail: tidy(o.name, 200) });
        else if (/Isolat/.test(t)) other("action", "Sophos", w, "A machine was isolated from the Sophos console, or let back", { machine, who, detail: tidy(o.name, 200) });
        return "Sophos Central";
      }

      function bitdefender(o) {
        const w = when(o.timestamp || o.detection_time || o.last_blocked || o.detected_on || o.attack_entry || o.created, "utc");
        const machine = tidy(o.computer_name || o.computer_fqdn, 100), who = tidy(o.detection_username || o.username || (o.user && o.user.name), 100);
        const base = { machine, who };
        const mod = o.module;
        if (mod === "av" && o.malware_name) found("Bitdefender", w, { ...base, name: tidy(o.malware_name, 200), cls: tidy(o.malware_type, 40), file: pathOf(o.file_path), hash: hashOf(o.hash), done: done("bitdefender", o.final_status) });
        else if (mod === "avc" && (o.exploit_path || o.filePath || o.file_path)) found("Bitdefender", w, { ...base, name: tidy(o.exploit_type || "Behaviour detection", 200), cls: "Behaviour detection", level: "high", thing: "behaviour it calls dangerous", file: pathOf(o.exploit_path || o.file_path), done: done("bitdefender", o.status || o.final_status) });
        else if (mod === "antiexploit") found("Bitdefender", w, { ...base, name: tidy(o.detection_threatName || o.detection_exploitTechnique || "Exploit", 200), cls: "Exploit", level: levelOf(text(o.detection_threatName), TEST.test(text(o.detection_threatName)) ? "" : "exploit"), file: pathOf(o.detection_path), proc: pathOf(o.detection_parentPath), done: done("bitdefender", o.detection_action) });
        else if (mod === "new-incident" && o.detection_name) found("Bitdefender", w, { ...base, name: tidy(o.detection_name, 200), cls: "Incident", level: /^ATC\./i.test(o.detection_name) ? "high" : "", file: pathOf(o.process_path), proc: pathOf(o.parent_process_path), hash: hashOf(o.file_hash_sha256, o.file_hash_md5) });
        else if (mod === "ransomware-mitigation") found("Bitdefender", w, { ...base, name: "Ransomware behaviour", cls: "Ransomware", level: "high", thing: "files being encrypted", host: address(o.attack_source), detail: tidy([o.attack_type, o.item_count && o.item_count + " files"].filter(Boolean).join(", "), 100) });
        else if (mod === "hd" && (o.malware_name || o.detection_name || o.infected_object)) found("Bitdefender", w, { ...base, name: tidy(o.malware_name || o.detection_name || "Threat", 200), file: pathOf(o.file_path || o.infected_object), hash: hashOf(o.hash), done: done("bitdefender", o.final_status) });
        else if (mod === "aph" && o.url) found("Bitdefender", w, { ...base, name: tidy(o.aph_type || "Phishing page", 100), cls: "Web protection", level: "low", thing: "a web address it blocks", detail: tidy(pathOf(o.url), 200), done: done("bitdefender", o.status) });
        else if (mod === "uninstall") other("off", "Bitdefender", w, "Bitdefender was uninstalled", { ...base, detail: tidy(o.reason === 1 || o.reason === undefined ? "" : o.reason, 100) });
        else if (mod === "modules") {
          const off = Object.entries(o.modules || {}).filter(([, v]) => /^disabled$/i.test(v)).map(([k]) => k);
          if (off.length) other("off", "Bitdefender", w, "A part of Bitdefender was switched off", { ...base, detail: tidy(off.join(", "), 200) });
        }
        if (o.source_ip) put({ k: "seen", ip: address(o.source_ip), t: w.t });
      }

      function trellix(o) {
        const m = new Map();
        for (const [k, v] of Object.entries(o)) m.set(k.replace(/^(?:EPOEvents|EPExtendedEvent|EPOEvent)\./, "").toLowerCase(), v);
        const g = (...keys) => { for (const k of keys) { const v = m.get(k); if (v !== undefined && v !== null && v !== "" && !/^(?:none|null)$/i.test(v)) return text(v); } return ""; };
        const category = g("threatcategory"), name = g("threatname");
        const detected = g("detectedutc"), w = when(detected, "utc").t ? when(detected, "utc") : when(g("eventtimelocal"));
        if (name && /^(?:av\.|hip\.|wb\.|exploit)|detect/i.test(category)) {
          const action = g("threatactiontaken"), handled = g("threathandled");
          const file = g("targetfilename", "sourcefilepath", "files");
          found("Trellix", w, { name: tidy(name, 200), cls: tidy([g("threattype"), category].filter((x) => x && !/^IDS_/.test(x)).join(", "), 80), level: levelOf(name, g("threattype") + " " + (category === "hip.bo" ? "exploit" : "")),
            file: /^HK(?:LM|CU|EY)/i.test(file) ? "" : pathOf(file), proc: pathOf(g("sourceprocessname")), hash: hashOf(g("targethash", "hash")), who: tidy(g("targetusername", "username", "sourceusername"), 100), machine: tidy(g("targethostname", "hostname", "analyzerhostname"), 100), host: outsideOf(address(g("sourceipv4"))) ? address(g("sourceipv4")) : "",
            done: done("trellix", action) || (/^(?:false|0)$/i.test(handled) ? "left" : "") });
        }
        const version = g("analyzerversion"), dat = g("analyzerdatversion");
        if (version && g("analyzername")) put({ k: "fact", p: tidy(g("analyzername"), 80), version: tidy(version, 40), signatures: tidy(dat, 40), from: "export" });
        return "Trellix ePO";
      }
      function trellixAudit(o) {
        const cmd = clean(o["OrionAuditLog.CmdName"]), w = when(o["OrionAuditLog.StartTime"], "utc"), who = tidy(o["OrionAuditLog.UserName"], 100), ok = o["OrionAuditLog.Success"];
        if (/log ?o?n\b|log ?in\b|logon attempt/i.test(cmd)) other("signin", "Trellix", w, ok === false ? "A sign-in to the ePO console failed" : "A sign-in to the ePO console", { who });
        else if (/(?:create|edit|save|new)[ -]?user/i.test(cmd)) other("signin", "Trellix", w, "An administrator of the ePO console was made or changed", { who, detail: tidy(o["OrionAuditLog.Message"], 200) });
        else if (/run (?:client )?task|wake ?up agents|deploy/i.test(cmd)) other("action", "Trellix", w, "A task was run from the ePO console", { who, detail: tidy(cmd + ": " + text(o["OrionAuditLog.Message"]), 200) });
        return "Trellix ePO";
      }

      function falconFlags(flags, said) {
        const f = flags || {};
        if (f.ProcessBlocked || f.process_blocked || f.QuarantineFile || f.quarantine_file || f.KillProcess || f.kill_process || f.QuarantineMachine || f.OperationBlocked || f.operation_blocked || f.KillParent || f.KillSubProcess) return "stopped";
        if (/would have (?:been )?(?:blocked|killed|quarantined)|detection, no action/i.test(said)) return "left";
        if (/^(?:prevention|blocked)/i.test(said)) return "stopped";
        return "";
      }
      function falconStream(meta, e) {
        const type = meta.eventType, w = when(e.ProcessStartTime || e.StartTimestamp || e.UTCTimestamp || meta.eventCreationTime, "utc"), made = when(meta.eventCreationTime, "utc");
        const machine = tidy(e.Hostname || e.ComputerName || e.HostnameField, 100), who = tidy(e.UserName || e.UserId, 100);
        if (/DetectionSummaryEvent$/.test(type) && !/Mobile|DataProtection/.test(type)) {
          const net = Array.isArray(e.NetworkAccesses) ? e.NetworkAccesses : [];
          const file = e.FilePath && e.FileName && !String(e.FilePath).endsWith(e.FileName) ? String(e.FilePath).replace(/\\?$/, /\//.test(e.FilePath) ? "" : "\\") + (/\/$/.test(e.FilePath) ? "" : "") + e.FileName : e.FilePath || e.FileName;
          const name = clean(e.DetectName || e.Name || e.Tactic || "Detection"), cls = clean([e.Tactic, e.Technique].filter(Boolean).join(", "));
          found("CrowdStrike", w.t ? w : made, { name: tidy(name, 200), cls: tidy(cls, 100), file: pathOf(file), proc: tidy(e.CommandLine, 300), machine, who, hash: hashOf(e.SHA256String, e.SHA1String, e.MD5String),
            level: falconLevel(e.SeverityName, name, cls), done: falconFlags(e.PatternDispositionFlags, clean(e.PatternDispositionDescription)), host: net.length ? (outsideOf(address(net[0].RemoteAddress)) ? address(net[0].RemoteAddress) : "") : "", detail: tidy(e.DetectDescription || e.Description, 300) });
          for (const n of net.slice(0, 50)) put({ k: "seen", ip: address(n.RemoteAddress), t: w.t });
        } else if (type === "RemoteResponseSessionStartEvent") other("action", "CrowdStrike", w.t ? w : made, "A remote shell was opened on a machine from the CrowdStrike console", { machine, who });
        else if (type === "AuthActivityAuditEvent" && /^(?:userAuthenticate|twoFactorAuthenticate|saml2Assert)$/.test(e.OperationName)) other("signin", "CrowdStrike", w, e.Success === false ? "A sign-in to the CrowdStrike console failed" : "A sign-in to the CrowdStrike console", { who, host: address(e.UserIp) });
        else if (type === "UserActivityAuditEvent" && /contain/i.test(text(e.OperationName))) other("action", "CrowdStrike", w, "A machine was isolated from the CrowdStrike console, or let back", { who, host: address(e.UserIp), detail: tidy(e.OperationName, 100) });
        else if ((type === "UserActivityAuditEvent" || type === "AuthActivityAuditEvent") && /^(?:createUser|updateUserRoles|grantUserRoles)$/i.test(e.OperationName)) other("signin", "CrowdStrike", w, "An administrator of the CrowdStrike console was made or changed", { who, host: address(e.UserIp) });
        return "CrowdStrike Falcon";
      }
      const falconLevel = (severity, name, cls) => (TEST.test(name) ? "low" : LOW.test(name + " " + cls) && !HIGH.test(name) ? "low" : /^(?:high|critical)$/i.test(severity) || HIGH.test(name + " " + cls) ? "high" : "medium");
      function falconAlert(o) {
        const d = o.device || {}, name = clean(o.display_name || o.name || o.scenario || o.tactic || "Alert"), cls = clean([o.tactic, o.technique, o.objective].filter(Boolean).join(", "));
        const file = o.filepath && o.filename && !String(o.filepath).endsWith(o.filename) ? o.filepath + "\\" + o.filename : o.filepath || o.filename;
        found("CrowdStrike", when(o.timestamp || o.created_timestamp, "utc"), { name: tidy(name, 200), cls: tidy(cls, 100), file: pathOf(file), proc: tidy(o.cmdline, 300), hash: hashOf(o.sha256, o.sha1, o.md5), who: tidy(o.user_name, 100), machine: tidy(d.hostname || o.source_endpoint_host_name, 100),
          level: falconLevel(o.severity_name, name, cls), done: falconFlags(o.pattern_disposition_details, clean(o.pattern_disposition_description)), detail: tidy(o.description, 300) });
        return "CrowdStrike Falcon";
      }

      function sentinelThreat(o) {
        const t = o.threatInfo, a = o.agentRealtimeInfo || {}, d = o.agentDetectionInfo || {};
        const cls = clean(t.classification), name = clean(t.threatName);
        found("SentinelOne", when(t.identifiedAt || t.createdAt, "utc"), { name: tidy(name, 200), cls: tidy(cls, 60), file: pathOf(t.filePath), hash: hashOf(t.sha256, t.sha1, t.md5), proc: tidy(t.maliciousProcessArguments, 300), who: tidy(t.processUser, 100), machine: tidy(a.agentComputerName, 100),
          done: done("sentinel", t.mitigationStatus), detail: tidy(t.originatorProcess ? "Started by " + t.originatorProcess : "", 200) });
        if (d.externalIp) put({ k: "seen", ip: address(d.externalIp), t: 0 });
        return "SentinelOne";
      }
      // SentinelOne writes what happened as a sentence, so the sentence is what is read.
      function sentinelActivity(o) {
        const said = clean(o.primaryDescription), d = o.data || {}, w = when(o.createdAt, "utc"), machine = tidy(d.computerName, 100), who = tidy(d.username || d.byUser, 100);
        const more = { machine, who, detail: tidy(said, 300), host: address(d.ipAddress) };
        if (/management user .{0,100}(?:logged in to|failed to log ?in)/i.test(said)) other("signin", "SentinelOne", w, /failed/i.test(said) ? "A sign-in to the SentinelOne console failed" : "A sign-in to the SentinelOne console", { ...more, detail: "" });
        else if (/management user .{0,100}(?:added user|changed the role|created (?:a )?(?:new )?user)/i.test(said)) other("signin", "SentinelOne", w, "An administrator of the SentinelOne console was made or changed", more);
        else if (/\buninstall/i.test(said)) other("off", "SentinelOne", w, "SentinelOne was uninstalled, or told to be", more);
        else if (/\bdisabled? (?:the )?(?:agent|anti.?tamper|protection)|agent .{0,80}(?:was|has been) disabled/i.test(said)) other("off", "SentinelOne", w, "A part of SentinelOne was switched off", more);
        else if (/(?:added|created|modified).{0,60}(?:exclusion|white ?list|allow ?list)/i.test(said)) { other("off", "SentinelOne", w, "SentinelOne was told to leave something alone", more); put({ k: "exclusion", p: "SentinelOne", text: tidy(said, 300), t: w.t }); }
        else if (/remote shell|(?:ran|executed) (?:a )?(?:remote )?script|network quarantine|disconnect(?:ed)? from (?:the )?network/i.test(said)) other("action", "SentinelOne", w, /shell|script/i.test(said) ? "A shell or a script was run on a machine from the SentinelOne console" : "A machine was isolated from the SentinelOne console", more);
        return "SentinelOne";
      }
      function sentinelAlert(o) {
        const a = o.alertInfo, rule = o.ruleInfo || {}, src = o.sourceProcessInfo || {}, tgt = o.targetProcessInfo || {}, d = o.agentDetectionInfo || {};
        found("SentinelOne", when(a.reportedAt || a.createdAt, "utc"), { name: tidy(rule.name || "Rule alert", 200), cls: "Detection rule", level: /^(?:high|critical)$/i.test(rule.severity) ? "high" : levelOf(text(rule.name), ""), thing: "something a rule watches for", proc: tidy(src.commandline || src.filePath, 300), file: pathOf(tgt.tgtFilePath || src.filePath), hash: hashOf(tgt.tgtFilePath ? tgt.tgtFileHashSha256 : src.fileHashSha256), who: tidy(src.user, 100), machine: tidy(d.name, 100) });
        return "SentinelOne";
      }

      const one = (v) => (Array.isArray(v) ? v.find((x) => x !== null && x !== "") : v);
      function cortex(o) {
        const name = clean(o.name || o.alert_name || o.description || "Alert"), cls = clean(o.category), severity = clean(o.severity);
        found("Cortex XDR", when(one(o.detection_timestamp) || one(o.event_timestamp) || o.local_insert_ts, "utc"), { name: tidy(name, 200), cls: tidy(cls, 80), level: TEST.test(name) ? "low" : /high|critical/i.test(severity) || HIGH.test(name + " " + cls) ? "high" : LOW.test(name + " " + cls) ? "low" : "medium",
          file: pathOf(one(o.action_file_path) || one(o.actor_process_image_path)), proc: tidy(one(o.actor_process_command_line), 300), hash: hashOf(one(o.action_file_path) ? o.action_file_sha256 : o.actor_process_image_sha256), who: tidy(one(o.user_name), 100), machine: tidy(o.host_name, 100), host: outsideOf(address(o.action_remote_ip)) ? address(o.action_remote_ip) : "",
          done: done("cortex", o.action_pretty) || done("cortex", o.action), detail: tidy(o.description, 300) });
        return "Cortex XDR";
      }

      function carbonAlert(o) {
        const reason = clean(o.reason), named = /\bA known (?:virus|malware) \(([^)]{1,200})\)/i.exec(reason);
        const lists = Array.isArray(o.watchlists) && o.watchlists[0] ? o.watchlists[0].name : "";
        const code = /^[0-9a-f]{8}-/i.test(text(o.reason_code)) ? "" : o.reason_code;
        const name = clean(named ? named[1] : o.threat_name || o.report_name || lists || code || reason);
        found("Carbon Black", when(o.first_event_timestamp || o.backend_timestamp || o.create_time, "utc"), { name: tidy(name, 200), cls: tidy(o.type, 60), level: TEST.test(name) ? "low" : HIGH.test(name) || +o.severity >= 7 ? "high" : LOW.test(name) ? "low" : "medium",
          proc: tidy(o.process_cmdline, 300), file: pathOf(o.process_name), hash: hashOf(o.process_sha256, o.process_md5, o.threat_cause_actor_sha256), who: tidy(o.process_username || o.device_username, 100), machine: tidy(o.device_name, 100), done: done("carbon", o.sensor_action), detail: tidy(reason, 300) });
        if (o.netconn_remote_ip) put({ k: "seen", ip: address(o.netconn_remote_ip), t: 0 });
        return "Carbon Black Cloud";
      }
      function carbonAudit(o) {
        const said = clean(o.description), w = when(o.eventTime, "utc"), who = tidy(o.loginName, 100), host = address(o.clientIp);
        const more = { who, host, detail: tidy(said, 300) };
        if (/^logged in successfully|login (?:failed|success)|failed to log ?in/i.test(said)) other("signin", "Carbon Black", w, /fail/i.test(said) ? "A sign-in to the Carbon Black console failed" : "A sign-in to the Carbon Black console", { who, host });
        else if (/\bbypass\b.{0,60}(?:enabled|on\b)|uninstall/i.test(said)) other("off", "Carbon Black", w, "Carbon Black was switched to bypass, or uninstalled", more);
        else if (/live response|quarantine/i.test(said)) other("action", "Carbon Black", w, /quarantine/i.test(said) ? "A machine was isolated from the Carbon Black console, or let back" : "A remote shell was opened on a machine from the Carbon Black console", more);
        else if (/(?:added|created) (?:a )?(?:new )?user/i.test(said)) other("signin", "Carbon Black", w, "An administrator of the Carbon Black console was made or changed", more);
        return "Carbon Black Cloud";
      }

      // Cisco Secure Endpoint's event types, as its API names them.
      function cisco(o) {
        const type = clean(o.event_type), f = o.file || {}, c = o.computer || {}, id = f.identity || {}, w = when(o.date || o.timestamp, "utc");
        const machine = tidy(c.hostname, 100), who = tidy(c.user, 100);
        if (o.detection && /threat|quarantine|detection|malware|malicious|dropper/i.test(type)) {
          const how = /quarantine (?:failure|.*failed)/i.test(type) ? "left" : /^(?:retrospective )?(?:threat )?quarantined?$|^threat quarantined/i.test(type) ? "stopped" : "";
          found("Cisco Secure Endpoint", w, { name: tidy(o.detection, 200), cls: tidy(type, 80), file: pathOf(f.file_path), proc: pathOf(f.parent && f.parent.file_name), hash: hashOf(id.sha256, id.sha1, id.md5), machine, who, done: how });
        } else if (/isolat/i.test(type)) other("action", "Cisco Secure Endpoint", w, "A machine was isolated from the Secure Endpoint console, or let back", { machine, who, detail: tidy(type, 100) });
        else if (/^uninstall/i.test(type)) other("off", "Cisco Secure Endpoint", w, "Cisco Secure Endpoint was uninstalled", { machine, who });
        for (const n of (o.network_info ? [o.network_info] : [])) put({ k: "seen", ip: address(n.dirty_url ? "" : n.remote_ip), t: w.t });
        return "Cisco Secure Endpoint";
      }

      function visionOne(o) {
        const w = when(o.eventTimeDT || o.eventTime, "utc"), machine = tidy(o.endpointHostName, 100), who = tidy(one(o.suser) || one(o.logonUser), 100);
        if (o.malName) found("Trend Micro", w, { name: tidy(o.malName, 200), cls: tidy(o.malType, 60), file: pathOf(one(o.fullPath) || one(o.filePathName) || one(o.objectFilePath)), proc: tidy(o.processCmd, 300), hash: hashOf(o.fileHashSha256, o.fileHash, o.objectFileHashSha1), machine, who, done: done("trend", one(o.actResult)) || done("trend", one(o.act)) });
        return "Trend Micro Vision One";
      }
      function visionAudit(o) {
        const w = when(o.loggedDateTime, "utc"), who = tidy(o.loggedUser, 100);
        if (/logon/i.test(text(o.category))) { if (!/log ?off/i.test(text(o.activity))) other("signin", "Trend Micro", w, /unsuccessful|fail/i.test(text(o.result)) ? "A sign-in to the Vision One console failed" : "A sign-in to the Vision One console", { who }); }
        else if (/account/i.test(text(o.category)) && /add|creat|edit|modif/i.test(text(o.activity))) other("signin", "Trend Micro", w, "An administrator of the Vision One console was made or changed", { who, detail: tidy(o.activity, 100) });
        else if (/response|remote shell|isolat/i.test(text(o.category) + " " + text(o.activity)) && /isolat|shell|script|collect/i.test(text(o.activity))) other("action", "Trend Micro", w, "Something was done to a machine from the Vision One console", { who, detail: tidy(o.activity, 200) });
        return "Trend Micro Vision One";
      }

      function withsecure(o) {
        const d = o.details || {}, w = when(o.clientTimestamp || o.serverTimestamp, "utc"), machine = tidy(o.device && o.device.name, 100), who = tidy(d.userName || o.userName, 100);
        if (/path\.excluded|\.exclusion\.added/i.test(text(d.alertType))) { other("off", "WithSecure", w, "WithSecure was told to leave something alone", { machine, who, detail: tidy(d.path, 300) }); put({ k: "exclusion", p: "WithSecure", text: tidy(d.path, 300), t: w.t }); }
        else if (o.engine !== "setting" && o.severity !== "info" && (d.infectionName || d.name || d.filePath || d.path)) {
          found("WithSecure", w, { name: tidy(d.infectionName || d.name || o.message, 200), cls: tidy(o.engine, 60), file: pathOf(d.filePath || d.path), hash: hashOf(d.fileSha256, d.fileSha1, d.sha256, d.sha1), machine, who, done: done("withsecure", o.action) });
        } else if (o.engine === "setting" && /\b(?:firewall|protection|scanning|shield|guard)\b.{0,40}(?:turned off|disabled)/i.test(text(o.message))) other("off", "WithSecure", w, "A part of WithSecure was switched off", { machine, who, detail: tidy(o.message, 200) });
        return "WithSecure";
      }

      // ePO forwards an event to syslog as one line of XML, with the database's names as tags.
      function trellixXml(line) {
        const o = {};
        const unxml = (v) => v.replace(/&(amp|lt|gt|quot|apos);/g, (_, n) => ({ amp: "&", lt: "<", gt: ">", quot: '"', apos: "'" })[n]);
        for (const m of line.matchAll(/<([A-Za-z0-9_]{1,40})>([^<]{0,2000})<\/\1>/g)) if (o[m[1]] === undefined) o[m[1]] = unxml(m[2]);
        if (o.DetectedUTC === undefined) o.DetectedUTC = o.ReceivedUTC || "";
        return trellix(o);
      }

      // ---- one line. The answer is the sort of log, or "" when the line is none of theirs.
      const AV_AT = /(?:^|\t)[0-9A-F]{12},\d{1,3},[1-4],\d{1,3},/;
      function line(l) {
        if (!l) return "";
        let m;
        const c = l.charCodeAt(0);
        if (c === 123) { let o; try { o = JSON.parse(l.charCodeAt(l.length - 1) === 44 ? l.slice(0, -1) : l); } catch (e) { return ""; } return object(o, 0); }
        if ((m = AV_AT.exec(l))) return symantecAv(l, m.index + (l.charCodeAt(m.index) === 9 ? 1 : 0));
        if (/^[\s\u0000]{0,200}[0-9a-f]{3,8}\t01[0-9a-f]{14}\t[0-9a-f]{3,8}\t/i.test(l)) return symantecHex(l);
        if (/^0000000[0-4]\t[0-9a-f]{8}\t/i.test(l)) return "-";
        if (c >= 48 && c <= 57) {
          if ((m = SAV.exec(l))) return sophos(m);
          if (l.indexOf("<;>") > 0) return trend(l);
          if ((m = VSE.exec(l))) return mcafee(m);
          if (/^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)?Z?[ \t]*\|/.test(l) && /\|mfe\w+[ \t]*\|/.test(l)) return endpointSecurity(l);
        }
        if ((m = l.indexOf("CEF:")) >= 0 && m < 200) return cef(l, m);
        if (l.indexOf("CylancePROTECT") >= 0) return cylance(l);
        if (l.indexOf("<EPOEvent>") >= 0) return trellixXml(l);
        if (l.indexOf("{") > 0 && l.indexOf("{") < 200 && /ERAServer\[\d+\]: \{/.test(l)) return line(l.slice(l.indexOf("{")));
        if (/ERAServer(?:\[\d+\])?: /.test(l)) return "-";
        if (mrt || /^Microsoft /.test(l)) { const k = removal(l); if (k) return k; }
        if (/ FOUND$/.test(l) || c === 47 || clamLast || /SCAN SUMMARY|^(?:Start|End) Date: |^(?:Known viruses|Engine version|Infected files|Scanned files|Scanned directories|Data scanned|Data read|Time): |clamd|freshclam|clamonacc|ClamAV|-> |\bdaily\.c[vl]d\b|^[A-Za-z]:\\.*: (?:OK|Removed\.?)$/.test(l)) { const k = clam(l); if (k) return k; }
        if (SEPM_MARK.test(l)) return symantecManager(l);
        return "";
      }
      return {
        line, object: (o) => object(o, 0),
        end() { clamHold(); clamRelease(); removalEnd(); mrt = null; },
      };
    }

    // ---- ESET's virlog.dat, as laciKE's EsetLogParser reads it: records that start with 24 00 00 00 01 00 01 00, and in
    // each some fields, a four byte tag, a four byte length and UTF-16 or raw bytes.
    const VIRLOG = [0x24, 0, 0, 0, 1, 0, 1, 0];
    const TAG = { object: 0x004e0bbe, threat: 0x004e1d4d, user: 0x004e03ee, signatures: 0x004e2717, process: 0x004e0bc4, hash: 0x0042139e };
    const isVirlog = (b) => { const n = Math.min(b.length - 8, 4096); for (let i = 0; i <= n; i++) if (b[i] === 0x24 && VIRLOG.every((x, k) => b[i + k] === x)) return true; return false; };
    function virlog(bytes) {
      const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength), starts = [], out = [], utf16 = new TextDecoder("utf-16le");
      for (let i = bytes.indexOf(0x24); i >= 0 && i + 24 <= bytes.length && starts.length < MOST.keys; i = bytes.indexOf(0x24, i + 1)) if (VIRLOG.every((x, k) => bytes[i + k] === x)) starts.push(i);
      starts.forEach((at, n) => {
        const end = Math.min(n + 1 < starts.length ? starts[n + 1] : bytes.length, at + 65536);
        const t = Math.floor((view.getUint32(at + 16, true) * 4294967296 + view.getUint32(at + 12, true)) / 1e7) - 11644473600;
        const got = {};
        for (let i = at + 24; i + 8 <= end; i++) {
          if (bytes[i + 3] !== 0) continue;
          const tag = view.getUint32(i, true);
          for (const [name, value] of Object.entries(TAG)) {
            if (tag !== value || got[name] !== undefined) continue;
            const len = view.getUint32(i + 4, true);
            if (!len || len > 4000 || i + 8 + len > end) continue;
            got[name] = name === "hash" ? Array.from(bytes.subarray(i + 8, i + 8 + Math.min(len, 32)), (x) => x.toString(16).padStart(2, "0")).join("") : utf16.decode(bytes.subarray(i + 8, i + 8 + (len & ~1))).replace(/\u0000.*$/s, "");
            i += 7 + len;
            break;
          }
        }
        if (got.threat || got.object) out.push({ t: t > 631152000 && t < 7e9 ? t : 0, got, at });
      });
      return out;
    }

    // ---- which files are these
    const MARKS = [
      /(?:^|\t)[0-9A-F]{12},\d{1,3},[1-4],\d{1,3},[^,]*,/m,
      /^[\s\u0000]{0,200}0000000[0-4]\t[0-9a-f]{8}\t[0-9a-f]{8}\t[0-9a-f]{8}\t/i,
      /^\d{8} \d{6} .{0,400}(?:virus\/spyware|Sophos|detection data|data detection|On-access scan|Scan '[^']*' (?:started|completed))/m,
      /^\d{1,2}[/.]\d{1,2}[/.]\d{4}\t\d{1,2}:\d\d:\d\d[^\t\n]{0,5}\t(?:[^\n]{0,600}by (?:Access Protection|port blocking) rule|[^\n]{0,2000}\((?:Trojan|Virus|Potentially Unwanted Program)\)\r?$|[^\n]{0,200}(?:engine version|DAT version|Not scanned \())/im,
      /^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d+Z?[ \t]*\|\w+[ \t]*\|[^|\n]{0,60}\|mfe\w+[ \t]*\|/m,
      /^\d{8}<;>\d{3,4}<;>/m,
      /^(?:[^\n]{0,200} )?(?:\/|[A-Za-z]:\\)[^\n]{0,1000}: [\w.\/+-]{3,200}(?:\([0-9a-f]{32,64}:\d+\))? FOUND\r?$/m,
      /^-{5,} SCAN SUMMARY -{5,}\r?$[\s\S]{0,200}Known viruses:|^[A-Z][a-z]{2} [A-Z][a-z]{2} +\d{1,2} [\d:]{8} \d{4} -> (?:\+\+\+ Started|SelfCheck|Reading databases|ClamAV|freshclam|daily\.)|^ClamAV update process started/m,
      /^Microsoft (?:Windows )?(?:Malicious Software Removal Tool|Safety Scanner) v\d/m,
      /(?:^|,)(?:Security risk found|Virus found|Potential risk found),[^\n]{0,2000}(?:Risk name|Actual action|Application name)|,CIDS Signature ID: \d|\bSymantecServer: |^Site: [^,\n]{0,100},Server: [^,\n]{0,100},[^\n]{0,100}(?:Admin: |Symantec)/m,
      /CEF:0\|(?:Bitdefender\|GravityZone|Trend Micro\|Deep Security (?:Agent|Manager))\|/,
      /\bCylancePROTECT\b[^\n]{0,200}Event Type: /,
      /\bEPOEvents\b[^\n]{0,600}<EPOEvent>/,
      /^Scan ID: \d+,Begin: /m,
      /"(?:EPOEvent|EPOEvents\.[A-Za-z]+|OrionAuditLog\.CmdName)"\s*:|"type"\s*:\s*"MVEvents"/,
      /"event_type"\s*:\s*"(?:Threat|FirewallAggregated|HipsAggregated|Audit|FilteredWebsites|EnterpriseInspectorAlert)_Event"|"category"\s*:\s*"DETECTION_CATEGORY_/,
      /"type"\s*:\s*"Event::(?:Endpoint|Firewall|Server|Mobile)::/,
      /BitdefenderGZ|"module\\?"\s*:\s*\\?"[\w-]{2,40}\\?"[\s\S]{0,4000}?\\?"computer_fqdn\\?"|\\?"computer_fqdn\\?"[\s\S]{0,4000}?\\?"module\\?"\s*:/,
      /"(?:threatInfo|agentRealtimeInfo|agentDetectionInfo)"\s*:\s*\{|"primaryDescription"\s*:[\s\S]{0,2000}?"(?:siteId|accountId)"\s*:|"activityType"\s*:\s*\d+[\s\S]{0,2000}?"primaryDescription"/,
      /"falcon_host_link"\s*:|"customerIDString"\s*:|"composite_id"\s*:\s*"[0-9a-f]{20,}:/,
      /"(?:causality_actor_process_image_sha256|actor_process_command_line|bioc_category_enum_key|matching_service_rule_id)"\s*:/,
      [/"org_key"\s*:/, /"(?:alert_url|threat_id|backend_timestamp)"\s*:/],
      /"orgName"\s*:[\s\S]{0,600}?"loginName"\s*:/,
      /"event_type_id"\s*:\s*\d+[\s\S]{0,4000}?"connector_guid"|"connector_guid"\s*:[\s\S]{0,4000}?"event_type_id"/,
      /"endpointHostName"\s*:[\s\S]{0,8000}?"(?:malName|actResult|mpname|productCode)"|"(?:malName|actResult|productCode)"\s*:[\s\S]{0,8000}?"endpointHostName"|"loggedUser"\s*:[\s\S]{0,600}?"loggedRole"/,
      /"threats"\s*:\s*\[[\s\S]{0,4000}?"(?:mainTrace|threatName)"/,
      /\\?"persistenceTimestamp\\?"\s*:[\s\S]{0,400}?\\?"(?:eventTransactionId|clientTimestamp)\\?"/,
    ];
    function isText(b) {
      const n = Math.min(b.length, 8192);
      let bad = 0;
      for (let i = 0; i < n; i++) if (b[i] < 9 || (b[i] > 13 && b[i] < 32)) bad++;
      return n > 0 && bad < n * 0.05;
    }
    function widths(b) {
      const bom = b[0] === 0xff && b[1] === 0xfe ? "utf-16le" : b[0] === 0xfe && b[1] === 0xff ? "utf-16be" : "";
      if (bom) return bom;
      const n = Math.min(b.length, 512) & ~1;
      let odd = 0, even = 0;
      for (let i = 0; i < n; i += 2) { if (!b[i]) even++; if (!b[i + 1]) odd++; }
      return n >= 16 && odd > n * 0.4 && !even ? "utf-16le" : n >= 16 && even > n * 0.4 && !odd ? "utf-16be" : "";
    }
    function mine(head) {
      if (!head || !head.length) return false;
      let b = head.subarray(0, MOST.head);
      const w = widths(b);
      if (w) b = new TextEncoder().encode(new TextDecoder(w).decode(b));
      if (!isText(b)) return false;
      const all = new TextDecoder("utf-8").decode(b);
      return MARKS.some((m) => (Array.isArray(m) ? m.every((x) => x.test(all)) : m.test(all)));
    }
    const NAMES = /(?:^|\\)(?:sav\.txt|(?:accessprotection|onaccessscan|ondemandscan)log\.txt|(?:onaccessscan|ondemandscan|accessprotection|exploitprevention|adaptivethreatprotection|threatprevention)_activity\.log|pccnt35\.log|(?:mrt|msert)\.log|virlog\.dat|(?:clamav|clamd|clamscan|freshclam)\.log(?:\.\d{1,3})?|avman\.log)$|(?:^|\\)symantec(?: endpoint protection)?\\(?:.{0,200}\\)?(?:logs\\(?:av\\)?\d{8}\.log|(?:seclog|syslog|tralog)\.log)$|(?:^|\\)malwarebytes(?:'? anti-malware)?\\(?:.{0,100}\\)?(?:scanresults|rtpdetections)\\[^\\]+\.json$|(?:^|\\)(?:officescan|trend micro)[^\\]{0,30}\\(?:.{0,200}\\)?(?:misc|connlog)\\[^\\]+\.log$/;
    function knows(at) { return NAMES.test(String(at || "").toLowerCase()); }

    // ---- putting records together
    function gather() {
      const found = new Map(), others = new Map(), facts = new Map(), computers = new Set(), seen = new Map(), scans = new Map(), exclusions = new Map();
      let n = 0, from = 0, to = 0, locals = 0, zoned = 0, undated = 0, lost = 0, modified = 0;
      const span = (o, t) => { if (!o.first || t < o.first) o.first = t; if (t > o.last) o.last = t; };
      function address_(ip, t, how) {
        if (!outsideOf(ip)) return;
        let s = seen.get(ip);
        if (!s) { if (seen.size >= MOST.seen) return; s = { ip, n: 0, first: 0, last: 0, allowed: 0, refused: 0, sent: 0, received: 0, note: "" }; seen.set(ip, s); }
        s.n++;
        if (t) span(s, t);
        if (how === "stopped") s.refused++; else if (how === "left") s.allowed++;
      }
      // A file that was dealt with by a later line that does not name the threat.
      function after(r) {
        let hit = false;
        for (const e of found.values()) {
          if (e.p !== r.p || (r.name && e.name !== r.name)) continue;
          for (const [file, f] of e.files) if ((r.name || file === r.file) && r.t >= f.t) { f.done = r.done; f.t = r.t; hit = true; }
        }
        if (!hit && r.otherwise) put(r.otherwise);
      }
      function put(r) {
        if (r.k === "fact") {
          const f = facts.get(r.p) || facts.set(r.p, { version: "", signatures: "", engine: "", at: 0 }).get(r.p);
          if (r.version) f.version = r.version;
          if (r.engine) f.engine = r.engine;
          if (r.signatures && (r.t || 0) >= f.at) { f.signatures = r.signatures; f.at = r.t || 0; }
          return;
        }
        if (r.k === "computer") { if (computers.size < 1000) computers.add(r.name); return; }
        if (r.k === "seen") { address_(r.ip, r.t, ""); return; }
        if (r.k === "after") { after(r); return; }
        if (r.k === "scan") { const s = scans.get(r.p + (r.full ? " full" : "")); if (!s || r.t >= s.t) scans.set(r.p + (r.full ? " full" : ""), { p: r.p, t: r.t, what: r.what, full: !!r.full }); return; }
        if (r.k === "exclusion") { if (exclusions.size < MOST.exclusions) exclusions.set(r.p + " " + r.text, r); return; }
        n++;
        let t = r.t;
        if (!t) { if (modified) { t = modified; undated++; } else { lost++; return; } } else if (r.local) locals++; else zoned++;
        if (!from || t < from) from = t;
        if (t > to) to = t;
        if (r.host) address_(r.host, t, r.done);
        if (r.k !== "found") {
          const key = `${r.k}\n${r.p}\n${r.machine}\n${r.what}\n${r.who}\n${r.host}\n${r.detail}`;
          let e = others.get(key);
          if (!e) { if (others.size >= MOST.keys) { lost++; return; } e = { ...r, first: 0, last: 0, n: 0 }; others.set(key, e); }
          e.n++; span(e, t); if (r.local) e.local = true;
          return;
        }
        if (!r.name) return;
        const file = r.file, cutAt = Math.max(file.lastIndexOf("\\"), file.lastIndexOf("/"));
        const where = file ? file.slice(0, cutAt + 1).toLowerCase() : r.host + " " + r.proc.toLowerCase();
        const key = `${r.p}\n${r.machine}\n${r.name.toLowerCase()}\n${where}`;
        let e = found.get(key);
        if (!e) {
          if (found.size >= MOST.keys) { lost++; return; }
          e = { p: r.p, machine: r.machine, name: r.name, cls: "", level: "low", files: new Map(), file: "", hash: "", proc: "", who: "", host: "", detail: "", thing: r.thing, first: 0, last: 0, n: 0, local: false, extra: 0 };
          found.set(key, e);
        }
        e.n++; span(e, t);
        if (r.local) e.local = true;
        const level = r.level || levelOf(r.name, r.cls);
        if (RANK[level] > RANK[e.level]) e.level = level;
        for (const k of ["cls", "who", "proc", "host", "detail", "hash"]) if (r[k] && (!e[k] || t >= e.last)) e[k] = r[k];
        if (file && !e.file) e.file = file;
        let f = e.files.get(file);
        if (!f) { if (e.files.size >= MOST.files) { e.extra++; return; } f = { done: "", t: 0, hash: r.hash }; e.files.set(file, f); }
        if (r.done && t >= f.t) { f.done = r.done; f.t = t; }
      }
      const WHAT = { high: "a threat", medium: "a threat", low: "an unwanted program" };
      function finish(file, notes) {
        const events = [], lists = [], machine = [];
        for (const e of found.values()) {
          const all = [...e.files.values()];
          // Left when any one was left. Stopped only when every one was.
          const how = all.some((f) => f.done === "left") ? "left" : all.length && all.every((f) => f.done === "stopped") ? "stopped" : "";
          const thing = e.thing || (TEST.test(e.name) ? "a test file" : WHAT[e.level]);
          const named = [...e.files.keys()].filter(Boolean), more = named.length - 1 + e.extra;
          const what = `${e.p} ${thing === "an attack" ? "saw" : "found"} ${thing}` + (how === "stopped" ? " and stopped it" : how === "left" ? " and did not stop it" : "");
          const detail = [e.name + (e.cls ? ` (${e.cls})` : ""), more > 0 ? `and ${plural(more, "more file")} in the same folder` : "", how ? "" : "the log does not say what was done", e.detail].filter(Boolean).join(", ");
          const ev = { t: e.last, first: e.first, count: e.n, kind: "av-found", what, name: e.name, file: e.file, hash: e.files.get(e.file) && more > 0 ? e.files.get(e.file).hash : e.hash, process: e.proc, who: e.who, machine: e.machine, host: e.host, done: how, level: e.level, detail: cut(detail, 600), from: file };
          if (e.local) ev.local = true;
          events.push(ev);
        }
        for (const e of others.values()) {
          const level = e.k === "off" ? "high" : e.k === "action" ? "medium" : /failed/.test(e.what) ? "medium" : "low";
          const ev = { t: e.last, first: e.first, count: e.n, kind: "av-" + e.k, what: e.what, name: "", file: "", hash: "", process: "", who: e.who, machine: e.machine, host: e.host, done: "", level, detail: e.detail, from: file };
          if (e.local) ev.local = true;
          events.push(ev);
        }
        const order = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
        events.sort((a, b) => a.t - b.t || a.first - b.first || order(a.kind, b.kind) || order(a.what, b.what) || order(a.name, b.name) || order(a.file, b.file) || order(a.detail, b.detail));
        if (events.length > MOST.events) { notes.push(`${count(events.length - MOST.events)} older events are left out.`); events.splice(0, events.length - MOST.events); }
        for (const [p, f] of facts) {
          machine.push({ label: "Protection program", value: p + (f.version ? " " + f.version : "") + (f.engine ? ", engine " + f.engine : ""), from: file });
          if (f.signatures) machine.push({ label: "Virus signatures", value: `${p}: ${f.signatures}` + (f.at ? `, loaded ${new Date(f.at * 1000).toISOString().slice(0, 10)}` : ""), from: file });
        }
        if (exclusions.size) lists.push({ title: "Told to leave alone", who: "", from: file, t: Math.max(...[...exclusions.values()].map((x) => x.t || 0)), rows: [...exclusions.values()].sort((a, b) => b.t - a.t).map((x) => ({ text: x.text, note: x.p })) });
        const last = [...scans.values()].sort((a, b) => b.t - a.t || order(a.p, b.p));
        if (last.length) lists.push({ title: "Last scans", who: "", from: file, t: last[0].t, rows: last.map((s) => ({ text: `${s.p}: ${s.what}`, note: s.t ? new Date(s.t * 1000).toISOString().slice(0, 16).replace("T", " ") : "" })) });
        if (undated) notes.push("Some records give no time. They are put at the time the file was last changed.");
        if (lost) notes.push(`${plural(lost, "record")} could not be given a time or there are too many, so ${lost === 1 ? "it is" : "they are"} left out.`);
        if (locals > zoned) notes.push("These times are the local time of the machine that wrote them, which does not say its time zone, so they can be hours away from UTC.");
        else if (locals) notes.push("Some of these times are local time and can be hours away from UTC.");
        notes.push("A threat that was never seen leaves no line.");
        const list = [...seen.values()].sort((a, b) => b.n - a.n || order(a.ip, b.ip));
        return { events, lists, machine, computers: [...computers], seen: list };
      }
      return { put, finish, setModified(t) { modified = t; }, get from() { return from; }, get to() { return to; } };
    }

    // ---- reading
    function placed(given) {
      const g = given || {};
      return { name: String(g.name || ""), modified: +g.modified || 0 };
    }
    // Records laid out over many lines, one after another or in one array, each as an object. One pass, no recursion.
    function objects(all, each) {
      let depth = 0, start = -1, quoted = false, n = 0;
      for (let i = 0; i < all.length; i++) {
        const c = all.charCodeAt(i);
        if (quoted) { if (c === 92) i++; else if (c === 34) quoted = false; continue; }
        if (c === 34) { if (depth) quoted = true; }
        else if (c === 123) { if (!depth++) start = i; }
        else if (c === 125 && depth) {
          if (--depth) continue;
          let o = null;
          if (i - start < 4e6) try { o = JSON.parse(all.slice(start, i + 1)); } catch (e) { o = null; }
          if (o) { n++; each(o, start, i + 1); }
        }
      }
      return n;
    }
    // The work on one file. row(kind, text) is told about every line or object that was read.
    function reading(where, row, start) {
      const work = gather(), notes = [], head = start.subarray(0, MOST.whole), order = orderOf(new TextDecoder(widths(head) || "utf-8").decode(head));
      dayFirst = order.day;
      if (order.note) notes.push(order.note);
      let odd = 0, records = 0, wide = null, begun = false, what = "";
      const kinds = new Map();
      const lines = parser((r) => { work.put(r); if (row) row.record(r); });
      work.setModified(where.modified > 631152000 ? where.modified : 0);
      const tally = (kind) => { if (!kind || kind === "-") return; records++; kinds.set(kind, (kinds.get(kind) || 0) + 1); };
      function line(l) {
        if (l.length > MOST.line) { odd++; return; }
        let kind = "";
        if (row) row.start(l);
        try { kind = lines.line(l); } catch (e) { kind = ""; }
        if (row) row.done(kind);
        if (kind) tally(kind); else odd++;
      }
      function block(s) {
        // A line ends with a new line, or in Symantec's logs sometimes with a carriage return alone.
        for (let a = 0, e = 0; a < s.length; a = e + 1) {
          e = s.indexOf("\n", a);
          if (e < 0) e = s.length;
          const part = s.slice(a, e);
          for (let l of part.indexOf("\r") >= 0 ? part.split("\r") : [part]) {
            let c = 0;
            while (c < l.length && (l.charCodeAt(c) === 0 || l.charCodeAt(c) === 0xfeff)) c++;
            if (c) l = l.slice(c);
            if (l) line(l);
          }
        }
      }
      let decoder = null, carry = "";
      function push(b) {
        if (!begun) { begun = true; wide = widths(b); decoder = new TextDecoder(wide || "utf-8"); }
        for (let i = 0; i < b.length; i += MOST.block) {
          const s = carry + decoder.decode(b.subarray(i, i + MOST.block), { stream: true });
          const e = s.lastIndexOf("\n");
          if (e < 0) { carry = s.length > MOST.carry ? "" : s; if (s.length > MOST.carry) odd++; continue; }
          block(s.slice(0, e));
          carry = s.slice(e + 1);
        }
      }
      // A file held whole. JSON laid out over many lines is taken one object at a time.
      function whole(b) {
        const w = widths(b), all = new TextDecoder(w || "utf-8").decode(b).replace(/^\ufeff/, "");
        const first = /\S/.exec(all.slice(0, 4096));
        if (first && (first[0] === "{" || first[0] === "[")) {
          const firstLine = all.slice(first.index, all.indexOf("\n", first.index) >>> 0).trim();
          let single = false;
          try { JSON.parse(firstLine.replace(/,$/, "")); single = firstLine.length > 2; } catch (e) { single = false; }
          if (!single) {
            const n = objects(all, (o, from, to) => {
              let kind = "";
              if (row) row.start(JSON.stringify(o).slice(0, MOST.raw));
              try { kind = lines.object(o); } catch (e) { kind = ""; }
              if (row) row.done(kind);
              if (kind) tally(kind); else odd++;
            });
            if (n) return;
          }
        }
        block(all);
      }
      function virlogWhole(b) {
        for (const x of virlog(b)) {
          const g = x.got;
          const r = { k: "found", p: "ESET", t: x.t, local: false, name: tidy(g.threat || "Threat", 200), cls: "", file: pathOf(g.object), hash: hashOf(g.hash), proc: pathOf(g.process), who: tidy(g.user, 100), machine: "", host: "", done: "", what: "", detail: "", thing: "", level: "" };
          if (row) row.start(`${r.name} in ${r.file}`);
          work.put(r);
          if (row) { row.record(r); row.done("ESET virlog.dat"); }
          tally("ESET virlog.dat");
          if (g.signatures) work.put({ k: "fact", p: "ESET", signatures: tidy(g.signatures, 40), t: x.t });
        }
      }
      function end(file) {
        const tail = carry + (decoder ? decoder.decode() : "");
        carry = "";
        if (tail) block(tail);
        lines.end();
        if (!records) return null;
        let most = 0;
        for (const [k, v] of kinds) if (v > most) { most = v; what = k; }
        const out = work.finish(file || "antivirus log", notes);
        if (odd) notes.push(`${plural(odd, "line")} ${odd === 1 ? "was" : "were"} not a line this reader knows.`);
        const result = { what: `Protection program log (${what})`, records, notes, machine: out.machine, events: out.events, lists: out.lists, seen: out.seen };
        if (out.computers.length) result.computers = out.computers;
        if (work.from) { result.from = work.from; result.to = work.to; }
        return result;
      }
      return { push, whole, virlogWhole, end };
    }
    // Small files are held until the end, because records laid out over many lines, and ESET's binary log, are read whole.
    function start(given, row) {
      const where = placed(given);
      let held = [], have = 0, log = null;
      const join = () => { const all = new Uint8Array(have); let at = 0; for (const b of held) { all.set(b, at); at += b.length; } held = []; return all; };
      return {
        push(b) {
          if (!b || !b.length) return;
          if (log) { log.push(b); return; }
          held.push(b.slice()); // the piece can be used again by whoever gave it
          have += b.length;
          if (have > MOST.whole) { const all = join(); log = reading(where, row, all); log.push(all); }
        },
        end() {
          if (log) return log.end(where.name);
          if (!have) return null;
          const all = join(), one = reading(where, row, all);
          const narrowed = widths(all) ? all : all.subarray(0, 4096);
          if (!widths(all) && !isText(narrowed)) { if (!isVirlog(all)) return null; one.virlogWhole(all); } else one.whole(all);
          return one.end(where.name);
        },
      };
    }
    function open(where) {
      const log = start(where, null);
      return { push: log.push, end: log.end };
    }
    function read(bytes, where) {
      if (!bytes || !bytes.length) return null;
      const log = open(where);
      log.push(bytes);
      return log.end();
    }

    // ---- one log as a table
    const KINDS = { found: "Threat", off: "Protection off", action: "Console action", signin: "Console sign-in", "": "Other" };
    const DID = { stopped: "Stopped", left: "Not stopped", "": "Not said" };
    function look(bytes, given) {
      if (!bytes || !bytes.length) return null;
      const rows = [];
      let current = null, left = 0, number = 0;
      // A Symantec line has licence fields far along it: everything from the 43rd to the 47th is taken off.
      const shown = (raw) => {
        if (/(?:^|\t)[0-9A-F]{12},\d{1,3},[1-4],/.test(raw.slice(0, 200))) { const f = raw.split(","); if (f.length > 44) for (let i = 43; i < Math.min(f.length, 53); i++) if (f[i]) f[i] = HIDDEN; raw = f.join(","); }
        return mask(cut(raw, MOST.raw));
      };
      const row = {
        start(raw) { number++; current = { line: number, raw, t: 0, kind: "", p: "", name: "", file: "", done: "", who: "", machine: "", several: 0 }; },
        record(r) {
          if (!current || (r.k !== "found" && r.k !== "off" && r.k !== "action" && r.k !== "signin")) return;
          if (current.kind) { current.several++; return; }
          Object.assign(current, { t: r.t, kind: r.k, p: r.p, name: r.k === "found" ? r.name : r.what, file: r.file || r.detail, done: r.done, who: r.who, machine: r.machine });
        },
        done(kind) {
          if (!current) return;
          if (rows.length >= MOST.rows) { left++; current = null; return; }
          if (!current.p) current.p = kind && kind !== "-" ? kind : "";
          current.raw = own(shown(current.raw));
          rows.push(current);
          current = null;
        },
      };
      const log = start(given, row);
      log.push(bytes);
      const result = log.end();
      if (!result) return null;
      const columns = [{ id: "t", label: "When", type: "time" }, { id: "kind", label: "Kind", type: "text" }, { id: "p", label: "Program", type: "text" }, { id: "name", label: "What", type: "text" }, { id: "file", label: "File", type: "path" }, { id: "done", label: "Done about it", type: "text" }, { id: "who", label: "Account", type: "text" }, { id: "machine", label: "Machine", type: "text" }];
      const tallies = (key, labels) => { const m = new Map(); for (const r of rows) m.set(r[key], (m.get(r[key]) || 0) + 1); return [...m].filter(([v]) => labels || v).sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).slice(0, 60).map(([v, n]) => ({ value: v, label: labels ? labels[v] : v, n })); };
      const filters = [{ id: "kind", label: "Kind", options: tallies("kind", KINDS) }, { id: "done", label: "Done about it", options: tallies("done", DID) }, { id: "p", label: "Program", options: tallies("p") }, { id: "name", label: "What", options: tallies("name") }, { id: "machine", label: "Machine", options: tallies("machine") }].filter((f) => f.options.length);
      function view(given_) {
        const ask = given_ || {}, q = String(ask.q || "").trim().slice(0, 500).toLowerCase(), desc = ask.desc !== false;
        const offsetAt = Math.max(0, Math.floor(+ask.offset || 0)), limit = Math.max(1, Math.min(1000, Math.floor(+ask.limit || 200)));
        const sort = columns.some((c) => c.id === ask.sort) ? ask.sort : "t";
        const picked = filters.map((f) => [f.id, ask.filters && ask.filters[f.id] && ask.filters[f.id].length ? new Set([].concat(ask.filters[f.id]).map(String)) : null]).filter(([, s]) => s);
        const hits = rows.filter((r) => picked.every(([id, s]) => s.has(r[id])) && (!q || r.raw.toLowerCase().includes(q) || r.name.toLowerCase().includes(q) || r.file.toLowerCase().includes(q)));
        hits.sort((a, b) => (sort === "t" ? a.t - b.t : a[sort] < b[sort] ? -1 : a[sort] > b[sort] ? 1 : 0) || a.line - b.line);
        if (desc) hits.reverse();
        const notes = left ? result.notes.concat(`${plural(left, "line")} more are not in this table.`) : result.notes;
        return { title: result.what, at: "", columns, filters, total: hits.length, notes,
          rows: hits.slice(offsetAt, offsetAt + limit).map((r) => ({ cells: [r.t, KINDS[r.kind], r.p, r.name, r.file, r.kind === "found" ? DID[r.done] : "", r.who, r.machine],
            more: [{ label: "Record", value: count(r.line) }, { label: "Whole record", value: r.raw }, ...(r.several ? [{ label: "Also in this record", value: plural(r.several, "more finding") }] : [])] })) };
      }
      return { view };
    }
    return { read, open, look, mine, knows };
  }
  (root.TRAWL_READERS || (root.TRAWL_READERS = {})).antivirus = reader;
})(typeof window !== "undefined" ? window : globalThis);
