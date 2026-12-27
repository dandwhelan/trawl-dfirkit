// Reads firewall logs and says who was let in, what got out, and what was done to the firewall itself: pfSense and
// OPNsense (filterlog, their circular files, sign-ins and accounts), iptables, nftables, UFW and UniFi (kernel lines),
// FortiGate, Cisco ASA and FTD, Palo Alto, Check Point, SonicWall, Sophos, WatchGuard, MikroTik and Windows Firewall.
// docs/evidence/README.md has the contract.
//
//   TRAWL_READERS.firewall().read(bytes, where)    the whole result
//   TRAWL_READERS.firewall().open(where)           { push(bytes), end() } for a log too large to hold whole
//   TRAWL_READERS.firewall().look(bytes, where)    { view(ask) }: one log as a table to search, filter and sort
//   TRAWL_READERS.firewall().mine(head)            whether the start of a file is a firewall's log
//   TRAWL_READERS.firewall().knows(at)             whether a name is a firewall's log and nothing else's
//
// A busy firewall writes millions of lines, so a line is counted and never an event of its own. An event is one matter:
// `t` is the last time, `first` the first, `count` how many lines, `host` the outside or acting address, `sign` which
// sort and `level` how much it matters: "low", "medium" or "high".
//   fw-in       an internet address was let in to remote control or a database
//   fw-out      an inside machine was let out on a port that remote control and attack programs use
//   fw-scan     an inside machine was refused on very many ports or machines
//   fw-big      far more was sent to one outside address than to the others
//   fw-regular  an inside machine reached one outside address at very even intervals
//   fw-login    a sign-in to the firewall itself
//   fw-changed  the firewall's settings, rules, accounts or logs were changed
//   fw-vpn      a VPN sign-in from the internet
//   fw-threat   the firewall's own virus or intrusion check named something
// The result also has `seen`: each address that is not private, to hold against the other records. `sent` is what went
// out to it and `received` what came in from it, in bytes, where the log says.
// Passwords, keys and cookies are never returned.
(function (root) {
  "use strict";
  function reader() {
    const MOST = { head: 65536, block: 1 << 20, line: 20000, carry: 1 << 18, whole: 1 << 24, seen: 100000, ips: 200000, pairs: 100000, logins: 5000, fails: 2000, conns: 200000, events: 200, apart: 10, rows: 200, cell: 300, names: 1000 };
    const HIDDEN = "(hidden)";
    const count = (n) => String(n).replace(/\B(?=(\d{3})+$)/g, ",");
    const plural = (n, one, many) => count(n) + " " + (n === 1 ? one : many || one + "s");
    const cut = (s, most) => (s.length > most ? s.slice(0, most) + "…" : s);
    const tidy = (s, most) => cut(String(s === undefined || s === null ? "" : s).replace(/[\u0000-\u001f\u007f-\u009f]+/g, " ").trim(), most || MOST.cell);
    // A piece of a longer text keeps the whole of it in memory. This makes a copy that stands alone.
    const own = (s) => (s.length < 13 ? s : ("~" + s).slice(1));
    function size(n) {
      if (n < 1000) return plural(n, "byte");
      let u = -1;
      do { n /= 1000; u++; } while (n >= 999.5 && u < 3);
      return (n < 10 ? n.toFixed(1).replace(/\.0$/, "") : String(Math.round(n))) + " " + ["kB", "MB", "GB", "TB"][u];
    }

    // ---- what is safe to show
    const SECRETS = "passw(?:or)?d|passwd|pwd|passphrase|secret|psksecret|psk|pre-?shared-?key|shared-?key|private-?key|api-?key|key-string|community|token|cookie|authorization|phash";
    const SAID = new RegExp("\\b((?:[\\w.-]{0,30}?)(?:" + SECRETS + "))(\"?\\]?\\s{0,3}[=:]\\s{0,3}|\\[)(\"[^\"]{0,300}\"?|'[^']{0,300}'?|[^\\s,;\\]\"'|]+)", "gi");
    // In a command the secret follows its word with only a space between.
    const TYPED = new RegExp("\\b(" + SECRETS + "|key)(\\s+(?:(?:encrypted|ciphertext|cleartext|level \\d+|[057]) +)?)(\"[^\"]{0,300}\"?|'(?=[^']*')[^']{0,300}'|[^\\s;,'\"]+)", "gi");
    function mask(s, command) {
      let out = String(s);
      if (command) out = out.replace(TYPED, (_, name, mid) => name + mid + HIDDEN);
      return out.replace(/\bENC +[\w+/=]{8,}/g, "ENC " + HIDDEN)
        .replace(SAID, (_, name, mid) => name + mid + HIDDEN)
        .replace(/\$(?:1|2[aby]|5|6|8|9|sha512)\$[^\s,;"'\]]{4,}/g, HIDDEN)
        .replace(/:\/\/[^\s/@?#]{1,200}@/g, "://" + HIDDEN + "@");
    }
    const commandish = (s) => /executed|cfgattr|cfgpath|,CONFIG,| command |Configuration Change/.test(s);

    // ---- addresses
    const INSIDE = /^(?:10\.|127\.|169\.254\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|0\.|::1?$|fe[89ab][0-9a-f]:|f[cd][0-9a-f]{2}:)/i;
    const GROUP = /^(?:22[4-9]\.|23\d\.|255\.|ff[0-9a-f]{2}:)|\.255$/i;
    const LOOP = /^(?:127\.|::1$)/;
    const IP4 = "(?:\\d{1,3}\\.){3}\\d{1,3}", IPANY = "(?:" + IP4 + "|[0-9a-fA-F]{0,4}:[0-9a-fA-F:.]{1,40})";
    const ADDRESS = new RegExp("^" + IPANY + "$");
    function address(s) {
      if (!s) return "";
      let a = s.charCodeAt(0) === 91 ? s.slice(1, s.indexOf("]")) : s;
      if (a.indexOf("%") > 0) a = a.slice(0, a.indexOf("%"));
      if (a.startsWith("::ffff:") && a.indexOf(".") > 0) a = a.slice(7);
      if (a.indexOf(":") < 0) {
        // Four numbers, without the cost of a regular expression for the common case.
        let dots = 0, n = -1;
        for (let i = 0; i < a.length; i++) {
          const c = a.charCodeAt(i);
          if (c >= 48 && c <= 57) { n = (n < 0 ? 0 : n * 10) + c - 48; if (n > 255) return ""; }
          else if (c === 46 && n >= 0) { dots++; n = -1; }
          else return "";
        }
        return dots === 3 && n >= 0 ? a : "";
      }
      return a.length <= 45 && ADDRESS.test(a) ? a.toLowerCase() : "";
    }
    const port = (s) => { const n = +s; return n > 0 && n < 65536 && n === (n | 0) ? n : 0; };
    const bytesOf = (s) => { const n = +s; return n > 0 && n < 1e15 ? Math.floor(n) : 0; };

    // ---- ports. `into`: letting the internet in to it matters. `out`: going out to the internet on it matters.
    const PORTS = {
      22: { g: "ssh", words: "SSH", into: "medium", out: "low" }, 23: { g: "telnet", words: "telnet", into: "high", out: "medium" },
      3389: { g: "rdp", words: "Remote Desktop", into: "high", out: "medium" }, 445: { g: "smb", words: "Windows file sharing", into: "high", out: "medium" }, 139: { g: "smb", words: "Windows file sharing", into: "high", out: "medium" },
      5985: { g: "winrm", words: "Windows remote management", into: "high", out: "medium" }, 5986: { g: "winrm", words: "Windows remote management", into: "high", out: "medium" },
      5900: { g: "vnc", words: "VNC", into: "high", out: "medium" }, 5901: { g: "vnc", words: "VNC", into: "high", out: "medium" }, 5902: { g: "vnc", words: "VNC", into: "high", out: "medium" },
      1433: { g: "sql", words: "Microsoft SQL Server", into: "high" }, 3306: { g: "sql", words: "MySQL", into: "high" }, 5432: { g: "sql", words: "PostgreSQL", into: "high" }, 1521: { g: "sql", words: "Oracle database", into: "high" }, 27017: { g: "sql", words: "MongoDB", into: "high" }, 6379: { g: "sql", words: "Redis", into: "high" },
      8443: { g: "admin", words: "a management page", into: "medium" }, 8006: { g: "admin", words: "a management page", into: "medium" }, 9443: { g: "admin", words: "a management page", into: "medium" }, 10000: { g: "admin", words: "a management page", into: "medium" },
      4444: { g: "backdoor", words: "port 4444, which attack tools use", out: "medium" }, 1337: { g: "backdoor", words: "port 1337, which attack tools use", out: "medium" }, 31337: { g: "backdoor", words: "port 31337, which attack tools use", out: "medium" },
      6667: { g: "irc", words: "IRC chat, which some malware takes orders by", out: "medium" }, 6697: { g: "irc", words: "IRC chat, which some malware takes orders by", out: "medium" },
      9001: { g: "tor", words: "a port the Tor network uses", out: "medium" }, 9030: { g: "tor", words: "a port the Tor network uses", out: "medium" },
    };
    const NAMED = { 21: "FTP", 25: "mail", 53: "DNS", 80: "HTTP", 110: "mail", 123: "time", 143: "mail", 443: "HTTPS", 465: "mail", 587: "mail", 993: "mail", 995: "mail", 1194: "OpenVPN", 51820: "WireGuard" };
    const portWords = (p) => (PORTS[p] ? PORTS[p].words.replace(/^port \d+, which /, "which ") : NAMED[p] || "");
    const portText = (p) => { const w = portWords(p); return "port " + p + (w ? " (" + w + ")" : ""); };
    // Ordinary beats: names, time, handing out addresses and mail.
    const BEATS = new Set([25, 53, 67, 68, 123, 137, 138, 143, 465, 587, 993, 995, 1900, 5353, 5355]);
    const SERVICE = new Set([20, 21, 22, 23, 25, 53, 67, 80, 88, 110, 123, 135, 139, 143, 161, 389, 443, 445, 465, 500, 514, 587, 636, 853, 993, 995, 1194, 1433, 1812, 3306, 3389, 4500, 5060, 5222, 5228, 8000, 8080, 8443]);

    // ---- times. A line with no year gets one of a made-up run of years from 2504, put right when the file is read.
    const MONTHS = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };
    const REAL = Date.UTC(1990, 0, 1) / 1000, FAR = Date.UTC(2400, 0, 1) / 1000, FIRST = 2504;
    function time(y, mo, d, h, mi, s) {
      if (!(mo >= 0 && mo < 12 && d >= 1 && d <= 31 && h < 24 && mi < 60 && s < 61)) return 0;
      const t = Date.UTC(y, mo, d, h, mi, s) / 1000;
      return Number.isFinite(t) ? t : 0;
    }
    const offset = (z) => { if (!z || /^(?:z|utc|gmt)$/i.test(z)) return 0; const m = /^([+-])(\d\d):?(\d\d)$/.exec(z); return m ? (m[1] === "+" ? 1 : -1) * (m[2] * 3600 + m[3] * 60) : NaN; };
    const HEAD = /^(?:<\d{1,3}>)?(?:\d{1,10}: )?(?:1 )?(?:(\d{4})[-:/](\d\d)[-:/](\d\d)[T -](\d\d):(\d\d):(\d\d)(?:\.\d+)?(Z|[+-]\d\d:?\d\d)?|(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) +(\d{1,2}) (?:(\d{4}) )?(\d\d):(\d\d):(\d\d))/;
    function years() {
      let turn = 0, was = -1, last = 0;
      return {
        of(mo, d, h, mi, s) {
          const day = (time(FIRST, mo, d, 0, 0, 0) - time(FIRST, 0, 1, 0, 0, 0)) / 86400;
          // A day more than a month earlier is in the next year. Two years back and on again is a list written newest first.
          if (was >= 0 && day < was - 31) turn++; else if (was >= 0 && day > was + 330 && turn > 0) turn--;
          was = day;
          const t = time(FIRST + turn, mo, d, h, mi, s);
          if (t > last || !last) last = t;
          return t;
        },
        // The last line belongs to the year the file was last changed in, or the one before when that would put it later.
        fix(now) {
          if (!last) return (t) => t;
          const end = new Date(last * 1000), year = new Date(now * 1000).getUTCFullYear() + 1;
          let y0 = 0;
          for (let y = year; y > year - 8 && !y0; y--) { const t = time(y, end.getUTCMonth(), end.getUTCDate(), end.getUTCHours(), end.getUTCMinutes(), end.getUTCSeconds()); if (t && t <= now + 86400 && new Date(t * 1000).getUTCMonth() === end.getUTCMonth()) y0 = y; }
          return (t) => {
            if (!t || t < FAR) return t;
            const d = new Date(t * 1000);
            return time(y0 - (end.getUTCFullYear() - d.getUTCFullYear()), d.getUTCMonth(), d.getUTCDate(), d.getUTCHours(), d.getUTCMinutes(), d.getUTCSeconds());
          };
        },
      };
    }

    // ---- one line. `r` is filled in and the answer is the sort of firewall, or "" when the line is none of theirs.
    //   r.sort  "conn" (something passed or was stopped), "login", "change", "threat" or "" (read, nothing to count)
    //   r.act   1 let through, 2 refused, 0 not said. r.packet: a line about a packet and not a whole connection
    //   r.syn   1 the first packet of a connection, 0 a later one, -1 not said
    const record = () => ({});
    function clear(r) {
      r.t = 0; r.local = false; r.sort = ""; r.act = 0; r.src = r.dst = ""; r.sport = r.dport = 0; r.proto = ""; r.sent = r.rcvd = r.moved = 0; r.rule = r.msg = r.dir = ""; r.syn = -1; r.packet = false;
      r.user = r.ip = r.service = r.what = r.name = r.severity = ""; r.ok = false; r.vpn = false; r.blocked = false;
    }
    // name=value and name="value". `into` keeps the first of each name.
    const PAIR = /([A-Za-z_][\w.-]{0,40})=("(?:[^"\\]|\\.)*"?|[^\s|]*)/g;
    function pairs(line) {
      const out = Object.create(null);
      PAIR.lastIndex = 0;
      for (let m = PAIR.exec(line), k = 0; m && k < 200; m = PAIR.exec(line), k++) {
        const v = m[2];
        if (out[m[1]] === undefined) out[m[1]] = v.charCodeAt(0) === 34 ? v.slice(1, v.length > 1 && v.charCodeAt(v.length - 1) === 34 ? -1 : v.length) : v;
      }
      return out;
    }
    function commas(line) {
      const out = [];
      for (let i = 0; i <= line.length && out.length < 200;) {
        if (line.charCodeAt(i) !== 34) { let e = line.indexOf(",", i); if (e < 0) e = line.length; out.push(line.slice(i, e)); i = e + 1; continue; }
        let e = i + 1, part = "";
        for (;;) { const k = line.indexOf('"', e); if (k < 0) { part += line.slice(e); e = line.length; break; } part += line.slice(e, k); if (line.charCodeAt(k + 1) !== 34) { e = k + 1; break; } part += '"'; e = k + 2; }
        out.push(part);
        i = e + 1;
      }
      return out;
    }

    function parser() {
      const clock = years(), conns = new Map();
      let windows = null, box = false;
      // The time at the start of a line, as syslog writes it.
      function head(line, r) {
        const m = HEAD.exec(line);
        if (!m) return "";
        if (m[1]) { const off = offset(m[7]); const t = time(+m[1], m[2] - 1, +m[3], +m[4], +m[5], +m[6]); r.t = t ? t - (off || 0) : 0; r.local = !m[7]; }
        else { const mo = MONTHS[m[8]]; r.t = m[10] ? time(+m[10], mo, +m[9], +m[11], +m[12], +m[13]) : clock.of(mo, +m[9], +m[11], +m[12], +m[13]); r.local = true; }
        return m[0];
      }
      function stamp(r, date, at, zone) {
        const d = /^(\d{4})[-/](\d\d)[-/](\d\d)$/.exec(date || ""), c = /^(\d\d):(\d\d):(\d\d)/.exec(at || "");
        if (!d || !c) return false;
        const off = offset(zone);
        r.t = time(+d[1], d[2] - 1, +d[3], +c[1], +c[2], +c[3]) - (off || 0);
        r.local = !zone || Number.isNaN(off);
        return true;
      }
      const conn = (r, act, src, sport, dst, dport, proto) => {
        r.src = address(src); r.dst = address(dst);
        if (!r.src || !r.dst) return false;
        r.sort = "conn"; r.act = act; r.sport = port(sport); r.dport = port(dport); r.proto = proto;
        return true;
      };
      const login = (r, ok, user, ip, service, vpn) => { r.sort = "login"; r.ok = ok; r.user = tidy(user, 100); r.ip = address(ip) || ""; r.service = service; r.vpn = !!vpn; return true; };
      const change = (r, what, user, ip, msg) => { r.sort = "change"; r.what = what; r.user = tidy(user, 100); r.ip = address(ip) || ""; r.msg = msg; return true; };
      const threat = (r, name, blocked, severity) => { r.sort = "threat"; r.name = tidy(name, 150) || "something it does not name"; r.blocked = blocked; r.severity = String(severity || "").toLowerCase(); return true; };

      // ---- pfSense and OPNsense
      function filterlog(line, p, r) {
        const from = line.slice(p + 9), start = /(?:^|[ \]])\d*,\d*,[^,\s]*,[^,\s]*,[\w.:-]*,[\w()-]*,[\w()-]+,(?:in|out|unkn)/.exec(from);
        if (!start) return "";
        const f = from.slice(start.index).replace(/^[ \]]/, "").split(",");
        head(line, r);
        const six = f[8] === "6", proto = (f[six ? 12 : 16] || "").toLowerCase(), at = six ? 15 : 18, ports = proto === "tcp" || proto === "udp";
        if (f[8] !== "4" && !six) return "";
        if (!conn(r, f[6] === "block" || f[6] === "reject" ? 2 : f[6] === "pass" ? 1 : 0, f[at], ports ? f[at + 2] : 0, f[at + 1], ports ? f[at + 3] : 0, proto)) return "";
        if (proto === "tcp") { const flags = f[at + 5] || ""; r.syn = flags.indexOf("S") >= 0 && flags.indexOf("A") < 0 && flags.indexOf(".") < 0 ? 1 : 0; }
        r.packet = true; r.dir = f[7]; r.rule = f[3] && f[3] !== "0" ? f[3] : f[0]; r.msg = `${f[6]} ${f[7]} on ${f[4]}`;
        box = true;
        return f[3] && /^[0-9a-f]{32}$/i.test(f[3]) || /opnsense/i.test(line.slice(0, p)) ? "OPNsense" : "pfSense";
      }
      // ---- their sign-ins, accounts and settings, from system.log and userlog
      const WEB_IN = new RegExp("Successful login for user '([^']{0,100})' from:? (" + IPANY + ")"), WEB_NOT = new RegExp("(?:webConfigurator|Web GUI) authentication error for (?:user )?'([^']{0,100})' from:? (" + IPANY + ")", "i");
      const SSH = new RegExp("sshd(?:-session)?(?:\\[\\d+\\])?:? (?:\\d+ - (?:\\[[^\\]]*\\] )?)?(Accepted|Failed) [\\w/-]+ for (?:invalid user )?(\\S{1,100}) from (" + IPANY + ")");
      const USERLOG = /^(\d{4}-\d\d-\d\d) (\d\d:\d\d:\d\d) \[([^\]:@]{0,100})(?:@([^\]]{0,45}))?:(user|group)(add|mod|del)\] ([^():]{1,100})(?:\((\d+)\))?/;
      function itself(line, r) {
        let m;
        if ((m = USERLOG.exec(line))) {
          stamp(r, m[1], m[2], "");
          // Accounts that come with it have low numbers, and every start writes them out again.
          if (m[5] === "user" && m[6] !== "mod" && +m[8] >= 2000) change(r, m[6] === "add" ? "account-made" : "account-removed", m[3], m[4], `${m[6] === "add" ? "Made" : "Removed"} the account ${m[7]}`);
          return "pfSense";
        }
        if ((m = WEB_IN.exec(line))) { head(line, r); login(r, true, m[1], m[2], "the web page"); return "pfSense"; }
        if ((m = WEB_NOT.exec(line))) { head(line, r); login(r, false, m[1], m[2], "the web page"); return "pfSense"; }
        if (box && (m = SSH.exec(line))) { head(line, r); login(r, m[1] === "Accepted", m[2], m[3], "SSH"); return "pfSense"; }
        const page = /php(?:-fpm|-cgi)?\[?\d*\]?:? (?:\/[\w.]+\.php|\(system\)|Local User Database): /.test(line) || /\/(?:diag_backup|system_usermanager|diag_logs\w*|status_logs\w*)\.php/.test(line);
        if (page && (m = /Successfully (edited|created|added|deleted) (?:user|the user) '?([^\s']{1,100})/.exec(line))) { head(line, r); change(r, m[1] === "edited" ? "account-changed" : m[1] === "deleted" ? "account-removed" : "account-made", "", "", `${m[1][0].toUpperCase() + m[1].slice(1)} the account ${m[2]}`); return "pfSense"; }
        const said = /Configuration Change: ([^\s@:]{1,100})(?:@([0-9a-fA-F.:]{2,45}))?(?: \([^)]{0,60}\))?: ?(.*)$/.exec(line);
        const at = page ? /(\/[\w]+\.php): (.*)$/.exec(line) : null;
        if (at && at[1] === "/diag_backup.php" && /download|backup|back(?:ed)? up|export/i.test(line.slice(at.index + at[1].length)) && !/restor/i.test(at[2])) { head(line, r); change(r, "backup", said ? said[1] : "", said ? said[2] : "", "A copy of the settings was downloaded"); return "pfSense"; }
        if (page && /log(?: file)?s? (?:has been |have been |was |were )?cleared|cleared (?:the |all )?\w* ?logs?\b/i.test(line)) { head(line, r); change(r, "log-cleared", said ? said[1] : "", said ? said[2] : "", "A log was cleared"); return "pfSense"; }
        if (said && said[1] !== "(system)") {
          head(line, r);
          const where = (at && at[1]) || "";
          change(r, /firewall_/.test(where) ? "rules" : /usermanager/.test(where) ? "account-changed" : "settings", said[1], said[2], tidy(said[3], 200));
          return "pfSense";
        }
        if (/check_reload_status|webConfigurator|php-fpm\[\d+\]: \/rc\./.test(line)) box = true;
        // The rest of a pfSense system log is about other things, and is not a line that could not be read.
        return box && HEAD.test(line) && line.indexOf("filterlog") < 0 ? "-" : "";
      }

      // ---- iptables, nftables, UFW, UniFi
      function kernel(line, r) {
        const at = line.indexOf("IN="), src = / SRC=([^\s]{2,45}) /.exec(line), dst = / DST=([^\s]{2,45}) /.exec(line);
        if (at < 0 || !src || !dst) return "";
        head(line, r);
        const get = (re) => { const m = re.exec(line); return m ? m[1] : ""; };
        let before = line.slice(Math.max(0, at - 120), at);
        before = before.slice(Math.max(before.lastIndexOf("kernel:") + 7, 0)).replace(/^[^\[]{0,60}?\[ *\d+\.\d+\] */, "").replace(/^\s*\[ *\d+\.\d+\] */, "").trim();
        const unifi = /-([ADRB])(?:-\d+)?\]/.exec(before);
        const act = unifi ? (unifi[1] === "A" ? 1 : 2) : /block|drop|deny|denied|reject|refus/i.test(before) ? 2 : /allow|accept|permit/i.test(before) ? 1 : 0;
        const proto = get(/ PROTO=(\w+)/).toLowerCase();
        if (!conn(r, act, src[1], get(/ SPT=(\d+)/), dst[1], get(/ DPT=(\d+)/), proto)) return "";
        const tail = line.slice(at);
        if (proto === "tcp") r.syn = / SYN /.test(tail) && !/ ACK /.test(tail) ? 1 : 0;
        const inn = get(/IN=(\S*)/), out = get(/OUT=(\S*)/);
        r.packet = true; r.dir = !inn && out ? "out" : "";
        r.rule = tidy(before.replace(/^\[|\]$|:$/g, ""), 80);
        r.msg = tidy(`${before} in ${inn || "-"} out ${out || "-"}`, 200);
        return /\[UFW /.test(before) ? "UFW" : unifi ? "UniFi" : "iptables or nftables";
      }

      // ---- Cisco ASA and FTD
      const FACE = "([^\\s:/()]{1,64})[:/]\\s?(" + IPANY + ")(?:\\([^)]{0,100}\\))?";
      const ASA = {
        built: new RegExp("Built (inbound|outbound) (TCP|UDP) connection (\\d+) for " + FACE + "/(\\d+)(?: \\([^)]{0,100}\\))?(?:\\([^)]{0,100}\\))? to " + FACE + "/(\\d+)", "i"),
        down: new RegExp("Teardown (TCP|UDP) connection (\\d+) for " + FACE + "/(\\d+)(?:\\([^)]{0,100}\\))? to " + FACE + "/(\\d+)(?:\\([^)]{0,100}\\))? duration \\S+ bytes (\\d+)", "i"),
        denied: new RegExp("Deny (\\w+) src " + FACE + "(?:/(\\d+))?(?:\\([^)]{0,100}\\))? dst " + FACE + "(?:/(\\d+))?"),
        inbound: new RegExp("(?:Inbound (TCP|UDP) connection denied|Deny inbound (UDP|TCP)?) from (" + IPANY + ")/(\\d+) to (" + IPANY + ")/(\\d+)", "i"),
        list: new RegExp("access-list (\\S{1,100}) (permitted|denied|est-allowed) (\\w+) " + "[^/\\s]{1,64}/(" + IPANY + ")\\((\\d+)\\)(?:\\([^)]{0,100}\\))? -> [^/\\s]{1,64}/(" + IPANY + ")\\((\\d+)\\)"),
        byAcl: new RegExp("(TCP|UDP) (?:access )?(denied|permitted) by ACL from (" + IPANY + ")/(\\d+) to [^:\\s]{1,64}:(" + IPANY + ")/(\\S{1,20})"),
        login: new RegExp("Login (permitted|denied) from (" + IPANY + ")/\\d+ to \\S{1,100} for user \"([^\"]{0,100})\""),
      };
      const SHOWS = /^(?:show|enable|exit|quit|terminal|dir|ping|traceroute|changeto|pager|write|login|logout|session|packet-tracer|capture)\b|^copy running-config startup-config|^no capture|^more (?!system:running)/i;
      function command(r, text, user, ip) {
        const c = text.trim();
        if (/^copy\b.{0,80}(?:running-config|startup-config).{0,80}(?:tftp|ftp|scp|https?|smb):|^more system:running|^export\b.{0,40}config/i.test(c)) return change(r, "backup", user, ip, c);
        if (SHOWS.test(c)) return false;
        const what = /^(?:no logging|logging (?:disable|trap 0))/i.test(c) ? "logging-off" : /^clear (?:logging|log)\b/i.test(c) ? "log-cleared" : /^username\b/i.test(c) ? "account-made" : /^no username\b/i.test(c) ? "account-removed"
          : /^(?:no )?(?:access-list|access-group|nat|static|object|object-group|policy-map|class-map|service-policy)\b/i.test(c) ? "rules" : "settings";
        return change(r, what, user, ip, c);
      }
      function cisco(line, p, r) {
        const m = /^%(ASA|FTD|PIX)-(?:\w+-)?(\d)-(\d{6}): ?/.exec(line.slice(p, p + 40));
        if (!m) return "";
        const id = m[3], s = line.slice(p + m[0].length), kind = m[1] === "FTD" ? "Cisco FTD" : "Cisco ASA";
        head(line, r);
        r.msg = tidy(mask(`${id}: ${s}`, id.startsWith("1110")), 300);
        let g;
        if ((id === "302013" || id === "302015") && (g = ASA.built.exec(s))) {
          const inward = g[1].toLowerCase() === "inbound", a = [g[5], g[6]], b = [g[8], g[9]], from = inward ? a : b, to = inward ? b : a;
          if (conn(r, 1, from[0], from[1], to[0], to[1], g[2].toLowerCase())) { r.dir = inward ? "in" : "out"; if (conns.size >= MOST.conns) conns.clear(); conns.set(g[3], inward); }
        } else if ((id === "302014" || id === "302016") && (g = ASA.down.exec(s))) {
          let inward = conns.get(g[2]);
          const built = inward !== undefined;
          if (!built) inward = +g[5] >= +g[8];   // the side with the higher port asked
          const a = [g[4], g[5]], b = [g[7], g[8]], from = inward ? a : b, to = inward ? b : a;
          if (conn(r, 1, from[0], from[1], to[0], to[1], g[1].toLowerCase())) { r.moved = bytesOf(g[9]); r.dir = inward ? "in" : "out"; if (built) { conns.delete(g[2]); r.packet = false; r.sort = "bytes"; } }
        } else if ((id === "106023" || id === "106017") && (g = ASA.denied.exec(s))) conn(r, 2, g[3], g[4], g[6], g[7], g[1].toLowerCase());
        else if ((id === "106001" || id === "106006" || id === "106007") && (g = ASA.inbound.exec(s))) { if (conn(r, 2, g[3], g[4], g[5], g[6], (g[1] || g[2] || "udp").toLowerCase())) r.dir = "in"; }
        else if (id === "106100" && (g = ASA.list.exec(s))) { if (conn(r, g[2] === "denied" ? 2 : 1, g[4], g[5], g[6], g[7], g[3].toLowerCase())) r.rule = g[1]; }
        else if ((id === "710003" || id === "710002") && (g = ASA.byAcl.exec(s))) conn(r, g[2] === "denied" ? 2 : 1, g[3], g[4], g[5], g[6] === "ssh" ? 22 : g[6] === "https" ? 443 : g[6] === "telnet" ? 23 : g[6], g[1].toLowerCase());
        else if ((id === "605004" || id === "605005") && (g = ASA.login.exec(s))) login(r, g[1] === "permitted", g[3], g[2], "management");
        else if ((id === "611101" || id === "611102") && (g = new RegExp("(succeeded|failed): (?:IP (?:address)?[ :=]*)?(" + IPANY + "), Uname: (\\S{1,100})").exec(s))) login(r, g[1] === "succeeded", g[3], g[2], "management");
        else if ((id === "113005" || id === "113015") && (g = new RegExp("user = ([^:]{0,100}?) : user IP = (" + IPANY + ")").exec(s))) login(r, false, g[1], g[2], "the VPN", true);
        else if ((id === "113039" || id === "722051") && (g = new RegExp("User <([^>]{0,100})> IP <(" + IPANY + ")>").exec(s))) login(r, true, g[1], g[2], "the VPN", true);
        else if (id === "113019" && (g = new RegExp("IP = (" + IPANY + "),.{0,400}?Bytes xmt: (\\d+), Bytes rcv: (\\d+)").exec(s))) { r.sort = "carried"; r.ip = address(g[1]); r.sent = bytesOf(g[2]); r.rcvd = bytesOf(g[3]); }
        else if ((id === "111008" || id === "111009") && (g = /User '([^']{0,100})' executed (?:the )?'(.{1,600}?)'(?: command)?\.?$/.exec(s))) { if (id === "111008") command(r, tidy(mask(g[2], true), 200), g[1], ""); }
        else if (id === "111010" && (g = new RegExp("User '([^']{0,100})', running '[^']{0,40}' from IP (" + IPANY + "), executed '(.{1,600}?)'\\.?$").exec(s))) command(r, tidy(mask(g[3], true), 200), g[1], g[2]);
        return kind;
      }

      // ---- FortiGate
      function forti(line, r) {
        const k = pairs(line);
        if (!k.type) return "";
        if (k.eventtime && /^\d{10,19}$/.test(k.eventtime)) { r.t = +k.eventtime.slice(0, 10); r.local = false; }
        else if (!stamp(r, k.date, k.time, k.tz)) head(line, r);
        const action = (k.action || "").toLowerCase(), sub = (k.subtype || "").toLowerCase(), desc = k.logdesc || "";
        const ui = /\(([0-9a-fA-F.:]{3,45})\)/.exec(k.ui || ""), from = k.srcip || (ui ? ui[1] : "") || k.remip || "";
        r.msg = tidy(mask([sub, action, desc, k.msg, k.cfgpath, k.cfgobj, k.cfgattr].filter(Boolean).join(" "), !!k.cfgattr), 300);
        if (k.type === "traffic") {
          if (conn(r, /^(?:deny|blocked|ip-conn)$/.test(action) ? 2 : action ? 1 : 0, k.srcip, k.srcport, k.dstip, k.dstport, k.proto === "6" ? "tcp" : k.proto === "17" ? "udp" : k.proto === "1" ? "icmp" : k.proto || "")) {
            r.sent = bytesOf(k.sentdelta !== undefined ? k.sentdelta : k.sentbyte); r.rcvd = bytesOf(k.rcvddelta !== undefined ? k.rcvddelta : k.rcvdbyte);
            r.dir = k.srcintfrole === "wan" ? "in" : k.dstintfrole === "wan" ? "out" : "";
            r.rule = k.policyid !== undefined ? "policy " + k.policyid : "";
            r.msg = tidy([sub, action, k.service, k.app].filter(Boolean).join(" "), 200);
          }
        } else if (k.type === "utm") {
          if (/^(?:virus|ips|anomaly)$/.test(sub) && (k.virus || k.attack || k.virusid)) {
            threat(r, k.attack || k.virus, /block|drop|reset|clear_session|quarantine|sinkhole/.test(action), k.severity || k.crlevel);
            r.src = address(k.srcip); r.dst = address(k.dstip);
          }
        } else if (k.type === "event") {
          if (/vpn/.test(sub)) {
            const user = k.user && k.user !== "N/A" ? k.user : k.xauthuser || "";
            if (action === "tunnel-up") login(r, true, user, k.remip, "the VPN", true);
            else if (/ssl-login-fail|ssl-exit-fail|login-fail/.test(action) || /login fail/i.test(desc)) login(r, false, user, k.remip, "the VPN", true);
            else if (action === "tunnel-down" && (k.sentbyte || k.rcvdbyte)) { r.sort = "carried"; r.ip = address(k.remip); r.sent = bytesOf(k.sentbyte); r.rcvd = bytesOf(k.rcvdbyte); }
          } else if (action === "login" && k.status) login(r, k.status === "success", k.user, from, "management");
          else if (/backup|backed up/i.test(action + " " + desc + " " + (k.msg || "")) && /config/i.test(desc + " " + (k.msg || ""))) change(r, "backup", k.user, from, r.msg);
          else if (/log(?:s)? (?:was |were )?(?:cleared|erased|deleted)|(?:cleared|erased) .{0,20}logs?\b/i.test(desc + " " + (k.msg || ""))) change(r, "log-cleared", k.user, from, r.msg);
          else if (k.cfgpath) {
            const where = k.cfgpath;
            const off = /^log\./.test(where) && /status\[[^\]]*->disable\]/.test(k.cfgattr || "");
            change(r, off ? "logging-off" : /^(?:system\.admin|user\.)/.test(where) ? (action === "add" ? "account-made" : action === "delete" ? "account-removed" : "account-changed") : /^firewall\./.test(where) ? "rules" : "settings", k.user, from, r.msg);
          }
        }
        return "FortiGate";
      }

      // ---- Palo Alto
      function palo(line, r) {
        const f = commas(line);
        let base = -1;
        for (let i = 3; i < 6 && i < f.length; i++) if (f[i] === "TRAFFIC" || f[i] === "THREAT" || f[i] === "SYSTEM" || f[i] === "CONFIG") { base = i - 3; break; }
        if (base < 0) return "";
        const v = (i) => f[i + base] || "", type = v(3), sub = v(4).toLowerCase(), when = v(6) || v(1);
        const d = /(\d{4}\/\d\d\/\d\d) (\d\d:\d\d:\d\d)/.exec(when);
        if (d) stamp(r, d[1], d[2], ""); else head(line, r);
        if (type === "TRAFFIC") {
          const action = v(30).toLowerCase();
          if (conn(r, action === "allow" ? 1 : action ? 2 : 0, v(7), v(24), v(8), v(25), v(29).toLowerCase())) { r.sent = bytesOf(v(32)); r.rcvd = bytesOf(v(33)); r.rule = v(11); r.msg = tidy(`${sub} ${action} ${v(14)}`, 200); }
        } else if (type === "THREAT") {
          const action = v(30).toLowerCase(), back = v(35).toLowerCase() === "server-to-client";
          r.rule = v(11); r.msg = tidy(mask(`${sub} ${action} ${v(32)} ${v(31)}`), 300);
          if (/^(?:virus|spyware|vulnerability|wildfire|wildfire-virus)$/.test(sub) && !(/wildfire/.test(sub) && /benign/i.test(v(33)))) threat(r, v(32), !/^(?:alert|allow)$/.test(action), v(34));
          r.src = address(v(back ? 8 : 7)); r.dst = address(v(back ? 7 : 8));
        } else if (type === "CONFIG") {
          const cmd = v(9).toLowerCase(), path = v(13).trim();
          r.msg = tidy(`${cmd} ${path}`, 200);
          if (/^(?:add|set|edit|delete|rename|move|clone)$/.test(cmd) && /succ/i.test(v(12) || "Succeeded")) change(r, /(?:users|mgt-config)/.test(path) ? (cmd === "delete" ? "account-removed" : cmd === "add" || cmd === "set" ? "account-made" : "account-changed") : /log-settings|syslog/.test(path) && cmd === "delete" ? "logging-off" : /rulebase|security|nat/.test(path) ? "rules" : "settings", v(10), v(7), r.msg);
          else if (/export/.test(cmd) && /config/i.test(path)) change(r, "backup", v(10), v(7), r.msg);
        } else {
          const said = v(14);
          r.msg = tidy(mask(said), 300);
          const from = new RegExp("(?:From|Login from|from):? (" + IPANY + ")").exec(said), who = /(?:for user|User|User name:) '?([\w.@\\$-]{1,100})/.exec(said), vpn = /globalprotect|vpn/i.test(sub + " " + v(8) + " " + said);
          if (/failed authentication|authentication fail|login fail|auth-fail/i.test(v(8) + " " + said)) login(r, false, who ? who[1] : "", from ? from[1] : "", vpn ? "the VPN" : "management", vpn);
          else if (/logged in via|login succeeded|authentication succe|auth-success|authenticated for user/i.test(v(8) + " " + said) && from) login(r, true, who ? who[1] : "", from[1], vpn ? "the VPN" : "management", vpn);
          else if (/logs? .{0,30}cleared|cleared .{0,20}logs?/i.test(said)) change(r, "log-cleared", who ? who[1] : "", from ? from[1] : "", r.msg);
          else if (/(?:configuration|config file).{0,40}export/i.test(said)) change(r, "backup", who ? who[1] : "", from ? from[1] : "", r.msg);
        }
        return "Palo Alto";
      }

      // ---- Check Point
      const CP = /([A-Za-z_][\w ]{0,30}?)[:=]"((?:[^"\\]|\\.)*)"/g;
      function checkpoint(line, r) {
        let k = Object.create(null), n = 0;
        CP.lastIndex = 0;
        for (let m = CP.exec(line); m && n < 200; m = CP.exec(line), n++) k[m[1].trim().toLowerCase()] = m[2];
        if (n < 3) k = Object.fromEntries(line.split("|").map((x) => { const e = x.indexOf("="); return [x.slice(Math.max(0, x.lastIndexOf(" ", e)) + (x.lastIndexOf(" ", e) >= 0 ? 1 : 0), e).toLowerCase(), x.slice(e + 1)]; }));
        if (/^\d{10}$/.test(k.time || "")) { r.t = +k.time; r.local = false; } else head(line, r);
        const action = (k.action || "").toLowerCase(), product = k.product || "";
        r.msg = tidy(mask([product, k.action, k.operation, k.protection_name || k.attack, k.objectname].filter(Boolean).join(" ")), 300);
        if (/log ?in/.test(action) || /log ?in|authentication/i.test(k.operation || "")) login(r, !/fail|reject|deny/.test(action + " " + (k.status || "").toLowerCase()), k.user || k.administrator, k.src || k.client_ip, /vpn|mobile/i.test(product) ? "the VPN" : "management", /vpn|mobile/i.test(product));
        else if (k.operation && (k.administrator || k.client_ip)) change(r, /delete|modify|create|add|set/i.test(k.operation) ? (/administrator|user/i.test(k.objecttype || "") ? "account-changed" : "rules") : "settings", k.administrator, k.client_ip, r.msg);
        else if (k.protection_name || /ips|smartdefense|anti-bot|anti-virus|threat/i.test(product)) { if (threat(r, k.protection_name || k.attack || k.malware_family, /prevent|drop|reject|block/.test(action), k.severity)) { r.src = address(k.src); r.dst = address(k.dst); if (r.severity === "1") r.severity = "low"; } }
        else if (action && conn(r, /accept|allow|encrypt|decrypt/.test(action) ? 1 : /drop|reject|block|prevent/.test(action) ? 2 : 0, k.src, k.s_port, k.dst, k.service, k.proto === "6" ? "tcp" : k.proto === "17" ? "udp" : k.proto || "")) {
          r.sent = bytesOf(k.client_outbound_bytes || k.sent_bytes); r.rcvd = bytesOf(k.client_inbound_bytes || k.received_bytes); r.rule = k.rule_name || k.rule || "";
        }
        return "Check Point";
      }

      // ---- SonicWall
      function sonic(line, r) {
        const k = pairs(line), m = /^(\d{4}-\d\d-\d\d) (\d\d:\d\d:\d\d)( UTC)?/.exec(k.time || "");
        if (m) stamp(r, m[1], m[2], m[3] ? "UTC" : ""); else head(line, r);
        const said = k.msg || "", a = String(k.src || "").split(":"), b = String(k.dst || "").split(":"), proto = String(k.proto || "").split("/")[0];
        const src = k.src && k.src.split(":").length > 4 ? k.src : a[0], dst = k.dst && k.dst.split(":").length > 4 ? k.dst : b[0];
        r.msg = tidy(mask(said), 300);
        if (/(?:administrator|user|vpn).{0,40}login (?:allowed|denied|failed)|login (?:allowed|denied|failed).{0,40}(?:administrator|user)/i.test(said)) login(r, /allowed/i.test(said), k.usr || k.user, src, /vpn/i.test(said) ? "the VPN" : "management", /vpn/i.test(said));
        else if (/(?:IPS|Anti-Virus|Anti-Spyware|Botnet).{0,40}(?:Alert|Detected|Prevention)/i.test(said)) { threat(r, k.ipscat || k.spycat || (k.sid ? said + " " + k.sid : said), /prevention|blocked|dropped/i.test(said), ""); r.src = address(src); r.dst = address(dst); }
        else if (/log (?:has been )?cleared/i.test(said)) change(r, "log-cleared", k.usr, src, r.msg);
        else if (/(?:settings|configuration).{0,30}(?:exported|backed up)/i.test(said)) change(r, "backup", k.usr, src, r.msg);
        else if (/(?:rule|configuration|settings).{0,30}(?:added|modified|deleted|changed|imported)/i.test(said)) change(r, /rule/i.test(said) ? "rules" : "settings", k.usr, src, r.msg);
        else if (conn(r, /drop|den(?:y|ied)|block|reject|discard/i.test(said + " " + (k.fw_action || "")) ? 2 : /connection (?:opened|closed)|allowed|forward/i.test(said + " " + (k.fw_action || "")) ? 1 : 0, src, a[1], dst, b[1], proto)) { r.sent = bytesOf(k.sent); r.rcvd = bytesOf(k.rcvd); r.rule = k.rule || ""; }
        return "SonicWall";
      }

      // ---- Sophos (XG, XGS and SFOS), and the older UTM
      function sophos(line, r) {
        const k = pairs(line);
        const full = /^(\d{4}-\d\d-\d\d)T(\d\d:\d\d:\d\d)(Z|[+-]\d\d:?\d\d)?/.exec(k.timestamp || "");
        if (full) stamp(r, full[1], full[2], full[3] || ""); else if (!stamp(r, k.date, k.time, /^(?:gmt|utc)$/i.test(k.timezone || "") ? "UTC" : "")) {
          const utm = /(\d{4}):(\d\d):(\d\d)-(\d\d:\d\d:\d\d)/.exec(line.slice(0, 80));
          if (utm) stamp(r, `${utm[1]}-${utm[2]}-${utm[3]}`, utm[4], ""); else head(line, r);
        }
        const type = k.log_type || k.sys || "", part = k.log_component || k.sub || "", state = (k.status || k.log_subtype || k.action || "").toLowerCase(), from = k.src_ip || k.srcip || "", to = k.dst_ip || k.dstip || "";
        r.msg = tidy(mask([type, part, k.log_subtype, k.message || k.name].filter(Boolean).join(" ")), 300);
        if (/idp|ips|anti-?virus|atp|virus|threat/i.test(type + " " + part) && (k.signature_msg || k.virus || k.threatname || k.malware)) { threat(r, k.signature_msg || k.virus || k.threatname || k.malware, /drop|block|deny|denied|clean|quarantine|virus/.test(state + " " + (k.log_subtype || "").toLowerCase()), k.severity || k.priority); r.src = address(from); r.dst = address(to); }
        else if (/authentication|admin|gui|cli|ssl ?vpn|ipsec/i.test(part) && /success|fail/.test(state)) login(r, /success/.test(state), k.user_name || k.user, from, /vpn|ipsec/i.test(part) ? "the VPN" : "management", /vpn|ipsec/i.test(part));
        else if (from && to && conn(r, /den|drop|reject|block/.test(state + " " + (k.log_subtype || "").toLowerCase()) ? 2 : /allow|accept|pass/.test(state + " " + (k.log_subtype || "").toLowerCase()) ? 1 : 0, from, k.src_port || k.srcport, to, k.dst_port || k.dstport, (k.protocol || (k.proto === "6" ? "tcp" : k.proto === "17" ? "udp" : k.proto || "")).toLowerCase())) { r.sent = bytesOf(k.sent_bytes || k.bytes_sent); r.rcvd = bytesOf(k.recv_bytes || k.bytes_received); r.rule = k.fw_rule_id || k.fwrule || ""; }
        else if (/backup/i.test(r.msg) && /download|export|taken/i.test(r.msg)) change(r, "backup", k.user_name || k.user, from, r.msg);
        else if (/(?:added|updated|deleted|changed|modified)\b/i.test(k.message || "") && /event/i.test(type)) change(r, /rule|policy/i.test(k.message) ? "rules" : "settings", k.user_name || k.user, from, r.msg);
        return "Sophos";
      }

      // ---- WatchGuard
      const WG = new RegExp("\\b(Allow|Deny|ProxyAllow|ProxyDeny|ProxyDrop|ProxyStrip)\\b.{0,80}?\\b(tcp|udp|icmp)\\b(?: \\d{1,5} \\d{1,3})? (" + IPANY + ") (" + IPANY + ")(?: (\\d{1,5}) (\\d{1,5}))?", "i");
      const WG_IN = new RegExp("Authentication of (.{0,40}?)user \\[?([^\\]\\s]{1,100})\\]? from (" + IPANY + ") (accepted|rejected)", "i");
      function watchguard(line, r) {
        head(line, r);
        const utc = /\((\d{4}-\d\d-\d\d)T(\d\d:\d\d:\d\d)\)/.exec(line);
        if (utc) stamp(r, utc[1], utc[2], "UTC"); // the time in brackets is in UTC
        let g;
        if ((g = WG_IN.exec(line))) { const vpn = /vpn|mobile|ike/i.test(g[1]); login(r, g[4].toLowerCase() === "accepted", g[2], g[3], vpn ? "the VPN" : "management", vpn); }
        else if ((g = WG.exec(line))) conn(r, /allow/i.test(g[1]) ? 1 : 2, g[3], g[5], g[4], g[6], g[2].toLowerCase());
        const name = /\(([^()]{2,60}(?:-\d\d)?)\)\s*"?$/.exec(line);
        if (r.sort === "conn") { r.rule = name ? name[1] : ""; r.msg = tidy(g[0], 200); }
        return "WatchGuard";
      }

      // ---- MikroTik
      const MT = new RegExp("in:(\\S{1,40}) out:(.{1,40}?), .{0,120}?proto (\\w+)(?: \\(([^)]{0,30})\\))?, (\\[[^\\]]+\\]|" + IPANY + "?)(?::(\\d+))?->(\\[[^\\]]+\\]|" + IPANY + "?)(?::(\\d+))?(?:,|$| )");
      const MT_IN = new RegExp("(login failure for user|user) (\\S{1,100}) (?:logged in )?from (" + IPANY + ") via (\\S{1,20})");
      function mikrotik(line, r) {
        const m = /^(\d{4}-\d\d-\d\d) (\d\d:\d\d:\d\d) /.exec(line);
        if (m) stamp(r, m[1], m[2], ""); else head(line, r);
        let g;
        if ((g = MT.exec(line))) {
          const prefix = line.slice(0, g.index);
          if (conn(r, /drop|deny|reject|block/i.test(prefix) ? 2 : /accept|allow/i.test(prefix) ? 1 : 0, g[5], g[6], g[7], g[8], g[3].toLowerCase())) {
            if (r.proto === "tcp" && g[4]) r.syn = g[4] === "SYN" ? 1 : 0;
            r.packet = true; r.msg = tidy(`${prefix.replace(/^.*?firewall,\w+ /, "")}in ${g[1]} out ${g[2]}`, 200);
          }
        } else if ((g = MT_IN.exec(line))) login(r, g[1] === "user", g[2], g[3], g[4], /pptp|l2tp|sstp|ovpn/i.test(g[4]));
        else if ((g = /system,info(?:,account)? (.{0,200}?) (added|changed|removed) by (?:[\w-]+:)?([^\s@/]{1,100})(?:@(\S{1,45}))?/.exec(line))) change(r, /^(?:new )?user\b|^user /i.test(g[1]) ? (g[2] === "added" ? "account-made" : g[2] === "removed" ? "account-removed" : "account-changed") : /filter rule|nat rule|firewall|mangle/i.test(g[1]) ? "rules" : /logging/i.test(g[1]) && g[2] === "removed" ? "logging-off" : "settings", g[3], g[4] || "", tidy(mask(`${g[1]} ${g[2]}`, true), 200));
        else if (!/(?:^| )(?:system|firewall),/.test(line)) return "";
        return "MikroTik";
      }

      // ---- Windows Firewall
      const WINDOWS = "date time action protocol src-ip dst-ip src-port dst-port size tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info path";
      function windowsLine(line, r) {
        const f = line.split(" ");
        const v = (name) => f[windows[name]] || "-";
        if (!stamp(r, v("date"), v("time"), "")) return "";
        const action = v("action");
        const proto = v("protocol").toLowerCase();
        if (/^(?:ALLOW|DROP)/.test(action)) {
          if (conn(r, action.startsWith("ALLOW") ? 1 : 2, v("src-ip"), v("src-port"), v("dst-ip"), v("dst-port"), proto)) {
            const way = v("path");
            r.dir = way === "SEND" ? "out" : way === "RECEIVE" ? "in" : "";
            r.packet = true;
            const flags = v("tcpflags");
            if (proto === "tcp" && flags !== "-") r.syn = flags.indexOf("S") >= 0 && flags.indexOf("A") < 0 ? 1 : 0;
            r.msg = `${action} ${way === "-" ? "" : way}`.trim();
          }
        }
        return "Windows Firewall";
      }
      const fields = (names) => { windows = Object.create(null); names.trim().split(/\s+/).forEach((n, i) => { windows[n.toLowerCase()] = i; }); };

      // Which sort of line this is, and what it says.
      function parse(line, r) {
        clear(r);
        let p;
        if (line.charCodeAt(0) === 35) {
          if (/^#Fields:/i.test(line) && /src-ip/i.test(line) && /action/i.test(line)) fields(line.slice(8));
          else if (/^#Software: Microsoft Windows Firewall/i.test(line)) fields(WINDOWS);
          return "";
        }
        if (windows && line.charCodeAt(4) === 45 && line.charCodeAt(10) === 32) return windowsLine(line, r);
        if ((p = line.indexOf("filterlog")) >= 0) return filterlog(line, p, r);
        if ((p = line.indexOf("%ASA-")) >= 0 || (p = line.indexOf("%FTD-")) >= 0) return cisco(line, p, r);
        if (line.indexOf(" SRC=") > 0 && line.indexOf("IN=") >= 0) return kernel(line, r);
        if (line.indexOf("id=firewall ") >= 0) return sonic(line, r);
        if (line.indexOf('device="SFW"') >= 0 || line.indexOf("log_component=") >= 0 || line.indexOf('sys="SecureNet"') >= 0) return sophos(line, r);
        if (line.indexOf("type=") >= 0 && (line.indexOf("logid=") >= 0 || line.indexOf("devname=") >= 0)) return forti(line, r);
        if (/,(?:TRAFFIC|THREAT|SYSTEM|CONFIG),/.test(line)) return palo(line, r);
        if (/\b(?:product|origin)[:=]"?/.test(line) && /\b(?:action|operation)[:=]/.test(line)) return checkpoint(line, r);
        if (line.indexOf('msg_id="') >= 0) return watchguard(line, r);
        if (line.indexOf("->") > 0 && line.indexOf("proto ") > 0 || /\b(?:system|firewall),(?:info|error|warning)/.test(line) || (/login failure for user|logged in from .{1,60} via /.test(line))) return mikrotik(line, r);
        return itself(line, r);
      }
      return { parse, clock, box: () => { box = true; }, windows: () => !!windows };
    }

    // ---- which files are these
    const MARKS = [/filterlog(?:\[\d+\])?:? .{0,200}?\d*,\d*,[^,\s]*,[^,\s]*,[\w.:-]*,[\w-]*,(?:pass|block|reject),(?:in|out),/, /%(?:ASA|FTD)-(?:\w+-)?\d-\d{6}:/, /\bIN=\S* OUT=\S* .{0,300}?SRC=\S+ DST=\S+ /, /^(?=.*\b(?:logid|devname)=)(?=.*\btype="?(?:traffic|utm|event)\b)/,
      /,\d{4}\/\d\d\/\d\d \d\d:\d\d:\d\d,[^,]{0,40},(?:TRAFFIC|THREAT|SYSTEM|CONFIG),/, /\bid=firewall sn=/, /\bdevice="SFW"|\blog_component="|\bsys="SecureNet"/, /\bproduct[:=]"?(?:VPN-1|FireWall-1|Firewall|SmartDefense|IPS|Anti-Bot|Anti Malware|Mobile Access|SmartConsole|Application Control|URL Filtering)/i, /\bmsg_id="[0-9A-F]{4}-[0-9A-F]{4}"/,
      /\bfirewall,info\b|\bin:\S+ out:.{1,200}proto (?:TCP|UDP|ICMP)\b.{0,100}->/, /^#Software: Microsoft Windows Firewall|^#Fields: date time action protocol src-ip /, /check_reload_status|webConfigurator|php-fpm\[\d+\]: \/(?:rc\.|index\.php)|Successful login for user '/, /^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d \[[^\]]{0,100}:(?:user|group)(?:add|mod|del)\]/];
    function isText(b) {
      const n = Math.min(b.length, 8192);
      let bad = 0;
      for (let i = 0; i < n; i++) if (b[i] < 9 || (b[i] > 13 && b[i] < 32)) bad++;
      return n > 0 && bad < n * 0.05;
    }
    // A log saved again by PowerShell is UTF-16.
    function widths(b) {
      const bom = b[0] === 0xff && b[1] === 0xfe ? "utf-16le" : b[0] === 0xfe && b[1] === 0xff ? "utf-16be" : "";
      if (bom) return bom;
      const n = Math.min(b.length, 512) & ~1;
      let odd = 0, even = 0;
      for (let i = 0; i < n; i += 2) { if (!b[i]) even++; if (!b[i + 1]) odd++; }
      return n >= 16 && odd > n * 0.4 && !even ? "utf-16le" : n >= 16 && even > n * 0.4 && !odd ? "utf-16be" : "";
    }
    const narrow = (b) => { const w = widths(b); return w ? new TextEncoder().encode(new TextDecoder(w).decode(b)) : b; };
    // pfSense's old circular files end in "CLOG", then: how often it has gone round, where the next line goes, where the
    // text ends, and a lock. The oldest text is after the newest.
    function circular(b) {
      const at = b.length - 20;
      if (at < 0 || b[at] !== 67 || b[at + 1] !== 76 || b[at + 2] !== 79 || b[at + 3] !== 71) return null;
      const view = new DataView(b.buffer, b.byteOffset + at, 20), wrap = view.getUint32(4, true), next = view.getUint32(8, true), most = view.getUint32(12, true);
      if (most !== at || next > most) return null;
      let old = wrap ? b.subarray(next, most) : b.subarray(0, 0);
      const first = old.indexOf(10);
      old = first < 0 ? old.subarray(0, 0) : old.subarray(first + 1); // the oldest line was written over in part
      const now = b.subarray(0, next), out = new Uint8Array(old.length + now.length);
      let n = 0;
      for (const part of [old, now]) for (let i = 0; i < part.length; i++) if (part[i]) out[n++] = part[i];
      return out.subarray(0, n);
    }
    function mine(head) {
      if (!head || !head.length) return false;
      let b = head.subarray(0, MOST.head);
      // A circular file may begin with NULs or part way through a line.
      let start = 0;
      while (start < b.length && !b[start]) start++;
      b = narrow(b.subarray(start));
      if (!isText(b)) return false;
      const lines = new TextDecoder("utf-8").decode(b).split("\n");
      if (lines.length > 1) lines.pop();
      let n = 0, seen = 0;
      for (const line of lines.slice(0, 600)) {
        const l = line.replace(/\r$/, "").slice(0, 4000);
        if (!l.trim()) continue;
        seen++;
        if (MARKS.some((m) => m.test(l))) { if (l.startsWith("#") || ++n >= 3) return true; }
      }
      return n > 0 && n >= seen * 0.3;
    }
    const NAMES = /^(?:filter(?:_\d{8})?\.log(?:\.\d+)?|filterlog[\w.-]*\.(?:log|txt)|pfirewall\.log(?:\.old)?|[\w.-]{0,40}fw\.log\.old|forti(?:gate|net|os)?[\w .-]{0,60}\.(?:log|txt|csv)|(?:[\w .-]{0,40}[_ .-])?(?:cisco)?(?:asa|ftd)(?:[_ .-][\w .-]{0,40})?\.(?:log|txt)|ufw\.log(?:\.\d+)?|(?:firewall|iptables|nftables)(?:[_-][\w-]{0,40})?\.(?:log|txt|csv)(?:\.\d+)?|(?:paloalto|palo[_ -]alto|panos|sonicwall|sophos|checkpoint|watchguard|mikrotik|opnsense|pfsense)[\w .-]{0,60}\.(?:log|txt|csv))$/;
    const knows = (at) => NAMES.test(String(at || "").slice(String(at || "").lastIndexOf("\\") + 1));

    // ---- counting. One of these for each log.
    function analysis() {
      const outs = new Map(), insides = new Map(), ins = new Map(), ways = new Map(), scans = new Map(), pairsOf = new Map(), reached = new Map(), logins = [], fails = new Map(), changes = new Map(), threats = new Map(), ports = new Map(), kinds = new Map();
      let n = 0, conns = 0, from = 0, to = 0, left = 0, bytes = false, unknown = 0, locals = 0, zoned = 0, lostLogins = 0;
      const span = (o, t, line) => { if (!t) return; if (!o.first || t < o.first) { o.first = t; o.line = line; } if (t > o.last) o.last = t; };
      const fresh = () => ({ n: 0, first: 0, last: 0, line: 0 });
      const get = (map, key, make, most) => { let v = map.get(key); if (!v) { if (map.size >= most) return null; map.set(own(key), (v = make())); } return v; };
      const outside = (ip) => get(outs, ip, () => ({ ...fresh(), allowed: 0, refused: 0, sent: 0, received: 0, moved: 0, note: "", noteN: 0, ports: null }), MOST.seen) || (left++, null);
      const machine = (ip) => get(insides, ip, () => ({ ...fresh(), allowed: 0, refused: 0, sent: 0 }), MOST.ips);
      const foreign = (ip) => !!ip && !INSIDE.test(ip) && !GROUP.test(ip);
      const local = (ip) => !!ip && INSIDE.test(ip) && !LOOP.test(ip) && ip !== "0.0.0.0" && !GROUP.test(ip);

      function reply(r) {
        if (!r.packet || r.syn === 1 || !r.sport || !r.dport) return false;
        // A later packet from a server's low port to a high one is its answer, whatever the high one is.
        if (r.syn === 0 && r.sport < 1024 && r.dport >= 1024) return true;
        if (r.dport < 1024 || PORTS[r.dport] || r.dport === 8080) return false;
        return r.sport < 1024 || SERVICE.has(r.sport) || (r.syn === 0 && !!PORTS[r.sport]);
      }
      function connection(r, line) {
        const t = r.t, fromOut = foreign(r.src), toOut = foreign(r.dst), back = reply(r), counts = r.sort === "conn";
        const ip = fromOut && toOut ? (r.dir === "out" ? r.dst : r.src) : fromOut ? r.src : toOut ? r.dst : "";
        const inward = ip && ip === r.src;
        // Bytes that left and came, seen from the network behind the firewall.
        const gone = inward ? r.rcvd : r.sent, came = inward ? r.sent : r.rcvd;
        if (gone || came || r.moved) bytes = true;
        if (counts && r.act === 0) unknown++;
        const host = local(r.src) ? machine(r.src) : null;
        if (host) { if (counts) { host.n++; if (r.act === 1) host.allowed++; else if (r.act === 2) host.refused++; } span(host, t, line); host.sent += toOut ? r.sent : 0; }
        const o = ip ? outside(ip) : null;
        if (o) {
          if (counts) { o.n++; if (r.act === 1) o.allowed++; else if (r.act === 2) o.refused++; }
          span(o, t, line);
          o.sent += gone; o.received += came; o.moved += r.moved;
        }
        if (!counts) return;
        const fine = !back && !GROUP.test(r.dst) && !LOOP.test(r.dst), rule = r.dport ? PORTS[r.dport] : null;
        if (fine && r.act === 1 && inward && r.dir !== "out" && r.dport && (r.proto !== "udp" || r.dport === 3389)) {
          if (o && (o.note === "" || (rule && rule.into && !/^let in/.test(o.note)) || o.note === "only refused")) { o.note = `let in to ${r.dst} ${portText(r.dport)}`; o.noteN = 0; o.ports = r.dst + ":" + r.dport; }
          const p = get(ports, String(r.dport), () => ({ n: 0, ips: new Set() }), 65536);
          if (p) { p.n++; if (p.ips.size < 10000) p.ips.add(ip); }
          if (rule && rule.into) {
            const e = get(ins, rule.g + " " + ip, () => ({ ...fresh(), ip, group: rule.g, port: r.dport, to: r.dst, sent: 0, received: 0 }), MOST.ips);
            if (e) { e.n++; span(e, t, line); e.sent += gone; e.received += came; }
          }
        }
        if (o && o.ports === r.dst + ":" + r.dport && r.act === 1) o.noteN++;
        if (fine && r.act === 1 && !inward && o && local(r.src) && r.dport) {
          if (!o.note) { o.note = `reached from ${r.src} on ${portText(r.dport)}`; o.ports = r.dst + ":" + r.dport; o.noteN = 1; }
          if (rule && rule.out && r.proto !== "udp") {
            const e = get(ways, `${rule.g} ${r.src} ${ip}`, () => ({ ...fresh(), ip, src: r.src, group: rule.g, port: r.dport, sent: 0 }), MOST.ips);
            if (e) { e.n++; span(e, t, line); e.sent += r.sent; }
          }
          if (!BEATS.has(r.dport) && r.syn !== 0 && t) {
            const who = get(reached, ip, () => new Set(), MOST.ips);
            if (who && who.size < 4) who.add(r.src);
            const p = get(pairsOf, `${r.src} ${ip} ${r.dport}`, () => ({ ...fresh(), ip, src: r.src, port: r.dport, at: 0, gaps: 0, mean: 0, spread: 0, back: 0 }), MOST.pairs);
            if (p) {
              p.n++; span(p, t, line);
              // How even the time between one and the next is. Several at once are one beat.
              const gap = p.at ? Math.abs(t - p.at) : 0;
              if (!p.at || gap >= MOST.apart) { if (p.at) { const d = gap - p.mean; p.mean += d / ++p.gaps; p.spread += d * (gap - p.mean); } p.at = t; }
            }
          }
        }
        if (r.act === 2 && fine && r.syn !== 0 && r.dport && r.src && (local(r.src) || (fromOut && r.dir !== "out"))) {
          const s = get(scans, r.src, () => ({ ...fresh(), ip: r.src, ports: new Set(), hosts: new Set(), far: new Set() }), MOST.ips);
          if (s) { s.n++; span(s, t, line); if (toOut && !fromOut) { if (s.far.size < 1000) s.far.add(r.dst); } else { if (s.ports.size < 1000) s.ports.add(r.dport); if (s.hosts.size < 1000) s.hosts.add(r.dst); } }
        }
        if (o && !o.note && r.act === 2) o.note = "only refused";
        if (o && o.note === "only refused" && r.act === 1) o.note = "";
      }

      function see(r, line, kind) {
        n++;
        if (kind) kinds.set(kind, (kinds.get(kind) || 0) + 1);
        const t = r.t;
        if (t) { if (!from || t < from) from = t; if (t > to) to = t; if (r.local) locals++; else zoned++; }
        if (!r.sort) return;
        if (r.sort === "conn" || r.sort === "bytes") { conns++; connection(r, line); }
        else if (r.sort === "carried") { if (foreign(r.ip)) { const o = outside(r.ip); if (o) { o.sent += r.sent; o.received += r.rcvd; bytes = true; span(o, t, line); if (!o.note) o.note = "used the VPN"; } } }
        else if (r.sort === "login") {
          if (r.ok) { if (logins.length < MOST.logins) logins.push({ t, line, ip: r.ip, user: own(r.user), service: r.service, vpn: r.vpn, local: r.local }); else lostLogins++; }
          else {
            const f = get(fails, (r.vpn ? "v " : "m ") + r.ip, () => ({ ...fresh(), ip: r.ip, vpn: r.vpn, at: [], users: new Set(), local: r.local }), MOST.ips);
            if (f) { f.n++; span(f, t, line); if (f.at.length < MOST.fails) f.at.push(t); if (f.users.size < 20) f.users.add(own(r.user)); }
          }
          if (foreign(r.ip)) { const o = outside(r.ip); if (o) { span(o, t, line); o.n++; if (r.ok) { o.allowed++; o.note = `signed in to ${r.service}${r.user ? " as " + r.user : ""}`; o.ports = null; } else { o.refused++; if (!o.note || o.note === "only refused") o.note = `wrong passwords at ${r.service}`; } } }
        } else if (r.sort === "change") {
          const c = get(changes, `${r.what} ${r.user} ${r.ip}`, () => ({ ...fresh(), what: r.what, user: own(r.user), ip: r.ip, said: [], local: r.local }), MOST.names);
          if (c) { c.n++; span(c, t, line); if (c.said.length < 3 && r.msg && !c.said.includes(r.msg)) c.said.push(own(r.msg)); }
        } else if (r.sort === "threat") {
          const ip = foreign(r.src) ? r.src : foreign(r.dst) ? r.dst : r.src || r.dst;
          const quiet = !r.blocked && /^(?:informational|info|low|notice)$/.test(r.severity);
          const x = get(threats, r.blocked ? "b " + r.name : `a ${r.name} ${ip}`, () => ({ ...fresh(), name: own(r.name), ip, blocked: r.blocked, quiet: true, src: r.src, dst: r.dst, local: r.local }), MOST.names);
          if (x) { x.n++; span(x, t, line); if (!quiet) x.quiet = false; }
          if (foreign(ip)) { const o = outside(ip); if (o) { span(o, t, line); o.note = `${r.blocked ? "stopped" : "not stopped"}: ${cut(r.name, 80)}`; o.ports = null; } }
        }
      }

      // ---- what it comes to
      function finish(file, fix, notes) {
        const events = [], lists = [];
        const at = (line) => `${file}, first on line ${count(line)}`;
        const isLocal = locals > zoned;
        const put = (o, e) => {
          const t = fix(e.t || o.last), first = fix(e.first || o.first) || t;
          if (!(t > 0)) return;
          const ev = { t: Math.max(t, first), first: Math.min(t, first), kind: "", what: "", who: "", host: "", detail: "", count: o.n, sent: 0, sign: "", level: "low", from: at(o.line), ...e };
          ev.t = Math.max(t, first); ev.first = Math.min(t, first);
          if (isLocal) ev.local = true;
          events.push(ev);
        };
        const most = (list, words) => { if (list.length > MOST.events) notes.push(`${count(list.length - MOST.events)} more ${words} are counted and not listed.`); return list.slice(0, MOST.events); };
        const RANK = { high: 3, medium: 2, low: 1 };
        const strongest = (a, b) => b.n - a.n || a.first - b.first || (a.ip < b.ip ? -1 : a.ip > b.ip ? 1 : 0);

        // Let in from the internet.
        const groups = new Map();
        for (const e of ins.values()) (groups.get(e.group) || groups.set(e.group, []).get(e.group)).push(e);
        for (const [group, all] of groups) {
          all.sort((a, b) => b.sent + b.received - a.sent - a.received || strongest(a, b));
          const lone = all.length > 10 ? all.slice(0, 5) : all;
          for (const e of lone) {
            const rule = PORTS[e.port];
            put(e, { kind: "fw-in", what: `Let in from the internet to ${rule.words}`, host: e.ip, sign: group, level: rule.into, sent: e.sent,
              detail: `${e.ip} was let in to ${e.to} ${portText(e.port)}, ${plural(e.n, "time")}` + (e.sent || e.received ? `; ${size(e.sent)} went out to it and ${size(e.received)} came in` : "") });
          }
          if (all.length > 10) {
            const rest = all.slice(5), sum = { n: 0, first: 0, last: 0, line: 0 };
            for (const e of rest) { sum.n += e.n; span(sum, e.first, e.line); span(sum, e.last, e.line); }
            const rule = PORTS[rest[0].port];
            put(sum, { kind: "fw-in", what: `Many internet addresses were let in to ${rule.words}`, host: "", sign: group, level: rule.into, detail: `${count(rest.length)} more internet addresses were let in to ${rest[0].to} ${portText(rest[0].port)}, ${plural(sum.n, "time")} in all. The port is open to the internet` });
          }
        }
        // Let out.
        const byMachine = new Map();
        for (const e of ways.values()) { const k = e.group + " " + e.src; (byMachine.get(k) || byMachine.set(k, []).get(k)).push(e); }
        const out = [];
        for (const all of byMachine.values()) {
          all.sort((a, b) => b.sent - a.sent || strongest(a, b));
          if (all.length <= 5) { for (const e of all) out.push({ e, hosts: 1 }); continue; }
          const sum = { ...all[0], n: 0, first: 0, last: 0, sent: 0, ip: "" };
          for (const e of all) { sum.n += e.n; sum.sent += e.sent; span(sum, e.first, e.line); span(sum, e.last, e.line); }
          out.push({ e: sum, hosts: all.length });
        }
        out.sort((a, b) => RANK[PORTS[b.e.port].out] - RANK[PORTS[a.e.port].out] || strongest(a.e, b.e));
        for (const { e, hosts } of most(out, "connections out on unusual ports")) {
          const rule = PORTS[e.port];
          put(e, { kind: "fw-out", what: hosts > 1 ? `An inside machine reached many internet addresses on ${rule.words}` : `Let out to the internet on ${rule.words}`, host: hosts > 1 ? e.src : e.ip, sign: rule.g, level: rule.out, sent: e.sent,
            detail: `${e.src} was let out to ${hosts > 1 ? count(hosts) + " internet addresses" : e.ip} on ${portText(e.port)}, ${plural(e.n, "time")}` + (e.sent ? `; ${size(e.sent)} sent` : "") });
        }
        // Scans from inside. The internet does this to every firewall all day, so that is only listed.
        const lookers = [];
        for (const s of scans.values()) if (local(s.ip) && (s.ports.size >= 20 || s.hosts.size >= 20 || s.far.size >= 200)) lookers.push(s);
        lookers.sort(strongest);
        for (const s of most(lookers, "inside machines that were refused on many ports")) {
          const inner = s.ports.size >= 20 || s.hosts.size >= 20;
          put(s, { kind: "fw-scan", what: "An inside machine was refused on very many ports or machines", host: s.ip, sign: inner ? "inside" : "outward", level: s.ports.size >= 100 || s.hosts.size >= 100 ? "high" : "medium",
            detail: `${s.ip} was refused ${plural(s.n, "time")}: ` + (inner ? `${count(s.ports.size)}${s.ports.size >= 1000 ? " or more" : ""} ports on ${plural(s.hosts.size, "machine")}` : `${count(s.far.size)}${s.far.size >= 1000 ? " or more" : ""} internet addresses`) + ". A program that looks around the network does this, and so does the company's own scanner" });
        }
        // Far more to one address than to the others.
        const totals = [...outs].map(([ip, o]) => ({ ip, o, v: o.sent || o.moved })).filter((x) => x.v > 0).sort((a, b) => b.v - a.v || (a.ip < b.ip ? -1 : 1));
        const middle = totals.length ? totals[totals.length >> 1].v : 0;
        for (const { ip, o, v } of totals.slice(0, 3)) {
          if (v < 1e8 || (totals.length >= 5 && v < middle * 10)) continue;
          const moved = !o.sent;
          put(o, { kind: "fw-big", what: moved ? "Far more data moved to or from one internet address" : "Far more was sent out to one internet address", host: ip, sign: moved ? "moved" : "sent", level: !moved && v >= 1e9 ? "medium" : "low", sent: o.sent,
            detail: (moved ? `${size(v)} moved between the network and ${ip}. This log gives one total and not which way it went` : `${size(v)} went out to ${ip} and ${size(o.received)} came in`) + (totals.length >= 5 ? `. Half of all addresses had less than ${size(Math.max(1, middle))}` : "") });
        }
        // Very even beats.
        const beats = [];
        for (const p of pairsOf.values()) {
          if (p.gaps < 11 || p.last - p.first < 10800 || p.mean < 30 || p.mean > 21600) continue;
          if (Math.sqrt(p.spread / p.gaps) > p.mean * 0.1) continue;
          const who = reached.get(p.ip);
          if (who && who.size >= 3) continue; // an update or cloud service many machines use
          beats.push(p);
        }
        beats.sort(strongest);
        for (const p of most(beats, "connections at even intervals")) {
          const every = p.mean >= 5400 ? `${(p.mean / 3600).toFixed(1)} hours` : p.mean >= 100 ? `${Math.round(p.mean / 60)} minutes` : `${Math.round(p.mean)} seconds`;
          put(p, { kind: "fw-regular", what: "An inside machine called the same internet address at very even intervals", host: p.ip, sign: "beat", level: "low",
            detail: `${p.src} reached ${p.ip} on ${portText(p.port)} about every ${every}, ${plural(p.n, "time")} over ${Math.round((p.last - p.first) / 3600)} hours. Programs that wait for orders do this, and so do updates and monitoring` });
        }
        // Sign-ins to the firewall and to the VPN.
        const sorted = new Map();
        for (const [k, f] of fails) sorted.set(k, f.at.slice().sort((a, b) => a - b));
        const signed = new Map();
        for (const l of logins) {
          const times = sorted.get((l.vpn ? "v " : "m ") + l.ip) || [];
          let lo = 0, hi = times.length;
          while (lo < hi) { const mid = (lo + hi) >> 1; if (times[mid] <= l.t) lo = mid + 1; else hi = mid; }
          let tries = 0;
          for (let i = lo - 1; i >= 0 && times[i] >= l.t - 3600; i--) tries++;
          const far = foreign(l.ip);
          if (l.vpn && !far) continue;
          const k = `${l.vpn ? "v" : "m"} ${l.ip} ${l.user} ${l.service}`;
          let x = signed.get(k);
          if (!x) signed.set(k, (x = { ...fresh(), ip: l.ip, user: l.user, service: l.service, vpn: l.vpn, far, tries: 0 }));
          x.n++; span(x, l.t, l.line);
          if (tries > x.tries) x.tries = tries;
        }
        const list = [...signed.values()].sort((a, b) => (b.tries >= 5) - (a.tries >= 5) || b.far - a.far || strongest(a, b));
        for (const x of most(list, "sign-ins")) {
          const after = x.tries >= 5, who = x.ip || "an address the log does not give";
          const detail = `${x.user ? x.user + " signed in" : "Somebody signed in"} to ${x.service} from ${who}${x.far ? ", an internet address" : x.ip ? ", inside the network" : ""}, ${plural(x.n, "time")}` + (after ? `, after ${plural(x.tries, "wrong try", "wrong tries")} in the hour before` : "");
          if (x.vpn) put(x, { kind: "fw-vpn", what: after ? "A VPN sign-in that worked after many wrong tries" : "A VPN sign-in from the internet", who: x.user, host: x.ip, sign: after ? "after-tries" : "ok", level: after ? "high" : "low", detail });
          else put(x, { kind: "fw-login", what: after ? "A sign-in to the firewall after many wrong tries" : x.far ? "A sign-in to the firewall from the internet" : "A sign-in to the firewall", who: x.user, host: x.ip, sign: after ? "after-tries" : x.far ? "outside" : "inside", level: after || x.far ? "high" : "low", detail });
        }
        for (const f of [...fails.values()].filter((f) => !f.vpn && local(f.ip) && f.n >= 10 && ![...signed.values()].some((x) => x.ip === f.ip && x.tries >= 5)).sort(strongest).slice(0, 20))
          put(f, { kind: "fw-login", what: "Many wrong passwords at the firewall from inside", host: f.ip, sign: "wrong-tries", level: "low", detail: `${plural(f.n, "wrong try", "wrong tries")} from ${f.ip}, for ${[...f.users].filter(Boolean).slice(0, 5).join(", ") || "no account name"}. A program with an old password does this too` });
        // Changes.
        const WORDS = { rules: "The firewall's rules were changed", settings: "The firewall's settings were changed", "account-made": "An account was made on the firewall", "account-changed": "An account on the firewall was changed", "account-removed": "An account on the firewall was removed", backup: "A copy of the firewall's settings was taken", "logging-off": "Logging was switched off on the firewall", "log-cleared": "A log on the firewall was cleared" };
        for (const c of most([...changes.values()].sort((a, b) => a.first - b.first), "kinds of change")) {
          const far = foreign(c.ip), grave = c.what === "account-made" || c.what === "backup" || c.what === "logging-off" || c.what === "log-cleared";
          put(c, { kind: "fw-changed", what: WORDS[c.what], who: c.user, host: c.ip, sign: c.what, level: far ? "high" : grave ? "medium" : "low",
            detail: `${WORDS[c.what]}${c.user ? " by " + c.user : ""}${c.ip ? " from " + c.ip + (far ? ", an internet address" : "") : ""}, ${plural(c.n, "time")}` + (c.said.length ? `: ${c.said.map((s) => cut(s, 100)).join("; ")}` : "") });
        }
        // What its own checks named.
        const found = [...threats.values()].sort((a, b) => a.blocked - b.blocked || strongest(a, b));
        const stopped = found.filter((x) => x.blocked);
        for (const x of most(found.filter((x) => !x.blocked), "things that were not stopped"))
          put(x, { kind: "fw-threat", what: "The firewall named a threat and did not stop it", host: x.ip, sign: "allowed", level: x.quiet ? "low" : "high", detail: `${x.name}: from ${x.src || "?"} to ${x.dst || "?"}, ${plural(x.n, "time")}, let through` });
        for (const x of stopped.slice(0, 10)) put(x, { kind: "fw-threat", what: "The firewall stopped a threat", host: x.ip, sign: "blocked", level: "low", detail: `${x.name}: stopped ${plural(x.n, "time")}` });
        if (stopped.length > 10) {
          const sum = fresh();
          for (const x of stopped.slice(10)) { sum.n += x.n; span(sum, x.first, x.line); span(sum, x.last, x.line); }
          put(sum, { kind: "fw-threat", what: "The firewall stopped other threats", sign: "blocked", level: "low", detail: `${plural(stopped.length - 10, "other threat")}, stopped ${plural(sum.n, "time")} in all` });
        }
        events.sort((a, b) => a.t - b.t || a.first - b.first || (a.kind < b.kind ? -1 : a.kind > b.kind ? 1 : 0) || (a.host < b.host ? -1 : a.host > b.host ? 1 : 0) || (a.detail < b.detail ? -1 : 1));

        // Lists.
        const show = (title, rows) => { if (rows.length) lists.push({ title, who: "", from: file, t: fix(to), rows: rows.slice(0, MOST.rows) }); };
        const noteOf = (o) => (o.note && o.noteN > 1 ? `${o.note}, ${plural(o.noteN, "time")}` : o.note);
        const busiest = (map) => [...map].sort((a, b) => b[1].n - a[1].n || (a[0] < b[0] ? -1 : 1)).slice(0, 50);
        show("Busiest outside addresses", busiest(outs).map(([ip, o]) => ({ text: `${ip}: ${plural(o.n, "line")}`, note: [`${count(o.allowed)} let through, ${count(o.refused)} refused`, noteOf(o)].filter(Boolean).join(", ") })));
        show("Busiest inside addresses", busiest(insides).map(([ip, o]) => ({ text: `${ip}: ${plural(o.n, "line")}`, note: `${count(o.allowed)} let through, ${count(o.refused)} refused` + (o.sent ? `, ${size(o.sent)} sent out` : "") })));
        show("Ports the internet was let in to", [...ports].sort((a, b) => b[1].n - a[1].n || a[0] - b[0]).slice(0, 50).map(([p, v]) => ({ text: `${portText(+p)}: ${plural(v.n, "time")}`, note: plural(v.ips.size, "address", "addresses") })));
        show("Most data sent out", totals.slice(0, 20).map(({ ip, o, v }) => ({ text: `${ip}: ${size(v)}`, note: o.sent ? "" : "both ways together" })));
        show("Outside addresses refused on the most ports and machines", [...scans.values()].filter((s) => foreign(s.ip)).sort((a, b) => b.ports.size + b.hosts.size - a.ports.size - a.hosts.size || strongest(a, b)).slice(0, 30).map((s) => ({ text: `${s.ip}: ${plural(s.ports.size, "port")} on ${plural(s.hosts.size, "machine")}`, note: plural(s.n, "refusal") })));
        show("Wrong passwords", [...fails.values()].sort(strongest).slice(0, 30).map((f) => ({ text: `${f.ip || "no address"}: ${plural(f.n, "wrong try", "wrong tries")} at ${f.vpn ? "the VPN" : "the firewall"}`, note: [...f.users].filter(Boolean).slice(0, 5).join(", ") })));

        const seen = [...outs].map(([ip, o]) => ({ ip, n: o.n, first: fix(o.first), last: fix(o.last), allowed: o.allowed, refused: o.refused, sent: o.sent, received: o.received, note: noteOf(o) || "" }));
        seen.sort((a, b) => b.n - a.n || (a.ip < b.ip ? -1 : 1));
        if (left) notes.push("There are too many outside addresses to keep them all, so some are not counted.");
        if (lostLogins) notes.push(`${plural(lostLogins, "more sign-in")} are not looked at one by one.`);
        if (unknown) notes.push(`${plural(unknown, "line")} do not say whether the connection was let through, so they are counted as neither.`);
        if (ins.size || ports.size) notes.push("Let through means the firewall passed it. It does not show that the machine behind it answered.");
        if (n && !bytes) notes.push("This log does not record how much was sent, so a large transfer cannot be seen in it.");
        return { events, lists, seen };
      }
      const name = () => { let best = "", most = 0; for (const [k, v] of kinds) if (v > most) { best = k; most = v; } return best; };
      return { see, finish, name, get n() { return n; }, get conns() { return conns; }, get from() { return from; }, get to() { return to; }, get locals() { return locals; }, get zoned() { return zoned; } };
    }

    // ---- lines, from pieces of any size. on(text, bytes, at): some whole lines and where they start.
    function feeder(on) {
      const utf8 = new TextDecoder("utf-8", { ignoreBOM: true }), carry = new Uint8Array(MOST.carry + 1);
      let have = 0, carryAt = 0, at = 0, skipping = false;
      const emit = (b, from) => on(utf8.decode(b), b, from);
      function hold(b, from) {
        if (!have) carryAt = from;
        const n = Math.min(b.length, MOST.carry - have);
        carry.set(b.subarray(0, n), have);
        have += n;
        if (n < b.length) { carry[have++] = 10; emit(carry.subarray(0, have), carryAt); have = 0; skipping = true; }
      }
      function piece(b) {
        const base = at;
        let from = 0;
        at += b.length;
        if (skipping) { const e = b.indexOf(10); if (e < 0) return; from = e + 1; skipping = false; }
        if (have) {
          const e = b.indexOf(10, from);
          if (e < 0) { hold(b.subarray(from), base + from); return; }
          hold(b.subarray(from, e + 1), base + from);
          if (have) emit(carry.subarray(0, have), carryAt);
          have = 0; skipping = false; from = e + 1;
        }
        const last = b.lastIndexOf(10);
        if (last >= from) { emit(b.subarray(from, last + 1), base + from); from = last + 1; }
        if (from < b.length) hold(b.subarray(from), base + from);
      }
      return {
        push(b) { for (let i = 0; i < b.length; i += MOST.block) piece(b.subarray(i, i + MOST.block)); },
        end() { if (have) emit(carry.subarray(0, have), carryAt); have = 0; },
      };
    }
    function placed(given) {
      const g = given || {};
      return { name: String(g.name || ""), folder: String(g.folder || "").replace(/\//g, "\\").replace(/\\+$/, ""), size: +g.size || 0, modified: +g.modified || 0 };
    }

    // ---- reading. each(r, line number, where it starts, the kind) is told about every line that was read.
    function reading(where, each) {
      const work = analysis(), lines = parser(), r = record(), notes = [], feed = feeder(block);
      let number = 0, odd = 0, wide = null, first = true;
      // pfSense's own files are known by their names when the start of them says nothing yet.
      if (/^(?:system|auth)\.log/i.test(where.name) && /pfsense|opnsense/i.test(where.folder)) lines.box();
      function block(text, bytes, at) {
        const same = text.length === bytes.length;
        for (let a = 0, b = 0, e = 0; a < text.length; a = e + 1) {
          const start = at + (same ? a : b);
          e = text.indexOf("\n", a);
          if (e < 0) e = text.length;
          if (!same) { b = bytes.indexOf(10, b) + 1; if (!b) b = bytes.length; }
          number++;
          let stop = e > a && text.charCodeAt(e - 1) === 13 ? e - 1 : e, c = a;
          while (c < stop && (text.charCodeAt(c) === 0 || text.charCodeAt(c) === 0xfeff)) c++;
          if (stop === c) continue;
          if (stop - c > MOST.line) { odd++; continue; }
          const line = text.slice(c, stop), kind = lines.parse(line, r);
          if (kind === "-") continue;
          if (kind) { work.see(r, number, kind); if (each) each(r, number, start, kind); }
          else if (line.charCodeAt(0) !== 35) odd++;
        }
      }
      const pass = (b) => {
        if (first) { first = false; const w = widths(b); if (w) wide = new TextDecoder(w); }
        feed.push(wide ? new TextEncoder().encode(wide.decode(b, { stream: true })) : b);
      };
      return {
        push: pass,
        end() {
          feed.end();
          if (!work.n) return null;
          let now = where.modified > REAL ? where.modified : 0;
          const yearless = work.to >= FAR;
          if (yearless && !now) { now = Math.floor(Date.now() / 1000); notes.push("The lines give no year and the file has no date, so the year is a guess: the last one that is not in the future."); }
          else if (yearless) notes.push("The lines give no year. It is taken from when the file was last changed.");
          const fix = lines.clock.fix(now || 0), file = where.name || "firewall log", kind = work.name();
          if (work.locals > work.zoned) notes.push("This log is written in the firewall's own local time and does not say which time zone, so its times can be hours away from UTC.");
          else notes.push("The times are in UTC.");
          const out = work.finish(file, fix, notes);
          if (odd && work.conns) notes.push(`${plural(odd, "line")} ${odd === 1 ? "was" : "were"} not a firewall line this reader knows.`);
          const result = { what: `Firewall log (${kind})`, records: work.n, notes, events: out.events, lists: out.lists, seen: out.seen };
          if (work.from) { const a = fix(work.from), b = fix(work.to); result.from = Math.min(a, b); result.to = Math.max(a, b); }
          return { result, fix };
        },
      };
    }
    const empty = () => ({ what: "Firewall log (pfSense)", records: 0, notes: ["This circular log is empty: nothing has been written to it, or it was cleared."], events: [], lists: [], seen: [] });

    // Small files are held until the end, because a circular file says only at its end what order it is in.
    function start(given, each) {
      const where = placed(given);
      let held = [], have = 0, log = null;
      const join = () => { const all = new Uint8Array(have); let at = 0; for (const b of held) { all.set(b, at); at += b.length; } held = []; return all; };
      return {
        push(b) {
          if (!b || !b.length) return;
          if (log) { log.push(b); return; }
          held.push(b.slice()); // the piece can be used again by whoever gave it
          have += b.length;
          if (have > MOST.whole) { log = reading(where, each); log.push(join()); }
        },
        end() {
          let round = false;
          if (!log) {
            if (!have) return null;
            let all = join();
            const turned = circular(all);
            if (turned) { all = turned; round = true; }
            log = reading(where, each);
            const got = all.length ? (log.push(all), log.end()) : null;
            if (got) return { ...got, bytes: all };
            return round && !all.length && knows(where.name.toLowerCase()) ? { result: empty(), fix: (t) => t, bytes: all } : null;
          }
          return log.end();
        },
      };
    }
    function open(where) {
      const log = start(where, null);
      return { push: log.push, end() { const got = log.end(); return got ? got.result : null; } };
    }
    function read(bytes, where) {
      if (!bytes || !bytes.length) return null;
      const log = open(where);
      log.push(bytes);
      return log.end();
    }

    // ---- one log as a table
    const ACTIONS = ["Not said", "Let through", "Refused", "Signed in", "Wrong password", "Changed", "Threat stopped", "Threat not stopped", "Other"];
    function look(bytes, given) {
      if (!bytes || !bytes.length) return null;
      const file = placed(given);
      let text = narrow(bytes);
      text = circular(text) || text;
      // One entry for each line, in columns of numbers: an object for each of millions of lines would not fit.
      let room = Math.max(1024, Math.min(text.length >> 6, 1 << 22)), n = 0;
      const types = { at: Float64Array, line: Uint32Array, t: Float64Array, src: Uint32Array, dst: Uint32Array, port: Uint16Array, proto: Uint8Array, action: Uint8Array, rule: Uint32Array };
      const col = {};
      for (const k of Object.keys(types)) col[k] = new types[k](room);
      const grow = () => { room *= 2; for (const k of Object.keys(types)) { const next = new types[k](room); next.set(col[k]); col[k] = next; } };
      const table = (most) => { const ids = new Map([["", 0]]), list = [""]; return { list, of(v) { let i = ids.get(v); if (i === undefined) { if (list.length >= most) return 0; i = list.length; v = own(v); ids.set(v, i); list.push(v); } return i; } }; };
      const hosts = table(1 << 20), protos = table(255), rules = table(100000);
      const each = (r, number, at) => {
        if (n >= room) grow();
        col.at[n] = at; col.line[n] = number; col.t[n] = r.t;
        const signs = r.sort === "login" || r.sort === "change" || r.sort === "carried";
        col.src[n] = hosts.of(signs ? r.ip : r.src); col.dst[n] = hosts.of(r.dst); col.port[n] = r.dport; col.proto[n] = protos.of(r.proto); col.rule[n] = rules.of(tidy(r.rule, 80));
        col.action[n] = r.sort === "conn" || r.sort === "bytes" ? r.act : r.sort === "login" ? (r.ok ? 3 : 4) : r.sort === "change" ? 5 : r.sort === "threat" ? (r.blocked ? 6 : 7) : 8;
        n++;
      };
      // Read again from the bytes in order, so that where a line starts is where it is in `text`.
      const log = reading(file, each);
      log.push(text);
      const got = log.end();
      if (!got) return null;
      const { result, fix } = got;
      for (let i = 0; i < n; i++) col.t[i] = fix(col.t[i]);

      const tally = (from, size) => { const c = new Uint32Array(size); for (let i = 0; i < n; i++) c[from[i]]++; return c; };
      const actions = tally(col.action, 16), from = tally(col.src, hosts.list.length), to = tally(col.dst, hosts.list.length), ports = tally(col.port, 65536);
      const both = new Uint32Array(hosts.list.length);
      for (let i = 0; i < n; i++) { both[col.src[i]]++; if (col.dst[i] !== col.src[i]) both[col.dst[i]]++; }
      const top = (counts, most) => { const out = []; for (let i = 1; i < counts.length; i++) if (counts[i]) out.push(i); return out.sort((a, b) => counts[b] - counts[a] || a - b).slice(0, most); };
      const options = (counts) => top(counts, 60).map((i) => ({ value: hosts.list[i], label: hosts.list[i], n: counts[i] }));
      const portList = [];
      for (let p = 1; p < 65536; p++) if (ports[p]) portList.push(p);
      portList.sort((a, b) => ports[b] - ports[a] || a - b);
      const filters = [
        { id: "action", label: "Action", options: ACTIONS.map((label, i) => ({ value: String(i), label, n: actions[i] })).filter((o) => o.n) },
        { id: "address", label: "Address", options: options(both) },
        { id: "src", label: "From", options: options(from) },
        { id: "dst", label: "To", options: options(to) },
        { id: "port", label: "Port", options: portList.slice(0, 60).map((p) => ({ value: String(p), label: portWords(p) ? `${p} ${portWords(p)}` : String(p), n: ports[p] })) },
      ].filter((f) => f.options.length);
      const columns = [{ id: "t", label: "When", type: "time" }, { id: "action", label: "Action", type: "text" }, { id: "src", label: "From", type: "text" }, { id: "dst", label: "To", type: "text" }, { id: "port", label: "Port", type: "number" }, { id: "proto", label: "Protocol", type: "text" }, { id: "rule", label: "Rule", type: "text" }, { id: "message", label: "Message", type: "code" }];

      const utf8 = new TextDecoder("utf-8"), byte = new TextDecoder("latin1"), lines = parser(), r = record();
      // A Windows log says its columns at its top, and pfSense's sign-ins are only known in one of its files.
      for (const l of utf8.decode(text.subarray(0, MOST.head)).split("\n").slice(0, 200)) lines.parse(l.replace(/\r$/, ""), r);
      lines.box();
      function textOf(row) {
        const a = col.at[row], most = Math.min(text.length, a + MOST.carry);
        let e = text.indexOf(10, a);
        if (e < 0 || e > most) e = most;
        return utf8.decode(text.subarray(a, e)).replace(/^[\u0000\ufeff]+|\r$/g, "");
      }
      function rowOf(row) {
        const line = textOf(row);
        lines.parse(line, r);
        const safe = mask(line, commandish(line)), message = tidy(r.msg ? mask(r.msg) : safe);
        const more = [], add = (label, value) => { const v = tidy(value, 4000); if (v) more.push({ label, value: v }); };
        add("Line", count(col.line[row]));
        add("Whole line", safe);
        if (r.user) add("Account", r.user);
        if (r.sport) add("Port it came from", String(r.sport));
        if (r.sent) add("Sent", size(r.sent));
        if (r.rcvd) add("Received", size(r.rcvd));
        if (r.moved) add("Moved, both ways", size(r.moved));
        if (col.port[row] && portWords(col.port[row])) add("Port", portText(col.port[row]));
        for (const [label, id] of [["From is", col.src[row]], ["To is", col.dst[row]]]) if (id) add(label, INSIDE.test(hosts.list[id]) ? "An address inside the network" : GROUP.test(hosts.list[id]) ? "A broadcast or group address" : "An address on the internet");
        return { cells: [col.t[row], ACTIONS[col.action[row]], hosts.list[col.src[row]], hosts.list[col.dst[row]], col.port[row], protos.list[col.proto[row]], rules.list[col.rule[row]], message], more };
      }

      // Text looked for in the bytes as they are, a block at a time.
      let lastQ = "", lastHits = null;
      function hitsOf(q) {
        if (lastHits && lastQ === q) return lastHits;
        const hits = new Uint8Array(n), re = new RegExp(byte.decode(new TextEncoder().encode(q)).replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "gi");
        for (let first = 0; first < n;) {
          let next = first + 1;
          const end = col.at[first] + (1 << 22);
          if (n - first > 1) { let lo = first + 1, hi = n; while (lo < hi) { const mid = (lo + hi) >> 1; if (col.at[mid] < end) lo = mid + 1; else hi = mid; } next = lo; }
          const base = col.at[first], stop = next < n ? col.at[next] : text.length, part = byte.decode(text.subarray(base, Math.min(stop, base + (1 << 23))));
          re.lastIndex = 0;
          let row = first;
          for (let m = re.exec(part); m; m = re.exec(part)) {
            const place = base + m.index;
            let lo = row, hi = next;
            while (lo < hi) { const mid = (lo + hi) >> 1; if (col.at[mid] <= place) lo = mid + 1; else hi = mid; }
            row = Math.max(first, lo - 1);
            const stopAt = text.indexOf(10, col.at[row]);
            if (stopAt < 0 || place < stopAt) hits[row] = 1;
            const e = part.indexOf("\n", m.index);
            if (e < 0) break;
            re.lastIndex = e + 1;
          }
          first = next;
        }
        lastQ = q; lastHits = hits;
        return hits;
      }
      const orders = new Map();
      function orderOf(id) {
        if (orders.has(id)) return orders.get(id);
        const ranks = (list, key) => { const rank = new Uint32Array(list.length); list.map((v, i) => i).sort((a, b) => { const x = key(list[a]), y = key(list[b]); return x < y ? -1 : x > y ? 1 : a - b; }).forEach((i, k) => { rank[i] = k; }); return rank; };
        const number = (s) => (s && s.indexOf(":") < 0 ? s.split(".").map((p) => p.padStart(3, "0")).join(".") : s);
        let value;
        if (id === "src" || id === "dst") { const rank = ranks(hosts.list, number), c = col[id]; value = (i) => rank[c[i]]; }
        else if (id === "proto") { const rank = ranks(protos.list, String); value = (i) => rank[col.proto[i]]; }
        else if (id === "rule") { const rank = ranks(rules.list, String); value = (i) => rank[col.rule[i]]; }
        else if (id === "port") value = (i) => col.port[i];
        else if (id === "action") value = (i) => col.action[i];
        else value = (i) => col.t[i];
        const out = new Uint32Array(n);
        for (let i = 0; i < n; i++) out[i] = i;
        let sorted = true;
        for (let i = 1; i < n && sorted; i++) if (value(i) < value(i - 1)) sorted = false;
        if (!sorted) out.sort((a, b) => value(a) - value(b) || a - b);
        orders.set(id, out);
        return out;
      }
      let lastKey = "", lastRows = null;
      function rowsOf(ask) {
        const picked = {}, q = String(ask.q || "").trim().slice(0, 500), desc = ask.desc !== false;
        for (const f of filters) { const v = ask.filters && ask.filters[f.id]; if (v && v.length) picked[f.id] = new Set([].concat(v).map(String)); }
        const sort = columns.some((c) => c.id === ask.sort && c.id !== "message") ? ask.sort : "t";
        const key = JSON.stringify([q, Object.entries(picked).map(([k, v]) => [k, [...v]]), sort, desc]);
        if (key === lastKey) return lastRows;
        const flags = (set) => { const t = new Uint8Array(hosts.list.length); for (let i = 1; i < t.length; i++) if (set.has(hosts.list[i])) t[i] = 1; return t; };
        const src = picked.src && flags(picked.src), dst = picked.dst && flags(picked.dst), any = picked.address && flags(picked.address), hits = q ? hitsOf(q) : null;
        const all = orderOf(sort), out = new Uint32Array(n);
        let k = 0;
        for (let j = 0; j < n; j++) {
          const i = all[j];
          if (picked.action && !picked.action.has(String(col.action[i]))) continue;
          if (picked.port && !picked.port.has(String(col.port[i]))) continue;
          if (src && !src[col.src[i]]) continue;
          if (dst && !dst[col.dst[i]]) continue;
          if (any && !any[col.src[i]] && !any[col.dst[i]]) continue;
          if (hits && !hits[i]) continue;
          out[k++] = i;
        }
        const rows = out.slice(0, k);
        if (desc) rows.reverse();
        lastKey = key; lastRows = rows;
        return rows;
      }
      function view(given) {
        const ask = given || {}, rows = rowsOf(ask), from = Math.max(0, Math.floor(+ask.offset || 0)), limit = Math.max(1, Math.min(1000, Math.floor(+ask.limit || 200)));
        return { title: result.what, at: "", columns, rows: Array.from(rows.subarray(from, from + limit), rowOf), total: rows.length, filters, notes: result.notes };
      }
      return { view };
    }
    return { read, open, look, mine, knows };
  }
  (root.TRAWL_READERS || (root.TRAWL_READERS = {})).firewall = reader;
})(typeof window !== "undefined" ? window : globalThis);
