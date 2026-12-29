// Reads firewall logs and says who was let in, what got out, and what was done to the firewall itself: pfSense and
// OPNsense (filterlog, their circular files, sign-ins and accounts), iptables, nftables, UFW and UniFi (kernel lines),
// FortiGate, Cisco ASA and FTD, Palo Alto, Check Point, SonicWall, Sophos (XG and UTM), WatchGuard, MikroTik, Windows
// Firewall, Netgear routers, DrayTek Vigor, Stormshield, Barracuda CloudGen and Citrix ADC, among others.
// Of cloud providers: AWS VPC and transit gateway flow logs, Azure NSG and VNet flow logs and Azure Firewall, and
// Google Cloud VPC flow and firewall rules logs.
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
    const MOST = { head: 65536, block: 1 << 20, record: 1 << 24, line: 20000, carry: 1 << 18, whole: 1 << 24, seen: 100000, ips: 200000, pairs: 100000, logins: 5000, fails: 2000, conns: 200000, events: 200, apart: 10, rows: 200, cell: 300, names: 1000 };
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
    const TYPED = new RegExp("\\b(" + SECRETS + "|key)(\\s+(?:(?:encrypted|ciphertext|cleartext|level \\d+|\\d|hex|ascii) +)?)(\"[^\"]{0,300}\"?|'(?=[^']*')[^']{0,300}'|[^\\s;,'\"]+)", "gi");
    // Where a command of IOS, NX-OS or ASA has a key that does not follow one of those words straight away: the part
    // that stays is in the brackets, and what follows it is hidden.
    const KEYED = [
      /\b((?:snmp-server user .{0,200}?|snmp user .{0,200}?)\bauth\s+(?:md5|sha(?:-?\d{1,3})?)\s+)(?!\(hidden\))(\S+)/gi,
      /\b((?:snmp-server user|snmp user) .{0,300}?\bpriv\s+(?:(?:des|3des|aes(?:[ -]?(?:128|192|256))?)\s+)?)(?!\(hidden\))(\S+)/gi,
      /((?<![\/\w-])md5\s+(?:\d\s+)?)(?!key-string|key-chain|key\b|\(hidden\))(\S+)/gi,
      /\b((?:wpa-psk|psk)\s+(?:ascii|hex)\s+(?:\d\s+)?)(?!\(hidden\))(\S+)/gi,
      /\b((?:key|secret|password|key-string)\s+(?:\d|hex)\s+)(?!\(hidden\))(\S+)/gi,
      /\b(pre-shared-key\s+(?:(?:local|remote)\s+|address\s+\S+\s+(?:\S+\s+)?key\s+)(?:\d\s+)?)(?!\(hidden\))(\S+)/gi,
      /\b(password-encryption\s+(?:aes\s+)?)(?!aes\b|\(hidden\))(\S+)/gi,
      /\b((?:nhrp authentication|authentication text)\s+)(?!\(hidden\))(\S+)/gi,
      /\b(snmp-server host\s+(?:\S+\s+)??[\d.a-f:]{3,45}\s+(?:(?:traps|informs|poll|community|vrf \S+|version (?:1|2c))\s+)*)(?!traps\b|informs\b|version\b|vrf\b|community\b|\(hidden\))(\S+)/gi,
    ];
    function mask(s, command) {
      let out = String(s);
      // First, so that the number or word before a key is still there to find it by.
      if (command) for (const re of KEYED) out = out.replace(re, (_, start) => start + HIDDEN);
      if (command) out = out.replace(/\b((?:add|set) (?:system|aaa) user [^\s"]{1,100} )(?!-)("[^"]{0,300}"?|[^\s"]+)/gi, (_, start) => start + HIDDEN)
        .replace(/(\s-\w{0,30}(?:password|passwd|passphrase|secret|key)\s+)("[^"]{0,300}"?|[^\s"]+)/gi, (_, name) => name + HIDDEN)
        .replace(TYPED, (_, name, mid) => name + mid + HIDDEN);
      return out.replace(/\bENC +[\w+/=]{8,}/g, "ENC " + HIDDEN)
        .replace(SAID, (_, name, mid) => name + mid + HIDDEN)
        .replace(/\$(?:1|2[aby]|5|6|8|9|sha512)\$[^\s,;"'\]]{4,}/g, HIDDEN)
        .replace(/:\/\/[^\s/@?#]{1,200}@/g, "://" + HIDDEN + "@");
    }
    const commandish = (s) => /executed|CMD_EXECUTED|logged command|cfgattr|cfgpath|,CONFIG,| command |Configuration Change/.test(s);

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
    // The addresses a message names, in the order it names them, when no more is known about its layout.
    const BOTH = /\b(?:local|faddr|laddr|gaddr)\b/i;
    const ENDPOINT = new RegExp("(^|[^\\w.])(" + IPANY + ")(?:\\/(\\d{1,5})(?!\\d)|\\((\\d{1,5})\\)|:(\\d{1,5})(?![\\d.:]))?", "g");
    function ends(s) {
      const found = [];
      // What stands in brackets is mostly the address a translation shows.
      const plain = s.length > 2000 ? s.slice(0, 2000) : s;
      const text = plain.replace(/\((?:[^()]{0,200})\)/g, (m) => (/^\(\d+\)$/.test(m) ? m : " "));
      ENDPOINT.lastIndex = 0;
      for (let m = ENDPOINT.exec(text), k = 0; m && found.length < 2 && k < 20; m = ENDPOINT.exec(text), k++) {
        let raw = m[2], at = m[3] || m[4] || m[5] || "";
        if (raw.indexOf(":") >= 0) {
          if (raw.indexOf("::") < 0 && raw.split(":").length < 6) continue;
          raw = raw.replace(/\.+$/, "");
        }
        const a = address(raw);
        if (a && !(found.length && found[0][0] === a && found[0][1] === port(at))) found.push([a, port(at)]);
      }
      return found;
    }
    const MONTHS = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };
    const REAL = Date.UTC(1990, 0, 1) / 1000, FAR = Date.UTC(2400, 0, 1) / 1000, FIRST = 2504;
    function time(y, mo, d, h, mi, s) {
      if (!(mo >= 0 && mo < 12 && d >= 1 && d <= 31 && h < 24 && mi < 60 && s < 61)) return 0;
      const t = Date.UTC(y, mo, d, h, mi, s) / 1000;
      return Number.isFinite(t) ? t : 0;
    }
    const offset = (z) => { if (!z || /^(?:z|utc|gmt)$/i.test(z)) return 0; const m = /^([+-])(\d\d):?(\d\d)$/.exec(z); return m ? (m[1] === "+" ? 1 : -1) * (m[2] * 3600 + m[3] * 60) : NaN; };
    const HEAD = /^(?:<\d{1,3}>)?(?:\d{1,10}: )?(?:1 )?(?:(\d{4})[-:/](\d\d)[-:/](\d\d)[T -](\d\d):(\d\d):(\d\d)(?:\.\d+)?(Z|[+-]\d\d:?\d\d)?|(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) +(\d{1,2}) (?:(\d{4}) )?(\d\d):(\d\d):(\d\d))/;
    const LATER = /(?:[\s:\[])(?:(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d):(\d\d)(?:\.\d+)?(Z|[+-]\d\d:?\d\d)?|(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) +(\d{1,2}) (?:(\d{4}) )?(\d\d):(\d\d):(\d\d))/;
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
      r.t = 0; r.local = false; r.sort = ""; r.act = 0; r.src = r.dst = ""; r.sport = r.dport = 0; r.proto = ""; r.sent = r.rcvd = r.moved = 0; r.rule = r.msg = r.dir = ""; r.syn = -1; r.packet = false; r.flow = false; r.skip = false; r.on = "";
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

    // Citrix writes a date day first or month first. `dayFirst` is what the whole file says; a number over 12 settles a
    // line, else the order in which the lines never go back in time, else month first, which is said.
    const PPE_DATE = /(\d\d)\/(\d\d)\/(\d{4}):(\d\d):(\d\d):(\d\d)(?: GMT)? +\S{1,64} \d{1,4}-PPE-/g;
    function dateOrder(b) {
      const latin = new TextDecoder("latin1"), STEP = 1 << 20;
      let firstOver = false, secondOver = false, either = false, md = true, dm = true, lastMd = 0, lastDm = 0;
      for (let a = 0; a < b.length; a += STEP) {
        const part = latin.decode(b.subarray(a, a + STEP + 300));
        if (part.indexOf("-PPE-") < 0) continue;
        PPE_DATE.lastIndex = 0;
        for (let m = PPE_DATE.exec(part); m && m.index < STEP; m = PPE_DATE.exec(part)) {
          const one = +m[1], two = +m[2], at = +m[3] * 1e10 + +m[4] * 1e4 + +m[5] * 100 + +m[6];
          if (one > 12) firstOver = true; else if (two > 12) secondOver = true; else if (one !== two) either = true;
          const x = at + one * 1e8 + two * 1e6, y = at + two * 1e8 + one * 1e6;
          if (x < lastMd) md = false;
          if (y < lastDm) dm = false;
          lastMd = x; lastDm = y;
        }
      }
      if (firstOver || secondOver) return { dayFirst: firstOver && !secondOver, note: "" };
      if (!either) return { dayFirst: false, note: "" };
      if (md !== dm) return { dayFirst: dm, note: `The dates in this log could be read day first or month first. ${dm ? "Day" : "Month"} first is taken, because only then do the lines never go back in time.` };
      return { dayFirst: false, note: "The dates in this log could be read day first or month first, and nothing in it says which. Month first is taken, which is how the firewall writes them unless told otherwise." };
    }

    function parser(dayFirst) {
      const clock = years(), conns = new Map(), signed = new Map();
      let windows = null, box = false;
      // The time at the start of a line, as syslog writes it.
      function head(line, r) {
        let m = HEAD.exec(line);
        // A log server may put its own words first, so look a little further along.
        if (!m) m = LATER.exec(line.slice(0, 120));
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
        // A firewall that bridges has the same name on both sides, so the rule's own words are what say which way.
        r.packet = true; r.dir = !inn && out ? "out" : /^out(?:bound)?\b/i.test(before) ? "out" : /^in(?:bound)?\b/i.test(before) ? "in" : "";
        r.rule = tidy(before.replace(/^\[|\]$|:$/g, ""), 80);
        r.msg = tidy(`${before} in ${inn || "-"} out ${out || "-"}`, 200);
        return /\[UFW /.test(before) ? "UFW" : unifi ? "UniFi" : "iptables or nftables";
      }

      // One VPN sign-in, or one wrong try, is written in more than one line. Lines of one account and address within five
      // seconds are one, whatever their numbers; a second line of the same number is a second try.
      function once(r, id) {
        if (r.sort !== "login" || !r.vpn || !r.ip || !r.t) return;
        const key = `${r.ok} ${r.user} ${r.ip}`;
        let g = signed.get(key);
        if (!g || Math.abs(r.t - g.t) > 5) { if (signed.size >= MOST.names) signed.clear(); signed.set(key, (g = { t: r.t, told: 0, ids: new Map() })); }
        const n = (g.ids.get(id) || 0) + 1;
        g.ids.set(id, n);
        if (n > g.told) g.told = n; else r.sort = "";
      }
      // A connection that is written when it opens, perhaps while it goes on, and when it closes is one connection, and
      // the later lines give the totals so far. Only what a line adds to the one before is counted.
      function again(r, key, sent, rcvd, last) {
        if (r.sort !== "conn") return;
        const had = conns.get(key);
        if (had && had.act === r.act) { r.sort = "bytes"; r.packet = false; }
        r.sent = had ? Math.max(0, sent - had.sent) : sent;
        r.rcvd = had ? Math.max(0, rcvd - had.rcvd) : rcvd;
        if (last) conns.delete(key);
        else { if (conns.size >= MOST.conns) conns.clear(); conns.set(key, { act: r.act, sent: Math.max(sent, had ? had.sent : 0), rcvd: Math.max(rcvd, had ? had.rcvd : 0) }); }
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
        const m = /^%(ASA|FTD|PIX|NGIPS)-(?:\w+-)?(\d)-(\d{6}): ?/.exec(line.slice(p, p + 40));
        if (!m) return "";
        const id = m[3], s = line.slice(p + m[0].length), kind = m[1] === "FTD" || m[1] === "NGIPS" ? "Cisco FTD" : "Cisco ASA";
        head(line, r);
        r.msg = tidy(mask(`${id}: ${s}`, id.startsWith("1110")), 300);
        let g;
        if (id.startsWith("4300")) { firepower(id, s, r); return kind; }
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
        else if ((id === "113005" || id === "113015") && (g = new RegExp("user = ([^:]{0,100}?) ?: user IP = (" + IPANY + ")").exec(s))) login(r, false, g[1], g[2], "the VPN", true);
        else if ((id === "113039" || id === "722051") && (g = new RegExp("User <([^>]{0,100})> IP <(" + IPANY + ")>").exec(s))) login(r, true, g[1], g[2], "the VPN", true);
        else if (id === "113019" && (g = new RegExp("IP = (" + IPANY + "),.{0,400}?Bytes xmt: (\\d+), Bytes rcv: (\\d+)").exec(s))) { r.sort = "carried"; r.ip = address(g[1]); r.sent = bytesOf(g[2]); r.rcvd = bytesOf(g[3]); }
        else if ((id === "111008" || id === "111009") && (g = /User '([^']{0,100})' executed (?:the )?'(.{1,600}?)'(?: command)?\.?$/.exec(s))) { if (id === "111008") command(r, tidy(mask(g[2], true), 200), g[1], ""); }
        else if (id === "111010" && (g = new RegExp("User '([^']{0,100})', running '[^']{0,40}' from IP (" + IPANY + "), executed '(.{1,600}?)'\\.?$").exec(s))) command(r, tidy(mask(g[3], true), 200), g[1], g[2]);
        else if ((id === "113004" || id === "113012") && (g = /(?:authentication|authorization|accounting) Successful.{0,200}?user = (\S{1,100})/i.exec(s))) { if (!/accounting|authorization/i.test(s)) login(r, true, g[1], "", "the VPN", true); }
        else if ((id === "716038" || id === "716039") && (g = new RegExp("User <([^>]{0,100})> IP <(" + IPANY + ")> Authentication: (successful|rejected)", "i").exec(s))) login(r, g[3] === "successful", g[1], g[2], "the VPN", true);
        else if (id === "113008" && (g = /transaction status (ACCEPT|REJECT): user = (\S{1,100})/.exec(s))) login(r, g[1] === "ACCEPT", g[2], "", "the VPN", true);
        else if ((id === "716038" || id === "716039") && (g = /Authentication: (successful|rejected).{0,200}?\buser = (\S{1,100})/i.exec(s))) login(r, g[1] === "successful", g[2], "", "the VPN", true);
        once(r, id);
        rest(s, r);
        return kind;
      }

      // FTD's own events, 430001 to 430005: "Name: value, Name: value".
      const FP = /(?:^|, )([A-Za-z_][\w ]{0,40}?): ([^,]{0,300})/g;
      function firepower(id, s, r) {
        const k = Object.create(null);
        FP.lastIndex = 0;
        for (let m = FP.exec(s), n = 0; m && n < 80; m = FP.exec(s), n++) if (k[m[1]] === undefined) k[m[1]] = m[2];
        const proto = (k.Protocol || "").toLowerCase(), blocked = /block|drop/i.test(`${k.AccessControlRuleAction || ""} ${k.InlineResult || ""} ${k.FileAction || ""}`);
        const name = id === "430001" ? k.Message : k.ThreatName || (/malware/i.test(k.SHA_Disposition || "") ? k.FileName || "a file marked as malware" : "");
        if ((id === "430001" || id === "430004" || id === "430005") && name && (id !== "430004" || k.ThreatName || /malware/i.test(k.SHA_Disposition || ""))) {
          threat(r, name, blocked, k.Priority === "1" ? "high" : "medium");
          r.src = address(k.SrcIP); r.dst = address(k.DstIP); r.sport = port(k.SrcPort); r.dport = port(k.DstPort); r.proto = proto;
          return;
        }
        const act = blocked ? 2 : /allow|trust|fastpath/i.test(k.AccessControlRuleAction || "") ? 1 : 0;
        if (!conn(r, act, k.SrcIP, k.SrcPort, k.DstIP, k.DstPort, proto)) return;
        r.sent = bytesOf(k.InitiatorBytes); r.rcvd = bytesOf(k.ResponderBytes);
        r.rule = tidy(k.AccessControlRuleName, 80);
        // The event at the start of a connection and the one at its end are about the same one.
        if (id === "430002") r.sort = act === 2 ? "conn" : "";
        else if (id !== "430003") r.sort = "";
      }

      // ---- other makes that name their fields: one place reads them all
      // The first of these names that a record has. Makers call the same thing by different names.
      const SRC = ["source-address", "src_ip", "source_ip", "src", "client_ip", "client-ip", "CClientAddr", "ipSource", "clientAddress", "srcip", "ip_client"];
      const DST = ["destination-address", "dst_ip", "destination_ip", "dest_ip", "dst", "server_ip", "SServerAddr", "ipDestination", "vip", "dstip"];
      const SPORT = ["source-port", "src_port", "source_port", "srcport", "sport", "CClientPort", "sportItype", "client_port"];
      const DPORT = ["destination-port", "dst_port", "destination_port", "dest_port", "dstport", "dport", "SServerPort", "CServerPort", "dportIcode", "port"];
      const WHO = ["username", "user", "logon_user", "login", "user_name"];
      const pick = (k, names) => { for (const name of names) { const v = k[name]; if (v !== undefined && v !== "" && v !== "N/A") return String(v); } return ""; };
      // Fills in a record from named fields. `act`: 1 let through, 2 refused, 0 not said.
      function named(k, r, act) {
        const s = pick(k, SRC).split(":"), d = pick(k, DST).split(":");
        const src = s.length === 2 ? s[0] : pick(k, SRC), dst = d.length === 2 ? d[0] : pick(k, DST);
        const sport = pick(k, SPORT) || (s.length === 2 ? s[1] : ""), dport = pick(k, DPORT) || (d.length === 2 ? d[1] : "");
        let proto = (k["protocol-name"] || k.protocolName || k.trans_proto || k.ipproto || k.protocol || k.proto || k["protocol-id"] || "").toString().toLowerCase().replace(/\/.*/, "");
        proto = proto === "6" ? "tcp" : proto === "17" ? "udp" : proto === "1" ? "icmp" : proto;
        if (!conn(r, act, src, sport, dst, dport, proto)) { r.src = address(src); r.dst = address(dst); r.sport = port(sport); r.dport = port(dport); r.proto = proto; return false; }
        return true;
      }
      const verdict = (s) => (/den(?:y|ied)|drop|block|reject|close redirect/i.test(s) ? 2 : /allow|permit|accept|pass/i.test(s) ? 1 : 0);
      const epoch = (r, v) => { const t = +v; if (t > 9e8 && t < 4e9) { r.t = Math.floor(t); r.local = false; return true; } if (t > 9e11 && t < 4e12) { r.t = Math.floor(t / 1000); r.local = false; return true; } return false; };
      const written = (r, v) => { const m = /(\d{4})[-/ ](\d\d)[-/ ](\d\d)[T ](\d\d):(\d\d):(\d\d)(?:\.\d+)?(Z| ?[+-]\d\d:?\d\d)?/.exec(v || ""); return !!m && stamp(r, `${m[1]}-${m[2]}-${m[3]}`, `${m[4]}:${m[5]}:${m[6]}`, (m[7] || "").trim()); };

      // Juniper SRX, in the structured form and the plain one.
      const SD = /([\w-]{1,40})="((?:[^"\\]|\\.)*)"/g, SRX_PLAIN = new RegExp("(" + IPANY + ")/(\\d{1,5})\\s?->\\s?(" + IPANY + ")/(\\d{1,5})");
      function juniper(line, r) {
        const m = /\b(RT_FLOW|RT_IDP|RT_IDS|RT_UTM|RT_AAMW|RT_SECINTEL)\b.{0,40}?\b([A-Z][A-Z_]{5,60})\b/.exec(line);
        const what = m ? m[2] : (/\b(UI_LOGIN_EVENT|UI_AUTH_EVENT|UI_COMMIT|UI_CFG_AUDIT_OTHER|KMD_PM_SA_ESTABLISHED|KMD_VPN_UP_ALARM_USER|SSHD_LOGIN_FAILED)\b/.exec(line) || [])[1];
        head(line, r);
        const k = Object.create(null);
        SD.lastIndex = 0;
        for (let g = SD.exec(line), n = 0; g && n < 100; g = SD.exec(line), n++) if (k[g[1]] === undefined) k[g[1]] = g[2];
        if (k["epoch-time"]) epoch(r, k["epoch-time"]);
        r.msg = tidy(mask([what, k["attack-name"] || k["malware-info"], k.reason, k["policy-name"], k.url].filter(Boolean).join(" ")), 300);
        if (!what) return "Juniper SRX";
        if (/^RT_FLOW_SESSION_/.test(what)) {
          const plain = !k["source-address"] && SRX_PLAIN.exec(line);
          if (plain) { k["source-address"] = plain[1]; k["source-port"] = plain[2]; k["destination-address"] = plain[3]; k["destination-port"] = plain[4]; }
          const id = k["session-id-32"] || k["session-id"];
          if (named(k, r, /DENY/.test(what) ? 2 : 1)) {
            r.sent = bytesOf(k["bytes-from-client"]); r.rcvd = bytesOf(k["bytes-from-server"]); r.rule = k["policy-name"] || "";
            if (/CREATE/.test(what) && id) { if (conns.size >= MOST.conns) conns.clear(); conns.set("j" + id, true); }
            else if (/CLOSE/.test(what) && id && conns.delete("j" + id)) r.sort = "bytes";
          }
        } else if (what === "UI_LOGIN_EVENT") login(r, true, k.username, k["source-address"] || k["client-address"], "management");
        else if (what === "SSHD_LOGIN_FAILED") login(r, false, k.username, k["source-address"], "SSH");
        else if (what === "UI_AUTH_EVENT") { r.user = tidy(k.username, 100); }
        else if (/^UI_(?:COMMIT|CFG)/.test(what)) change(r, "settings", k.username, "", r.msg);
        else if (/ATTACK|MALWARE|AAMW|VIRUS|INFECTED|RT_SCREEN|SECINTEL|DETECTED/.test(m ? m[1] + "_" + what : what) && (k["attack-name"] || k["malware-info"] || k.name || k.category || k["threat-severity"] !== undefined)) {
          threat(r, k["attack-name"] || k["malware-info"] || k.name || [k.category, k["sub-category"]].filter(Boolean).join(" "), verdict(`${k.action || ""} ${k["action-detail"] || ""}`) === 2, k["threat-severity"] === "10" ? "high" : "medium");
          r.src = address(pick(k, SRC)); r.dst = address(pick(k, DST)); r.sport = port(pick(k, SPORT)); r.dport = port(pick(k, DPORT));
        } else {
          const act = /BLOCK|DENY/.test(what) ? 2 : /PERMIT/.test(what) ? 1 : verdict(k.action || "");
          if (named(k, r, act)) r.sort = "";
          if (!r.src) r.src = address(k["client-ip"] || k["remote-address"]);
          if (!r.dst) r.dst = address(k["local-address"]);
          r.user = tidy(pick(k, WHO), 100);
        }
        return "Juniper SRX";
      }

      // Cisco IOS routers and switches that filter.
      const IOS_LIST = new RegExp("list (\\S{1,80}) (permitted|denied) (\\w+) (" + IPANY + ")(?:\\((\\d+)\\))?(?: \\([^)]{0,80}\\))? -> (" + IPANY + ")(?:\\((\\d+)\\))?");
      const IOS_SESS = new RegExp("(?:(tcp|udp|icmp) session|Stop (\\w+) session).{0,60}?initiator \\((" + IPANY + "):(\\d+)\\).{0,40}?sent (\\d+) bytes.{0,40}?responder \\((" + IPANY + "):(\\d+)\\).{0,40}?sent (\\d+) bytes", "i");
      function ios(line, p, r) {
        const m = /^%([A-Z][A-Z0-9_]{1,30})-(\d)-([A-Z0-9_]{2,40}): ?/.exec(line.slice(p, p + 90));
        if (!m) return "";
        const what = m[1] + "-" + m[3], s = line.slice(p + m[0].length);
        // The switch or router says when itself, after whatever a log server put first.
        const own = /(?:^|[*.:] ?)(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) +(\d{1,2}) (?:(\d{4}) )?(\d\d):(\d\d):(\d\d)(?:\.\d+)?( UTC)?[^%]{0,12}$/.exec(line.slice(0, p).slice(-60));
        if (own && own[3]) { r.t = time(+own[3], MONTHS[own[1]], +own[2], +own[4], +own[5], +own[6]); r.local = !own[7]; }
        else head(line, r);
        r.msg = tidy(mask(`${what}: ${s}`, what === "PARSER-CFGLOG_LOGGEDCMD"), 300);
        let g;
        if (/ACCESSLOG/.test(m[3]) && (g = IOS_LIST.exec(s))) { if (conn(r, g[2] === "denied" ? 2 : 1, g[4], g[5], g[6], g[7], g[3].toLowerCase())) { r.rule = "list " + g[1]; r.packet = true; } }
        else if (m[1] === "FW" && (g = IOS_SESS.exec(s))) { if (conn(r, 1, g[3], g[4], g[6], g[7], (g[1] || g[2] || "tcp").toLowerCase())) { r.sent = bytesOf(g[5]); r.rcvd = bytesOf(g[8]); } }
        else if (m[1] === "SEC_LOGIN" && /LOGIN_(?:SUCCESS|FAILED)/.test(m[3]) && (g = /\[user: ([^\]]{0,100})\] \[Source: ([^\]]{0,45})\]/.exec(s))) login(r, /SUCCESS/.test(m[3]), g[1], g[2], "management");
        else if (what === "SYS-CONFIG_I" && (g = /by (\S{1,100}) on \S+(?: \(([^)]{2,45})\))?/.exec(s))) change(r, "settings", g[1], g[2] || "", tidy(s, 200));
        else if (what === "PARSER-CFGLOG_LOGGEDCMD" && (g = /User:(\S{1,100}) +logged command:(.{1,600})/.exec(s))) command(r, tidy(mask(g[2].replace(/^!exec: */, ""), true), 200), g[1], "");
        else if (m[1] === "PARSER" || /CLEARLOG|LOG_CLEAR/.test(what)) { if (/CLEAR/.test(what)) change(r, "log-cleared", "", "", tidy(s, 200)); }
        else rest(s, r);
        return "Cisco IOS";
      }

      // Cisco Meraki: "seconds name kind fields".
      const MERAKI = /(?:^|>)(?:1 )?(\d{10})\.\d+ (\S{1,64}) (flows|firewall|cellular_firewall|vpn_firewall|urls|security_event|ids-alerts|ip_flow_start|ip_flow_end|events|airmarshal_events) /;
      function meraki(line, m, r) {
        epoch(r, m[1]);
        const what = m[3], s = line.slice(m.index + m[0].length), k = pairs(s);
        r.msg = tidy(mask(`${what} ${s}`), 300);
        if (what === "flows" || /firewall$/.test(what) || /^ip_flow_/.test(what)) {
          const said = /^(\w+) /.exec(s), rule = /pattern: (.{0,80})/.exec(s);
          const act = verdict((said ? said[1] : "") + " " + (rule ? rule[1] : "")) || (rule && /^0\b/.test(rule[1]) ? 1 : rule && /^1\b/.test(rule[1]) ? 2 : 0);
          if (named(k, r, act)) { if (what === "ip_flow_end") r.sort = ""; r.rule = rule ? rule[1] : ""; }
        } else if (what === "urls") { if (named(k, r, 1)) r.sort = ""; }
        else if (what === "security_event" || what === "ids-alerts") {
          const name = /message: (.{1,200})/.exec(s), file = /name='?([^']{1,150}?)'? (?:sha256|disposition)/.exec(s);
          named(k, r, 0);
          if (name || file || k.signature) {
            const src = r.src, dst = r.dst, sport = r.sport, dport = r.dport;
            threat(r, name ? name[1] : file ? file[1] : "signature " + k.signature, k.decision === "blocked" || /block/.test(k.action || "") && k.decision !== "allowed", k.priority === "1" ? "high" : "medium");
            r.src = src; r.dst = dst; r.sport = sport; r.dport = dport;
          } else r.sort = "";
        } else {
          const up = /Peer (?:ident|IP)?.{0,40}|established between/.test(s);
          let g;
          if ((g = /client (?:vpn|VPN).{0,80}?(?:user id|identity) '?([^'\s]{1,100})'?.{0,80}?(?:remote ip|from) '?([0-9a-fA-F.:]{3,45})/.exec(s))) login(r, !/fail|disconnect/i.test(s), g[1], g[2], "the VPN", true);
          else if (/type=(?:anyconnect_vpn_auth_success|anyconnect_vpn_auth_failure|vpn_auth)/.test(s) && (g = /(?:Peer IP=|client_ip=')([0-9a-fA-F.:]{3,45})/.exec(s))) login(r, !/fail/i.test(s), (/(?:user|identity)[\[=]'?([^'\]\s]{1,100})/i.exec(s) || [])[1], g[1], "the VPN", true);
          else { rest(s, r); if (!r.src) r.src = address(k.ip_src || String(k.peer_contact || "").replace(/:\d+$/, "")); if (up) r.sort = ""; }
        }
        return "Meraki";
      }

      // Barracuda web application firewall and network firewall.
      const CUDA = /(\d{4}-\d\d-\d\d) (\d\d:\d\d:\d\d)\.\d+ ([+-]\d{4}) +(\S{1,64}) (TR|NF|WF|AUDIT|SYS) /;
      function barracuda(line, m, r) {
        stamp(r, m[1], m[2], m[3]);
        const s = line.slice(m.index + m[0].length);
        r.msg = tidy(mask(`${m[5]} ${s}`), 300);
        let g;
        if (m[5] === "NF" && (g = new RegExp("^\\S+ (TCP|UDP|ICMP) (" + IPANY + ") (\\d+) (" + IPANY + ") (\\d+) (ALLOW|DENY) (\\S{1,80})", "i").exec(s))) { if (conn(r, g[6] === "DENY" ? 2 : 1, g[2], g[3], g[4], g[5], g[1].toLowerCase())) r.rule = g[7]; }
        else if (m[5] === "WF" && (g = new RegExp("^\\S+ (\\S{1,80}) (" + IPANY + ") (\\d+) (" + IPANY + ") (\\d+) \\S+ \\S+ (LOG|DENY|WARNING)", "i").exec(s))) { threat(r, g[1].toLowerCase().replace(/_/g, " "), g[6] === "DENY", "medium"); r.src = address(g[2]); r.dst = address(g[4]); r.sport = port(g[3]); r.dport = port(g[5]); }
        else if (m[5] === "TR" && (g = new RegExp("^(" + IPANY + ") (\\d+) (" + IPANY + ") (\\d+) ").exec(s))) { r.src = address(g[3]); r.sport = port(g[4]); r.dst = address(g[1]); r.dport = port(g[2]); r.proto = "tcp"; }
        else if (m[5] === "AUDIT" && (g = new RegExp("^(\\S{1,100}) (\\S{1,20}) (" + IPANY + ") \\d+ (LOGIN|LOGOUT|UNSUCCESSFUL_LOGIN|LOGIN_FAILED|CONFIG)\\b").exec(s))) {
          if (g[4] === "CONFIG") change(r, "settings", g[1], g[3], tidy(s, 200));
          else if (g[4] !== "LOGOUT") login(r, g[4] === "LOGIN", g[1], g[3], "management");
          else r.src = address(g[3]);
        }
        return "Barracuda";
      }

      // Pulse Secure and Ivanti Connect Secure.
      const PULSE = new RegExp(" - \\[(" + IPANY + ")\\] ([^\\[\\]]{0,120}?)\\(([^)]{0,80})\\)\\[[^\\]]{0,200}\\] - (.{0,600})");
      function pulse(line, r) {
        const t = / (\d{4}-\d\d-\d\d) (\d\d:\d\d:\d\d) - /.exec(line);
        const zone = /\d\d:\d\d:\d\d([+-]\d\d:\d\d) /.exec(line);
        if (t) stamp(r, t[1], t[2], zone ? zone[1] : ""); else head(line, r);
        const m = PULSE.exec(line);
        if (!m) return "Connect Secure";
        const said = m[4], user = m[2] === "System" ? "" : m[2], ip = m[1];
        r.msg = tidy(mask(said), 300);
        if (/^(?:Primary|Secondary) authentication (successful|failed)|^Login (succeeded|failed)|login (succeeded|failed) for|^(?:Agent|Admin) login (succeeded|failed)/i.test(said)) {
          // The line that says the password was right is followed by one for the session, which is the sign-in.
          if (/^(?:Primary|Secondary) authentication successful/i.test(said)) { r.src = address(ip); r.user = tidy(user, 100); }
          else login(r, !/fail/i.test(said), user, ip, /admin/i.test(m[3] + said) ? "management" : "the VPN", !/admin/i.test(m[3] + said));
        } else { r.src = address(ip); r.user = tidy(user, 100); }
        return "Connect Secure";
      }

      // Citrix ADC and NetScaler.
      const CITRIX = /(\d\d)\/(\d\d)\/(\d{4}):(\d\d):(\d\d):(\d\d)( GMT)? +(\S{1,64}) (\d+-PPE-\d+) : (?:\S+ )?(\w{1,20}) (\w{1,40}) /;
      function citrix(line, m, r) {
        // The box writes month/day/year unless it was told otherwise. A number over 12 settles a line; else the file does.
        const first = +m[1], second = +m[2], dmy = first > 12 || (second <= 12 && dayFirst), month = dmy ? second : first, day = dmy ? first : second;
        r.t = time(+m[3], month - 1, day, +m[4], +m[5], +m[6]); r.local = !m[7];
        return citrixSaid(line.slice(m.index + m[0].length), m[10], m[11], r);
      }
      // What a Citrix line says, after its time: the part that wrote it, the kind of record and the words.
      function citrixSaid(s, part, what, r) {
        r.msg = tidy(mask(`${part} ${what} ${s}`, what === "CMD_EXECUTED"), 300);
        if (part === "APPFW") {
          threat(r, what.replace(/^APPFW_/, "").toLowerCase(), /<blocked>/.test(s), "medium");
          r.src = (ends(s)[0] || [""])[0];
          return "Citrix ADC";
        }
        const get = (re) => { const g = re.exec(s); return g ? g[1] : ""; };
        const user = get(/\bUser (\S{1,100})/), client = get(new RegExp("(?:Client_ip|Remote_ip|Remote ip =) (" + IPANY + ")"));
        const from = new RegExp("\\bSource (" + IPANY + "):(\\d+)").exec(s), to = new RegExp("\\bDestination (" + IPANY + "):(\\d+)").exec(s);
        if (what === "LOGIN" || what === "LOGIN_FAILED") login(r, what === "LOGIN", user, client, part === "GUI" || part === "CLI" ? "management" : "the VPN", part === "SSLVPN" || part === "AAATM");
        else if (what === "CMD_EXECUTED") command(r, tidy(mask(get(/Command "(.{1,600}?)" - Status/), true), 200), user, client);
        else if (from && to) { if (conn(r, 1, from[1], from[2], to[1], to[2], /UDP/.test(what) ? "udp" : "tcp")) { r.sent = bytesOf(get(/Total_bytes_(?:send|sent) (\d+)/)); r.rcvd = bytesOf(get(/Total_bytes_recv (\d+)/)); r.sort = ""; } r.user = tidy(user, 100); }
        else { rest(s, r); if (client && !r.src) r.src = address(client); r.user = tidy(user, 100); }
        return "Citrix ADC";
      }

      // FortiClient, and Stormshield, which both write name=value.
      function forticlient(line, r) {
        const k = pairs(line);
        head(line, r);
        if (!named(k, r, verdict(k.status || ""))) return "FortiClient";
        r.user = tidy(k.logon_user, 100); r.msg = tidy(mask([k.status, k.service, k.app_name, k.msg].filter(Boolean).join(" ")), 200);
        return "FortiClient";
      }
      // The fields are the ones Stormshield's "Description of audit logs" gives.
      function stormshield(line, r) {
        const k = pairs(line);
        if (!written(r, `${k.time || ""}${k.tz || ""}`)) head(line, r);
        const kind = k.logtype || "", said = k.msg || "";
        r.msg = tidy(mask([kind, k.action, said, kind === "web" ? k.arg : ""].filter(Boolean).join(" ")), 300);
        const bad = +k.error > 0 || /fail|denied|bad password/i.test(said);
        if (kind === "auth" && k.user) {
          if (/enrol/i.test(said)) { r.user = tidy(k.user, 100); r.src = address(k.src); }
          else {
            const vpn = /vpn|ssl|pptp|ipsec/i.test(`${k.method || ""} ${said}`) && !/\bSSH\b/.test(said);
            login(r, !bad, k.user, k.src, /\bSSH\b/.test(said) ? "SSH" : vpn ? "the VPN" : "the network", vpn);
          }
        } else if (kind === "xvpn" && k.user && (bad || /tunnel (?:opened|created)/i.test(said))) login(r, !bad, k.user, k.src, "the VPN", true);
        else if (kind === "server") {
          // The administration log: who ran which command, from which address, and whether it worked. Of the commands,
          // only the one the documents give as changing the rules is counted.
          r.src = address(k.address || k.src); r.user = tidy(k.user, 100);
          if (!(+k.error > 0) && /^CONFIG FILTER ACTIVATE\b/i.test(said)) change(r, "rules", k.user, k.address, tidy(mask(said, true), 200));
        } else if (k.src && k.dst && kind !== "vpn" && kind !== "xvpn") {
          if (kind === "alarm") { const stopped = k.action === "block"; named(k, r, 0); const src = r.src, dst = r.dst, sport = r.sport, dport = r.dport; threat(r, said, stopped, k.pri === "1" ? "medium" : "low"); r.src = src; r.dst = dst; r.sport = sport; r.dport = dport; }
          else if (named(k, r, verdict(k.action || ""))) { r.sent = bytesOf(k.sent); r.rcvd = bytesOf(k.rcvd); r.rule = k.ruleid ? "rule " + k.ruleid : ""; }
        } else { r.src = address(k.src); r.dst = address(k.dst); r.user = tidy(k.user, 100); }
        return "Stormshield";
      }

      // ---- Netgear home and small business routers. "[what] words, Wednesday, Jun 01,2022 01:33:15": the router's own time.
      const NG = /\[(DoS attack|LAN access from remote|(?:admin|remote) login(?: failure)?|DHCP IP|UPnP set event|Internet (?:dis)?connected|site (?:allowed|blocked)|service blocked|WLAN access (?:rejected|denied|allowed)|Access Control|Time synchronized with NTP server|Dynamic DNS|email (?:sent|failed)|Log Cleared|Initialized, firmware version)(?=[\]: ,])([^\]]{0,200})\]/i;
      const NG_MD = /\b(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]{0,6}[ .\-]{1,3}(\d{1,2})[ ,\-]{1,3}(\d{4})\b/i, NG_DM = /\b(\d{1,2})[ \-]{1,3}(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]{0,6}[ .,\-]{1,3}(\d{4})\b/i;
      const NG_AT = /\b(\d{1,2}):(\d\d):(\d\d)\b(?![:.\-]?[0-9a-f])/gi;
      const NG_FROM = new RegExp("\\bfrom(?: source)?:? *(" + IPANY + "?)(?::(\\d{1,5})(?![\\d.])| *, *port:? *(\\d{1,5}))?(?=[ ,]|$)", "i");
      const NG_TO = new RegExp("\\bto (" + IPANY + "?):(\\d{1,5})(?![\\d.])", "i");
      const month = (name) => MONTHS[name[0].toUpperCase() + name.slice(1, 3).toLowerCase()];
      function netgear(line, m, r) {
        const tail = line.slice(m.index + m[0].length), tag = m[1].toLowerCase();
        const md = NG_MD.exec(tail), dm = md ? null : NG_DM.exec(tail);
        let at = null;
        NG_AT.lastIndex = 0;
        for (let g = NG_AT.exec(tail), n = 0; g && n < 20; g = NG_AT.exec(tail), n++) at = g;
        if ((md || dm) && at) { r.t = time(+(md || dm)[3], month(md ? md[1] : dm[2]), +(md ? md[2] : dm[1]), +at[1], +at[2], +at[3]); r.local = true; }
        else head(line, r);
        r.msg = tidy(mask(line.slice(m.index)), 300);
        const from = NG_FROM.exec(tail), src = from ? address(from[1].replace(/[:.]+$/, "")) : "", at_port = from ? from[2] || from[3] : 0;
        if (tag === "lan access from remote") {
          const to = NG_TO.exec(tail);
          if (to && conn(r, 1, src, at_port, to[1], to[2], "")) r.dir = "in";
        } else if (tag === "dos attack") {
          // Mostly false alarms: an address the router turned away, and no more than that.
          if (src) { r.sort = "conn"; r.act = 2; r.src = src; r.sport = port(at_port); }
        } else if (/ login/.test(tag)) {
          login(r, !/failure/.test(tag), "", src, /^remote/.test(tag) ? "remote management" : "management");
        } else if (tag === "log cleared") change(r, "log-cleared", "", src, "The log was cleared");
        else if (tag === "dhcp ip") r.src = address((/\(?([\d.]{7,15})\)?/.exec(m[2]) || [])[1]);
        else r.src = src;
        return "Netgear";
      }

      // ---- DrayTek Vigor: the filter's lines, the user access log and VPN sign-ins.
      const HOSTPORT = "(" + IPANY + "?)(?::(\\d{1,5}))?";
      const VG = {
        filter: new RegExp("\\[FILTER\\]\\[(Block|Pass)\\]\\[([^,\\]]{1,40})(?:, *[\\d:]{1,12} *)?\\]\\[@S:R=(\\d{1,4}:\\d{1,4}), *" + HOSTPORT + "->" + HOSTPORT + "\\]\\[(\\w{1,8})\\]"),
        csm: new RegExp("\\[CSM\\w{0,8}\\]\\[Block\\].{0,120}?\\[@S:R=(\\d{1,4}:\\d{1,4}), *" + HOSTPORT + "->"),
        ipf: new RegExp("\\[((?:IPF|URLF)-[^\\]]{0,60}|FILTER)\\] (PASS|BLOCK) src ip (" + IPANY + ")(?: mac [\\w:]{1,20})? dst ip (" + IPANY + ") proto (\\w{1,8})(?: DPT=(\\d{0,5}))?", "i"),
        user: new RegExp("Local User \\(MAC=[^)]{0,30}\\): *" + HOSTPORT + " -> " + HOSTPORT + "(?: \\((TCP|UDP)\\))?"),
        tunnel: new RegExp("\\[H2L\\]\\[(UP|DOWN)\\]\\[([^\\]]{1,30})\\]\\[@(?:\\d{1,4}:)?([^\\]]{0,100}?)(?: from (" + IPANY + "))?\\]"),
        radius: new RegExp("\\[(PPTP|L2TP|SSL|IPsec)\\].{0,40}?\\[\\d{1,4}:([^\\]]{0,100})\\]\\[@(" + IPANY + ")\\] .{0,40}?authentication fail", "i"),
        portal: new RegExp("\\[SSL\\] ?Portal login fail from IP (" + IPANY + ")", "i"),
        entry: /Incoming Call Failed : No Such Entry for (\S{1,100})/,
      };
      const DRAYTEK = /\[(?:FILTER|IPF-|CSM|H2L\]|PPTP\]|L2TP\]|SSL\]|IPsec\])|Local User \(MAC=|Incoming Call Failed : /;
      function draytek(line, r) {
        let g;
        if ((g = VG.filter.exec(line))) {
          const proto = g[8].toLowerCase(), flags = /Flag=([A-Z]{1,8})/.exec(line);
          if (conn(r, g[1] === "Pass" ? 1 : 2, g[4], g[5], g[6], g[7], proto)) {
            r.packet = true; r.rule = "filter " + g[3]; r.dir = /^WAN->/.test(g[2]) ? "in" : /->WAN$/.test(g[2]) ? "out" : "";
            if (proto === "tcp" && flags) r.syn = flags[1] === "S" ? 1 : 0;
          }
        } else if ((g = VG.ipf.exec(line))) {
          if (conn(r, g[2].toUpperCase() === "PASS" ? 1 : 2, g[3], 0, g[4], g[6], g[5].toLowerCase())) { r.packet = true; r.rule = g[1]; }
        } else if ((g = VG.user.exec(line))) {
          // The router's note that a machine went to an address. It does not say what the filter made of it.
          if (conn(r, 0, g[1], g[2], g[3], g[4], (g[5] || "").toLowerCase())) r.dir = "out";
        } else if ((g = VG.tunnel.exec(line))) {
          if (g[1] === "UP") login(r, true, g[3], g[4], "the VPN", true); else { r.src = address(g[4]); r.user = tidy(g[3], 100); }
        } else if ((g = VG.radius.exec(line))) login(r, false, g[2], g[3], "the VPN", true);
        else if ((g = VG.portal.exec(line))) login(r, false, "", g[1], "the VPN", true);
        else if ((g = VG.entry.exec(line))) login(r, false, g[1], "", "the VPN", true);
        else if ((g = VG.csm.exec(line))) { r.src = address(g[2]); r.sport = port(g[3]); r.rule = "content rule " + g[1]; r.act = 2; }
        else if (!/\b(?:Vigor\w{0,12}|DrayTek):? \[/.test(line)) return "";
        head(line, r);
        r.msg = tidy(mask(line.replace(/^.{0,80}?(?=\[|Local User|Incoming Call)/, "")), 300);
        return "DrayTek Vigor";
      }

      // ---- Barracuda CloudGen Firewall: the activity log, as name=value or as values alone, between upright lines.
      const CG = /(?:\b(Local)?(Allow|Block|Drop|Detect|Fail|Remove): +|(?=type=))((?:type=)?(?:LIN|LOUT|LB|FWD|IFWD|PXY|IPXY|TAP|LRD|<cumulative>)\|)/g;
      const CG_NAMES = ["type", "proto", "srcIF", "srcIP", "srcPort", "srcMAC", "dstIP", "dstPort", "dstService", "dstIF", "rule", "info", "srcNAT", "dstNAT", "duration", "count", "receivedBytes", "sentBytes", "receivedPackets", "sentPackets", "user"];
      const CG_LOGIN = new RegExp("\\bboxconfig\\[\\d{1,10}\\]: Login (\\S{1,100}) from (" + IPANY + ") : (Allowed|Denied)|\\bLOGIN ATTEMPT: Login from (" + IPANY + "): Denied");
      function cloudgenTime(line, r) {
        const m = /(?:^|[\s>])(\d{4}) (\d\d) (\d\d) (\d\d:\d\d:\d\d) ([+-]\d\d:\d\d) /.exec(line.slice(0, 80));
        if (m) stamp(r, `${m[1]}-${m[2]}-${m[3]}`, m[4], m[5]); else head(line, r);
      }
      // The values go on to the end of the line. That is counted and not asked of the expression, which read them again from
      // every place where they could begin. A record out of an export can hold a line break, and they do not go over one.
      function cgOf(line) {
        let m; CG.lastIndex = line.lastIndexOf("\n") + 1;
        while ((m = CG.exec(line)) && line.length - CG.lastIndex > 4000) CG.lastIndex = m.index + 1;
        if (m) m[3] += line.slice(CG.lastIndex);
        return m;
      }
      function cloudgen(line, m, r) {
        cloudgenTime(line, r);
        const f = m[3].split("|", 40), k = Object.create(null);
        if (m[3].startsWith("type=")) for (const part of f) { const e = part.indexOf("="); if (e > 0) k[part.slice(0, e)] = part.slice(e + 1); }
        else CG_NAMES.forEach((name, i) => { k[name] = f[i] || ""; });
        const did = m[2] || "", proto = (k.proto || "").toLowerCase(), ported = proto === "tcp" || proto === "udp";
        r.msg = tidy(mask([(m[1] || "") + did, k.type, k.info].filter(Boolean).join(" ")), 300);
        if (conn(r, did === "Allow" ? 1 : did === "Block" || did === "Drop" ? 2 : 0, k.srcIP, ported ? k.srcPort : 0, k.dstIP, ported ? k.dstPort : 0, proto)) {
          r.rule = tidy(k.rule, 80); r.user = tidy(k.user, 100);
          r.dir = k.type === "LIN" || k.type === "IFWD" ? "in" : k.type === "LOUT" ? "out" : "";
          // The documents do not say which side "sent" and "received" are seen from, so they are only added up.
          r.moved = bytesOf(k.sentBytes) + bytesOf(k.receivedBytes);
          // A session is written when it starts and again, with its sizes, when it goes. It is counted once.
          if (did === "Remove") r.sort = "bytes"; else r.moved = 0;
        }
        return "Barracuda CloudGen";
      }
      function cloudgenLogin(line, g, r) {
        cloudgenTime(line, r);
        // The firewall's own programs sign in from itself all day.
        const ip = g[2] || g[4];
        r.msg = tidy(mask(line.slice(g.index)), 300);
        if (!LOOP.test(ip)) login(r, g[3] === "Allowed", g[1] || "", ip, "management");
        return "Barracuda CloudGen";
      }

      // ---- Sophos UTM 9: who signed in, from the authentication daemon.
      function utmSignIn(line, r) {
        const k = pairs(line), utm = /(\d{4}):(\d\d):(\d\d)-(\d\d:\d\d:\d\d)/.exec(line.slice(0, 80));
        if (utm) stamp(r, `${utm[1]}-${utm[2]}-${utm[3]}`, utm[4], ""); else head(line, r);
        r.msg = tidy(mask([k.name, k.caller, k.reason].filter(Boolean).join(" ")), 300);
        const ok = k.name === "Authentication successful", caller = k.caller || "";
        // Other programs ask it too, for people who only browse, so only the callers that are known are sign-ins here.
        const service = caller === "webadmin" ? "management" : caller === "openvpn" ? "the VPN" : caller === "portal" ? "the user portal" : "";
        if (service && (ok || k.name === "Authentication failed")) login(r, ok, k.user, k.srcip, service, caller !== "webadmin");
        else { r.src = address(k.srcip); r.user = tidy(k.user, 100); }
        return "Sophos";
      }

      // Records written as JSON: Arista, Barracuda CloudGen and F5 BIG-IP.
      function object(o, r) {
        const k = Object.create(null);
        let seen = 0;
        const take = (from) => { for (const name of Object.keys(from)) { const v = from[name]; if (seen++ > 300) return; if (v === null || v === undefined) continue; if (typeof v !== "object") { if (k[name] === undefined) k[name] = String(v); } else if (name === "sessionEvent" || name === "httpRequestEvent") take(v); } };
        take(o);
        const arista = /com\.untangle\./.test(k.class || "");
        const f5 = k.telemetryEventCategory || k.device_product || k.errdefs_msgno;
        const cuda = k.fw_rule !== undefined || (k.component === "firewall" && k.src_ip);
        if (!arista && !f5 && !cuda) return "";
        const when = k.timeStamp || k.date_time || k.event_timestamp || k.f5telemetry_timestamp || k.req_start_time || k.timestamp;
        if (!written(r, when) && !epoch(r, k.timestamp) && when) head(String(when), r);
        const kind = arista ? "Arista NG Firewall" : f5 ? "F5 BIG-IP" : "Barracuda CloudGen";
        const what = (k.class || "").split(".").pop();
        r.msg = tidy(mask([what, k.action, k.operation, k.msg || k.description, k.name || k.requestLine || k.http_uri, k.Access_Policy_Result].filter(Boolean).join(" ")), 300);
        if (what === "AdminLoginEvent") { login(r, k.succeeded === "true", k.login, k.clientAddress, "management"); return kind; }
        if (k.Access_Policy_Result) { r.src = address(pick(k, SRC)); return kind; }
        if (k.type && k.operation && k.description) {
          threat(r, k.description, /block|drop|deny/i.test(k.operation), +k.threat_severity >= 3 ? "high" : "medium"); r.src = address(k.src_ip); r.dst = address(k.dst_ip); r.dport = port(k.port); r.user = tidy(k.user, 100); return kind;
        }
        if (/IntrusionPrevention/.test(what)) { threat(r, k.msg, k.blocked === "true", "medium"); r.src = address(k.ipSource); r.dst = address(k.ipDestination); r.sport = port(k.sportItype); r.dport = port(k.dportIcode); return kind; }
        const act = k.blocked === "true" || k.flagged === "blocked" ? 2 : k.blocked === "false" || k.entitled !== undefined ? 1 : /^(?:reject|drop|block|denied?)/i.test(k.action || "") || /block|fail/i.test(k.action || "") ? 2 : cuda ? 1 : verdict(k.action || "");
        if (named(k, r, act)) {
          r.sent = bytesOf(k.fwd_bytes || k.p2sBytes || k.bytes_in); r.rcvd = bytesOf(k.rev_bytes || k.s2pBytes || k.bytes_out);
          r.rule = tidy(k.fw_rule || k.acl_rule_name || "", 80);
          // Only one record for each connection is counted.
          if (!(arista && what === "SessionEvent") && !(cuda && k.action === "End") && !(f5 && k.acl_rule_name)) r.sort = act === 2 ? "conn" : "";
        }
        r.user = tidy(pick(k, ["user", "username"]), 100);
        return kind;
      }

      // Which of those a line is from, if any.
      function other(line, r) {
        let m;
        const open = line.indexOf("{");
        if (open >= 0 && (line.indexOf("com.untangle.") > 0)) { let o; try { o = JSON.parse(line.slice(open)); } catch (e) { return ""; } return object(o, r); }
        if (/\bRT_(?:FLOW|IDP|IDS|UTM|AAMW|SECINTEL)\b|\bUI_(?:LOGIN_EVENT|AUTH_EVENT|COMMIT|CFG_AUDIT_OTHER)\b|\bKMD_(?:PM_SA_ESTABLISHED|VPN_UP_ALARM_USER)\b|\bSSHD_LOGIN_FAILED \[junos@/.test(line)) return juniper(line, r);
        if (line.indexOf("PulseSecure: ") >= 0 || line.indexOf(" PulseSecure ") >= 0) return pulse(line, r);
        if (line.indexOf("-PPE-") > 0 && (m = CITRIX.exec(line))) return citrix(line, m, r);
        if (line.indexOf(" fw=\"") > 0 && line.indexOf(" tz=") > 0 && (line.indexOf("id=firewall ") >= 0 || line.indexOf(" logtype=\"") > 0 && line.indexOf(" startime=\"") > 0)) return stormshield(line, r);
        if (line.indexOf("|") > 0 && (m = cgOf(line))) return cloudgen(line, m, r);
        if ((line.indexOf("boxconfig[") >= 0 || line.indexOf("LOGIN ATTEMPT: ") >= 0) && (m = CG_LOGIN.exec(line))) return cloudgenLogin(line, m, r);
        if (line.indexOf("logon_user=") >= 0 && line.indexOf("traff_direct=") >= 0) return forticlient(line, r);
        if ((m = MERAKI.exec(line))) return meraki(line, m, r);
        if ((m = CUDA.exec(line))) return barracuda(line, m, r);
        if (line.indexOf("%") >= 0 && (m = /%(?:SEC|SEC_LOGIN|SYS|FW|PARSER|SSH|AAA|ZONE|APPFW|IPV6|IPV6_ACL|FMANFP)-\d-[A-Z0-9_]+:/.exec(line))) return ios(line, m.index, r);
        if (line.indexOf("errdefs_msgno=") >= 0) return object(pairs(line), r);
        if (line.indexOf("CEF:0|Citrix|") >= 0) {
          const k = pairs(line), name = line.slice(line.indexOf("CEF:0|Citrix|")).split("|")[5] || "";
          head(line, r);
          threat(r, name.replace(/^APPFW_/, "").toLowerCase(), k.act === "blocked", "medium");
          r.src = address(k.src); r.sport = port(k.spt); r.msg = tidy(mask(`${name} ${k.act || ""} ${k.request || ""}`), 300);
          return "Citrix ADC";
        }
        if (line.indexOf("-PPE-") > 0 && (m = /-PPE-\d+ - - default (\w{1,20}) (\w{1,40}) \d+ \d+ : /.exec(line))) { head(line, r); return citrixSaid(line.slice(m.index + m[0].length), m[1], m[2], r); }
        const fw = line.indexOf("FW: ");
        if (fw >= 0 && (m = new RegExp("^FW: +(\\S{1,30}) +([ADR]) +(\\w{1,6}) +(" + IPANY + ") +(" + IPANY + ") +(\\d{1,5}) +(\\d{1,5})").exec(line.slice(fw)))) {
          head(line, r);
          const ports = m[3] === "tcp" || m[3] === "udp";
          if (conn(r, m[2] === "A" ? 1 : 2, m[4], ports ? m[6] : 0, m[5], ports ? m[7] : 0, m[3].toLowerCase())) { r.packet = true; r.msg = tidy(line.slice(fw), 200); }
          return "Juniper SRX";
        }
        return "";
      }

      // A message with no layout of its own here still says which addresses it is about.
      function rest(s, r) {
        if (r.sort === "conn" || r.sort === "bytes" || r.sort === "carried" || r.sort === "threat" || r.sort === "change") return;
        if (r.sort === "login") { if (!r.dst) { const e = ends(s); if (e.length > 1) { r.dst = e[1][0]; r.sport = e[0][1]; r.dport = e[1][1]; } } return; }
        // The addresses in a quoted packet are the ones an ICMP error is about.
        const inside = s.indexOf("Original IP payload:");
        let e = ends(inside > 0 ? s.slice(inside) : s);
        const far = /\bfaddr ([^\s/]{2,45})\/(\d+)/.exec(s), near = /\bladdr ([^\s/]{2,45})\/(\d+)/.exec(s);
        if (far && near) {
          // gaddr is the address a translation shows, so it is neither end.
          e = [[address(far[1]), 0], [address(near[1]), 0]];
          if (/\boutbound\b|Teardown/i.test(s)) e.reverse();
        }
        const both = /Local:(\S{1,100}) Remote:(\S{1,100})/.exec(s);
        if (both) {
          const half = (v) => { const c = v.lastIndexOf(":"); return [address(v.slice(0, c)), port(v.slice(c + 1))]; };
          e = [half(both[1]), half(both[2])];
        }
        if (e.length === 1 && s.indexOf(" to ") >= 0 && s.indexOf(e[0][0]) > s.indexOf(" to ")) e = [["", 0], e[0]];
        const one = e[0] || ["", 0], two = e[1] || ["", 0], refused = /\b(?:Deny|Denied|denied|discarded|Dropped|Dropping)\b/.test(s);
        r.src = one[0]; r.dst = two[0]; r.sport = one[1]; r.dport = two[1];
        const p = /\b(TCP|UDP|ICMP|SCTP)\b/i.exec(s);
        r.proto = p ? p[1].toLowerCase() : "";
        const moved = /\bbytes (\d{1,15})\b/.exec(s);
        r.moved = moved ? bytesOf(moved[1]) : 0;
        if (refused && (r.src || r.dst)) { r.sort = "conn"; r.act = 2; r.syn = /no connection|reverse path|ICMP|flags/i.test(s) ? 0 : -1; }
      }

      // ---- FortiGate
      function forti(line, r, given) {
        const k = given || pairs(line);
        if (!k.type) return "";
        const dated = stamp(r, k.date, k.time, k.tz);
        // The event's own time is exact. Where it is days away from the date on the line it is not to be believed.
        if (k.eventtime && /^\d{10,19}$/.test(k.eventtime) && (!dated || Math.abs(+k.eventtime.slice(0, 10) - r.t) < 2 * 86400)) { r.t = +k.eventtime.slice(0, 10); r.local = false; }
        else if (!dated) head(line, r);
        const action = (k.action || "").toLowerCase(), sub = (k.subtype || "").toLowerCase(), desc = k.logdesc || "";
        const ui = /\(([0-9a-fA-F.:]{3,45})\)/.exec(k.ui || ""), from = k.srcip || (ui ? ui[1] : "") || k.remip || "";
        r.msg = tidy(mask([sub, action, desc, k.msg, k.cfgpath, k.cfgobj, k.cfgattr].filter(Boolean).join(" "), !!k.cfgattr), 300);
        if (k.type === "traffic") {
          // "ip-conn" was allowed and nothing answered. utmaction says a security check stopped it afterwards.
          if (conn(r, /^(?:deny|blocked)$/.test(action) || /^(?:block|blocked|reset|drop)/.test(k.utmaction || "") ? 2 : action ? 1 : 0, k.srcip, k.srcport, k.dstip, k.dstport, k.proto === "6" ? "tcp" : k.proto === "17" ? "udp" : k.proto === "1" ? "icmp" : k.proto || "")) {
            // sentbyte is the total so far, and sentdelta only what is new since the line before.
            const total = k.sentbyte !== undefined || k.rcvdbyte !== undefined;
            r.sent = bytesOf(total ? k.sentbyte : k.sentdelta); r.rcvd = bytesOf(total ? k.rcvdbyte : k.rcvddelta);
            if (k.sessionid && total) again(r, `f ${k.devid || k.devname} ${k.sessionid} ${r.src} ${r.sport} ${r.dst} ${r.dport}`, r.sent, r.rcvd, /^(?:close|timeout|server-rst|client-rst)$/.test(action));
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
          if (action === "login" && k.status) login(r, k.status === "success", k.user, from, "management");
          else if (/^(?:authentication|fsso-logon|auth-logon)$/.test(action) && !/vpn/.test(sub)) { if (action !== "authentication" || k.status === "success" || k.status === "failure") login(r, k.status !== "failure", k.user, from, "the network"); }
          else if (/user login/i.test(desc || k.desc || "") && /login|fail|success|accepted/i.test(`${action} ${desc || k.desc} ${k.msg || ""}`)) login(r, !/fail|denied/i.test(`${desc || k.desc} ${k.msg || ""} ${k.authmsg || ""}`), k.user, k.remote_ip || from || (/\(([0-9a-fA-F.:]{3,45})\)/.exec(k.userfrom || "") || [])[1], "management");
          else if (/vpn/.test(sub)) {
            const user = k.user && k.user !== "N/A" ? k.user : k.xauthuser || "";
            if (action === "tunnel-up") { login(r, true, user, k.remip, "the VPN", true); once(r, "up " + (k.tunneltype || "")); }
            else if (/ssl-login-fail|ssl-exit-fail|login-fail/.test(action) || /login fail/i.test(desc)) login(r, false, user, k.remip, "the VPN", true);
            else if (action === "tunnel-down" && (k.sentbyte || k.rcvdbyte)) { r.sort = "carried"; r.ip = address(k.remip); r.sent = bytesOf(k.sentbyte); r.rcvd = bytesOf(k.rcvdbyte); }
          } else if (/backup|backed up/i.test(action + " " + desc + " " + (k.msg || "")) && /config/i.test(desc + " " + (k.msg || ""))) change(r, "backup", k.user, from, r.msg);
          else if (/log(?:s)? (?:was |were )?(?:cleared|erased|deleted)|(?:cleared|erased) .{0,20}logs?\b/i.test(desc + " " + (k.msg || ""))) change(r, "log-cleared", k.user, from, r.msg);
          else if (k.cfgpath) {
            const where = k.cfgpath;
            const off = /^log\./.test(where) && /status\[[^\]]*->disable\]/.test(k.cfgattr || "");
            change(r, off ? "logging-off" : /^(?:system\.admin|user\.)/.test(where) ? (action === "add" ? "account-made" : action === "delete" ? "account-removed" : "account-changed") : /^firewall\./.test(where) ? "rules" : "settings", k.user, from, r.msg);
          }
        }
        if (r.sort !== "conn") {
          if (r.sort !== "threat" && !r.src) r.src = address(from || k.remote_ip);
          if (!r.dst) r.dst = address(k.dstip || k.locip);
          r.sport = port(k.srcport || k.remport || k.remote_port); r.dport = port(k.dstport || k.locport);
          if (!r.proto) r.proto = k.proto === "6" ? "tcp" : k.proto === "17" ? "udp" : "";
          r.sent = r.sent || bytesOf(k.sentbyte); r.rcvd = r.rcvd || bytesOf(k.rcvdbyte);
          if (!r.sort && /^(?:block|blocked|dropped|reset|deny)$/.test(action)) r.act = 2;
        }
        return "FortiGate";
      }

      // ---- Palo Alto
      const PANW = /^(?:TRAFFIC|THREAT|SYSTEM|CONFIG|GLOBALPROTECT|USERID|AUTHENTICATION|AUTH|DECRYPTION|HIPMATCH|IPTAG|CORRELATION|GTP|SCTP|START|END)$/;
      // A command an administrator ran, from the audit log: "time,audit,version,how,account,command,result".
      function audit(line, f, r) {
        const d = /(\d{4}\/\d\d\/\d\d) (\d\d:\d\d:\d\d),audit,/.exec(line);
        if (d) stamp(r, d[1], d[2], ""); else head(line, r);
        const user = f[3] || "", said = tidy(mask(f[4] || "", true), 250);
        r.msg = said; r.user = tidy(user, 100);
        if (/<export>|\bexport (?:configuration|config)\b|\bscp export\b|\btftp export\b/i.test(said)) change(r, "backup", user, "", said);
        else if (/<clear><log|\bclear log\b/i.test(said)) change(r, "log-cleared", user, "", said);
        return "Palo Alto";
      }
      function palo(line, r) {
        const f = commas(line);
        let base = -1;
        for (let i = 2; i < 6 && i < f.length; i++) {
          if (PANW.test(f[i])) { base = i - 3; break; }
          if (f[i] === "audit" && /^\d{3,5}$/.test(f[i + 1] || "")) return audit(line, f.slice(i), r);
        }
        if (base < 0) return "";
        const v = (i) => f[i + base] || "", type = v(3) === "AUTH" ? "AUTHENTICATION" : v(3), sub = v(4).toLowerCase(), when = v(6) || v(1);
        const d = /(\d{4}\/\d\d\/\d\d) (\d\d:\d\d:\d\d)/.exec(when);
        if (d) stamp(r, d[1], d[2], ""); else head(line, r);
        if (type === "TRAFFIC") {
          const action = v(30).toLowerCase();
          if (conn(r, sub === "drop" || sub === "deny" ? 2 : action === "allow" ? 1 : action ? 2 : 0, v(7), v(24), v(8), v(25), v(29).toLowerCase())) { r.sent = bytesOf(v(32)); r.rcvd = bytesOf(v(33)); r.rule = v(11); r.msg = tidy(`${sub} ${action} ${v(14)}`, 200);
            if ((sub === "start" || sub === "end") && v(22) !== "0" && v(22)) again(r, `p ${v(2)} ${v(22)} ${r.src} ${r.sport} ${r.dst} ${r.dport}`, r.sent, r.rcvd, sub === "end");
          }
        } else if (type === "THREAT") {
          const action = v(30).toLowerCase(), back = v(35).toLowerCase() === "server-to-client";
          r.rule = v(11); r.msg = tidy(mask(`${sub} ${action} ${v(32)} ${v(31)}`), 300);
          if (/^(?:virus|spyware|vulnerability|wildfire|wildfire-virus)$/.test(sub) && !(/wildfire/.test(sub) && /benign/i.test(v(33)))) threat(r, v(32), !/^(?:alert|allow)$/.test(action), v(34));
          r.src = address(v(back ? 8 : 7)); r.dst = address(v(back ? 7 : 8));
          r.sport = port(v(back ? 25 : 24)); r.dport = port(v(back ? 24 : 25)); r.proto = v(29).toLowerCase();
          if (!r.sort && action && !/^(?:alert|allow)$/.test(action)) r.act = 2;
        } else if (type === "GLOBALPROTECT") {
          // 8 what happened, 9 the step, 12 the account, 14 the computer, 15 the address it came from, 28 how it went.
          const what = v(8), good = v(28).toLowerCase() === "success", bad = /fail/i.test(v(28));
          r.msg = tidy(mask([what, v(9), v(14), v(29)].filter(Boolean).join(" ")), 200);
          if (bad && /auth|login|connected/i.test(what + " " + v(9))) login(r, false, v(12), v(15), "the VPN", true);
          else if (good && /^(?:gateway-connected|gateway-auth)$/.test(what)) login(r, true, v(12), v(15), "the VPN", true);
          else { r.src = address(v(15)); r.user = tidy(v(12), 100); }
          once(r, what);
          // The address the computer was given inside the network.
          r.dst = address(v(17)); if (r.dst === "0.0.0.0") r.dst = "";
        } else if (type === "AUTHENTICATION") {
          const said = `${v(18)} ${v(19)} ${v(20)}`;
          r.msg = tidy(mask(said), 250);
          if (/fail|denied|invalid/i.test(said)) login(r, false, v(9), v(8), "the network");
          else if (/succe/i.test(said)) login(r, true, v(9), v(8), "the network");
          else { r.src = address(v(8)); r.user = tidy(v(9), 100); }
        } else if (type === "USERID" || type === "IPTAG") {
          r.src = address(v(8)); r.user = type === "USERID" ? tidy(v(9), 100) : "";
          r.msg = tidy(`${type === "USERID" ? "Account at this address" : "Address tagged " + v(9)}: ${sub}`, 200);
        } else if (type === "HIPMATCH") { r.src = address(v(11)); r.user = tidy(v(7), 100); r.msg = tidy(`Computer check of ${v(9)}`, 200);
        } else if (type === "CORRELATION") { r.src = address(v(7)); r.msg = tidy(mask(f.slice(base + 8).join(" ")), 200);
        } else if (type !== "SYSTEM" && type !== "CONFIG") {
          // Decryption and tunnel records are laid out as traffic is. The traffic log counts the connection.
          r.src = address(v(7)); r.dst = address(v(8)); r.sport = port(v(24)); r.dport = port(v(25)); r.proto = v(29).toLowerCase(); r.msg = tidy(`${type} ${sub}`, 100);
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
        const action = (k.action || "").toLowerCase(), product = k.product || k.productname || "";
        const srv = k.service || k.svc, from = k.s_port || k.sport_svc, what = `${action} ${k.operation || ""}`;
        r.msg = tidy(mask([product, k.action, k.operation, k.protection_name || k.attack, k.objectname].filter(Boolean).join(" ")), 300);
        if (/log ?out/i.test(what)) { r.user = tidy(k.user || k.administrator, 100); r.src = address(k.src || k.client_ip); }
        else if (/log ?in/.test(action) || /log ?in|authentication/i.test(k.operation || "")) login(r, !/fail|reject|deny|wrong password/i.test(`${action} ${k.status || ""} ${k.audit_status || ""} ${k.additional_info || ""}`), k.user || k.administrator, k.src || k.client_ip, /vpn|mobile/i.test(product) ? "the VPN" : "management", /vpn|mobile/i.test(product));
        else if (k.operation && (k.administrator || k.client_ip)) change(r, /delete|modify|create|add|set/i.test(k.operation) ? (/administrator|user/i.test(k.objecttype || "") ? "account-changed" : "rules") : "settings", k.administrator, k.client_ip, r.msg);
        else if (k.protection_name || /ips|smartdefense|anti-bot|anti-virus|threat/i.test(product)) { if (threat(r, k.protection_name || k.attack || k.malware_family, /prevent|drop|reject|block/.test(action), k.severity)) { r.src = address(k.src); r.dst = address(k.dst); if (r.severity === "1") r.severity = "low"; } }
        else if (action && conn(r, /accept|allow|encrypt|decrypt/.test(action) ? 1 : /drop|reject|block|prevent/.test(action) ? 2 : 0, k.src, from, k.dst, srv, k.proto === "6" ? "tcp" : k.proto === "17" ? "udp" : k.proto || "")) {
          r.sent = bytesOf(k.client_outbound_bytes || k.sent_bytes); r.rcvd = bytesOf(k.client_inbound_bytes || k.received_bytes); r.rule = k.rule_name || k.rule || "";
        }
        if (r.sort !== "conn") {
          // A rule that drops matched packets keeps them as <from,port,to,port,protocol;interface>.
          const packet = !k.src && /<([^,<>]{2,45}),(\d{1,5}),([^,<>]{2,45}),(\d{1,5}),(\d{1,3});/.exec(k.packets || "");
          if (packet && !r.sort && conn(r, 2, packet[1], packet[2], packet[3], packet[4], packet[5] === "6" ? "tcp" : packet[5] === "17" ? "udp" : "")) r.packet = true;
          else {
            if (r.sort !== "threat" && !r.src) r.src = address(k.src || k.client_ip);
            if (!r.dst) r.dst = address(k.dst);
            r.sport = port(from); r.dport = port(srv);
          }
        }
        return "Check Point";
      }

      // ---- SonicWall
      function sonic(line, r) {
        const k = pairs(line), m = /^(\d{4}-\d\d-\d\d) (\d\d:\d\d:\d\d)( UTC)?/.exec(k.time || "");
        if (m) stamp(r, m[1], m[2], m[3] ? "UTC" : ""); else head(line, r);
        const said = k.msg || "", a = String(k.src || "").split(":"), b = String(k.dst || "").split(":"), proto = String(k.proto || "").split("/")[0];
        const src = k.src && k.src.split(":").length > 4 ? k.src : a[0] || k.srcV6, dst = k.dst && k.dst.split(":").length > 4 ? k.dst : b[0] || k.dstV6;
        r.msg = tidy(mask(said), 300);
        if (/(?:administrator|user|vpn).{0,40}login (?:allowed|denied|failed)|login (?:allowed|denied|failed).{0,40}(?:administrator|user)/i.test(said)) login(r, /allowed/i.test(said), k.usr || k.user, src, /vpn/i.test(said) ? "the VPN" : "management", /vpn/i.test(said));
        else if (/(?:IPS|Anti-Virus|Anti-Spyware|Botnet).{0,40}(?:Alert|Detected|Prevention)/i.test(said)) { threat(r, k.ipscat || k.spycat || (k.sid ? said + " " + k.sid : said), /prevention|blocked|dropped/i.test(said), ""); r.src = address(src); r.dst = address(dst); }
        else if (/log (?:has been )?cleared/i.test(said)) change(r, "log-cleared", k.usr, src, r.msg);
        else if (/(?:settings|configuration).{0,30}(?:exported|backed up)/i.test(said)) change(r, "backup", k.usr, src, r.msg);
        else if (/(?:rule|configuration|settings).{0,30}(?:added|modified|deleted|changed|imported)/i.test(said)) change(r, /rule/i.test(said) ? "rules" : "settings", k.usr, src, r.msg);
        else if (conn(r, /drop|den(?:y|ied)|block|reject|discard/i.test(said + " " + (k.fw_action || "")) ? 2 : /connection (?:opened|closed)|allowed|forward/i.test(said + " " + (k.fw_action || "")) ? 1 : 0, src, a[1], dst, b[1], proto)) { r.sent = bytesOf(k.sent); r.rcvd = bytesOf(k.rcvd); r.rule = k.rule || "";
          const step = /connection (opened|closed)/i.exec(said);
          if (step) again(r, `s ${k.sn} ${r.src} ${r.sport} ${r.dst} ${r.dport} ${r.proto}`, r.sent, r.rcvd, step[1].toLowerCase() === "closed");
        }
        if (r.sort !== "conn") {
          if (r.sort !== "threat" && !r.src) r.src = address(src);
          if (!r.dst) r.dst = address(dst);
          r.sport = port(a[1]); r.dport = port(b[1]);
        }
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
        const type = k.log_type || k.sys || "", part = k.log_component || k.sub || "", state = (k.status || k.log_subtype || k.action || "").toLowerCase(), from = k.src_ip || k.srcip || k.sourceip || "", to = k.dst_ip || k.dstip || k.destinationip || "";
        r.msg = tidy(mask([type, part, k.log_subtype, k.message || k.name].filter(Boolean).join(" ")), 300);
        if (type === "SecureWeb") {
          // The web proxy of the older UTM: one line for each request.
          const url = String(k.url || ""), at = /^https?:\/\/[^/:]{1,255}:(\d{1,5})/i.exec(url);
          if (conn(r, k.action === "block" ? 2 : k.action === "pass" ? 1 : 0, from, k.srcport, to, at ? at[1] : /^https:/i.test(url) ? 443 : /^http:/i.test(url) ? 80 : k.dstport, "tcp")) r.msg = tidy(mask(`${k.action || ""} ${k.method || ""} ${url || k.name || ""}`), 300);
          else { r.src = address(from); r.dst = address(to); }
          return "Sophos";
        }
        if (/idp|ips|anti-?virus|atp|virus|threat/i.test(type + " " + part) && (k.signature_msg || k.virus || k.threatname || k.malware)) { threat(r, k.signature_msg || k.virus || k.threatname || k.malware, /drop|block|deny|denied|clean|quarantine|virus/.test(state + " " + (k.log_subtype || "").toLowerCase()), k.severity || k.priority); r.src = address(from); r.dst = address(to); }
        else if (/authentication|admin|gui|cli|ssl ?vpn|ipsec/i.test(part) && /success|fail/.test(state)) login(r, /success/.test(state), k.user_name || k.user, from, /vpn|ipsec/i.test(part) ? "the VPN" : "management", /vpn|ipsec/i.test(part));
        else if (from && to && conn(r, /den|drop|reject|block/.test(state + " " + (k.log_subtype || "").toLowerCase()) ? 2 : /allow|accept|pass/.test(state + " " + (k.log_subtype || "").toLowerCase()) ? 1 : 0, from, k.src_port || k.srcport, to, k.dst_port || k.dstport, (k.protocol || (k.proto === "6" ? "tcp" : k.proto === "17" ? "udp" : k.proto || "")).toLowerCase())) { r.sent = bytesOf(k.sent_bytes || k.bytes_sent); r.rcvd = bytesOf(k.recv_bytes || k.bytes_received); r.rule = k.fw_rule_id || k.fwrule || "";
          if (k.connid && /^(?:start|interim|stop)$/i.test(k.connevent || "")) again(r, `x ${k.device_id} ${k.connid} ${r.src} ${r.sport} ${r.dst} ${r.dport}`, r.sent, r.rcvd, /^stop$/i.test(k.connevent));
        }
        else if (/backup/i.test(r.msg) && /download|export|taken/i.test(r.msg)) change(r, "backup", k.user_name || k.user, from, r.msg);
        else if (/(?:added|updated|deleted|changed|modified)\b/i.test(k.message || "") && /event/i.test(type)) change(r, /rule|policy/i.test(k.message) ? "rules" : "settings", k.user_name || k.user, from, r.msg);
        if (r.sort !== "conn") {
          if (r.sort !== "threat" && !r.src) r.src = address(from);
          if (!r.dst) r.dst = address(to);
          r.sport = port(k.src_port || k.srcport); r.dport = port(k.dst_port || k.dstport);
          r.sent = r.sent || bytesOf(k.sent_bytes || k.bytes_sent); r.rcvd = r.rcvd || bytesOf(k.recv_bytes || k.bytes_received);
          if (!r.sort && /den(?:y|ied)|drop|block|reject/.test(state)) r.act = 2;
        }
        return "Sophos";
      }

      // ---- WatchGuard
      const WG = new RegExp("\\b(Allow|Deny|ProxyAllow|ProxyDeny|ProxyDrop|ProxyStrip)\\b.{0,80}?\\b(tcp|udp|icmp)\\b(?: \\d{1,5} \\d{1,3})? (" + IPANY + ") (" + IPANY + ")(?: (\\d{1,5}) (\\d{1,5}))?", "i");
      const WG_IN = new RegExp("Authentication of (.{0,40}?)user \\[?([^\\]\\s]{1,100})\\]? from (" + IPANY + ") (?:was )?(accepted|rejected)", "i");
      const WG_VPN = new RegExp("(Mobile VPN with \\w{1,10}|SSL VPN|WSM|IKEv2|L2TP|PPTP) [Uu]ser (\\S{1,100}?)(?: from (" + IPANY + "))? (logged in|log ?in attempt was (?:rejected|successful))");
      const WG_REAL = new RegExp("Real IP address is (" + IPANY + ")");
      function watchguard(line, r) {
        head(line, r);
        const utc = /\((\d{4}-\d\d-\d\d)T(\d\d:\d\d:\d\d)\)/.exec(line);
        if (utc) stamp(r, utc[1], utc[2], "UTC"); // the time in brackets is in UTC
        let g;
        if ((g = WG_IN.exec(line))) { const vpn = /vpn|mobile|ike/i.test(g[1]); login(r, g[4].toLowerCase() === "accepted", g[2], g[3], vpn ? "the VPN" : "management", vpn); }
        else if ((g = WG_VPN.exec(line))) { const real = WG_REAL.exec(line); login(r, !/rejected/.test(g[4]), g[2].replace(/@.*/, ""), g[3] || (real && real[1]) || "", g[1] === "WSM" ? "management" : "the VPN", g[1] !== "WSM"); }
        else if ((g = WG.exec(line))) {
          if (conn(r, /allow/i.test(g[1]) ? 1 : 2, g[3], g[5], g[4], g[6], g[2].toLowerCase())) {
            const sent = /\bsent_bytes="(\d{1,15})"/.exec(line), got = /\brcvd_bytes="(\d{1,15})"/.exec(line);
            r.sent = sent ? bytesOf(sent[1]) : 0; r.rcvd = got ? bytesOf(got[1]) : 0;
          }
        }
        const name = /\(([^()]{2,60}(?:-\d\d)?)\)\s*"?$/.exec(line);
        if (r.sort === "conn") { r.rule = name ? name[1] : ""; r.msg = tidy(g[0], 200); }
        else {
          const at = line.indexOf('msg_id="'), said = line.slice(at + 18);
          r.msg = tidy(mask(said), 300);
          rest(said, r);
        }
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

      // ---- cloud providers' flow logs. A flow line is one direction of a conversation: `flow` marks it, and `syn`
      // is 1 where the log says that the source started it, 0 where it says that this is the answer.
      const AWS_V2 = columns("version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status");
      const AWS_TGW = columns("version resource-type account-id tgw-id tgw-attachment-id tgw-src-vpc-account-id tgw-dst-vpc-account-id tgw-src-vpc-id tgw-dst-vpc-id tgw-src-subnet-id tgw-dst-subnet-id tgw-src-eni tgw-dst-eni tgw-src-az-id tgw-dst-az-id tgw-pair-attachment-id srcaddr dstaddr srcport dstport protocol packets bytes start end log-status type packets-lost-no-route packets-lost-blackhole packets-lost-mtu-exceeded packets-lost-ttl-expired tcp-flags region flow-direction pkt-src-aws-service pkt-dst-aws-service");
      let aws = null;
      function columns(names) { const list = names.split(" "), at = Object.create(null); list.forEach((n, i) => { at[n] = i; }); return { at, n: list.length }; }
      const protocol = (p) => { const s = String(p === undefined || p === null ? "" : p).toLowerCase(); return s === "6" || s === "t" ? "tcp" : s === "17" || s === "u" ? "udp" : s === "1" ? "icmp" : s; };
      function awsLine(f, layout, r) {
        // CloudWatch puts its own time in front.
        const lead = f.length > layout.n && !/^\d{1,2}$/.test(f[0]) ? 1 : 0;
        const v = (name) => { const i = layout.at[name]; const x = i === undefined ? "" : f[i + lead] || ""; return x === "-" ? "" : x; };
        const gateway = !!(v("tgw-id") || v("resource-type") === "TransitGateway"), kind = gateway ? "AWS transit gateway flow log" : "AWS VPC flow log";
        if (!epoch(r, v("start") || v("end")) && lead) written(r, f[0]);
        r.on = tidy(v("interface-id") || v("tgw-attachment-id"), 60);
        const status = v("log-status");
        if (status === "NODATA" || status === "SKIPDATA") { r.skip = status === "SKIPDATA"; r.msg = status; return kind; }
        const action = v("action"), act = action === "ACCEPT" ? 1 : action === "REJECT" ? 2 : 0;
        // The packet's own addresses, where the line has them: what stands in srcaddr can be a gateway in between.
        const src = address(v("pkt-srcaddr")) || v("srcaddr"), dst = address(v("pkt-dstaddr")) || v("dstaddr");
        r.msg = tidy([action || status, r.on].filter(Boolean).join(" "));
        if (!conn(r, act, src, v("srcport"), dst, v("dstport"), protocol(v("protocol")))) return kind;
        r.flow = true;
        const flags = +v("tcp-flags");
        if (r.proto === "tcp" && flags) r.syn = (flags & 18) === 18 ? 0 : flags & 2 && !(flags & 16) ? 1 : -1;
        const way = v("flow-direction");
        r.dir = way === "egress" ? "out" : way === "ingress" ? "in" : "";
        if (act !== 2) r.sent = bytesOf(v("bytes"));
        return kind;
      }
      // One flow of Azure's: an NSG's tuple, or a virtual network's.
      const NSG = new RegExp("^(\\d{10}),(" + IPANY + "),(" + IPANY + "),(\\d{1,5}),(\\d{1,5}),([TU]),([IO]),([AD])(?:,([BCE]),\\d*,(\\d*),\\d*,(\\d*))?$");
      const VNET = new RegExp("^(\\d{10}|\\d{13}),(" + IPANY + "),(" + IPANY + "),(\\d{1,5}),(\\d{1,5}),(\\d{1,3}),([IO]),([BCED]),[A-Z_]{1,40},\\d*,(\\d*),\\d*,(\\d*)(?:,[^,]{0,60}){0,6}$");
      function tuple(r, kind, t, src, sport, dst, dport, proto, way, denied, state, sent, received) {
        epoch(r, t);
        r.msg = `${denied ? "Denied" : "Allowed"} ${way === "I" ? "inbound" : "outbound"}${state ? ", state " + state : ""}`;
        if (!conn(r, denied ? 2 : 1, src, sport, dst, dport, protocol(proto))) return kind;
        r.flow = true; r.syn = 1; r.dir = way === "I" ? "in" : "out";
        if (!denied) { r.sent = bytesOf(sent); r.rcvd = bytesOf(received); }
        // A flow is written when it begins, while it goes on and when it ends. It is one connection.
        const key = `a ${r.src} ${r.sport} ${r.dst} ${r.dport} ${r.proto}`;
        if (state === "B" || state === "C" || state === "E") {
          const known = state !== "B" && conns.has(key);
          if (known) r.sort = "bytes";
          if (state === "E") conns.delete(key);
          else { if (conns.size >= MOST.conns) conns.clear(); conns.set(key, true); }
        }
        return kind;
      }
      // Azure Firewall: the sentence of the older logs, or the named columns of the newer tables.
      const SAYS = /^\s*([A-Za-z0-9]{1,12})(?: Type=\d{1,3})?\s+request from (\S{1,60})(?: to (\S{1,300}))?(?: was DNAT'ed to (\S{1,60}))?/;
      const endpoint = (s) => { const m = /^(.*?)(?::(\d{0,5}))?\.?$/.exec(String(s || "")); return m ? [m[1], m[2] || ""] : ["", ""]; };
      function azureFirewall(o, category, r) {
        const p = o.properties && typeof o.properties === "object" ? o.properties : o, kind = "Azure Firewall", str = (v) => (typeof v === "string" || typeof v === "number" ? String(v) : "");
        const when = str(o.time) || str(o.TimeGenerated) || str(o.timeStamp);
        if (!written(r, when)) {
          // The other way Azure writes a time: month, day, year.
          const d = /^(\d{1,2})\/(\d{1,2})\/(\d{4}) (\d{1,2}):(\d\d):(\d\d)(?: ([AP])M)?(?: ([+-]\d\d:\d\d))?$/.exec(when);
          if (d) { const t = time(+d[3], d[1] - 1, +d[2], d[7] ? (d[4] % 12) + (d[7] === "P" ? 12 : 0) : +d[4], +d[5], +d[6]); r.t = t ? t - (offset(d[8]) || 0) : 0; }
        }
        const id = str(o.resourceId || o._ResourceId);
        r.on = tidy(id.slice(id.lastIndexOf("/") + 1), 80);
        const said = str(p.msg || o.msg_s);
        let act, src, dst, proto, rule = str(p.Rule), found = "", name = "", stopped = null;
        if (said) {
          r.msg = tidy(mask(said), 300);
          const m = SAYS.exec(said);
          if (!m) return kind;
          src = endpoint(m[2]); dst = endpoint(m[4] || m[3]); proto = m[1];
          const did = /\bAction: (\w{1,20})/.exec(said), action = did ? did[1] : "";
          act = m[4] ? 1 : /^(?:den|drop|reject)/i.test(action) ? 2 : /^allow/i.test(action) ? 1 : 0;
          const named = /\bRule: ([^.]{1,100})/.exec(said), threat_ = /\bThreatIntel: ([^.]{1,100})/.exec(said);
          if (named) rule = named[1];
          if (threat_) found = threat_[1];
          // The intrusion check writes what it matched into the same sentence.
          const ids = /\bIDS: (.{1,200}?)\. Priority: (\d)/.exec(said);
          if (ids) { found = ids[1]; name = ids[2]; stopped = act === 2; }
        } else {
          src = [str(p.SourceIp), str(p.SourcePort)];
          const nat = str(p.TranslatedIp);
          dst = nat ? [nat, str(p.TranslatedPort)] : [str(p.DestinationIp) || str(p.Fqdn), str(p.DestinationPort)];
          proto = str(p.Protocol);
          const action = str(p.Action);
          act = nat ? 1 : /den|drop|block/i.test(action) ? 2 : /allow/i.test(action) ? 1 : 0;
          if (/ThreatIntel/i.test(category)) found = str(p.ThreatDescription) || "what Microsoft's threat intelligence lists";
          if (/Idps/i.test(category)) { found = str(p.Description) || "signature " + str(p.SignatureId); name = str(p.Severity); }
          r.msg = tidy(mask([action || (nat ? "DNAT" : ""), str(p.Fqdn) || str(p.TargetUrl), rule, str(p.ActionReason), found].filter(Boolean).join(" ")), 300);
        }
        proto = protocol(proto);
        if (/^(?:https?|mssql)$/.test(proto)) proto = "tcp";
        let got = conn(r, act, src[0], src[1], dst[0], dst[1], proto);
        // An application rule is met by name, so there is no address to hold the far end by.
        if (!got && act && r.src && dst[0] && port(dst[1])) { r.sort = "conn"; r.act = act; r.sport = port(src[1]); r.dport = port(dst[1]); r.proto = proto; got = true; }
        if (got) { r.flow = true; r.syn = 1; r.rule = tidy(rule, 100); }
        else { r.act = act; r.src = address(src[0]); }
        if (found) {
          threat(r, found, stopped === null ? act === 2 : stopped, name === "3" ? "low" : name);
          r.src = address(src[0]); r.dst = address(dst[0]); r.sport = port(src[1]); r.dport = port(dst[1]); r.proto = proto;
        }
        return kind;
      }
      // Google Cloud: a VPC flow, or a connection that a firewall rule with logging on met.
      function google(o, r) {
        const p = o.jsonPayload, c = p.connection, rules = p.rule_details && typeof p.rule_details === "object" ? p.rule_details : null, str = (v) => (typeof v === "string" || typeof v === "number" ? String(v) : "");
        const reporter = str(p.reporter).toUpperCase(), flows = !!reporter, kind = flows ? "Google VPC flow log" : "Google firewall rules log", said = str(p.disposition).toUpperCase();
        written(r, str(p.start_time) || str(o.timestamp));
        // A flow that reached the machine was met by the ingress rules first. One that left may still have been stopped.
        const act = /DROP|DEN/.test(said) ? 2 : /ALLOW|ACCEPT/.test(said) ? 1 : !said && /^DEST/.test(reporter) ? 1 : 0;
        const machine = (/^DEST/.test(reporter) ? p.dest_instance : p.src_instance) || p.instance;
        r.on = tidy(str(machine && machine.vm_name), 80);
        r.msg = tidy([said || (flows ? "Flow" : ""), reporter ? "reported by " + reporter : "", str(rules && rules.direction), r.on].filter(Boolean).join(" "));
        if (!conn(r, act, str(c.src_ip), str(c.src_port), str(c.dest_ip), str(c.dest_port), protocol(str(c.protocol)))) return kind;
        r.flow = true;
        // Firewall rules log the connection as it was opened. A flow log says who opened it only for some TCP.
        if (!flows || p.connection_direction) r.syn = 1;
        const way = str(rules && rules.direction).toUpperCase() || (/^SRC/.test(reporter) ? "EGRESS" : /^DEST/.test(reporter) ? "INGRESS" : "");
        r.dir = way === "EGRESS" ? "out" : way === "INGRESS" ? "in" : "";
        r.rule = tidy(str(rules && rules.reference), 100);
        if (act !== 2) r.sent = bytesOf(str(p.bytes_sent));
        return kind;
      }

      // Which sort of line this is, and what it says.
      function parse(line, r) {
        clear(r);
        let p;
        const first = line.charCodeAt(0);
        // A line of a JSON file: one record on its own, or the log line kept as a piece of text inside one.
        if (first === 123 || first === 32 || first === 9 || first === 34) {
          const inner = unwrap(line);
          if (inner !== null) line = inner;
        }
        if (line.charCodeAt(0) === 123) return json(line, r);
        if (line.charCodeAt(0) === 35) {
          if (/^#Fields:/i.test(line) && /src-ip/i.test(line) && /action/i.test(line)) fields(line.slice(8));
          else if (/^#Software: Microsoft Windows Firewall/i.test(line)) fields(WINDOWS);
          return "";
        }
        if (windows && line.charCodeAt(4) === 45 && line.charCodeAt(10) === 32) return windowsLine(line, r);
        if (line.indexOf("srcaddr") >= 0 && AWS_HEAD.test(line)) { aws = columns(line.trim()); return "-"; }
        if (aws) { const f = line.trim().split(" "); if (f.length === aws.n || f.length === aws.n + 1) return awsLine(f, aws, r); }
        if ((line.endsWith("OK") || line.endsWith("DATA")) && AWS_LINE.test(line)) return awsLine(line.split(" "), AWS_V2, r);
        if (line.indexOf(" TransitGateway ") > 0 && AWS_GATE.test(line)) return awsLine(line.trim().split(" "), AWS_TGW, r);
        if (first >= 48 && first <= 57 && line.indexOf(",") > 0) {
          let g = NSG.exec(line);
          if (g) return tuple(r, "Azure NSG flow log", g[1], g[2], g[4], g[3], g[5], g[6], g[7], g[8] === "D", g[9] || "", g[10], g[11]);
          g = VNET.exec(line);
          if (g) return tuple(r, "Azure VNet flow log", g[1], g[2], g[4], g[3], g[5], g[6], g[7], g[8] === "D", g[8], g[9], g[10]);
        }
        if ((p = line.indexOf("filterlog")) >= 0) return filterlog(line, p, r);
        if ((p = line.indexOf("%ASA-")) >= 0 || (p = line.indexOf("%FTD-")) >= 0 || (p = line.indexOf("%NGIPS-")) >= 0) return cisco(line, p, r);
        if (line.indexOf(" SRC=") > 0 && line.indexOf("IN=") >= 0) return kernel(line, r);
        if (line.indexOf("id=firewall ") >= 0 && line.indexOf(" sn=") > 0 && line.indexOf(" fw=\"") < 0) return sonic(line, r);
        const theirs = other(line, r);
        if (theirs) return theirs;
        if (line.indexOf('sys="System"') >= 0 && line.indexOf('sub="auth"') >= 0) return utmSignIn(line, r);
        if (line.indexOf('device="SFW"') >= 0 || line.indexOf("log_component=") >= 0 || line.indexOf('sys="Secure') >= 0) return sophos(line, r);
        if (line.indexOf("type=") >= 0 && (line.indexOf("logid=") >= 0 || line.indexOf("devname=") >= 0 || line.indexOf("device_id=FMG") >= 0 || line.indexOf("device_id=FAZ") >= 0)) return forti(line, r);
        if (/,(?:TRAFFIC|THREAT|SYSTEM|CONFIG|GLOBALPROTECT|USERID|AUTHENTICATION|AUTH|DECRYPTION|HIPMATCH|IPTAG|CORRELATION),|,\d{6,20},(?:GTP|SCTP|START|END),|,audit,\d{3,5},/.test(line)) return palo(line, r);
        if (/\b(?:product|origin)[:=]"?/.test(line) && /\b(?:action|operation)[:=]/.test(line) || line.indexOf("@1.3.6.1.4.1.2620 ") >= 0 || / CheckPoint \d+ - \[/.test(line)) return checkpoint(line, r);
        if (line.indexOf('msg_id="') >= 0) return watchguard(line, r);
        if (line.indexOf("->") > 0 && line.indexOf("proto ") > 0 || /\b(?:system|firewall),(?:info|error|warning)/.test(line) || (/login failure for user|logged in from .{1,60} via /.test(line))) return mikrotik(line, r);
        let m;
        if (line.indexOf("[") >= 0 && (m = NG.exec(line))) return netgear(line, m, r);
        if (DRAYTEK.test(line)) { const got = draytek(line, r); if (got) return got; }
        return itself(line, r);
      }
      function unwrap(line) {
        const m = /^\s*"(?:message|log|_raw|full_log)"\s*:\s*("(?:[^"\\]|\\.)*")\s*,?\s*$/.exec(line);
        if (!m) return null;
        try { return String(JSON.parse(m[1])); } catch (e) { return null; }
      }
      function json(line, r) {
        let o;
        try { o = JSON.parse(line.replace(/,\s*$/, "")); } catch (e) { return ""; }
        if (!o || typeof o !== "object") return "";
        if (o.jsonPayload && o.jsonPayload.connection && typeof o.jsonPayload.connection === "object") return google(o, r);
        const category = String(o.category || o.Category || o.Type || "");
        if (/^(?:AzureFirewall(?:Network|Application)Rule|AZFW(?:NetworkRule|ApplicationRule|NatRule|ThreatIntel|IdpsSignature))$/.test(category)) return azureFirewall(o, category, r);
        const said = o.message || o._raw || o.full_log || o.log;
        if (typeof said === "string" && said && said.charCodeAt(0) !== 123) return parse(said, r);
        const k = Object.create(null);
        for (const name of Object.keys(o).slice(0, 200)) if (o[name] === null || typeof o[name] !== "object") k[name] = String(o[name]);
        if (k.type && (k.logid || k.devname) && k.date) return forti(line, r, k);
        return object(o, r);
      }
      return { parse, clock, box: () => { box = true; }, windows: () => !!windows };
    }

    // ---- which files are these
    // AWS's flow logs: the default line of an interface and of a transit gateway, and the header of a file of S3's.
    const AWS_LINE = /^(?:\S{10,40}[ \t]+)?[2-9] (?:\d{12}|unknown|-) (?:eni-[0-9a-f]{6,20}|-) \S+ \S+ (?:\d+|-) (?:\d+|-) (?:\d+|-) (?:\d+|-) (?:\d+|-) \d{9,11} \d{9,11} (?:ACCEPT|REJECT|-) (?:OK|NODATA|SKIPDATA)$/;
    const AWS_GATE = /^(?:\S{10,40}[ \t]+)?[2-9] TransitGateway \d{12} tgw-[0-9a-f]{6,20} /;
    const AWS_HEAD = /^(?=(?:[a-z0-9-]+ )*srcaddr(?: |$))(?=(?:[a-z0-9-]+ )*dstaddr(?: |$))[a-z0-9-]+(?: [a-z0-9-]+){2,}\s*$/;
    // The cloud logs that are JSON, by what is at their start. They are cut into records, however they are laid out.
    const CLOUD = [/^\uFEFF?\s*\{[^\n]{0,500}?"message"\s*:\s*"(?:\S{10,40} )?[2-9] (?:\d{12}|unknown|TransitGateway) /, /"flowTuples"\s*:/, /"flowRecords"\s*:/, /^(?=[\s\S]*?"(?:category|Category|Type)"\s*:\s*"(?:AzureFirewall(?:Network|Application)Rule|AZFW(?:NetworkRule|ApplicationRule|NatRule|ThreatIntel|IdpsSignature))")(?=[\s\S]*?"(?:msg|msg_s|SourceIp|time)"\s*:)(?![\s\S]*?"ecs"\s*:)/,
      /^(?=[\s\S]*?"jsonPayload"\s*:)(?=[\s\S]*?"connection"\s*:)(?=[\s\S]*?(?:"disposition"|"reporter"|compute\.googleapis\.com(?:%2F|\\?\/)(?:vpc_flows|firewall)))/,
      /"(?:logEvents|events)"\s*:\s*\[[\s\S]{0,2000}?"message"\s*:\s*"(?:\S{10,40} )?[2-9] (?:\d{12}|unknown|TransitGateway) /];
    const cloudJson = (head) => /^\uFEFF?\s*[[{]/.test(head) && CLOUD.some((re) => re.test(head));
    const MARKS = [AWS_LINE, AWS_GATE,/filterlog(?:\[\d+\])?:? .{0,200}?\d*,\d*,[^,\s]*,[^,\s]*,[\w.:-]*,[\w-]*,(?:pass|block|reject),(?:in|out),/, /%(?:ASA|FTD)-(?:\w+-)?\d-\d{6}:/, /\bIN=\S* (?:PHYSIN=\S+ )?OUT=\S* .{0,300}?SRC=\S+ DST=\S+ /, /^(?=.*\b(?:logid|devname)=)(?=.*\btype=\\?"?(?:traffic|utm|event)\b)/, /^(?=.*\bdevice_id=F(?:MG|AZ))(?=.*\btype=(?:traffic|utm|event)\b)/, /^\{(?=.*"(?:logid|devname)"\s*:)(?=.*"type"\s*:\s*"(?:traffic|utm|event)")/,
      / time="[^"]{1,40}" fw="[^"]{1,64}" tz=[+-]\d{4} startime="|^time="[^"]{1,40}" fw="[^"]{1,64}" tz=[+-]\d{4} /,
      /\[(?:DoS attack: [^\]]{1,60}\] from|LAN access from remote\] from |(?:admin|remote) login(?: failure)?\] from source|DHCP IP: [(\d][^\]]{0,40}\] to MAC|UPnP set event: |Internet connected\] IP address)/i,
      /\[FILTER\]\[(?:Block|Pass)\]\[[^\]]{0,60}\]\[@S:R=|Local User \(MAC=[^)]{0,30}\): \d|\[IPF-[^\]]{0,60}\] (?:PASS|BLOCK) src ip |\[FILTER\] (?:PASS|BLOCK) src ip |\[H2L\]\[(?:UP|DOWN)\]\[/,
      /(?:(?:Allow|Block|Drop|Detect|Fail|Remove): +|(?: |^)(?=type=))(?:type=)?(?:LIN|LOUT|LB|FWD|IFWD|PXY|IPXY|TAP|LRD)\|(?:proto=)?(?:TCP|UDP|ICMP)\|/,
      /\bsys="System" sub="auth" name="Authentication (?:successful|failed)"/,
      /,\d{4}\/\d\d\/\d\d \d\d:\d\d:\d\d,[^,]{0,40},(?:TRAFFIC|THREAT|SYSTEM|CONFIG|GLOBALPROTECT|USERID|AUTHENTICATION|DECRYPTION|HIPMATCH),/, /,\d{4}\/\d\d\/\d\d \d\d:\d\d:\d\d,audit,\d{3,5},/, /\bid=firewall sn=/, /\bid=firewall time="[^"]{1,40}" fw="/, /\bRT_(?:FLOW|IDP|IDS|UTM|AAMW|SECINTEL)\b|\bSSHD_LOGIN_FAILED \[junos@/, /PulseSecure: .{0,200}? - \[[^\]]{2,45}\] /, /\d\d\/\d\d\/\d{4}:\d\d:\d\d:\d\d .{0,80}?\d+-PPE-\d+ : /, /\blogon_user=.{0,100}?\btraff_direct=|\btraff_direct=.{0,200}?\blogon_user=/,
      /(?:^|>)(?:1 )?\d{10}\.\d+ \S{1,64} (?:flows|firewall|urls|security_event|ids-alerts|ip_flow_start|ip_flow_end) /, /\d\d:\d\d\.\d+ [+-]\d{4} +\S{1,64} (?:TR|NF|WF|AUDIT) /, /%(?:(?:SEC|IPV6|IPV6_ACL|FMANFP)-\d-(?:IP)?ACCESSLOG|SEC_LOGIN-\d-|FW-\d-SESS)/, /\bFW: +\S{1,30} +[ADR] +(?:tcp|udp|icmp) /, /CEF:0\|Citrix\||-PPE-\d+ - - default /, /\berrdefs_msgno="/, /"class":"class com\.untangle\.|^\{"(?=.*"fw_rule")(?=.*"(?:src_ip|source_ip)")|^\{(?=.*"(?:telemetryEventCategory|errdefs_msgno)")/, /\bdevice="SFW"|\blog_component="|\bsys="Secure(?:Net|Web)"/, / CheckPoint \d+ - \[|@1\.3\.6\.1\.4\.1\.2620 /, /\bproduct[:=]"?(?:VPN-1|FireWall-1|Firewall|SmartDefense|IPS|Anti-Bot|Anti Malware|Mobile Access|SmartConsole|Application Control|URL Filtering)/i, /\bmsg_id="[0-9A-F]{4}-[0-9A-F]{4}"/,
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
      const all = new TextDecoder("utf-8").decode(b);
      if (cloudJson(all)) return true;
      const lines = all.split("\n");
      if (lines.length > 1) lines.pop();
      let n = 0, seen = 0;
      for (const line of lines.slice(0, 600)) {
        const l = line.replace(/\r$/, "").slice(0, 4000);
        if (!l.trim()) continue;
        seen++;
        if (AWS_HEAD.test(l) && l.indexOf("srcaddr") >= 0) return true;
        // CEF is a shape of its own that many products write. Only Citrix is read from it here.
        if (!(l.indexOf("CEF:0|") >= 0 && l.indexOf("CEF:0|Citrix|") < 0) && MARKS.some((m) => m.test(l))) { if (l.startsWith("#") || ++n >= 3) return true; }
      }
      return n > 0 && n >= seen * 0.3;
    }
    const NAMES = /^(?:filter(?:_\d{8})?\.log(?:\.\d+)?|filterlog[\w.-]*\.(?:log|txt)|pfirewall\.log(?:\.old)?|[\w.-]{0,40}fw\.log\.old|forti(?:gate|net|os)?[\w .-]{0,60}\.(?:log|txt|csv)|(?:[\w .-]{0,40}[_ .-])?(?:cisco)?(?:asa|ftd)(?:[_ .-][\w .-]{0,40})?\.(?:log|txt)|ufw\.log(?:\.\d+)?|(?:firewall|iptables|nftables)(?:[_-][\w-]{0,40})?\.(?:log|txt|csv)(?:\.\d+)?|(?:netgear|draytek|vigor|stormshield|paloalto|palo[_ -]alto|panos|sonicwall|sophos|checkpoint|watchguard|mikrotik|opnsense|pfsense)[\w .-]{0,60}\.(?:log|txt|csv))$/;
    const knows = (at) => NAMES.test(String(at || "").slice(String(at || "").lastIndexOf("\\") + 1));

    // ---- counting. One of these for each log.
    function analysis() {
      const outs = new Map(), insides = new Map(), ins = new Map(), ways = new Map(), scans = new Map(), pairsOf = new Map(), reached = new Map(), logins = [], fails = new Map(), changes = new Map(), threats = new Map(), ports = new Map(), kinds = new Map();
      let n = 0, conns = 0, from = 0, to = 0, left = 0, bytes = false, unknown = 0, locals = 0, zoned = 0, lostLogins = 0, skipped = 0;
      // What inside servers sent back in the answering lines of a flow log, by service and outside address.
      const answered = new Map();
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
      // A flow log writes each direction. Where it does not say which one started it, a line from a well-known port
      // to a high one is the answer.
      function answers(r) {
        if (r.syn >= 0) return r.syn === 0;
        return r.sport > 0 && r.dport >= 1024 && (r.sport < 1024 || SERVICE.has(r.sport) || !!PORTS[r.sport]);
      }
      function connection(r, line) {
        const t = r.t, fromOut = foreign(r.src), toOut = foreign(r.dst), back = r.flow ? answers(r) : reply(r), counts = r.sort === "conn";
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
        if (r.flow && o) {
          const service = PORTS[back ? r.sport : r.dport];
          if (service && service.into) {
            if (back && toOut && r.sent) { const a = get(answered, service.g + " " + ip, () => ({ n: 0 }), MOST.ips); if (a) a.n += r.sent; }
            // The later lines of a connection that was let in carry its bytes.
            else if (!counts && inward) { const e = ins.get(service.g + " " + ip); if (e) { e.sent += gone; e.received += came; } }
          }
        }
        if (!counts) {
          // The later lines of one connection, where the log is not a flow log: their bytes are the connection's.
          if (!r.flow && ip && r.dport && PORTS[r.dport]) {
            const e = inward ? ins.get(PORTS[r.dport].g + " " + ip) : null;
            if (e) { e.sent += gone; e.received += came; span(e, t, line); }
            const w = !inward && local(r.src) ? ways.get(`${PORTS[r.dport].g} ${r.src} ${ip}`) : null;
            if (w) { w.sent += r.sent; span(w, t, line); }
          }
          return;
        }
        const fine = !back && !GROUP.test(r.dst) && !LOOP.test(r.dst), rule = r.dport ? PORTS[r.dport] : null;
        if (fine && r.act === 1 && inward && r.dir !== "out" && r.dport && (r.proto !== "udp" || r.dport === 3389)) {
          if (o && (o.note === "" || (rule && rule.into && !/^let in/.test(o.note)) || o.note === "only refused")) { o.note = `let in to ${r.dst} ${portText(r.dport)}`; o.noteN = 0; o.ports = r.dst + ":" + r.dport; }
          const p = get(ports, String(r.dport), () => ({ n: 0, ips: new Set() }), 65536);
          if (p) { p.n++; if (p.ips.size < 10000) p.ips.add(ip); }
          if (rule && rule.into) {
            const e = get(ins, rule.g + " " + ip, () => ({ ...fresh(), ip, group: rule.g, port: r.dport, to: r.dst, sent: 0, received: 0 }), MOST.ips);
            if (e) { e.n++; span(e, t, line); e.sent += gone; e.received += came; if (r.flow) { e.flow = true; e.on = own(r.on); } }
          }
        }
        if (o && o.ports === r.dst + ":" + r.dport && r.act === 1) o.noteN++;
        if (fine && r.act === 1 && !inward && o && local(r.src) && r.dport) {
          if (!o.note) { o.note = `reached from ${r.src} on ${portText(r.dport)}`; o.ports = r.dst + ":" + r.dport; o.noteN = 1; }
          if (rule && rule.out && r.proto !== "udp") {
            const e = get(ways, `${rule.g} ${r.src} ${ip}`, () => ({ ...fresh(), ip, src: r.src, group: rule.g, port: r.dport, sent: 0 }), MOST.ips);
            if (e) { e.n++; span(e, t, line); e.sent += r.sent; if (r.flow) e.on = own(r.on); }
          }
          if (!BEATS.has(r.dport) && r.syn !== 0 && t) {
            const who = get(reached, ip, () => new Set(), MOST.ips);
            if (who && who.size < 4) who.add(r.src);
            const p = get(pairsOf, `${r.src} ${ip} ${r.dport}`, () => ({ ...fresh(), ip, src: r.src, port: r.dport, at: 0, gaps: 0, mean: 0, spread: 0, back: 0 }), MOST.pairs);
            // A flow log writes a long connection again and again at even times. Only a new one is a call.
            if (p && !(r.flow && p.sport === r.sport)) {
              if (r.flow) p.sport = r.sport;
              p.n++; span(p, t, line);
              // How even the time between one and the next is. Several at once are one beat.
              const gap = p.at ? Math.abs(t - p.at) : 0;
              if (!p.at || gap >= MOST.apart) { if (p.at) { const d = gap - p.mean; p.mean += d / ++p.gaps; p.spread += d * (gap - p.mean); } p.at = t; }
            }
          }
        }
        // Many Linux firewalls write a line and never say what became of it.
        else if (fine && !r.act && r.dir !== "in" && !inward && o && local(r.src) && rule && rule.out && rule.out !== "low" && r.proto !== "udp" && r.syn !== 0) {
          const e = get(ways, `${rule.g} ${r.src} ${ip}`, () => ({ ...fresh(), ip, src: r.src, group: rule.g, port: r.dport, sent: 0 }), MOST.ips);
          if (e) { e.n++; e.unsaid = (e.unsaid || 0) + 1; span(e, t, line); }
        }
        if (r.act === 2 && fine && r.syn !== 0 && r.dport && r.src && (local(r.src) || (fromOut && r.dir !== "out"))) {
          const s = get(scans, r.src, () => ({ ...fresh(), ip: r.src, ports: new Set(), hosts: new Set(), far: new Set() }), MOST.ips);
          if (s) { s.n++; span(s, t, line); if (toOut && !fromOut) { if (s.far.size < 1000) s.far.add(r.dst); } else { if (s.ports.size < 1000) s.ports.add(r.dport); if (r.dst && s.hosts.size < 1000) s.hosts.add(r.dst); } }
        }
        if (o && !o.note && r.act === 2) o.note = "only refused";
        if (o && o.note === "only refused" && r.act === 1) o.note = "";
      }

      function see(r, line, kind) {
        n++;
        if (r.skip) skipped++;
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
            const rule = PORTS[e.port], back = answered.get(e.group + " " + e.ip), sent = e.sent + (back ? back.n : 0);
            // A flow log's one direction can be all there is, so only what it holds is said.
            const moved = e.flow ? [sent ? `${size(sent)} went out to it` : "", e.received ? `${size(e.received)} came in` : ""].filter(Boolean).join(" and ") : sent || e.received ? `${size(sent)} went out to it and ${size(e.received)} came in` : "";
            put(e, { kind: "fw-in", what: `Let in from the internet to ${rule.words}`, host: e.ip, sign: group, level: rule.into, sent,
              detail: `${e.ip} was let in to ${e.to}${e.on ? " (" + e.on + ")" : ""} ${portText(e.port)}, ${plural(e.n, "time")}` + (moved ? `; ${moved}` : "") });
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
          const sum = { ...all[0], n: 0, first: 0, last: 0, sent: 0, unsaid: 0, ip: "" };
          for (const e of all) { sum.n += e.n; sum.sent += e.sent; sum.unsaid += e.unsaid || 0; span(sum, e.first, e.line); span(sum, e.last, e.line); }
          out.push({ e: sum, hosts: all.length });
        }
        out.sort((a, b) => RANK[PORTS[b.e.port].out] - RANK[PORTS[a.e.port].out] || strongest(a.e, b.e));
        for (const { e, hosts } of most(out, "connections out on unusual ports")) {
          const rule = PORTS[e.port], unsaid = e.unsaid === e.n;
          put(e, { kind: "fw-out", what: unsaid ? `An inside machine tried to reach the internet on ${rule.words}` : hosts > 1 ? `An inside machine reached many internet addresses on ${rule.words}` : `Let out to the internet on ${rule.words}`, host: hosts > 1 ? e.src : e.ip, sign: rule.g, level: rule.out, sent: e.sent,
            detail: `${e.src}${e.on && hosts === 1 ? " (" + e.on + ")" : ""} ${unsaid ? "went for" : "was let out to"} ${hosts > 1 ? count(hosts) + " internet addresses" : e.ip} on ${portText(e.port)}, ${plural(e.n, "time")}` + (unsaid ? ". The log does not say whether it was let through" : "") + (e.sent ? `; ${size(e.sent)} sent` : "") });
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
        if (kinds.has("AWS VPC flow log") || kinds.has("AWS transit gateway flow log")) notes.push("AWS writes a line for each direction and does not say who started a connection. A line from a well-known port to a high one is taken as the answer, and only a line towards a well-known service port counts as somebody being let in.");
        if (kinds.has("AWS transit gateway flow log")) notes.push("A transit gateway's log does not say whether a security rule let a connection through.");
        if (kinds.has("Google VPC flow log")) notes.push("Google writes these from a sample of the packets: a quiet connection can be missing and the byte counts are estimates. A line from a well-known port to a high one is taken as the answer to a connection.");
        if (skipped) notes.push(`AWS says that it left records out ${plural(skipped, "time")} (SKIPDATA), so this log is not complete.`);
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
    // Records of JSON out of pieces of any size: the items of a list, the lines of a file, or the items of the list in
    // { "records": [ ... ] }. Only the record being read is held. on(bytes, where it starts, the line it starts on).
    function cutter(wrapped, on, tooBig) {
      const stack = [];
      let inside = false, escaped = false, line = 1, at = 0, depth = -1, start = 0, first = 0, parts = [], have = 0;
      const place = () => (stack.length === 0 ? !wrapped : stack.length === 1 ? stack[0] === 91 : wrapped && stack.length === 2 && stack[0] === 123 && stack[1] === 91);
      function keep(b) {
        have += b.length;
        if (have > MOST.record) parts = [];
        else parts.push(b.slice());
      }
      return {
        push(b) {
          let from = depth >= 0 ? 0 : -1;
          for (let i = 0; i < b.length; i++) {
            const c = b[i];
            if (c === 10) line++;
            if (inside) {
              if (escaped) escaped = false;
              else if (c === 92) escaped = true;
              else if (c === 34) inside = false;
            } else if (c === 34) inside = true;
            else if (c === 123 || c === 91) {
              if (c === 123 && depth < 0 && place()) { depth = stack.length; from = i; start = at + i; first = line; parts = []; have = 0; }
              if (stack.length < 200) stack.push(c);
            } else if (c === 125 || c === 93) {
              stack.pop();
              if (depth >= 0 && stack.length <= depth) {
                keep(b.subarray(from, i + 1));
                if (have > MOST.record) tooBig();
                else {
                  const all = new Uint8Array(have);
                  let n = 0;
                  for (const p of parts) { all.set(p, n); n += p.length; }
                  on(all, start, first);
                }
                depth = -1; parts = [];
              }
            }
          }
          if (depth >= 0) keep(b.subarray(from));
          at += b.length;
        },
        end() { return depth >= 0; },
        get lines() { return line; },
      };
    }
    function placed(given) {
      const g = given || {};
      return { name: String(g.name || ""), folder: String(g.folder || "").replace(/\//g, "\\").replace(/\\+$/, ""), size: +g.size || 0, modified: +g.modified || 0 };
    }

    // ---- reading. each(r, line number, where it starts, the kind) is told about every line that was read.
    function reading(where, each, order) {
      const work = analysis(), lines = parser(!!order && order.dayFirst), r = record(), notes = [], feed = feeder(block);
      let number = 0, odd = 0, wide = null, first = true, json = null, big = 0, short = 0;
      const utf8 = new TextDecoder("utf-8");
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
      function told(text, at, start, length) {
        const kind = lines.parse(text, r);
        if (kind) { work.see(r, at, kind); if (each) each(r, at, start, kind, length); } else odd++;
        return kind;
      }
      // One record of a cloud's JSON. Azure's flow logs hold many flows in each.
      function oneRecord(bytes, start, at) {
        const s = utf8.decode(bytes);
        let o;
        try { o = JSON.parse(s); if (o && typeof o.message === "string" && o.message.charCodeAt(0) === 123) o = JSON.parse(o.message); } catch (e) { odd++; return; }
        const list = (v) => (Array.isArray(v) ? v : []);
        const nsg = o && o.properties && o.properties.flows, vnet = o && o.flowRecords && o.flowRecords.flows;
        if (!nsg && !vnet) { told(s, at, start, bytes.length); return; }
        const id = String(o.targetResourceID || o.resourceId || ""), on = tidy(id.slice(id.lastIndexOf("/") + 1), 80);
        let from = 0;
        for (const f of list(nsg || vnet)) for (const g of list(f && (nsg ? f.flows : f.flowGroups))) {
          const rule = tidy(nsg ? f.rule : g && g.rule, 100);
          for (const t of list(g && g.flowTuples)) {
            if (typeof t !== "string" || t.length > 300) { odd++; continue; }
            // Where the flow stands in the file, so that the table can show it.
            const here = s.length === bytes.length ? s.indexOf(t, from) : -1;
            if (here >= 0) from = here + t.length;
            const kind = lines.parse(t, r);
            if (!kind) { odd++; continue; }
            r.rule = rule; r.on = on;
            work.see(r, at, kind);
            if (each) each(r, at, here >= 0 ? start + here : start, kind, here >= 0 ? t.length : bytes.length);
          }
        }
      }
      const pass = (b) => {
        let text = b;
        if (first) { const w = widths(b); if (w) wide = new TextDecoder(w); }
        if (wide) text = new TextEncoder().encode(wide.decode(b, { stream: true }));
        if (first) {
          first = false;
          const head = utf8.decode(text.subarray(0, MOST.head));
          if (cloudJson(head)) json = cutter(/^\uFEFF?\s*\{[\s\S]{0,4000}?"(?:records|logEvents|events)"\s*:\s*\[/.test(head), (bytes, from, at) => oneRecord(bytes, from, number + at), () => { big++; });
        }
        if (json) json.push(text); else feed.push(text);
      };
      const over = () => { if (!json) feed.end(); else { if (json.end()) short++; number += json.lines; } };
      return {
        push: pass,
        next() { over(); first = true; wide = json = null; return number; },
        end() {
          over();
          if (short) notes.push(short === 1 ? "The file ends in the middle of a record, which is left out." : `${count(short)} files end in the middle of a record, which is left out.`);
          if (big) notes.push(`${plural(big, "record")} of more than ${size(MOST.record)} ${big === 1 ? "was" : "were"} not read.`);
          if (!work.n) return null;
          let now = where.modified > REAL ? where.modified : 0;
          const yearless = work.to >= FAR;
          if (yearless && !now) { now = Math.floor(Date.now() / 1000); notes.push("The lines give no year and the file has no date, so the year is a guess: the last one that is not in the future."); }
          else if (yearless) notes.push("The lines give no year. It is taken from when the file was last changed.");
          const fix = lines.clock.fix(now || 0), file = where.name || "firewall log", kind = work.name();
          if (order && order.note && kind === "Citrix ADC") notes.push(order.note);
          if (work.locals > work.zoned) notes.push("This log is written in the firewall's own local time and does not say which time zone, so its times can be hours away from UTC.");
          else notes.push("The times are in UTC.");
          const out = work.finish(file, fix, notes);
          if (odd && work.conns) notes.push(`${plural(odd, json ? "record" : "line")} ${odd === 1 ? "was" : "were"} not a firewall ${json ? "record" : "line"} this reader knows.`);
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
          if (have > MOST.whole) { const all = join(); log = reading(where, each, dateOrder(narrow(all))); log.push(all); }
        },
        next() {
          if (!log) { const all = join(); log = reading(where, each, dateOrder(narrow(all))); if (all.length) log.push(all); }
          return log.next();
        },
        end() {
          let round = false;
          if (!log) {
            if (!have) return null;
            let all = join();
            const turned = circular(all);
            if (turned) { all = turned; round = true; }
            log = reading(where, each, dateOrder(narrow(all)));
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
      return { push: log.push, next: log.next, end() { const got = log.end(); return got ? got.result : null; } };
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
      const types = { len: Uint32Array, at: Float64Array, line: Uint32Array, t: Float64Array, src: Uint32Array, dst: Uint32Array, port: Uint16Array, proto: Uint8Array, action: Uint8Array, rule: Uint32Array };
      const col = {};
      for (const k of Object.keys(types)) col[k] = new types[k](room);
      const grow = () => { room *= 2; for (const k of Object.keys(types)) { const next = new types[k](room); next.set(col[k]); col[k] = next; } };
      const table = (most) => { const ids = new Map([["", 0]]), list = [""]; return { list, of(v) { let i = ids.get(v); if (i === undefined) { if (list.length >= most) return 0; i = list.length; v = own(v); ids.set(v, i); list.push(v); } return i; } }; };
      const hosts = table(1 << 20), protos = table(255), rules = table(100000);
      // `len` is for a record of a cloud's JSON: it does not end where its line does.
      const each = (r, number, at, kind, length) => {
        if (n >= room) grow();
        col.len[n] = length || 0;
        col.at[n] = at; col.line[n] = number; col.t[n] = r.t;
        const signs = r.sort === "login" || r.sort === "change" || r.sort === "carried";
        col.src[n] = hosts.of(signs ? r.ip : r.src); col.dst[n] = hosts.of(r.dst); col.port[n] = r.dport; col.proto[n] = protos.of(r.proto); col.rule[n] = rules.of(tidy(r.rule, 80));
        col.action[n] = r.sort === "conn" || r.sort === "bytes" ? r.act : r.sort === "login" ? (r.ok ? 3 : 4) : r.sort === "change" ? 5 : r.sort === "threat" ? (r.blocked ? 6 : 7) : r.act === 2 ? 2 : 8;
        n++;
      };
      // Read again from the bytes in order, so that where a line starts is where it is in `text`.
      const log = reading(file, each, dateOrder(text));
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
        if (col.len[row]) return utf8.decode(text.subarray(col.at[row], col.at[row] + Math.min(col.len[row], MOST.carry)));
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
            const stopAt = col.len[row] ? col.at[row] + col.len[row] : text.indexOf(10, col.at[row]);
            if (stopAt < 0 || place < stopAt) hits[row] = 1;
            // On to what comes after this row: the next line, or the next record.
            const e = col.len[row] ? Math.max(m.index, stopAt - base - 1) : part.indexOf("\n", m.index);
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
