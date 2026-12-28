// Reads what intrusion sensors, proxies and name servers on a network wrote down, and says what stands out: Snort
// (syslog, fast, full, CSV and JSON), Suricata (eve.json and fast.log), Zeek (tab separated and JSON), Squid, Blue Coat
// and Symantec ProxySG, Sophos UTM web proxy, Zscaler, Forcepoint, Cisco Umbrella, the Windows DNS debug log and DHCP
// server log, CoreDNS and Infoblox. Also the RADIUS servers that let people in to VPNs and Wi-Fi (Windows NPS and IAS,
// Cisco ISE, FreeRADIUS) and mail gateways (Cisco, FortiMail, Barracuda, Proofpoint, Mimecast, Postfix with amavis,
// rspamd, Exim). docs/evidence/README.md has the contract. BIND and dnsmasq on a Linux machine are read by linux.js.
//
//   TRAWL_READERS.sensor().read(bytes, where)    the whole result
//   TRAWL_READERS.sensor().open(where)           { push(bytes), end() } for a log too large to hold whole
//   TRAWL_READERS.sensor().look(bytes, where)    { view(ask) }: one log as a table to search, filter and sort
//   TRAWL_READERS.sensor().mine(head)            whether the start of a file is one of these logs
//   TRAWL_READERS.sensor().knows(at)             whether a name is one of these logs and nothing else's
//
// A sensor writes a line for every packet or request that matched, so a line is counted and never an event of its own.
// An event is one matter: `t` is the last time, `first` the first, `count` how many lines, `host` the outside address
// (or the domain name), `sign` which sort and `level` how much it matters: "low", "medium" or "high".
//   sensor-alert     the sensor's own alerts. High only when a machine inside looks taken over or a break-in worked
//   sensor-beacon    an inside machine reached one outside address at very even intervals
//   sensor-big       far more was sent to one outside address than to the others
//   sensor-inside    one inside machine reached very many inside machines on file sharing, Remote Desktop or SSH
//   sensor-dns       very many long names were asked for under one domain
//   sensor-download  a program or script was fetched over plain HTTP from a bare address
//   sensor-signin    a sign-in over SSH or Remote Desktop from the internet that Zeek says worked, or one a RADIUS
//                    server accepted from the internet, or after very many refused tries. `who` is the account
//   sensor-mail      a mail with malware or a phishing address: `sign` "malware" or "phish", `level` "medium" when it was
//                    delivered and "low" when it was stopped or the log does not say. `count` is how many got it,
//                    `sender`, `to`, `subject`, `file` (a name, never a path) and `hash` (SHA-256) as far as known
// The result also has `seen`: each address that is not private, to hold against the other records. `sent` is what went
// out to it and `received` what came in from it, in bytes, where the log says.
// Passwords, keys, cookies, what a packet carried and the part of a web address after "?" are never returned.
(function (root) {
  "use strict";
  function reader() {
    const MOST = { head: 65536, block: 1 << 20, line: 200000, carry: 1 << 19, whole: 1 << 24, seen: 100000, ips: 100000, pairs: 100000, alerts: 20000, domains: 20000, longs: 1000, signins: 5000, messages: 100000, threats: 5000, tried: 100000, events: 200, apart: 10, rows: 200, cell: 300 };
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
    const HIDE_JSON = /"(payload|payload_printable|packet|b64_data|b64url|b64referer|http_request_body(?:_printable)?|http_response_body(?:_printable)?|request_body|response_body|post_body|password|passwd|pwd|cookie|client_cookie|set_cookie|set-cookie|authorization|proxy_authorization|community)"(\s*:\s*)(?:"(?:[^"\\]|\\.)*"?|\[[^\]]*\])/gi;
    const HIDE_HEADER = /("name"\s*:\s*"(?:proxy-)?(?:authorization|cookie|set-cookie)"\s*,\s*"value"\s*:\s*)"(?:[^"\\]|\\.)*"?/gi;
    const HIDE_SAID = /\b((?:[\w.-]{0,30}?)(?:password|passwd|pwd|passphrase|secret|token|api-?key|cookie|authorization|sessionid))(=|: ?)("[^"]*"?|(?:basic |bearer )?[^\s,;&"'\]]+)/gi;
    // FreeRADIUS writes the password that was tried after the name, "[name/password]", and attributes one to a line.
    const bracketAt = (s) => {
      const a = s.search(/Login (?:OK|incorrect)/);
      if (a < 0) return -1;
      const why = /^Login (?:OK|incorrect) \(/.test(s.slice(a, a + 24)), i = s.indexOf(why ? "): [" : ": [", a);
      return i < 0 ? -1 : i + (why ? 4 : 3);
    };
    function hideLogin(s) {
      const open = bracketAt(s);
      if (open < 0) return s;
      const slash = s.indexOf("/", s.startsWith("host/", open) ? open + 5 : open), end = s.lastIndexOf("] (from client ");
      if (slash < 0 || (end >= 0 && slash > end)) return s;
      return s.slice(0, slash + 1) + HIDDEN + (end < 0 ? "" : s.slice(end));
    }
    const HIDE_ATTR = /^(\t(?:[\w-]{0,40}(?:Password|Secret|MPPE|CHAP|Key)[\w-]{0,40}|State|EAP-Message|Message-Authenticator) = )[^\n]*/gim;
    function mask(s) {
      return hideLogin(String(s)).replace(HIDE_ATTR, "$1" + HIDDEN).replace(HIDE_JSON, (_, name, mid) => '"' + name + '"' + mid + '"' + HIDDEN + '"').replace(HIDE_HEADER, (_, before) => before + '"' + HIDDEN + '"')
        .replace(/\?(?![\s"'|,)\]?])[^\s"'|<>\\]+/g, "?" + HIDDEN).replace(/:(\\?\/\\?\/)[^\s/@?#"]{1,200}@/g, ":$1" + HIDDEN + "@")
        .replace(HIDE_SAID, (_, name, mid) => name + mid + HIDDEN);
    }
    // A web address without what was asked of it: that part can hold a password or a token.
    const noQuery = (u) => { const s = String(u || ""), q = s.indexOf("?"); return tidy((q < 0 ? s : s.slice(0, q)).replace(/:\/\/[^\s/@?#]{1,200}@/, "://").replace(/[;#].*$/, ""), 200); };

    // ---- addresses
    const INSIDE = /^(?:10\.|127\.|169\.254\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|0\.|::1?$|fe[89ab][0-9a-f]:|f[cd][0-9a-f]{2}:)/i;
    const GROUP = /^(?:22[4-9]\.|23\d\.|255\.|ff[0-9a-f]{2}:)|\.255$/i;
    const ADDRESS = /^(?:(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]{0,4}:[0-9a-fA-F:.]{1,40})$/;
    function address(s) {
      if (!s || typeof s !== "string") return "";
      let a = s.charCodeAt(0) === 91 ? s.slice(1, s.indexOf("]")) : s;
      if (a.indexOf("%") > 0) a = a.slice(0, a.indexOf("%"));
      if (a.startsWith("::ffff:") && a.indexOf(".") > 0) a = a.slice(7);
      if (a.indexOf(":") < 0) {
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
    const inside = (ip) => !!ip && INSIDE.test(ip);
    const outsideOf = (ip) => !!ip && !INSIDE.test(ip) && !GROUP.test(ip);
    const port = (s) => { const n = +s; return n > 0 && n < 65536 && n === (n | 0) ? n : 0; };
    const bytesOf = (s) => { const n = +s; return n > 0 && n < 1e15 ? Math.floor(n) : 0; };
    const PORT_WORDS = { 22: "SSH", 23: "telnet", 25: "mail", 53: "DNS", 80: "HTTP", 88: "Kerberos", 135: "Windows RPC", 139: "Windows file sharing", 389: "directory", 443: "HTTPS", 445: "Windows file sharing", 1433: "Microsoft SQL Server", 1434: "Microsoft SQL Server", 3306: "MySQL", 3389: "Remote Desktop", 4444: "used by attack tools", 5900: "VNC", 5985: "Windows remote management", 5986: "Windows remote management", 8080: "web proxy" };
    const portText = (p) => "port " + p + (PORT_WORDS[p] ? " (" + PORT_WORDS[p] + ")" : "");
    const LATERAL = new Set([22, 445, 3389, 5985, 5986]);
    // Ordinary beats: names, time, handing out addresses and mail.
    const BEATS = new Set([25, 53, 67, 68, 123, 137, 138, 143, 465, 587, 993, 995, 1900, 5353, 5355]);

    // ---- times. A line with no year gets one of a made-up run of years from 2504, put right when the file is read.
    const MONTHS = { jan: 0, feb: 1, mar: 2, apr: 3, may: 4, jun: 5, jul: 6, aug: 7, sep: 8, oct: 9, nov: 10, dec: 11 };
    const REAL = Date.UTC(1990, 0, 1) / 1000, FAR = Date.UTC(2400, 0, 1) / 1000, FIRST = 2504;
    function time(y, mo, d, h, mi, s) {
      if (!(mo >= 0 && mo < 12 && d >= 1 && d <= 31 && h < 24 && mi < 60 && s < 61)) return 0;
      const t = Date.UTC(y, mo, d, h, mi, s) / 1000;
      return Number.isFinite(t) ? t : 0;
    }
    const offset = (z) => { if (!z || /^(?:z|utc|gmt)$/i.test(z)) return 0; const m = /^([+-])(\d\d):?(\d\d)$/.exec(z); return m ? (m[1] === "+" ? 1 : -1) * (m[2] * 3600 + m[3] * 60) : 0; };
    const ISO = /^(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d):(\d\d)(?:\.\d+)?(Z|[+-]\d\d:?\d\d)?/;
    const HEAD = /^(?:<\d{1,3}>)?(?:1 )?(?:(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?)|(?:(\d{4}) )?(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) +(\d{1,2}) (?:(\d{4}) )?(\d\d):(\d\d):(\d\d))/;
    // Snort's own: MM/DD-HH:MM:SS, with a year of two or four figures when it was asked for.
    const SNORT_T = /^(\d\d)\/(\d\d)(?:\/(\d{2}|\d{4}))?-(\d\d):(\d\d):(\d\d)(?:\.\d+)?/;
    function years() {
      let turn = 0, was = -1, last = 0;
      return {
        of(mo, d, h, mi, s) {
          const day = (time(FIRST, mo, d, 0, 0, 0) - time(FIRST, 0, 1, 0, 0, 0)) / 86400;
          // A day more than six months earlier is in the next year. Sensors write out of order by days, not by months.
          if (was >= 0 && day < was - 183) turn++; else if (was >= 0 && day > was + 183 && turn > 0) turn--;
          was = day;
          const t = time(FIRST + turn, mo, d, h, mi, s);
          if (t > last) last = t;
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

    // 03/04/2026 is April in Britain and March in America, and a program writes it the way its machine is set. The whole
    // file says which: a number over 12 settles it, and if there is none, the order in which the lines keep to one
    // direction of time, whether the oldest or the newest is first.
    function orderOf(text) {
      const rx = /(?:^|[,>])"?(\d{1,2})([\/.-])(\d{1,2})\2(\d{4}|\d\d)(?=[ ,"<])/gm;
      let first = 0, second = 0, n = 0;
      const dm = { was: 0, up: 0, down: 0 }, md = { was: 0, up: 0, down: 0 };
      const step = (o, v) => { if (o.was && v > o.was) o.up++; else if (o.was && v < o.was) o.down++; o.was = v; };
      for (let m; n < 200000 && (m = rx.exec(text));) {
        const a = +m[1], b = +m[3], y = +m[4] * 10000;
        if (!a || !b || a > 31 || b > 31 || (a > 12 && b > 12)) continue;
        n++;
        if (a > 12) first++; else if (b > 12) second++;
        step(dm, y + b * 100 + a);
        step(md, y + a * 100 + b);
      }
      if (!n) return { day: null, note: "" };
      if (first || second) return { day: first > second, note: first && second ? "Some dates in this log have the day first and some the month, so dates in it can be wrong." : "" };
      const back = (o) => Math.min(o.up, o.down);
      if (back(dm) !== back(md)) { const day = back(dm) < back(md); return { day, note: `The dates in this log could be read day first or month first. ${day ? "Day" : "Month"} first is taken, because the lines are in order of time that way.` }; }
      return { day: null, note: "The dates in this log could be read day first or month first, and nothing in it says which. They are read the way the program usually writes them, so check one against another record." };
    }

    // ---- what class an alert is, from the sensor's own words for it
    function classOf(cls, name) {
      const c = cls.toLowerCase(), n = name;
      if (/successful (?:administrator|user) privilege|^successful-(?:admin|user)/.test(c) || /id check returned|returned (?:root|userid)|cmd\.exe banner|command completed successfully|successful(?:ly)? exploit/i.test(n)) return "success";
      if (/trojan|malware|command and control|command-and-control|cryptocurrency mining|credential theft/.test(c) || /^(?:ET (?:TROJAN|MALWARE|CNC|WORM)\b|MALWARE-|ETPRO (?:TROJAN|MALWARE)\b)/.test(n)) return "trojan";
      if (/web application/.test(c) || /^(?:ET WEB_|WEB-|SERVER-WEBAPP)/.test(n)) return "web";
      if (/scan|information leak|reconnaissance|successful-recon/.test(c) || /^(?:ET SCAN|SCAN |PORTSCAN|\(?spp?_(?:sf)?portscan)|portscan/i.test(n)) return "scan";
      if (/exploit|attempted (?:administrator|user)|shellcode|executable code|system call|unsuccessful user/.test(c) || /^(?:ET EXPLOIT|EXPLOIT|ET SHELLCODE|SHELLCODE|SERVER-|OS-)/.test(n)) return "exploit";
      if (/denial of service/.test(c) || /^(?:DDOS|DOS|ET DOS)\b/.test(n)) return "dos";
      if (/policy|corporate|inappropriate/.test(c) || /^(?:ET (?:POLICY|INFO|CHAT|P2P|GAMES|ADWARE_PUP)|POLICY|CHAT|P2P|INFO)\b/.test(n)) return "policy";
      return "other";
    }
    const CALLS = /\b(?:CnC|C2|C&C|check.?in|beacon|callback|phone.?home)\b/i;
    function levelOf(sign, name, src, dst, blocked) {
      if (blocked) return "low";
      if (sign === "success") return "high";
      if (sign === "trojan") {
        if (inside(src) && outsideOf(dst)) return "high";
        if (inside(dst) && outsideOf(src) && CALLS.test(name)) return "high";
        return "medium";
      }
      if (sign === "exploit" || sign === "web" || sign === "guess" || sign === "intel") return "medium";
      if (sign === "scan") return inside(src) && !GROUP.test(dst || "") ? "medium" : "low";
      return "low";
    }

    // ---- one line. `r` is filled in and the answer is the sort of log, "-" for a heading, "+" for the start of a
    //   record that goes on over several lines, or "" when the line is none of theirs.
    //   r.sort  "alert", "conn", "http", "dns", "tls", "file", "smb", "rdp", "ssh", "lease" or "" (read, nothing to count)
    //   r.act   1 let through, 2 stopped or refused, 0 not said
    const record = () => ({});
    function clear(r) {
      r.t = 0; r.local = false; r.sort = ""; r.act = 0; r.src = r.dst = ""; r.sport = r.dport = 0; r.proto = ""; r.sent = r.rcvd = 0;
      r.name = r.sid = r.cls = r.note = r.host = r.url = r.method = r.mime = r.user = r.qtype = r.direction = ""; r.status = 0; r.ok = false; r.failed = false; r.hide = null; r.sign = ""; r.mail = null;
    }
    function fields(line, most) {
      // Words parted by spaces, with "quoted words" kept together and their quotes taken off.
      const out = [], re = /"((?:[^"\\]|\\.)*)"?|(\S+)/g;
      for (let m = re.exec(line); m && out.length < (most || 100); m = re.exec(line)) out.push(m[2] !== undefined ? m[2] : m[1]);
      return out;
    }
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
    const text = (v) => (typeof v === "string" ? v : typeof v === "number" || typeof v === "boolean" ? String(v) : "");

    function parser(order) {
      const clock = years();
      // Whether a slash date is day first, by what the whole file says, or else the way its program usually writes it.
      let slashed = false;
      const dayFirst = (a, b, usual) => { slashed = true; return a > 12 || (b <= 12 && (order && order.day !== null ? order.day : usual)); };
      let zeek = null, sep = "\t", path = "", full = null, fullSeen = false, elff = null;
      function snortTime(r, s) {
        const m = SNORT_T.exec(s);
        if (!m) return false;
        const y = m[3] ? (m[3].length === 2 ? 2000 + +m[3] : +m[3]) : 0;
        r.t = y ? time(y, m[1] - 1, +m[2], +m[4], +m[5], +m[6]) : clock.of(m[1] - 1, +m[2], +m[4], +m[5], +m[6]);
        r.local = true;
        return true;
      }
      function iso(r, s) {
        const m = ISO.exec(s);
        if (!m) return false;
        const t = time(+m[1], m[2] - 1, +m[3], +m[4], +m[5], +m[6]);
        r.t = t ? t - offset(m[7]) : 0;
        r.local = !m[7];
        return true;
      }
      // "Mon Oct 16 22:55:48 2023", as Zscaler writes it.
      function spelled(r, s) {
        const m = /^\w{3} (\w{3}) +(\d{1,2}) (\d\d):(\d\d):(\d\d) (\d{4})/.exec(s);
        if (m) { r.t = time(+m[6], MONTHS[m[1].toLowerCase()], +m[2], +m[3], +m[4], +m[5]); return true; }
        return iso(r, s);
      }
      // address:port, where an IPv6 address has colons of its own.
      function end(s, proto) {
        const c = s.lastIndexOf(":");
        if (c < 0) return [address(s), 0];
        const four = s.indexOf(":") === c, ported = /^(?:TCP|UDP|SCTP)$/i.test(proto);
        if (four) return [address(s.slice(0, c)), ported ? port(s.slice(c + 1)) : 0];
        return ported ? [address(s.slice(0, c)), port(s.slice(c + 1))] : [address(s), 0];
      }
      function ways(r, rest) {
        const m = /\{([\w-]{1,12})\} (\S{1,60}) -> (\S{1,60})/.exec(rest);
        if (!m) return false;
        r.proto = m[1].toLowerCase();
        [r.src, r.sport] = end(m[2], m[1]);
        [r.dst, r.dport] = end(m[3], m[1]);
        return true;
      }
      function alert(r, name, sid, cls) {
        r.sort = "alert"; r.name = tidy(name, 200); r.sid = sid; r.cls = tidy(cls, 100); r.sign = classOf(r.cls, r.name);
        if (!r.act) r.act = 0;
      }
      // "[1:2003:8] name [Classification: x] [Priority: 2]: {UDP} a:1 -> b:2", with [**] round the name in the fast form.
      function bracketed(r, line, from) {
        const m = /\[(\d{1,6}):(\d{1,10}):(\d{1,6})\] ?/.exec(line.slice(from));
        if (!m) return false;
        const rest = line.slice(from + m.index + m[0].length);
        let e = rest.search(/ \[\*\*\]| \[Classification:| \[Priority:| \{[\w-]{1,12}\} /);
        if (e < 0) e = rest.length;
        const cls = /\[Classification: ([^\]]{0,100})\]/.exec(rest);
        ways(r, rest);
        if (/\[(?:Drop|wDrop)\]/i.test(line)) r.act = 2;
        alert(r, rest.slice(0, e).replace(/:\s*$/, ""), m[1] + ":" + m[2] + ":" + m[3], cls ? cls[1] : "");
        return true;
      }
      function syslogHead(line, r) {
        const m = HEAD.exec(line);
        if (!m) return "";
        if (m[1]) iso(r, m[1]);
        else { const mo = MONTHS[m[3].toLowerCase()], y = m[2] || m[5]; r.t = y ? time(+y, mo, +m[4], +m[6], +m[7], +m[8]) : clock.of(mo, +m[4], +m[6], +m[7], +m[8]); r.local = true; }
        return m[0];
      }

      // ---- Suricata, Zeek, Snort and Zscaler as JSON
      function json(line, r) {
        let o;
        try { o = JSON.parse(line.charCodeAt(line.length - 1) === 44 ? line.slice(0, -1) : line); } catch (e) { return ""; }
        if (!o || typeof o !== "object" || Array.isArray(o)) return "";
        if (typeof o.event_type === "string" && o.timestamp) return eve(o, r);
        const mail = mailJson(o, r);
        if (mail) return mail;
        // AWS Network Firewall wraps Suricata's own record.
        if (o.firewall_name && o.event && typeof o.event.event_type === "string") return eve(o.event, r);
        // Amazon's name server inside a virtual network: what each machine asked for.
        if (o.query_timestamp && typeof o.query_name === "string" && o.vpc_id !== undefined) {
          iso(r, text(o.query_timestamp));
          r.sort = "dns"; r.src = address(text(o.srcaddr)); r.sport = port(o.srcport); r.name = tidy(text(o.query_name).replace(/\.$/, ""), 260); r.qtype = text(o.query_type); r.proto = text(o.transport).toLowerCase();
          r.act = /^BLOCK$/i.test(text(o.firewall_rule_action)) ? 2 : 1;
          return "Route 53 Resolver";
        }
        if (typeof o.sourcetype === "string" && o.sourcetype.startsWith("zscalernss-") && o.event) return zscaler(o.sourcetype.slice(11), o.event, r);
        if (o.winlog && o.winlog.event_data && o.winlog.event_data.QNAME !== undefined) return winlog(o, r);
        if (typeof o.message === "string" && /^\{\s*"sourcetype"\s*:\s*"zscalernss-/.test(o.message)) return json(o.message, r);
        if (typeof o.message === "string" && /\[INFO\] \S+ - \d+ "/.test(o.message)) { if (o.time) iso(r, text(o.time)); const t = r.t; const k = coredns(o.message, r); if (t) { r.t = t; r.local = false; } return k; }
        if (o.ts !== undefined) {
          if (typeof o.ts === "number") r.t = o.ts > 0 && o.ts < 4e9 ? Math.floor(o.ts) : 0; else iso(r, text(o.ts));
          return zeekRecord((k) => o[k], text(o._path), r);
        }
        if ((o.src_addr || o.src_ap) && (o.rule !== undefined || o.sid !== undefined)) {
          if (o.seconds > 0) r.t = +o.seconds; else snortTime(r, text(o.timestamp));
          r.src = address(text(o.src_addr) || text(o.src_ap).replace(/:\d*$/, "")); r.dst = address(text(o.dst_addr) || text(o.dst_ap).replace(/:\d*$/, ""));
          r.sport = port(o.src_port); r.dport = port(o.dst_port); r.proto = text(o.proto).toLowerCase();
          r.act = /drop|block|reject/i.test(text(o.action)) ? 2 : o.action ? 1 : 0;
          alert(r, text(o.msg), text(o.rule) || [o.gid, o.sid, o.rev].join(":"), text(o.class) === "none" ? "" : text(o.class));
          return "Snort";
        }
        return "";
      }
      function eve(o, r) {
        iso(r, text(o.timestamp));
        r.src = address(o.src_ip); r.dst = address(o.dest_ip); r.sport = port(o.src_port); r.dport = port(o.dest_port); r.proto = text(o.proto).toLowerCase();
        const kind = o.event_type, flow = o.flow || {}, http = o.http || {};
        if (kind === "alert" && o.alert) {
          const a = o.alert;
          r.act = a.action === "blocked" ? 2 : 1;
          alert(r, text(a.signature), [a.gid, a.signature_id, a.rev].join(":"), text(a.category));
          r.host = tidy(text(http.hostname) || text(o.tls && o.tls.sni), 200); r.url = noQuery(text(http.url)); r.status = +http.status || 0;
        } else if (kind === "netflow" && o.netflow) {
          // Amazon's firewall writes one direction of a connection at a time.
          r.sort = "conn"; r.sent = bytesOf(o.netflow.bytes); r.act = 0;
          if (o.netflow.start) iso(r, text(o.netflow.start));
        } else if (kind === "flow") {
          r.sort = "conn"; r.sent = bytesOf(flow.bytes_toserver); r.rcvd = bytesOf(flow.bytes_toclient);
          if (flow.start) iso(r, text(flow.start));
          r.act = flow.action === "drop" ? 2 : 1;
        } else if (kind === "http" && o.http) {
          r.sort = "http"; r.host = tidy(text(http.hostname), 200); r.url = noQuery(text(http.url)); r.method = tidy(text(http.http_method), 12); r.status = +http.status || 0; r.mime = tidy(text(http.http_content_type), 80); r.rcvd = bytesOf(http.length);
        } else if (kind === "dns" && o.dns) {
          const d = o.dns, q = Array.isArray(d.queries) ? d.queries[0] || {} : d;
          // An answer is the same name again, so it is in the table and not counted.
          r.name = tidy(text(q.rrname), 260); r.qtype = text(q.rrtype);
          if (d.type !== "answer" && d.type !== "response") r.sort = "dns";
        } else if (kind === "tls") { r.sort = "tls"; r.host = tidy(text(o.tls && o.tls.sni), 200); }
        else if (kind === "ssh" || kind === "rdp" || kind === "smb") r.sort = kind;
        else if (kind === "fileinfo" && o.fileinfo) { r.sort = "file"; r.name = noQuery(text(o.fileinfo.filename)); r.host = tidy(text(http.hostname), 200); }
        return "Suricata";
      }
      function zscaler(kind, o, r) {
        spelled(r, text(o.time) || text(o.datetime));
        const stopped = /block|drop|reset/i.test(text(o.action) || text(o.reqaction));
        r.user = tidy((text(o.login) || text(o.user)).replace(/%40/g, "@"), 100);
        const threat = text(o.threatname) || text(o.threat_name);
        if (kind === "dns") { r.sort = "dns"; r.src = address(o.clt_sip || o.cip); r.dst = address(o.srv_dip || o.sip); r.name = tidy(text(o.dns_req), 260); r.qtype = text(o.dns_reqtype).replace(/ record$/, ""); r.act = stopped ? 2 : 1; }
        else if (kind === "fw") {
          r.sort = "conn"; r.src = address(o.csip || o.cip); r.dst = address(o.sdip || o.sip); r.dst = address(o.cdip) || r.dst; r.sport = port(o.csport); r.dport = port(o.cdport); r.proto = text(o.proto).toLowerCase();
          r.sent = bytesOf(o.outbytes); r.rcvd = bytesOf(o.inbytes); r.act = stopped ? 2 : 1;
        } else if (kind === "web") {
          r.src = address(o.cltintip || o.cltip || o.cip); r.dst = address(o.serverip || o.sip); r.host = tidy(text(o.host), 200); r.method = tidy(text(o.reqmethod || o.requestmethod), 12); r.status = +(o.respcode || o.status) || 0;
          let url = text(o.url);
          if (!url && o.b64url) try { url = atob(text(o.b64url).slice(0, 4000)); } catch (e) { url = ""; }
          url = noQuery(url);
          r.url = url.startsWith(r.host) ? url.slice(r.host.length) || "/" : url;
          r.sent = bytesOf(o.reqsize || o.requestsize); r.rcvd = bytesOf(o.respsize || o.responsesize); r.act = stopped ? 2 : 1; r.mime = tidy(text(o.contenttype), 80);
          r.sort = "http";
          if (threat && !/^(?:none|na|n\/a)$/i.test(threat)) { r.sort = "alert"; r.name = tidy(threat, 200); r.sid = ""; r.cls = "Zscaler threat"; r.sign = "trojan"; }
        } else return "Zscaler";
        return "Zscaler";
      }
      function winlog(o, r) {
        const d = o.winlog.event_data;
        iso(r, text(o["@timestamp"]));
        r.sort = "dns"; r.name = tidy(text(d.QNAME).replace(/\.$/, ""), 260); r.qtype = QTYPES[d.QTYPE] || text(d.QTYPE);
        // "Source" asked the server. "Destination" is where the server's answer went.
        r.src = address(text(d.Source));
        if (!r.src) { r.sort = ""; r.dst = address(text(d.Destination)); r.sport = port(d.Port); }
        return "Windows DNS server";
      }
      const QTYPES = { 1: "A", 2: "NS", 5: "CNAME", 10: "NULL", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 255: "ANY" };

      // ---- Zeek. get(name) gives a field, whether the log was tab separated or JSON.
      function zeekRecord(get, known, r) {
        const g = (k) => { const v = get(k); return v === undefined || v === null || v === "-" || v === "(empty)" ? "" : Array.isArray(v) ? v.join(",") : String(v); };
        r.src = address(g("id.orig_h") || g("src")); r.dst = address(g("id.resp_h") || g("dst")); r.sport = port(g("id.orig_p")); r.dport = port(g("id.resp_p") || g("p")); r.proto = g("proto");
        const p = known || (get("note") !== undefined ? "notice" : get("conn_state") !== undefined ? "conn" : get("seen.indicator") !== undefined ? "intel" : get("trans_id") !== undefined || get("qtype") !== undefined || get("query") !== undefined || get("qtype_name") !== undefined ? "dns" : get("helo") !== undefined || get("mailfrom") !== undefined ? "smtp"
          : get("trans_depth") !== undefined || get("method") !== undefined ? "http" : get("cipher") !== undefined && get("request_type") === undefined ? "ssl" : get("server_name") !== undefined ? "ssl" : get("fuid") !== undefined ? "files" : get("request_type") !== undefined ? "kerberos"
          : get("operation") !== undefined && get("endpoint") !== undefined ? "dce_rpc" : /^SMB/.test(g("action")) ? "smb_files" : get("share_type") !== undefined ? "smb_mapping" : get("auth_attempts") !== undefined || get("auth_success") !== undefined ? "ssh"
          : get("security_protocol") !== undefined || get("result") !== undefined ? "rdp" : get("name") !== undefined && (get("notice") !== undefined || get("peer") !== undefined) ? "weird" : get("id.orig_h") !== undefined ? "other" : "");
        if (!p) return "";
        if (p === "conn") {
          r.sort = "conn"; r.sent = bytesOf(g("orig_bytes")); r.rcvd = bytesOf(g("resp_bytes"));
          r.act = /^(?:S0|REJ|RSTOS0|SH|SHR)$/.test(g("conn_state")) ? 2 : 1;
        } else if (p === "dns") { r.sort = "dns"; r.name = tidy(g("query"), 260); r.qtype = g("qtype_name"); }
        else if (p === "http") {
          r.sort = "http"; r.host = tidy(g("host"), 200); r.url = noQuery(g("uri")); r.method = tidy(g("method"), 12); r.status = +g("status_code") || 0; r.mime = tidy(g("resp_mime_types"), 80); r.user = tidy(g("username"), 100);
          r.sent = bytesOf(g("request_body_len")); r.rcvd = bytesOf(g("response_body_len"));
        } else if (p === "ssl") { r.sort = "tls"; r.host = tidy(g("server_name"), 200); }
        else if (p === "files") {
          // The one who received it is the one who asked.
          r.sort = "file"; r.src = address(g("id.orig_h") || g("rx_hosts").split(",")[0]); r.dst = address(g("id.resp_h") || g("tx_hosts").split(",")[0]);
          r.name = noQuery(g("filename")); r.mime = tidy(g("mime_type"), 80);
        } else if (p === "notice") {
          const note = g("note");
          r.sort = "alert"; r.name = tidy(note + (g("msg") ? ": " + g("msg") : ""), 200); r.sid = note; r.cls = "Zeek notice";
          r.sign = /Password_Guess|Brute/i.test(note) ? "guess" : /^Scan::|_Scan|Port_Scan|Address_Scan/i.test(note) ? "scan" : /^Intel::/.test(note) ? "intel" : /Malware/i.test(note) ? "trojan" : /Heartbleed|Shellshock|SQL_Injection|Exploit|CVE/i.test(note) ? "exploit" : "policy";
        } else if (p === "intel") {
          const what = g("seen.indicator"), where = g("sources");
          r.sort = "alert"; r.name = tidy("On a list of known bad: " + noQuery(what) + (where ? " (" + where + ")" : ""), 200); r.sid = "intel " + noQuery(what); r.cls = "Zeek intel"; r.sign = "intel";
        } else if (p === "weird") { r.sort = "weird"; r.name = tidy(g("name"), 100); }
        else if (p === "ssh") {
          r.sort = "ssh"; r.ok = g("auth_success") === "true" || g("auth_success") === "T"; r.failed = g("auth_success") === "false" || g("auth_success") === "F"; r.direction = g("direction"); r.name = g("client");
        } else if (p === "rdp") { r.sort = "rdp"; r.name = g("result"); r.ok = /^success$/i.test(r.name); }
        else if (p === "smb_files") { r.sort = "smb"; r.name = tidy([g("action"), g("path"), g("name")].filter(Boolean).join(" "), 260); }
        else if (p === "smb_mapping") { r.sort = "smb"; r.name = tidy(g("path"), 260); }
        else if (p === "kerberos") { r.sort = "krb"; r.user = tidy(g("client"), 100); r.name = tidy([g("request_type"), g("service"), g("error_msg")].filter(Boolean).join(" "), 200); }
        else if (p === "dce_rpc") { r.sort = "rpc"; r.name = tidy([g("endpoint"), g("operation")].filter(Boolean).join(" "), 200); }
        else if (p === "smtp") { r.sort = "mail"; r.user = tidy(g("mailfrom"), 100); r.name = tidy(g("subject"), 200); }
        return "Zeek";
      }
      function zeekHead(line) {
        if (line.startsWith("#separator")) { const s = line.slice(11).trim(); sep = s.startsWith("\\x") ? String.fromCharCode(parseInt(s.slice(2), 16) || 9) : s || "\t"; zeek = null; path = ""; }
        else if (line.startsWith("#path")) path = line.slice(5).trim().toLowerCase();
        else if (line.startsWith("#fields")) { zeek = new Map(); line.slice(7).split(sep === "\t" ? "\t" : sep).filter(Boolean).slice(0, 200).forEach((n, i) => zeek.set(n.trim(), i)); }
      }
      function zeekLine(line, r) {
        const v = line.split(sep);
        const at = zeek.get("ts");
        if (v.length < 2 || at === undefined) return "";
        const t = +v[at];
        r.t = t > 0 && t < 4e9 ? Math.floor(t) : 0;
        if (!r.t && !iso(r, v[at] || "")) return "";
        const hide = [];
        for (const k of ["password", "client_cookie", "cookie", "community", "post_body"]) { const i = zeek.get(k); if (i !== undefined) hide.push(i); }
        if (hide.length) r.hide = hide;
        return zeekRecord((k) => { const i = zeek.get(k); return i === undefined ? undefined : v[i]; }, path === "smb_cmd" ? "other" : path, r);
      }

      // ---- proxies
      const SQUID = /^\s*(\d{9,10})\.\d{3}\s+\d+ (\S+) (?:(\d{1,5}) )?([A-Z_]{3,40}(?:_[A-Z_]+)*)\/(\d{3}) (\d+) /;
      function squid(line, r, m) {
        r.t = +m[1];
        r.src = address(m[2]); r.sport = port(m[3]);
        const rest = line.slice(m[0].length).trim().split(/\s+/);
        const i = rest.findIndex((w, k) => k < 8 && /^(?:GET|POST|PUT|HEAD|CONNECT|OPTIONS|DELETE|PATCH|TRACE|PROPFIND|REPORT|MKCOL|PURGE|NONE)$/.test(w));
        if (i < 0) return "";
        r.method = rest[i];
        const url = noQuery(rest[i + 1] || "");
        const web = /^(\w+):\/\/(\[[^\]]+\]|[^/:]+)(?::(\d+))?(\/.*)?$/.exec(url), bare = /^(\[[^\]]+\]|[^/:]+):(\d+)$/.exec(url);
        if (web) { r.host = tidy(web[2].toLowerCase(), 200); r.dport = port(web[3]) || (web[1].toLowerCase() === "https" ? 443 : 80); r.url = web[4] || "/"; }
        else if (bare) { r.host = tidy(bare[1].toLowerCase(), 200); r.dport = port(bare[2]); }
        r.status = +m[5];
        r.rcvd = bytesOf(m[6]);
        // With the longer layouts the size of what was asked stands between the sizes and the method.
        if (i > 0) r.sent = bytesOf(rest[0]);
        const peer = rest.findIndex((w, k) => k > i && /^[A-Z_]{3,30}\/(?:[\d.a-f:]+|-)$/.test(w));
        const user = rest[i + 2] === "1.1" || rest[i + 2] === "1.0" || rest[i + 2] === "2" ? rest[i + 3] : rest[i + 2];
        if (user && user !== "-" && !/\//.test(user)) r.user = tidy(user, 100);
        if (peer >= 0) { r.dst = address(rest[peer].slice(rest[peer].indexOf("/") + 1)); const after = rest[peer + 1], mime = /^\d+$/.test(after || "") ? rest[peer + 2] : after; if (mime && mime !== "-") r.mime = tidy(mime, 80); }
        r.act = /DENIED/.test(m[4]) ? 2 : 1;
        r.sort = "http"; r.proto = "tcp";
        return "Squid proxy";
      }
      const ACTION = /^(?:TCP_[A-Z_]+|TUNNELED|FAILED|UDP_[A-Z_]+|ERR_[A-Z_]+)$/;
      function proxysg(line, r) {
        const v = fields(line, 60);
        if (v.length < 12) return "";
        iso(r, v[0] + "T" + v[1] + "Z"); // ProxySG writes these two in UTC
        let c, status, method, sIn, sOut, scheme, host, dport, url, user, filter, sip, mime = "", agent = "";
        const get = elff && ((...names) => { for (const n of names) { const i = elff.get(n); if (i !== undefined && v[i] !== undefined && v[i] !== "-") return v[i]; } return ""; });
        if (get) {
          c = get("c-ip"); status = get("sc-status"); method = get("cs-method"); sIn = get("sc-bytes"); sOut = get("cs-bytes"); scheme = get("cs-uri-scheme"); host = get("cs-host"); dport = get("cs-uri-port"); url = get("cs-uri-path"); user = get("cs-username"); filter = get("sc-filter-result"); sip = get("s-ip", "r-ip"); mime = get("rs(Content-Type)"); agent = get("s-action");
        } else if (/^\d{1,3}$/.test(v[4]) && ACTION.test(v[5])) {
          // The "main" layout.
          [, , , c, status, agent, sIn, sOut, method, scheme, host, dport, url] = v;
          user = v[14] === "-" ? "" : v[14];
          filter = v.find((w, i) => i > 14 && /^(?:OBSERVED|DENIED|PROXIED)$/.test(w)) || "";
          mime = v[17] === "-" ? "" : v[17];
          sip = v.slice(15).find((w) => address(w)) || "";
        } else {
          // The layouts for Blue Coat's Reporter.
          const i = v.findIndex((w, k) => k > 3 && ACTION.test(w));
          if (i < 0) return "";
          c = v[3]; status = v[i - 1]; method = v[i + 1]; agent = v[i];
          user = v[4] === "-" ? "" : v[4];
          filter = v.find((w, k) => k > 4 && /^(?:OBSERVED|DENIED|PROXIED)$/.test(w)) || "";
          const j = v.findIndex((w, k) => k > i && /^(?:https?|ssl|tcp|ftp|unknown)$/.test(w) && k + 2 < v.length && /^\d+$/.test(v[k + 2]));
          if (j < 0) return "";
          scheme = v[j]; host = v[j + 1]; dport = v[j + 2]; url = v[j + 3] && v[j + 3].startsWith("/") ? v[j + 3] : "";
          let k = j + 3;
          while (k < v.length - 2 && !(address(v[k]) && /^\d+$/.test(v[k + 1]) && /^\d+$/.test(v[k + 2]))) k++;
          if (k < v.length - 2) { sip = v[k]; sIn = v[k + 1]; sOut = v[k + 2]; }
        }
        r.src = address(c);
        if (!r.src) return "";
        r.status = +status || 0; r.method = tidy(method === "unknown" ? "" : method, 12); r.rcvd = bytesOf(sIn); r.sent = bytesOf(sOut);
        r.host = tidy(String(host || "").toLowerCase(), 200); r.dport = port(dport); r.url = noQuery(url === "-" ? "" : url); r.user = tidy(user, 100); r.mime = tidy(mime, 80);
        // The last address is the server's, or the proxy's own where it did not go out.
        r.dst = address(sip);
        r.act = filter === "DENIED" ? 2 : filter || agent ? 1 : 0;
        r.sort = "http"; r.proto = "tcp";
        return "ProxySG proxy";
      }
      const PAIR = /([\w-]{1,30})="((?:[^"\\]|\\.)*)"/g;
      function sophos(line, r) {
        const m = /^(?:<\d{1,3}>)?(\d{4}):(\d\d):(\d\d)-(\d\d):(\d\d):(\d\d) /.exec(line);
        if (m) { r.t = time(+m[1], m[2] - 1, +m[3], +m[4], +m[5], +m[6]); r.local = true; }
        else syslogHead(line, r);
        const o = Object.create(null);
        PAIR.lastIndex = 0;
        for (let p = PAIR.exec(line), k = 0; p && k < 80; p = PAIR.exec(line), k++) o[p[1]] = p[2];
        if (!o.srcip) return "Sophos UTM proxy";
        const url = noQuery(o.url), web = /^(\w+):\/\/(\[[^\]]+\]|[^/:]+)(?::(\d+))?(\/.*)?$/.exec(url);
        r.src = address(o.srcip); r.dst = address(o.dstip); r.method = tidy(o.method, 12); r.status = +o.statuscode || 0; r.rcvd = bytesOf(o.size); r.user = tidy(o.user, 100); r.mime = tidy(o.content || o["content-type"], 80);
        if (web) { r.host = tidy(web[2].toLowerCase(), 200); r.dport = port(web[3]) || (web[1] === "https" ? 443 : 80); r.url = web[4] || "/"; }
        r.act = o.action === "block" ? 2 : 1; r.sort = "http"; r.proto = "tcp";
        return "Sophos UTM proxy";
      }

      // ---- name servers and DHCP
      const COREDNS = /\[INFO\] (\[[^\]]+\]|[\d.a-f:]+):(\d+) - \d+ "([A-Z0-9]+) IN (\S{1,260}) (udp|tcp) /;
      function coredns(line, r) {
        const m = COREDNS.exec(line);
        if (!m) return "";
        const at = HEAD.exec(line);
        if (at) syslogHead(line, r);
        r.sort = "dns"; r.src = address(m[1]); r.sport = port(m[2]); r.qtype = m[3]; r.name = tidy(m[4].replace(/\.$/, ""), 260); r.proto = m[5];
        return "CoreDNS";
      }
      const WINDNS = /^(\d{1,4})[\/.-](\d{1,2})[\/.-](\d{1,4}) +(\d{1,2}):(\d\d):(\d\d)(?: ?([AP])M)? [0-9A-F]{3,4} PACKET +\S+ +(UDP|TCP) +(Snd|Rcv) +(\S+) +[0-9a-f]{4} +(R?) +.*?\] +(\S+) +(.*)$/;
      function windns(line, r, m) {
        let y = +m[3], mo = +m[1], d = +m[2];
        if (m[1].length === 4) { y = +m[1]; mo = +m[2]; d = +m[3]; }
        else if (dayFirst(mo, d, false)) { mo = +m[2]; d = +m[1]; }
        if (y < 100) y += 2000;
        let h = +m[4];
        if (m[7]) h = (h % 12) + (m[7] === "P" ? 12 : 0);
        r.t = time(y, mo - 1, d, h, +m[5], +m[6]); r.local = true;
        // A name is written as the length of each part and then the part: (3)www(7)example(3)com(0)
        r.name = tidy(m[13].replace(/\(\d+\)/g, ".").replace(/^\.|\.$/g, ""), 260);
        r.qtype = m[12]; r.proto = m[8].toLowerCase();
        // Only what was asked of the server counts. Its own questions to others and its answers are the same name again.
        if (m[9] === "Rcv" && !m[11]) { r.sort = "dns"; r.src = address(m[10]); }
        return "Windows DNS server";
      }
      const DHCP = /^(\d{1,5}),(\d\d)\/(\d\d)\/(\d\d),(\d\d):(\d\d):(\d\d),([^,]*),([^,]*),([^,]*),([^,]*)/;
      function dhcp(line, r, m) {
        const day = dayFirst(+m[2], +m[3], false);
        r.t = time(2000 + +m[4], +m[day ? 3 : 2] - 1, +m[day ? 2 : 3], +m[5], +m[6], +m[7]); r.local = true;
        const v6 = +m[1] >= 11000;
        // In the IPv6 log the columns after the name are different.
        r.name = tidy(m[8], 100); r.src = address(m[9]); r.host = tidy(m[10], 200); r.user = v6 ? "" : tidy(m[11], 40);
        r.sort = r.src && /^(?:10|11|20)$|^1100[16]$/.test(m[1]) ? "lease" : "";
        return "Windows DHCP server";
      }
      const INFOBLOX = /named\[\d*\]: (?:(\d\d)-(\w{3})-(\d{4}) (\d\d):(\d\d):(\d\d)\.\d+ )?(?:queries: )?(?:info: )?client (?:@0x[0-9a-f]+ )?([\d.a-f:]+)#(\d+)(?: \([^)]*\))?: (?:view \S+: )?(?:(UDP|TCP): )?query: (\S+) IN (\w+)(?: response: (\w+))?/;
      function infoblox(line, r, m) {
        if (m[1]) { r.t = time(+m[3], MONTHS[m[2].toLowerCase()], +m[1], +m[4], +m[5], +m[6]); r.local = true; }
        else syslogHead(line.replace(/^<\d+>/, ""), r);
        r.sort = "dns"; r.src = address(m[7]); r.sport = port(m[8]); r.proto = (m[9] || "").toLowerCase(); r.name = tidy(m[10].replace(/\.$/, ""), 260); r.qtype = m[11];
        r.act = m[12] === "REFUSED" ? 2 : m[12] ? 1 : 0;
        return "Infoblox";
      }
      function leased(line, r) {
        const head = syslogHead(line.replace(/^<\d+>/, ""), r);
        const m = /dhcpd\[\d+\]: DHCPACK (?:on|to) ([\d.]+) (?:to )?\(?([0-9a-f:]{17})?\)?(?: \(([^)]{0,100})\))?/i.exec(line);
        if (m) { r.sort = "lease"; r.src = address(m[1]); r.user = m[2] || ""; r.host = tidy(m[3], 100); r.name = "Given out"; }
        return head || m ? "Infoblox" : "";
      }

      // ---- Snort as CSV: the unified layout and pfSense's
      function snortCsv(line, r) {
        const v = csv(line);
        if (v.length < 10 || !snortTime(r, v[0])) return "";
        r.proto = v[5].toLowerCase(); r.src = address(v[6]); r.sport = port(v[7]); r.dst = address(v[8]); r.dport = port(v[9]);
        const pf = v.length >= 14 && /^(?:allow|drop|block|reject|pass)$/i.test(v[v.length - 1].trim());
        r.act = pf ? (/^(?:drop|block|reject)$/i.test(v[v.length - 1].trim()) ? 2 : 1) : 0;
        alert(r, v[4], v[1] + ":" + v[2] + ":" + v[3], pf ? v[11] : "");
        return "Snort";
      }

      // ---- RADIUS servers, which let people in to VPNs and Wi-Fi: Windows NPS and IAS, Cisco ISE and FreeRADIUS
      // Why NPS refused, by the reason code Microsoft documents. 1, 4, 5 and 6 are the server's own trouble: nobody was refused.
      const WHY = { 2: "access denied", 3: "malformed request", 7: "no such domain", 8: "no such user", 16: "wrong user name or password", 17: "password change failed", 18: "sign-in method not supported", 19: "no password stored for this method", 32: "local users only", 33: "password must be changed", 34: "account disabled", 35: "account expired", 36: "account locked out", 37: "outside logon hours", 38: "account restriction", 48: "no network policy matched", 49: "no connection request policy matched", 64: "dial-in locked out", 65: "dial-in disabled", 66: "sign-in method not allowed", 67: "calling station not allowed", 68: "outside dial-in hours", 69: "called station not allowed", 70: "port type not allowed", 71: "restriction not allowed" };
      // Who was calling. A network card's address looks like an IPv6 one and is none.
      const caller = (s) => { const v = String(s || "").replace(/\[\d+\]$/, ""); return /^(?:[0-9a-f]{2}[:.-]){5}[0-9a-f]{2}(?::|$)/i.test(v) ? "" : address(v); };
      function signin(r, s) {
        r.sort = "signin"; r.ok = s.ok; r.act = s.ok ? 1 : s.no ? 2 : 0;
        const a = caller(s.from) || caller(s.station);
        r.src = a; r.sid = tidy(a ? "" : s.station, 64); r.user = tidy(s.user, 100);
        const nas = address(s.nas);
        r.dst = inside(nas) ? nas : "";
        r.host = tidy(s.through, 100);
        r.method = s.server;
        r.name = tidy([s.ok ? "Accepted" : s.no ? "Refused" : s.other || "Request", r.user, r.sid && "from " + r.sid, r.host && "at " + r.host, s.why && "(" + s.why + ")"].filter(Boolean).join(" "), 260);
        return s.server;
      }
      function nps(r, get) {
        const type = +get("packet-type"), reason = +get("reason-code") || 0;
        const trouble = type === 3 && (reason === 1 || (reason >= 4 && reason <= 6));
        return signin(r, { server: "Windows NPS", ok: type === 2, no: type === 3 && !trouble, other: type === 1 ? "Asked" : type === 4 ? "Accounting" : trouble ? "Server trouble" : "Request",
          why: type === 3 ? WHY[reason] || "reason " + reason : "", user: get("sam-account-name") || get("user-name"), from: get("tunnel-client-endpt"), station: get("calling-station-id"), nas: get("nas-ip-address"), through: get("client-friendly-name") || get("nas-identifier") });
      }
      function usDate(r, date, clockTime) {
        const d = /^(\d\d?)\/(\d\d?)\/(\d{4})$/.exec(date), t = /^(\d\d?):(\d\d):(\d\d)/.exec(clockTime);
        if (!d || !t) return false;
        let mo = +d[1], day = +d[2];
        if (dayFirst(mo, day, false)) { mo = +d[2]; day = +d[1]; }
        r.t = time(+d[3], mo - 1, day, +t[1], +t[2], +t[3]); r.local = true;
        return true;
      }
      const XML = { lt: "<", gt: ">", amp: "&", quot: '"', apos: "'" };
      const TAG = /<([A-Za-z0-9-]{1,60}) data_type="\d">([^<]{0,400})</g;
      function npsXml(line, r) {
        const o = Object.create(null);
        TAG.lastIndex = 0;
        for (let m = TAG.exec(line), k = 0; m && k < 120; m = TAG.exec(line), k++) o[m[1].toLowerCase()] = m[2].replace(/&(lt|gt|amp|quot|apos);/g, (_, n) => XML[n]);
        const t = /^(\S+) (\S+)$/.exec(o.timestamp || "");
        if (!t || !o["packet-type"] || !usDate(r, t[1], t[2])) return "";
        return nps(r, (k) => o[k] || "");
      }
      // The database-compatible layout: the columns in the order Microsoft documents them.
      const ODBC = { "packet-type": 4, "user-name": 5, "calling-station-id": 8, "nas-identifier": 11, "nas-ip-address": 12, "client-friendly-name": 16, "reason-code": 25, "tunnel-client-endpt": 46 };
      function npsOdbc(line, r) {
        const v = csv(line);
        if (v.length < 26 || !usDate(r, v[2], v[3])) return "";
        return nps(r, (k) => (ODBC[k] === undefined ? "" : v[ODBC[k]] || ""));
      }
      // The IAS layout: six fields, then pairs of a number and a value.
      const IAS = { 1: "user-name", 4: "nas-ip-address", 31: "calling-station-id", 32: "nas-identifier", 66: "tunnel-client-endpt", 4128: "client-friendly-name", 4129: "sam-account-name", 4136: "packet-type", 4142: "reason-code" };
      function npsIas(line, r) {
        const v = csv(line, 400);
        if (v.length < 8 || !usDate(r, v[2], v[3])) return "";
        const o = Object.create(null);
        o["nas-ip-address"] = v[0]; o["user-name"] = v[1];
        for (let i = 6; i + 1 < v.length; i += 2) if (IAS[v[i]] && !o["_" + v[i]]) { o["_" + v[i]] = true; o[IAS[v[i]]] = v[i + 1]; }
        if (!o["packet-type"]) return "";
        return nps(r, (k) => o[k] || "");
      }
      const ISE = /\bCISE_(Passed_Authentications|Failed_Attempts) \d{6,12} \d+ (\d+) /;
      const ISE_HEAD = /^(\d{4}-\d\d-\d\d) (\d\d:\d\d:\d\d(?:\.\d+)?) ([+-]\d\d:\d\d) \d+ (\d+) \w+ ([^,]{0,200})/;
      function ise(line, r, m) {
        // A long record is cut into parts, and only the first says when and what.
        if (+m[2]) return "-";
        const rest = line.slice(m.index + m[0].length), h = ISE_HEAD.exec(rest);
        if (!h) return "-";
        iso(r, h[1] + "T" + h[2] + h[3]);
        const o = Object.create(null);
        for (const part of rest.split(/, (?=[A-Za-z][\w .-]{0,40}=)/).slice(1, 200)) { const e = part.indexOf("="), k = part.slice(0, e); if (o[k] === undefined) o[k] = part.slice(e + 1).replace(/,\s*$/, ""); }
        const ok = /^Passed-Authentication: Authentication succeeded/.test(h[5]), no = /^Failed-Attempt: Authentication failed/.test(h[5]);
        return signin(r, { server: "Cisco ISE", ok, no, other: h[5].replace(/^[\w-]+: /, ""), why: no ? (o.FailureReason || "").replace(/^\d+ /, "") : "",
          user: o.UserName || o["User-Name"], from: o["Tunnel-Client-Endpoint"], station: o["Calling-Station-ID"], nas: o["NAS-IP-Address"] || o["Device IP Address"], through: o.NetworkDeviceName });
      }
      // FreeRADIUS, radius.log. What follows a "/" in the brackets is the password that was tried, and is never read.
      const RADLOG = /^\w{3} (\w{3}) +(\d{1,2}) (\d\d):(\d\d):(\d\d) (\d{4}) : (?:Auth: )(?:\(\d+\) +)?(Login OK|Login incorrect|Invalid user)/;
      const FROM_CLIENT = /^\] \(from client ([^\s)]{1,100}) port \d+(?: cli ([^\s)]{1,64}))?/;
      let lastLogin = "";
      function radiusLog(line, r, m) {
        r.t = time(+m[6], MONTHS[m[1].toLowerCase()], +m[2], +m[3], +m[4], +m[5]); r.local = true;
        const clean = hideLogin(line), end = clean.lastIndexOf("] (from client "), open = bracketAt(clean);
        if (open < 0 || end < open) return "-";
        const c = FROM_CLIENT.exec(clean.slice(end));
        if (!c) return "-";
        let user = clean.slice(open, end);
        const slash = user.indexOf("/", user.startsWith("host/") ? 5 : 0);
        if (slash >= 0) user = user.slice(0, slash);
        const ok = m[7] === "Login OK", why = /^ \((.{0,200}?)\): \[/.exec(clean.slice(m[0].length));
        // A sign-in inside a tunnel is written again for the tunnel around it, often as "anonymous".
        const key = `${r.t} ${c[1]} ${c[2]} ${ok}`;
        if (key === lastLogin) return "-";
        lastLogin = key;
        return signin(r, { server: "FreeRADIUS", ok, no: !ok, user, station: c[2] || "", through: c[1], why: why ? why[1] : "" });
      }
      // FreeRADIUS, a detail file: a date, then one attribute to a line, ended by the time in seconds.
      const DETAIL_HEAD = /^\w{3} \w{3} +\d{1,2} \d\d:\d\d:\d\d \d{4}$/;
      const DETAIL_KEYS = new Set(["Packet-Type", "User-Name", "Calling-Station-Id", "Tunnel-Client-Endpoint", "NAS-IP-Address", "NAS-Identifier", "Acct-Status-Type", "Timestamp"]);
      let detail = null;
      function detailLine(line, r) {
        const m = /^\t([\w:-]{1,60}) = (.{0,300})/.exec(line);
        if (!m) return "-";
        if (!DETAIL_KEYS.has(m[1])) return "-";
        const value = m[2].replace(/^"|"$/g, "");
        if (m[1] !== "Timestamp") { detail[m[1]] = value; return "-"; }
        const o = detail;
        detail = null;
        r.t = +value > 0 && +value < 4e9 ? Math.floor(+value) : 0;
        if (!r.t) return "-";
        const type = o["Packet-Type"];
        return signin(r, { server: "FreeRADIUS", ok: type === "Access-Accept", no: type === "Access-Reject", other: o["Acct-Status-Type"] ? "Accounting " + o["Acct-Status-Type"] : type || "Request",
          user: o["User-Name"], from: o["Tunnel-Client-Endpoint"], station: o["Calling-Station-Id"], nas: o["NAS-IP-Address"], through: o["NAS-Identifier"] });
      }

      // ---- Cisco Umbrella: CSV with no first line, by the column order Cisco documents
      const HARM = /\b(Malware|Command and Control|Phishing|Cryptomining|Botnet)\b/i;
      function category(r, cats, what) {
        const m = HARM.exec(cats);
        if (!m) return false;
        r.sort = "alert"; r.name = tidy(`Cisco Umbrella category ${m[1]}: ${what}`, 200); r.sid = ""; r.cls = "Umbrella category";
        r.sign = /phishing/i.test(m[1]) ? "intel" : "trojan";
        return true;
      }
      // A change to the settings can go on over several lines, inside quotes.
      let quoted = 0;
      const oddQuotes = (s) => { let n = 0; for (let i = s.indexOf('"'); i >= 0; i = s.indexOf('"', i + 1)) n++; return n % 2 === 1; };
      const STAMP = /^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/;
      function umbrella(line, r) {
        const v = csv(line);
        if (v.length < 7) return "";
        if (STAMP.test(v[1]) && /^(?:create|update|delete)/i.test(v[5]) && address(v[6])) {
          iso(r, v[1] + "Z");
          r.sort = "audit"; r.src = address(v[6]); r.user = tidy(v[2] === "null" ? "" : v[2] || v[3], 100); r.name = tidy(`${v[5]} of ${v[4]} by ${r.user || "an account not given"}`, 200);
          if (oddQuotes(line)) quoted = 200;
          return "Cisco Umbrella";
        }
        if (!STAMP.test(v[0])) return "";
        iso(r, v[0] + "Z");
        r.user = tidy(v[1], 100);
        if (v.length >= 10 && /^(?:Allowed|Blocked|Proxied)$/i.test(v[5]) && !v[7].includes("/") && (address(v[3]) || address(v[4]))) {
          r.src = address(v[3]) || address(v[4]); r.act = /blocked/i.test(v[5]) ? 2 : 1;
          r.name = tidy(v[8].replace(/\.$/, ""), 260); r.qtype = v[6].replace(/^\d+ \((\w+)\)$/, "$1"); r.host = r.name;
          if (!category(r, v[9], r.name)) r.sort = "dns";
          return "Cisco Umbrella";
        }
        if (v.length >= 15 && /^(?:ALLOWED|BLOCKED)$/i.test(v[6])) {
          r.src = address(v[2]) || address(v[3]); r.dst = address(v[4]); r.act = /blocked/i.test(v[6]) ? 2 : 1;
          const url = noQuery(v[7]), web = /^(\w+):\/\/(\[[^\]]+\]|[^/:]+)(?::(\d+))?(\/.*)?$/.exec(url);
          if (web) { r.host = tidy(web[2].toLowerCase(), 200); r.dport = port(web[3]) || (web[1].toLowerCase() === "https" ? 443 : 80); r.url = web[4] || "/"; } else r.url = url;
          r.status = +v[10] || 0; r.sent = bytesOf(v[11]); r.rcvd = bytesOf(v[12]); r.mime = tidy(v[5], 80); r.method = tidy(v[25], 12); r.proto = "tcp";
          r.sort = "http";
          const none = (s) => !s || /^(?:none|clean|unknown|n\/a)$/i.test(s);
          const virus = !none(v[16]) ? v[16] : !none(v[19]) ? v[19] : /^malicious$/i.test(v[18] || "") ? "a malicious file" : "";
          if (virus) {
            r.sort = "alert"; r.sid = ""; r.cls = "Umbrella file inspection"; r.sign = "trojan";
            r.name = tidy("Cisco Umbrella file detection: " + virus + (v[28] ? " in " + v[28].replace(/^.*[\\/]/, "") : "") + (/^[0-9a-f]{64}$/i.test(v[14]) ? ", SHA-256 " + v[14].toLowerCase() : ""), 200);
          } else category(r, v[15], r.host);
          return "Cisco Umbrella";
        }
        if (v.length <= 8 && address(v[2]) && /^\d+$/.test(v[3]) && address(v[4]) && /^\d+$/.test(v[5])) {
          r.src = address(v[2]); r.sport = port(v[3]); r.dst = address(v[4]); r.dport = port(v[5]);
          if (!category(r, v[6], r.dst)) r.sort = "conn";
          return "Cisco Umbrella";
        }
        return "";
      }
      // ---- Forcepoint Web Security, in the column order of its standard CSV
      function forcepoint(line, r) {
        const v = csv(line);
        if (v.length < 17 || !/^(?:Allowed|Blocked)$/i.test(v[5])) return "";
        const d = /^(\d\d)\/(\d\d)\/(\d{4})$/.exec(v[0]), t = /^(\d\d):(\d\d):(\d\d)/.exec(v[1]);
        if (!d || !t) return "";
        let day = +d[1], mo = +d[2];
        if (!dayFirst(day, mo, true)) { day = +d[2]; mo = +d[1]; }
        r.t = time(+d[3], mo - 1, day, +t[1], +t[2], +t[3]); r.local = true;
        const given = (s) => (/^(?:none|not available|-)?$/i.test(s) ? "" : s);
        r.user = tidy(/^anonymous$/i.test(v[2]) ? "" : given(v[2]), 100);
        const url = noQuery(v[8]), web = /^(?:(\w+):\/\/)?(\[[^\]]+\]|[^/:]+)(?::(\d+))?(\/.*)?$/.exec(url);
        if (web) { r.host = tidy(web[2].toLowerCase(), 200); r.dport = port(web[3]) || (web[1] === "https" ? 443 : 80); r.url = web[4] || "/"; }
        r.src = address(v[11]) || address(v[9]); r.dst = address(v[10]); r.act = /blocked/i.test(v[5]) ? 2 : 1; r.status = +v[15] || 0; r.method = tidy(v[16], 12); r.proto = "tcp";
        r.sort = "http";
        const threat = given(v[13]) || given(v[12]);
        if (threat) { r.sort = "alert"; r.name = tidy("Forcepoint threat: " + threat, 200); r.sid = ""; r.cls = "Forcepoint threat"; r.sign = "trojan"; }
        return "Forcepoint";
      }

      // ---- mail gateways. r.mail says what one line knows of one message: who sent it, who was to get it, what was found
      //   in it, and whether it was delivered or stopped. The lines of one message are put together by its number.
      const MAILBOX = /[^\s<>"',;()]{1,100}@[^\s<>"',;()]{1,150}/;
      const addressee = (s) => { const m = MAILBOX.exec(String(s || "")); return m ? m[0].toLowerCase() : ""; };
      const SHA256 = /^[0-9a-f]{64}$/i;
      const fileName = (s) => tidy(String(s || "").replace(/^.*[\\/]/, ""), 150);
      const webName = (u) => { const m = /^\w+:\/\/(?:[^\s/@?#]{1,200}@)?([^/:?#\s]{1,200})/.exec(String(u || "")); return m ? m[1].toLowerCase() : ""; };
      const PHISHY = /phish/i;
      function mailed(r, server, m) {
        r.sort = "mail";
        const x = r.mail = { id: m.id ? server + " " + m.id : "", from: addressee(m.from), to: [], subject: tidy(mask(String(m.subject || "")), 120), file: fileName(m.file),
          hash: SHA256.test(m.hash || "") ? m.hash.toLowerCase() : "", threat: tidy(m.threat, 100), sign: "", state: m.state || "", ip: address(m.ip), link: webName(m.url) || "" };
        for (const t of [].concat(m.to || []).slice(0, 200)) { const a = addressee(t); if (a) x.to.push(a); }
        if (m.sign || x.threat) x.sign = m.sign || (PHISHY.test(x.threat) ? "phish" : "malware");
        r.user = x.from;
        r.src = x.ip;
        r.act = x.state === "delivered" ? 1 : x.state === "stopped" ? 2 : 0;
        r.name = tidy([x.to.length && "to " + x.to.slice(0, 3).join(", "), x.subject && '"' + x.subject + '"', x.file, x.threat, x.link].filter(Boolean).join(" "), 260);
        return server;
      }

      // Cisco Secure Email Gateway
      const CES = "Cisco Secure Email Gateway";
      const icids = new Map();
      function esaTime(line, r) {
        if (!syslogHead(line, r)) { const s = /^(?:<\d{1,3}>)?(\w{3} \w{3} +\d{1,2} \d\d:\d\d:\d\d \d{4})/.exec(line); if (s) { spelled(r, s[1]); r.local = true; } }
      }
      const ESA = /(?:Info|Warning|Critical): +(.{0,2000})/;
      function esa(line, r) {
        const at = ESA.exec(line);
        if (!at) return "";
        const s = at[1];
        let m;
        esaTime(line, r);
        if ((m = /^New SMTP ICID (\d+) .{0,200}? address ([\d.a-f:]+) /.exec(s))) { if (icids.size > 20000) icids.clear(); icids.set(m[1], m[2]); return "-"; }
        if ((m = /^Retrospective verdict received\. SHA256: ([0-9a-f]{64}),/i.exec(s))) {
          if (!/Verdict: MALICIOUS/.test(s)) return CES;
          const spy = /Spyname: ([^,\s]{1,100})/.exec(s);
          return mailed(r, CES, { hash: m[1], threat: spy ? spy[1].replace(/\.$/, "") : "a file found malicious later" });
        }
        if (s.startsWith("Response received for file reputation query")) {
          const id = /, MID = (\d+)/.exec(s), d = /Disposition = (\w+), Malware = ([^,]{0,100})/.exec(s), h = /sha256 ?= ?([0-9a-f]{64})/i.exec(s), f = /File ?Name = '?(.{0,250}?)'?, MID = /.exec(s);
          if (!id) return CES;
          const bad = d && d[1] === "MALICIOUS";
          return mailed(r, CES, { id: id[1], file: bad && f ? f[1] : "", hash: h && h[1], threat: bad ? (d[2] && d[2] !== "None" ? d[2] : "a malicious file") : "" });
        }
        if ((m = /^Message done DCID \d+ MID (\d+) to RID/.exec(s))) return mailed(r, CES, { id: m[1], state: "delivered" });
        if ((m = /^Message aborted MID (\d+)/.exec(s))) return mailed(r, CES, { id: m[1], state: "stopped" });
        const id = /^(?:Start )?MID (\d+)(?: |$)|^.{0,60}?\bMID (\d+)\b/.exec(s);
        if (!id) return /^(?:Delivery start|Message finished|ICID \d+|New SMTP DCID|DCID \d+|SMTP|TLS)/.test(s) ? "-" : "";
        const o = { id: id[1] || id[2] };
        const rest = s.slice(id[0].length);
        if ((m = /^ICID (\d+) (?:RID \d+ )?(From|To): <([^>]{0,250})>/.exec(rest))) { if (m[2] === "From") o.from = m[3]; else o.to = [m[3]]; o.ip = icids.get(m[1]); }
        else if ((m = /^Subject ["'](.{0,300})["']$/.exec(rest))) o.subject = m[1];
        else if ((m = /\battachment ['"]([^'"]{1,250})['"]/.exec(rest))) o.file = m[1];
        else if ((m = /^antivirus positive(?: '([^']{0,100})')?/.exec(rest))) o.threat = m[1] || "a virus";
        else if (/^interim AV verdict using \S+ VIRAL/.test(rest)) o.threat = "a virus";
        else if (/^AMP file reputation verdict : MALICIOUS/.test(rest)) o.threat = "a malicious file";
        else if (/quarantined? |^Dropped|Dropped by/i.test(rest)) o.state = "stopped";
        else if (/^RID \[[\d, ]*\] Response '2\.0\.0 /.test(rest)) o.state = "delivered";
        return mailed(r, CES, o);
      }
      function esaEvent(line, r) {
        const at = line.indexOf("ESA_CONSOLIDATED_LOG_EVENT|");
        const o = Object.create(null), body = line.slice(at), keys = /(?:^|[ |])([A-Za-z]\w{1,40})=/g;
        const found = [];
        for (let m = keys.exec(body); m && found.length < 200; m = keys.exec(body)) found.push([m[1], m.index, keys.lastIndex]);
        for (let i = 0; i < found.length; i++) o[found[i][0]] = body.slice(found[i][2], i + 1 < found.length ? found[i + 1][1] : body.length).trim();
        esaTime(line, r);
        const end = o.endTime || o.startTime;
        if (end && spelled(r, end)) r.local = true;
        const bare = (s) => String(s || "").replace(/^['"]|['"]$/g, "");
        const files = [], re = /'([^'\\{}]{1,200})': \{'AMP': \{'Verdict': '([^']{0,40})'(?:, 'fileHash': '([0-9a-f]{64})')?/g;
        for (let m = re.exec(o.ESAAttachmentDetails || ""); m && files.length < 20; m = re.exec(o.ESAAttachmentDetails)) files.push(m);
        const amp = o.ESAAMPVerdict === "MALICIOUS", av = o.ESAAVVerdict === "POSITIVE";
        const file = files.find((f) => f[2] === "MALICIOUS") || (files.length === 1 ? files[0] : null);
        const act = o.act || "";
        return mailed(r, CES, { id: o.ESAMID, from: bare(o.suser), to: String(o.duser || "").split(/[;,]/), subject: bare(o.msg), ip: o.sourceAddress, file: (amp || av) && file ? file[1] : "", hash: file && file[3],
          threat: amp ? "a malicious file" : av ? "a virus" : "", state: act === "DELIVERED" ? "delivered" : /^(?:QUARANTINED|DROPPED|ABORTED|BOUNCED)$/.test(act) ? "stopped" : "" });
      }

      // FortiMail
      const FML = /(\w{1,30})=(?:"([^"]{0,1000})"|([^,\s]{0,300}))/g;
      function fortimail(line, r) {
        const o = Object.create(null);
        FML.lastIndex = 0;
        for (let m = FML.exec(line), k = 0; m && k < 80; m = FML.exec(line), k++) o[m[1]] = m[2] !== undefined ? m[2] : m[3];
        iso(r, o.date + "T" + String(o.time || ""));
        if (!/^(?:statistics|virus|spam)$/.test(o.type || "")) return "FortiMail";
        const said = /^The file (.{1,250}) is infected with (.{1,100}?)\.?$/.exec(o.msg || "");
        const d = o.disposition || "", cls = o.classifier || "";
        const threat = o.virus || (said ? said[2] : /virus|phish|malware/i.test(cls) ? cls : "");
        return mailed(r, "FortiMail", { id: o.session_id, from: o.from, to: String(o.to || "").split(","), subject: o.subject, ip: o.client_ip || o.src, file: said ? said[1] : "", threat,
          state: /quarantine|reject|discard|replace/i.test(d) ? "stopped" : /\baccept\b/i.test(d) ? "delivered" : "" });
      }

      // Postfix with amavis, and rspamd
      const AMAVIS = /\bamavis(?:d|d-new)?\[\d+\]: \([\w.-]{1,30}\) (Passed|Blocked) ([A-Z-]{2,30})(?: \(([^)]{0,200})\))?/;
      function amavis(line, r, m) {
        syslogHead(line, r);
        const rest = line.slice(m.index + m[0].length), p = /<([^<>]{0,250})> -> ((?:<[^<>]{0,250}>,?){1,200})/.exec(rest), id = /\bQueue-ID: ([\w.-]{1,30})/.exec(rest), mid = /\bmail_id: ([\w+-]{1,30})/.exec(rest), ip = /\[([\d.a-f:]{3,45})\]/.exec(rest);
        const bad = m[2] === "INFECTED";
        return mailed(r, "Postfix with amavis", { id: mid ? mid[1] + " " + m[1] : id && id[1] + " " + m[1], from: p && p[1], to: p ? p[2].split(",") : [], ip: ip && ip[1], threat: bad ? m[3] || "a virus" : "", state: m[1] === "Passed" ? "delivered" : "stopped" });
      }
      const RSPAMD = /rspamd_task_write_log: id: <([^>]{0,250})>,(?: qid: <([^>]{0,60})>,)?(?: ip: ([\d.a-f:]{3,45}),)?(?: user: [^,]{0,200},)?(?: from: <([^>]{0,250})>,)? \(default: [TF] \(([a-z ]{3,20})\)/;
      const RSPAMD_BAD = /\b(CLAM_VIRUS|[A-Z0-9_]{0,30}_VIRUS|PHISHED_OPENPHISH|PHISHED_PHISHTANK)\([^)]{0,30}\)(?:\{([^}]{0,150})\})?/;
      function rspamd(line, r, m) {
        if (!iso(r, line)) syslogHead(line, r);
        const bad = RSPAMD_BAD.exec(line), to = /\brcpts?: <([^>]{0,250})>/.exec(line);
        const phish = bad && /^PHISHED/.test(bad[1]);
        return mailed(r, "rspamd", { id: m[2] || m[1], from: m[4], to: to ? to[1].split(",") : [], ip: m[3], sign: bad ? (phish ? "phish" : "") : "",
          threat: bad ? (phish ? "an address on a list of phishing sites" : String(bad[2] || "a virus").replace(/;.*$/, "")) : "",
          url: phish && bad[2] ? (bad[2].includes("://") ? bad[2] : "http://" + bad[2].replace(/;.*$/, "")) : "", state: /^(?:no action|add header|rewrite subject)$/.test(m[5]) ? "delivered" : "stopped" });
      }

      // Exim. Its own refusal of a message with malware is worded by whoever set it up, so it is known by those words.
      const EXIM = /^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?: [+-]\d{4})?) (?:\[\d+\] )?([0-9A-Za-z]{6}-[0-9A-Za-z]{6,11}-[0-9A-Za-z]{2,4}) /;
      function exim(line, r, m) {
        iso(r, m[1].replace(/ ([+-]\d{4})$/, "$1"));
        const rest = line.slice(m[0].length), ip = /\bH=[^\[]{0,200}\[([\d.a-f:]{3,45})\]/.exec(rest);
        const o = { id: m[2], ip: ip && ip[1] };
        let k;
        if (rest.startsWith("<= ")) { o.from = rest.slice(3, 260).split(" ")[0]; const t = / T="((?:[^"\\]|\\.){0,300})"/.exec(rest); if (t) o.subject = t[1].replace(/\\(.)/g, "$1"); }
        else if (/^(?:=>|->) /.test(rest)) { o.to = [rest.slice(3, 260).split(" R=")[0]]; o.state = "delivered"; }
        else if (/\brejected\b.{0,200}\b(?:malware|virus)\b/i.test(rest)) {
          const name = /\b(?:malware|virus)\b[^()]{0,100}\(([^)]{1,100})\)/i.exec(rest), from = /\bF=<([^>]{0,250})>/.exec(rest);
          o.from = from && from[1]; o.threat = name ? name[1] : "malware"; o.state = "stopped";
        }
        return mailed(r, "Exim", o);
      }

      // Barracuda Email Security Gateway. Action 0 to 10 and the reason codes 1 and 86 (a virus) are Barracuda's.
      const CUDA = /\b(?:inbound\/pass[12]|scan|outbound\/smtp)(?:\[\d+\])?: (?:[^\s\[]{0,200}\[([\d.a-f:]{3,45})\] )?(\d{9,10}-[\w-]{3,40}) (\d{9,10}) \d{9,10} (RECV|SCAN|SEND) /;
      function barracuda(line, r, m) {
        r.t = +m[3];
        const rest = line.slice(m.index + m[0].length), v = rest.split(" ", 12);
        const o = { id: m[2], ip: m[1] };
        if (m[4] === "SEND") { if (v[1] === "1") o.state = "delivered"; return mailed(r, "Barracuda Email Security", o); }
        const i = m[4] === "SCAN" ? 1 : 0;
        o.from = v[i]; o.to = [v[i + 1]];
        const k = i ? i + 3 : 2, action = +v[k], reason = +v[k + 1];
        if (reason === 1 || reason === 86) { const extra = v[k + 2]; o.threat = extra && extra !== "-" && !extra.startsWith("SZ:") ? extra : "a virus"; }
        const subject = rest.indexOf(" SUBJ:");
        if (subject >= 0) o.subject = rest.slice(subject + 6);
        o.state = /^(?:2|3|6|10)$/.test(v[k]) ? "stopped" : /^(?:0|4|7|8|9)$/.test(v[k]) && action >= 0 ? "delivered" : "";
        return mailed(r, "Barracuda Email Security", o);
      }

      // Proofpoint (Targeted Attack Protection and the message log of Proofpoint on Demand) and Mimecast, as JSON
      const list = (v) => (Array.isArray(v) ? v : v ? [v] : []);
      function tap(o, r) {
        iso(r, text(o.messageTime || o.clickTime || o.threatTime));
        const kind = text(o.event_type) || (o.clickTime ? "clicks" : "");
        if (/^clicks/.test(kind)) {
          return mailed(r, "Proofpoint", { id: "click " + text(o.GUID) + " " + text(o.id) + " " + kind, from: text(o.sender), to: list(o.recipient), ip: text(o.senderIP), url: text(o.url),
            sign: /phish/i.test(text(o.classification)) ? "phish" : /malware/i.test(text(o.classification)) ? "malware" : "", threat: /phish|malware/i.test(text(o.classification)) ? `an address Proofpoint calls ${text(o.classification).toLowerCase()}, which was clicked` : "", state: /permitted/.test(kind) ? "delivered" : /blocked/.test(kind) ? "stopped" : "" });
        }
        const threats = list(o.threatsInfoMap), parts = list(o.messageParts);
        const bad = threats.find((x) => x && /malware/i.test(text(x.classification))) || threats.find((x) => x && /phish/i.test(text(x.classification)));
        const part = parts.find((x) => x && text(x.sandboxStatus) === "threat") || (bad && bad.threatType === "attachment" ? parts.find((x) => x && x.disposition === "attached") : null) || {};
        const stopped = /blocked/.test(kind) || !!o.quarantineFolder || !!o.quarantineRule;
        return mailed(r, "Proofpoint", { id: text(o.GUID) || text(o.messageID), from: text(o.fromAddress && list(o.fromAddress)[0]) || text(o.sender), to: list(o.recipient), subject: text(o.subject), ip: text(o.senderIP),
          file: text(part.filename), hash: text(part.sha256), sign: bad ? (/malware/i.test(bad.classification) ? "malware" : "phish") : "", threat: bad ? `what Proofpoint calls ${text(bad.classification).toLowerCase()}` : "",
          url: bad && bad.threatType === "url" ? text(bad.threat) : "", state: stopped ? "stopped" : /delivered/.test(kind) ? "delivered" : "" });
      }
      function pod(o, r) {
        iso(r, text(o.ts));
        const f = o.filter || {}, env = o.envelope || {}, head = (o.msg && (o.msg.normalizedHeader || o.msg.header)) || {};
        const names = list(f.modules && f.modules.av && f.modules.av.virusNames).map(text).filter(Boolean);
        const attached = list(o.msgParts).filter((x) => x && x.disposition === "attached");
        const part = attached.length === 1 ? attached[0] : {};
        const stopped = !!f.quarantine || /^(?:discard|reject)/i.test(text(f.disposition));
        return mailed(r, "Proofpoint", { id: text(o.guid), from: text(env.from), to: list(env.rcpts), subject: text(list(head.subject)[0]), ip: text(o.connection && o.connection.ip),
          file: names.length ? text(part.detectedName) : "", hash: names.length ? text(part.sha256) : "", threat: names[0] || "", state: stopped ? "stopped" : /^(?:accept|continue)/i.test(text(f.disposition)) ? "delivered" : "" });
      }
      function mimecast(o, r) {
        iso(r, text(o.datetime || o.date).replace(/([+-]\d\d)(\d\d)$/, "$1:$2"));
        const id = text(o.MsgId || o.messageId);
        const virus = text(o.Virus), verdict = /^malicious$/i.test(text(o.scanResult)) || /^(?:malicious|unsafe)$/i.test(text(o.result));
        const to = list(o.Rcpt || o.Recipient || o.recipientAddress || o.userEmailAddress);
        const blocked = /block|quarantin/i.test(text(o.action) + " " + text(o.actionTriggered)) || /^(?:Rej|Hld)$/.test(text(o.Act)) || o.Delivered === false;
        const allowed = o.Delivered === true || /^allow$/i.test(text(o.action));
        return mailed(r, "Mimecast", { id, from: text(o.Sender || o.senderAddress || o.fromUserEmailAddress), to, subject: text(o.Subject || o.subject), ip: text(o.IP || o.SourceIP || o.sendingIp),
          file: virus || verdict ? text(o.fileName) : "", hash: text(o.sha256 || o.fileHash), threat: virus || (verdict ? (o.url ? "an address Mimecast calls malicious" : "a file Mimecast calls malicious") : ""),
          sign: virus ? "" : verdict && o.url ? "phish" : "", url: text(o.url), state: blocked ? "stopped" : allowed ? "delivered" : "" });
      }
      // Mimecast's newer layout says which sort of record it is, and gives the time in thousandths of a second.
      function mimecastNew(o, r) {
        const found = text(o.virusFound).replace(/^Malware detected by AV Scan policy: /, "");
        const said = text(o.delivered);
        const k = mimecast({ datetime: "", MsgId: o.messageId || o.processingId, Rcpt: o.recipients, Sender: o.senderEnvelope, Subject: o.subject, IP: o.senderIp, fileName: o.fileName, sha256: o.sha256,
          Virus: found, Act: o.action, Delivered: said === "true" ? true : said === "false" ? false : undefined }, r);
        r.t = +o.timestamp > 1e11 && +o.timestamp < 4e12 ? Math.floor(o.timestamp / 1000) : 0;
        return k;
      }
      function mailJson(o, r) {
        if (Array.isArray(o.threatsInfoMap) || (o.threatID !== undefined && (o.clickTime !== undefined || /^(?:clicks|messages?)_/.test(text(o.event_type))))) return tap(o, r);
        if (typeof o.accountId === "string" && o.processingId !== undefined && typeof o.type === "string") return mimecastNew(o, r);
        if (o.filter && o.envelope && (o.msg || o.guid)) return pod(o, r);
        if ((typeof o.acc === "string" && (o.datetime || o.MsgId !== undefined || o.aCode)) || (o.messageId !== undefined && (o.scanResult !== undefined || o.actionTriggered !== undefined))) return mimecast(o, r);
        return "";
      }

      const SERVERS = /CISE_| : |Info: |Warning: |Critical: |ESA_|device_id=FE|amavis|rspamd|postfix\/|dovecot|inbound\/|scan[\[:]|smtp[\[:]|^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?: [+-]\d{4})? (?:\[\d+\] )?\w{6}-/;
      // Which sort of line this is, and what it says.
      function parse(line, r) {
        clear(r);
        const c = line.charCodeAt(0);
        if (quoted) { quoted = oddQuotes(line) ? 0 : quoted - 1; return "-"; }
        if (c === 35) { zeekHead(line); return "-"; }
        if (c === 123) return json(line, r);
        if (zeek && line.indexOf(sep) > 0) return zeekLine(line, r);
        let m, p;
        if (detail && c === 9) return detailLine(line, r);
        if (DETAIL_HEAD.test(line)) { detail = Object.create(null); return "+"; }
        if (c === 60 && line.startsWith("<Event><Timestamp data_type=")) return npsXml(line, r);
        if (c === 34) {
          if (/^"[^"]{0,100}","(?:IAS|RAS)",\d\d?\/\d\d?\/\d{4},/.test(line)) return npsOdbc(line, r);
          if (/^"\d\d\/\d\d\/\d{4}","\d\d:\d\d:\d\d",/.test(line)) return forcepoint(line, r);
          if (/^"(?:[^"]{0,40}","){0,1}\d{4}-\d\d-\d\d \d\d:\d\d:\d\d",/.test(line)) return umbrella(line, r);
          if (/^"Date","Time",/.test(line)) return "-";
        }
        // The record of several lines that Snort's full form writes.
        if (full) {
          if ((m = /^\[(?:Classification: ([^\]]*)\] \[)?Priority: \d+\]/.exec(line))) { full.cls = m[1] || ""; return "-"; }
          if (SNORT_T.test(line) && line.indexOf(" -> ") > 0 && line.indexOf("[**]") < 0) {
            const s = /^\S+\s+(\S+) -> (\S+)/.exec(line);
            const held = full;
            full = null;
            if (!s) return "-";
            snortTime(r, line);
            // The protocol is on the line after this one. A port is there when the address has one.
            const ported = /:\d+$/.test(s[1]) ? "TCP" : "ICMP";
            [r.src, r.sport] = end(s[1], ported); [r.dst, r.dport] = end(s[2], ported);
            r.act = held.drop ? 2 : 0;
            alert(r, held.name, held.sid, held.cls);
            return "Snort";
          }
        }
        if (c === 91 && line.startsWith("[**] [")) {
          m = /^\[\*\*\] \[(\d+:\d+:\d+)\] (.*?) \[\*\*\]/.exec(line);
          if (m) { full = { sid: m[1], name: m[2], cls: "", drop: /\[Drop\]/i.test(line) }; fullSeen = true; return "+"; }
        }
        if (c >= 48 && c <= 57) {
          if ((m = SNORT_T.exec(line))) {
            if (line.indexOf("[**]") > 0) { snortTime(r, line); if (bracketed(r, line, m[0].length)) return "Snort"; return ""; }
            if (/^ ?,/.test(line.slice(m[0].length, m[0].length + 2))) return snortCsv(line, r);
          }
          if ((m = DHCP.exec(line))) return dhcp(line, r, m);
          if ((m = SQUID.exec(line))) return squid(line, r, m);
          if ((m = WINDNS.exec(line))) return windns(line, r, m);
          if (/^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d \d+ /.test(line)) { const k = proxysg(line, r); if (k) return k; }
          if (line.indexOf("httpproxy[") > 0) return sophos(line, r);
        }
        if (c >= 48 && c <= 57 && /^[\d.a-f:]{3,45},[^,]{0,200},\d\d?\/\d\d?\/\d{4},\d\d?:\d\d:\d\d,[^,]{0,40},/.test(line)) return npsIas(line, r);
        if (SERVERS.test(line)) {
          if ((m = ISE.exec(line))) return ise(line, r, m);
          if (line.indexOf("CISE_") > 0) return "-";
          if ((m = RADLOG.exec(line))) return radiusLog(line, r, m);
          if (/^\w{3} \w{3} +\d{1,2} \d\d:\d\d:\d\d \d{4} : (?:Auth|Info|Proxy|Error|Warning): /.test(line)) return "-";
          if (line.indexOf("ESA_CONSOLIDATED_LOG_EVENT|") >= 0) return esaEvent(line, r);
          if (/(?:Info|Warning|Critical): +(?:(?:Start )?MID \d|New SMTP [ID]CID|Message (?:done|aborted|finished)|Delivery start|Response received for file reputation|Retrospective verdict|[ID]CID \d)/.test(line)) { const k = esa(line, r); if (k) return k; }
          if (line.indexOf("device_id=FE") >= 0 && /\btype=(?:statistics|virus|spam|event|kevent|encrypt)\b/.test(line)) return fortimail(line, r);
          if ((m = AMAVIS.exec(line))) return amavis(line, r, m);
          if ((m = RSPAMD.exec(line))) return rspamd(line, r, m);
          if (/\b(?:postfix\/[\w\/-]{1,30}|amavis|rspamd|dovecot)\[\d+\]: /.test(line)) return "-";
          if ((m = EXIM.exec(line))) return exim(line, r, m);
          if ((m = CUDA.exec(line))) return barracuda(line, r, m);
        }
        if (line.startsWith("ID,Date,Time,") || /Microsoft DHCP(?:v6)? Service Activity Log|^Event ID {2}Meaning/.test(line)) return "-";
        if ((p = line.indexOf("[INFO] ")) >= 0) { const k = coredns(line, r); if (k) return k; }
        // The same lines from BIND on a Linux machine are read by linux.js, so only Infoblox's are taken here.
        if (line.indexOf(" query: ") > 0 && (line.indexOf(" response: ") > 0 || /infoblox/i.test(line)) && (m = INFOBLOX.exec(line))) return infoblox(line, r, m);
        if (line.indexOf("dhcpd[") > 0 && /infoblox/i.test(line)) return leased(line, r);
        if (line.indexOf("httpproxy[") > 0) return sophos(line, r);
        if ((p = line.search(/(?:snort|suricata)(?:\[\d+\])?: /)) >= 0) {
          if (!syslogHead(line, r)) return "";
          if (bracketed(r, line, p)) return "Snort";
          // Snort's own parts that are not rules, such as its port scan detector.
          if ((m = /: (?:\[\d+:\d+:\d+\] )?\(?(spp?_\w*portscan\w*)\)?:? (.*)$/.exec(line.slice(p)))) {
            const from = /(?:from|against) ((?:\d{1,3}\.){3}\d{1,3})/i.exec(m[2]);
            r.src = address(from ? from[1] : "");
            alert(r, "Port scan seen by Snort", m[1], "Detection of a Network Scan");
            return "Snort";
          }
          return "-";
        }
        if (fullSeen && /^(?:[*A-Z0-9]{8}\s|TCP|UDP|ICMP|IGMP|IP |Len:|Type:|\[Xref|\*\* |=\+|Seq |Frag )/.test(line)) return "-";
        if (line.startsWith("#Software:") || line.startsWith("DNS Server log") || /^\s/.test(line)) return "-";
        return "";
      }
      function heading(line) {
        if (/^#Fields: date time .*(?:sc-filter-result|s-action)/.test(line)) { elff = new Map(); line.slice(9).trim().split(/\s+/).slice(0, 100).forEach((n, i) => elff.set(n, i)); }
      }
      return { slashed: () => slashed, parse(line, r) { if (line.charCodeAt(0) === 35) heading(line); return parse(line, r); }, clock };
    }

    // ---- which files are these
    const MARKS = [
      /^\{(?=.*"query_timestamp"\s*:)(?=.*"query_name"\s*:)(?=.*"vpc_id"\s*:)/,
      /\[\*\*\] \[\d+:\d+:\d+\] /, /\b(?:snort|suricata)(?:\[\d+\])?: \[\d+:\d+:\d+\] /, /^\d\d\/\d\d(?:\/\d\d(?:\d\d)?)?-\d\d:\d\d:\d\d\.\d+ ?,\d+,\d+,\d+,/,
      /^\{(?=.*"(?:sid|rule)"\s*:)(?=.*"(?:src_addr|src_ap)"\s*:)/, /^\{(?=.*"event_type"\s*:\s*"\w+")(?=.*"timestamp"\s*:)(?=.*"(?:src_ip|flow_id|stats)"\s*:)/,
      /^\{(?=.*"ts"\s*:)(?=.*"id\.orig_h"\s*:)/, /^\{(?=.*"ts"\s*:)(?=.*"fuid"\s*:)(?=.*"(?:tx_hosts|source)"\s*:)/, /^\{(?=.*"ts"\s*:)(?=.*"(?:note"\s*:\s*"\w+::|peer"\s*:))/, /"sourcetype"\s*:\s*"zscalernss-(?:web|dns|fw)"/,
      /^\s*\d{9,10}\.\d{3}\s+\d+ \S+ (?:\d{1,5} )?(?:TCP|UDP|NONE)(?:_[A-Z_]+)?\/\d{3} \d+ /, /^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d \d+ [\d.a-f:]+ .*\b(?:OBSERVED|DENIED|PROXIED)\b/, /^#Fields: date time time-taken c-ip .*(?:sc-filter-result|s-action)/,
      /\bhttpproxy\[\d+\]: id="\d+" .*\bsub="http"/, /^\d{1,4}[\/.-]\d{1,2}[\/.-]\d{1,4} +\d{1,2}:\d\d:\d\d(?: [AP]M)? [0-9A-F]{3,4} PACKET /, /^DNS Server log file creation/,
      /Microsoft DHCP(?:v6)? Service Activity Log|^ID,Date,Time,Description,IP Address,Host Name,/, /^\d{2,5},\d\d\/\d\d\/\d\d,\d\d:\d\d:\d\d,(?:Started|Stopped|Assign|Renew|Release|DNS Update|Database|Authorized|DHCPV6)/,
      /\[INFO\] \S+ - \d+ \\?"[A-Z0-9]+ IN \S+ (?:udp|tcp) /, /named\[\d*\]: .*client (?:@0x\w+ )?[\d.a-f:]+#\d+.*: query: \S+ IN \w+ response: |\binfoblox\b.*named\[\d*\]: .*: query: \S+ IN /i, /\binfoblox\b.*\bdhcpd\[\d+\]: DHCP/i,
      /^\{(?=.*"QNAME")(?=.*DNSServer)/i,
      // RADIUS servers
      /^<Event><Timestamp data_type="4">/, /^"[^"]{0,100}","(?:IAS|RAS)",\d\d?\/\d\d?\/\d{4},\d\d?:\d\d:\d\d,\d+,/, /^[\d.a-f:]{3,45},[^,]{0,200},\d\d?\/\d\d?\/\d{4},\d\d?:\d\d:\d\d,(?:IAS|RAS|NPS),[^,]{1,100},\d+,/,
      /\bCISE_(?:Passed_Authentications|Failed_Attempts) \d{6,12} \d+ \d+ /, /^\w{3} \w{3} +\d{1,2} \d\d:\d\d:\d\d \d{4} : Auth: (?:\(\d+\) +)?(?:Login (?:OK|incorrect)|Invalid user)/,
      /^\t(?:Acct-Status-Type = [A-Z]|Packet-Type = Access-|NAS-IP-Address = [\d.]|NAS-Port-Type = )/,
      // Cisco Umbrella and Forcepoint
      /^"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d","[^"]{0,300}","(?:[^"]|""){0,600}","[\d.a-f:]*","[\d.a-f:]*","(?:Allowed|Blocked|Proxied)","(?:\d+ \()?[A-Z]+\)?",/,
      /^"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d","[^"]{0,300}","[\d.a-f:]*","[\d.a-f:]*","[\d.a-f:]*","[^"]{0,100}","(?:ALLOWED|BLOCKED)","/,
      /^"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d","[^"]{0,300}","[\d.a-f:]{3,45}","\d{1,5}","[\d.a-f:]{3,45}","\d{1,5}","[^"]{0,300}"(?:,"[^"]{0,300}")?$/,
      /^"[^"]{0,40}","\d{4}-\d\d-\d\d \d\d:\d\d:\d\d","[^"]{0,200}","[^"]{0,200}", ?"[\w.-]{1,80}", ?"(?:create|update|delete)","[\d.a-f:]{3,45}"/i,
      /^"\d\d\/\d\d\/\d{4}","\d\d:\d\d:\d\d",.{0,800}"(?:Allowed|Blocked)",/,
      // mail gateways
      /\bInfo: (?:Start )?MID \d+ (?:ICID \d+|RID|ready |Subject |queued |AMP |Outbreak |interim |antivirus |using engine|Message-ID |attachment )|\bInfo: Start MID \d+ ICID \d+|ESA_CONSOLIDATED_LOG_EVENT\|/,
      /\bInfo: (?:New SMTP ICID \d+ interface |Message done DCID \d+ MID |Response received for file reputation query|Retrospective verdict received)/,
      /\bdevice_id=FE[\w-]{4,40},.{0,100}?\btype=(?:statistics|virus|spam)\b/, /\bamavis(?:d|d-new)?\[\d+\]: \([\w.-]{1,30}\) (?:Passed|Blocked) [A-Z]/, /\brspamd_task_write_log: id: </,
      /^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?: [+-]\d{4})? (?:\[\d+\] )?[0-9A-Za-z]{6}-[0-9A-Za-z]{6,11}-[0-9A-Za-z]{2,4} (?:<= |=> |-> |\*\* |== |Completed|H=)/,
      /\b(?:inbound\/pass[12]|scan|outbound\/smtp)(?:\[\d+\])?: .{0,120}?\b\d{9,10}-[\w-]{3,40} \d{9,10} \d{9,10} (?:RECV|SCAN|SEND) /,
      /^\{(?=.*"threatsInfoMap"\s*:)(?=.*"(?:GUID|messageID)"\s*:)/, /^\{(?=.*"event_type"\s*:\s*"(?:clicks|messages?)_(?:blocked|permitted|delivered)")(?=.*"threatID"\s*:)/,
      /^\{(?=.*"clickTime"\s*:)(?=.*"clickIP"\s*:)(?=.*"threatID"\s*:)/, /^\{(?=.*"accountId"\s*:)(?=.*"processingId"\s*:)(?=.*"type"\s*:\s*"(?:av|delivery|receipt|process|spam|journal|attachment protect|url protect|internal email protect)")/,
      /^\{(?=.*"envelope"\s*:)(?=.*"filter"\s*:)(?=.*"(?:guid|msgParts)"\s*:)/, /^\{(?=.*"acc"\s*:\s*"\w+")(?=.*"(?:datetime|MsgId|aCode)"\s*:)/,
      /^\{(?=.*"messageId"\s*:)(?=.*"(?:userEmailAddress|recipientAddress)"\s*:)(?=.*"(?:scanResult|actionTriggered)"\s*:)/,
    ];
    const orderIn = (b) => orderOf(new TextDecoder("utf-8").decode(narrow(b.subarray(0, MOST.whole))));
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
    const narrow = (b) => { const w = widths(b); return w ? new TextEncoder().encode(new TextDecoder(w).decode(b)) : b; };
    // JSON laid out over many lines: an array of records, or { "events": [ ... ] }. Each record becomes one line.
    const TAPPED = { messagesDelivered: "messages_delivered", messagesBlocked: "messages_blocked", clicksPermitted: "clicks_permitted", clicksBlocked: "clicks_blocked" };
    function laidOut(s) { return /^\ufeff?\s*(?:\[\s*\r?\n|\{\s*\r?\n\s*"events"\s*:|\{\s*(?:"queryEndTime"\s*:\s*"[^"]{0,40}"\s*,\s*)?"(?:messages|clicks)(?:Delivered|Blocked|Permitted)"\s*:)/.test(s); }
    function mine(head) {
      if (!head || !head.length) return false;
      const b = narrow(head.subarray(0, MOST.head));
      if (!isText(b)) return false;
      const all = new TextDecoder("utf-8").decode(b);
      if (all.startsWith("#separator ")) return /\n#path\t(?:conn|dns|http|ssl|files|notice|weird|intel|smb_\w+|rdp|ssh|kerberos|dce_rpc|smtp|x509|ftp|ntlm|dhcp|software|sip)\b/.test(all) || (/\n#fields\tts\t/.test(all) && /\bid\.orig_h\b/.test(all));
      if (laidOut(all) && /"threatID"/.test(all) && /"(?:threatsInfoMap|clickTime)"/.test(all)) return true;
      if (laidOut(all)) return /"QNAME"/.test(all) && /DNSServer/i.test(all) || /"event_type"\s*:/.test(all) && /"src_ip"\s*:/.test(all) || /"id\.orig_h"\s*:/.test(all) || /zscalernss-/.test(all);
      const lines = all.split("\n");
      if (lines.length > 1) lines.pop();
      let n = 0, seen = 0;
      for (const line of lines.slice(0, 600)) {
        const l = line.replace(/\r$/, "").slice(0, 8000);
        if (!l.trim()) continue;
        // Cisco ISE writes many sorts of record beside the sign-ins, and those count neither way.
        if (/\bCISE_[A-Z]/.test(l) && !/\bCISE_(?:Passed_Authentications|Failed_Attempts) /.test(l)) continue;
        seen++;
        if (MARKS.some((m) => m.test(l))) n++;
      }
      // A few lines in a long log of other things are not enough. Snort's full form marks one line in six.
      return n > 0 && (n >= seen * 0.12 || n >= 20);
    }
    const NAMES = /^(?:eve(?:[.-][\w.-]{0,40})?\.json(?:\.\d+)?|(?:snort[_-]?)?alert[_.](?:fast|full|json|csv)(?:\.txt)?(?:\.\d+)?|snortsyslog|(?:conn|dce_rpc|smb_files|smb_mapping|kerberos|weird|known_hosts_zeek)(?:[.-][\d_:-]{1,40}(?:-[\d_:-]{1,20})?)?\.log|dhcp(?:v6)?srvlog[\w-]{0,10}\.log)$/;
    function knows(at) {
      const s = String(at || "").toLowerCase(), name = s.slice(s.lastIndexOf("\\") + 1);
      if (NAMES.test(name) || /(?:^|\\)system32\\logfiles\\in\d{4,8}\.log$/.test(s)) return true;
      return /(?:^|\\)(?:zeek|bro|corelight)(?:[\w.-]{0,20})\\(?:.{0,200}\\)?(?:dns|http|ssl|files|notice|intel|rdp|ssh|smtp)(?:[.-][\d_:-]{1,40})?\.log$/.test(s)
        || /(?:^|\\)(?:suricata|snort)[\w.-]{0,20}\\(?:.{0,200}\\)?(?:fast\.log|alert)(?:\.\d+)?$/.test(s) || /(?:^|\\)squid[\w.-]{0,20}\\(?:.{0,200}\\)?access\.log(?:\.\d+)?$/.test(s);
    }

    // ---- counting. One of these for each log.
    // Names under these are long and many for ordinary reasons: content networks, cloud services and security products.
    const BIG = /(?:^|\.)(?:akamai(?:edge|hd|zed|technologies)?\.net|akadns\.net|edgekey\.net|edgesuite\.net|cloudfront\.net|amazonaws\.com|azure(?:edge|fd|websites)?\.(?:net|com)|windows\.net|trafficmanager\.net|microsoft\.com|windowsupdate\.com|office(?:365)?\.(?:com|net)|google(?:usercontent|video|apis)?\.com|gvt\d\.com|1e100\.net|fbcdn\.net|facebook\.com|icloud\.com|apple(?:-dns)?\.(?:com|net)|cloudflare(?:-dns)?\.(?:com|net)|fastly\.net|sophosxl\.(?:com|net)|mcafee\.com|trendmicro\.com|avast\.com|avcdn\.net|in-addr\.arpa|ip6\.arpa|local|localdomain|internal|lan|home\.arpa|cluster\.local)$/i;
    function domainOf(name) {
      const v = name.toLowerCase().split(".").filter(Boolean);
      if (v.length < 3) return "";
      const take = v.length > 3 && v[v.length - 1].length === 2 && v[v.length - 2].length <= 3 ? 3 : 2;
      return v.slice(-take).join(".");
    }
    const PROGRAM = /\.(?:exe|dll|scr|msi|ps1|bat|cmd|vbs|hta|jse?|jar|sh|elf|bin|apk|py|pl)$/i;
    const PROGRAM_MIME = /x-dosexec|x-msdownload|x-executable|x-elf|x-shellscript|x-msi|x-ms-installer|x-sharedlib|hta$|powershell/i;
    const BARE = /^(?:(?:\d{1,3}\.){3}\d{1,3}|\[[0-9a-f:.]+\])$/i;

    function analysis() {
      const outs = new Map(), alerts = new Map(), pairsOf = new Map(), reached = new Map(), moved = new Map(), inner = new Map(), domains = new Map(), loads = new Map(), signins = new Map(), tried = new Map();
      const kinds = new Map(), names = new Map(), hosts = new Map(), weird = new Map(), leases = new Map(), shares = new Map();
      // Refused tries on RADIUS servers, by the address that called, or else the account or the device.
      const refusals = new Map(), refused = new Map(), mails = new Map(), bad = new Map(), byHash = new Map();
      const DAY = 86400, MANY = 10;
      let n = 0, from = 0, to = 0, left = 0, locals = 0, zoned = 0, nAlerts = 0, nConns = 0, bytes = false, lost = 0;
      const span = (o, t, line) => { if (t) { if (!o.first || t < o.first) { o.first = t; o.line = line; } if (t > o.last) o.last = t; } else if (!o.line) o.line = line; };
      const get = (map, key, make, most) => { let v = map.get(key); if (v === undefined) { if (map.size >= most) { left++; return null; } v = make(); map.set(key, v); } return v; };
      const fresh = () => ({ n: 0, first: 0, last: 0, line: 0 });
      const tally = (map, key, most) => { if (!key) return; const v = map.get(key); if (v !== undefined) map.set(key, v + 1); else if (map.size < (most || 50000)) map.set(own(key), 1); };
      const outside = (ip) => get(outs, ip, () => ({ ...fresh(), allowed: 0, refused: 0, sent: 0, received: 0, note: "", rank: 0 }), MOST.seen);
      const RANK = { high: 3, medium: 2, low: 1 };
      const note = (o, rank, words) => { if (rank > o.rank) { o.rank = rank; o.note = words; } };

      // Refused tries are kept with their times: only those within the day before a sign-in say anything about it.
      const miss = (map, key, t) => { const f = get(map, key, () => [], MOST.tried); if (f && f.length < 5000) f.push(t); };
      const missed = (map, key, t) => (map.get(key) || []).filter((x) => x <= t && t - x <= DAY).length;
      function radius(r, t, line) {
        const src = r.src, key = src || r.user.toLowerCase() || r.sid.toLowerCase();
        if (!key) return;
        if (!r.ok) {
          if (r.act !== 2) return;
          miss(refusals, key, t);
          tally(refused, r.user || r.sid || src);
          return;
        }
        const tries = missed(refusals, key, t);
        refusals.delete(key);
        const away = outsideOf(src);
        // From inside, or from nobody knows where, a sign-in is only a matter after very many refused tries.
        if (!away && tries < MANY) return;
        const s = get(signins, `radius ${src || r.sid.toLowerCase()} ${r.user.toLowerCase()}`, () => ({ ...fresh(), sort: "radius", ip: src || own(r.sid), away, dst: own(r.host || r.dst), user: own(r.user), server: r.method, tries: 0 }), MOST.signins);
        if (!s) return;
        s.n++; span(s, t, line); s.tries = Math.max(s.tries, tries);
        const o = away && outs.get(src);
        if (o) note(o, 3, "signed in through a VPN or Wi-Fi server");
      }
      // One message is told of by several lines, so what each says is put together.
      function message(r, t, line) {
        const x = r.mail;
        // A line with nothing but a number that was not seen before says nothing by itself.
        let m = x.id ? bad.get(x.id) || mails.get(x.id) : null;
        const known = !!m;
        if (!known) {
          if (!x.from && !x.to.length && !x.threat && !x.subject && !x.file && !x.hash && !x.state && !x.ip) return;
          m = { ...fresh(), from: "", to: new Set(), subject: "", file: "", hash: "", threat: "", sign: "", state: "", ip: "", link: "" };
        }
        m.n++; span(m, t, line);
        for (const k of ["from", "subject", "file", "hash", "threat", "sign", "ip", "link"]) if (!m[k] && x[k]) m[k] = own(x[k]);
        for (const a of x.to) if (m.to.size < 1000) m.to.add(own(a));
        // Stopped is the stronger word: a gateway also says it is done with what it put aside.
        if (x.state && m.state !== "stopped") m.state = x.state;
        if (x.hash && x.id) { const ids = get(byHash, x.hash, () => new Set(), MOST.threats); if (ids && ids.size < 200) ids.add(x.id); }
        // A later verdict names the file only, so it is given to every message that had it.
        if (!x.id && x.hash && x.threat) for (const id of byHash.get(x.hash) || []) { const o = bad.get(id) || mails.get(id); if (o && !o.threat) { o.threat = own(x.threat); o.sign = x.sign; keep(id, o); } }
        if (!x.id && x.hash && x.threat && byHash.has(x.hash)) return;
        const id = x.id || "line " + line;
        if (m.threat || m.sign) keep(id, m);
        else if (!known) { if (mails.size >= MOST.messages) mails.delete(mails.keys().next().value); mails.set(own(id), m); }
      }
      function keep(id, m) {
        if (bad.has(id)) return;
        if (bad.size >= MOST.threats) { left++; return; }
        mails.delete(id);
        bad.set(own(id), m);
      }

      function see(r, line, kind) {
        n++;
        if (kind) kinds.set(kind, (kinds.get(kind) || 0) + 1);
        const t = r.t;
        if (t) { if (!from || t < from) from = t; if (t > to) to = t; if (r.local) locals++; else zoned++; }
        const sort = r.sort;
        if (!sort) return;
        const src = r.src, dst = r.dst;
        if (sort === "lease") { const l = get(leases, `${src} ${r.host}`, () => ({ ...fresh(), ip: src, name: own(r.host), mac: own(r.user) }), 5000); if (l) { l.n++; span(l, t, line); if (t >= l.last) l.mac = own(r.user) || l.mac; } return; }
        if (sort === "weird") tally(weird, r.name);
        // The outside end of this, and what went each way.
        const far = outsideOf(dst) ? dst : outsideOf(src) ? src : "";
        const up = far === dst ? r.sent : r.rcvd, down = far === dst ? r.rcvd : r.sent;
        if (far) {
          const o = outside(far);
          if (o) {
            o.n++; span(o, t, line);
            if (r.act === 2) o.refused++; else if (r.act === 1) o.allowed++;
            if (sort !== "alert") { o.sent += up; o.received += down; }
            if (sort === "http" && r.host) note(o, 1, "web: " + cut(r.host, 80));
          }
          // With both ends outside, as on a network with public addresses, the other one is listed too.
          if (far === dst && outsideOf(src)) { const s = outside(src); if (s) { s.n++; span(s, t, line); if (r.act === 2) s.refused++; else if (r.act === 1) s.allowed++; } }
        }
        if ((sort === "conn" || sort === "http") && up) {
          const key = far || (sort === "http" && !dst ? r.host : "");
          if (key) { const m = get(moved, key, () => ({ ...fresh(), sent: 0, received: 0 }), MOST.ips); if (m) { m.n++; span(m, t, line); m.sent += up; m.received += down; bytes = true; } }
        }
        if (sort === "signin") { radius(r, t, line); return; }
        if (sort === "mail" && r.mail) { message(r, t, line); return; }
        if (sort === "alert") {
          nAlerts++;
          const blocked = r.act === 2, level = levelOf(r.sign, r.name, src, dst, blocked);
          // The outside end. Between two outside addresses it is the one that sent it.
          const ip = outsideOf(src) ? src : outsideOf(dst) ? dst : src;
          const other = ip === src ? dst : src;
          let a = get(alerts, `${level} ${blocked ? 1 : 0} ${r.sid || r.name} ${r.name} ${ip}`, () => ({ ...fresh(), name: own(r.name), sid: own(r.sid), sign: r.sign, cls: own(r.cls), level, blocked, ip, from: 0, other: "", others: 0, inside: new Set(), ports: new Set(), url: "", local: r.local }), MOST.alerts);
          if (!a) { lost++; return; }
          a.n++; span(a, t, line);
          if (ip === src) a.from++;
          if (inside(other)) { if (a.inside.size < 100) a.inside.add(other); }
          else if (other && !a.other) { a.other = own(other); a.others = 1; }
          else if (other && other !== a.other) a.others = 2;
          if (r.dport && a.ports.size < 100) a.ports.add(r.dport);
          if (!a.url && (r.host || r.url)) a.url = own(cut((r.host || "") + (r.url || ""), 120));
          const o = outsideOf(ip) && outs.get(ip);
          if (o) note(o, 1 + RANK[level], (blocked ? "stopped: " : "") + cut(r.name, 100));
          return;
        }
        if (sort === "dns") {
          const name = r.name.toLowerCase();
          if (!name) return;
          tally(names, name);
          const domain = domainOf(name);
          if (!domain || BIG.test(name) || name.length - domain.length < 30) return;
          const d = get(domains, domain, () => ({ ...fresh(), names: new Set(), clients: new Set(), text: 0 }), MOST.domains);
          if (d) { d.n++; span(d, t, line); if (d.names.size < MOST.longs) d.names.add(own(name)); if (src && d.clients.size < 20) d.clients.add(src); if (/^(?:TXT|NULL|CNAME|MX)$/i.test(r.qtype)) d.text++; }
          return;
        }
        if (sort === "http" || sort === "tls") tally(hosts, r.host.toLowerCase());
        if (sort === "smb" && r.name) tally(shares, `${src} to ${dst}: ${r.name}`, 5000);
        // One machine inside reaching many others inside.
        if ((sort === "conn" || sort === "smb" || sort === "rdp" || sort === "ssh") && LATERAL.has(r.dport) && inside(src) && inside(dst) && src !== dst) {
          const x = get(inner, `${src} ${r.dport}`, () => ({ ...fresh(), ip: src, port: r.dport, hosts: new Set() }), MOST.ips);
          if (x) { x.n++; span(x, t, line); if (x.hosts.size < 5000) x.hosts.add(dst); }
        }
        // Calls at even intervals.
        const to_ = outsideOf(dst) ? dst : sort === "http" && !inside(dst) || sort === "http" && r.host && !BARE.test(r.host) ? r.host.toLowerCase() : "";
        if ((sort === "conn" || sort === "http") && to_ && inside(src) && t && !BEATS.has(r.dport)) {
          nConns++;
          const who = get(reached, to_, () => new Set(), MOST.ips);
          if (who && who.size < 4) who.add(src);
          const p = get(pairsOf, `${src} ${to_} ${r.dport}`, () => ({ ...fresh(), ip: to_, src, port: r.dport, at: 0, gaps: 0, mean: 0, spread: 0 }), MOST.pairs);
          if (p) {
            p.n++; span(p, t, line);
            const gap = p.at ? Math.abs(t - p.at) : 0;
            if (!p.at || gap >= MOST.apart) { if (p.at) { const d = gap - p.mean; p.mean += d / ++p.gaps; p.spread += d * (gap - p.mean); } p.at = t; }
          }
        }
        if (sort === "http" && r.method === "GET" && BARE.test(r.host) && r.status >= 200 && r.status < 300 && (PROGRAM.test(r.url) || PROGRAM_MIME.test(r.mime))) {
          const ip = address(r.host);
          if (outsideOf(ip) && r.act !== 2) {
            const d = get(loads, `${src} ${ip}`, () => ({ ...fresh(), src, ip, urls: new Set(), received: 0 }), MOST.ips);
            if (d) { d.n++; span(d, t, line); d.received += r.rcvd; if (d.urls.size < 5) d.urls.add(own(cut(r.url, 120))); const o = outside(ip); if (o) note(o, 3, "a program or script was fetched from it"); }
          }
        }
        if ((sort === "ssh" || sort === "rdp") && outsideOf(src) && (inside(dst) || /inbound/i.test(r.direction))) {
          const key = `${sort} ${src} ${dst}`;
          if (r.ok) {
            const s = get(signins, key, () => ({ ...fresh(), sort, ip: src, dst, tries: 0 }), MOST.signins);
            if (s) { s.n++; span(s, t, line); s.tries = Math.max(s.tries, missed(tried, `${sort} ${src}`, t)); const o = outside(src); if (o) note(o, 3, `signed in by ${sort === "ssh" ? "SSH" : "Remote Desktop"}`); }
          } else if (sort === "ssh" && r.failed) miss(tried, `${sort} ${src}`, t);
        }
      }

      // ---- what it comes to
      function finish(file, fix, notes) {
        const events = [], lists = [];
        const at = (line) => `${file}, first on line ${count(line)}`;
        const isLocal = locals > zoned;
        const put = (o, e) => {
          const last = fix(o.last), first = fix(o.first) || last;
          if (!(last > 0)) return;
          const ev = { t: Math.max(last, first), first: Math.min(last, first), kind: "", what: "", who: "", host: "", detail: "", count: o.n, sent: 0, received: 0, sign: "", level: "low", from: at(o.line), ...e };
          if (isLocal) ev.local = true;
          events.push(ev);
        };
        const RANK = { high: 3, medium: 2, low: 1 };
        const strongest = (a, b) => b.n - a.n || a.first - b.first || String(a.ip).localeCompare(String(b.ip));

        // Alerts. One for each rule and outside address, and one for the rest when a rule has many addresses.
        const rules = new Map();
        // What comes from the internet is kept apart from what a machine inside did, to anybody.
        const noise = (a) => !inside(a.ip) && a.from === a.n;
        for (const a of alerts.values()) { const k = `${a.level} ${a.blocked ? 1 : 0} ${inside(a.ip) ? 2 : noise(a) ? 1 : 0} ${a.sid} ${a.name}`; (rules.get(k) || rules.set(k, []).get(k)).push(a); }
        const found = [];
        for (const all of rules.values()) {
          all.sort(strongest);
          // The same attack from very many addresses on the internet is the noise every public machine hears.
          if (all.length > 5 && all[0].level === "medium" && /^(?:exploit|web|dos)$/.test(all[0].sign) && noise(all[0])) for (const a of all) a.level = "low";
          const keep = all[0].level === "high" ? 20 : 5;
          if (all.length <= keep || inside(all[0].ip)) { for (const a of all) found.push({ a, addresses: 1 }); continue; }
          for (const a of all.slice(0, keep - 2)) found.push({ a, addresses: 1 });
          const rest = all.slice(keep - 2), sum = { ...rest[0], n: 0, first: 0, last: 0, line: 0, ip: "", url: "", other: "", others: 0, inside: new Set(), ports: new Set(), from: 0 };
          for (const a of rest) { sum.n += a.n; span(sum, a.first, a.line); span(sum, a.last, a.line); for (const x of a.inside) if (sum.inside.size < 100) sum.inside.add(x); for (const x of a.ports) if (sum.ports.size < 100) sum.ports.add(x); }
          found.push({ a: sum, addresses: rest.length });
        }
        found.sort((x, y) => RANK[y.a.level] - RANK[x.a.level] || (x.a.blocked - y.a.blocked) || strongest(x.a, y.a));
        // What matters least is listed only as far as it helps.
        const quiet = found.findIndex((x) => x.a.level === "low"), room = quiet < 0 ? found.length : Math.min(MOST.events, quiet + 60);
        const listed = found.slice(0, Math.min(MOST.events, room));
        if (found.length > listed.length) notes.push(`${count(found.length - listed.length)} more kinds of alert are not listed one by one. The list "Alerts by name" counts them.`);
        const SIGNS = { success: "An alert that only a break-in that worked gives", trojan: "An alert for malware", exploit: "An alert for an attempt to break in", web: "An alert for an attack on a web server", scan: "An alert for scanning", dos: "An alert for flooding", policy: "An alert about what is being used", intel: "An address or name on a list of known bad", guess: "Password guessing", other: "An alert from the sensor" };
        // A program that looks for holes in a web site sets off one rule after another. Its alerts of one day are one visit.
        const visits = new Map(), visit = (a) => (a.sign === "web" && a.level === "medium" && a.ip ? `visit ${Math.floor(a.last / 86400)} ${a.ip}` : "");
        for (const { a } of listed) { const v = visit(a); if (v) visits.set(v, (visits.get(v) || 0) + 1); }
        for (const { a, addresses } of listed) {
          const boxes = [...a.inside], ports = [...a.ports];
          const machines = boxes.length ? (boxes.length <= 3 ? boxes.join(", ") : `${boxes.length >= 100 ? "100 or more" : count(boxes.length)} inside machines`) : "";
          const where = addresses > 1 ? `${count(addresses)} more outside addresses` + (machines ? ` and ${machines}` : "") : a.ip && outsideOf(a.ip) ? (machines ? (a.from === a.n ? `from ${a.ip} to ${machines}` : a.from ? `between ${a.ip} and ${machines}` : `from ${machines} to ${a.ip}`) : a.others !== 1 ? `${a.from === a.n ? "from" : "from or to"} ${a.ip}` : a.from === a.n ? `from ${a.ip} to ${a.other}` : `between ${a.ip} and ${a.other}`) : a.ip ? `from ${a.ip}` + (machines && boxes[0] !== a.ip ? ` to ${machines}` : "") : "addresses not given";
          const rule = /^\d+:\d+:\d+$/.test(a.sid) ? ` [rule ${a.sid}]` : "";
          put(a, { kind: "sensor-alert", what: SIGNS[a.sign] || SIGNS.other, host: a.ip, sign: a.sign, level: a.level, ...(visits.get(visit(a)) >= 3 ? { ref: visit(a) } : {}),
            detail: `${a.name}${rule}: ${plural(a.n, "time")}, ${where}` + (ports.length && ports.length <= 3 ? `, ${ports.map(portText).join(", ")}` : ports.length > 3 ? `, ${plural(ports.length, "port")}` : "") + (a.url ? `, at ${a.url}` : "") + (a.blocked ? ". The sensor says it stopped it" : "") });
        }
        // Sign-ins that worked.
        for (const s of [...signins.values()].sort((a, b) => (b.tries >= 5) - (a.tries >= 5) || strongest(a, b)).slice(0, 50)) {
          if (s.sort === "radius") {
            const tried = s.tries >= 5, through = s.dst ? ` through ${s.dst}` : "";
            put(s, { kind: "sensor-signin", what: s.away ? "A sign-in to a VPN or Wi-Fi from the internet that worked" : "A sign-in that worked after very many failed tries", who: s.user, host: s.ip, sign: tried ? "after-tries" : "radius", level: tried && s.away ? "high" : "medium",
              detail: `${s.user || "An account"} signed in from ${s.ip || "a place not given"}${through}, ${plural(s.n, "time")}` + (tried ? `, after ${plural(s.tries, "refused try", "refused tries")}` : "") + `. ${s.server} accepted it` });
            continue;
          }
          const how = s.sort === "ssh" ? "SSH" : "Remote Desktop";
          put(s, { kind: "sensor-signin", what: `A sign-in by ${how} from the internet that worked`, host: s.ip, sign: s.tries >= 5 ? "after-tries" : s.sort, level: s.tries >= 5 ? "high" : "medium",
            detail: `${s.ip} signed in to ${s.dst} by ${how}, ${plural(s.n, "time")}` + (s.tries >= 5 ? `, after ${plural(s.tries, "failed try", "failed tries")}` : "") + ". Zeek works this out from the shape of the traffic" });
        }
        // Mail with malware or a phishing address: one matter for each threat and sender, delivered apart from stopped.
        const mailed = new Map();
        for (const m of bad.values()) {
          const sign = m.sign || "malware", state = m.state;
          const key = [sign, state, m.threat, m.hash || m.file, m.link, m.from].join("\n");
          let g = mailed.get(key);
          if (!g) mailed.set(key, (g = { ...fresh(), sign, state, threat: m.threat, file: m.file, hash: m.hash, link: m.link, from: m.from, ip: m.ip, subject: m.subject, to: new Set(), messages: 0 }));
          g.messages++; g.n += m.n; span(g, m.first, m.line); span(g, m.last, m.line);
          for (const a of m.to) if (g.to.size < 1000) g.to.add(a);
          if (!g.subject) g.subject = m.subject;
        }
        const threats = [...mailed.values()].sort((a, b) => (b.state === "delivered") - (a.state === "delivered") || b.to.size - a.to.size || a.first - b.first);
        if (threats.length > MOST.events) notes.push(`${count(threats.length - MOST.events)} more threats in the mail are not listed one by one.`);
        for (const g of threats.slice(0, MOST.events)) {
          const to = [...g.to], who = to.length ? to.slice(0, 3).join(", ") + (to.length > 3 ? ` and ${count(to.length - 3)} more` : "") : "";
          const sender = outsideOf(g.ip) ? g.ip : g.from.slice(g.from.indexOf("@") + 1) || g.link;
          const thing = g.sign === "phish" ? "a phishing address" : "malware";
          const what = `A mail with ${thing}` + (g.state === "delivered" ? " was delivered" : g.state === "stopped" ? " was stopped" : ", and the log does not say if it was delivered");
          const detail = [g.threat || (g.sign === "phish" ? "A phishing address" : "Malware"), g.file && `in the attachment ${g.file}`, g.hash && `(SHA-256 ${g.hash})`, g.link && `at ${g.link}`, g.from && `from ${g.from}`, who && `to ${who}`, g.subject && `with the subject "${g.subject}"`, g.messages > 1 && `in ${plural(g.messages, "message")}`].filter(Boolean).join(" ");
          const count_ = Math.max(1, to.length);
          put(g, { kind: "sensor-mail", what, who: to.length === 1 ? to[0] : "", host: sender, sign: g.sign, level: g.state === "delivered" ? "medium" : "low", ref: `${g.sign === "phish" ? g.link || g.threat : g.hash || `${g.threat} ${g.file}`}`.slice(0, 60), count: count_, file: g.file, hash: g.hash, sender: g.from, to: to.slice(0, 10), subject: g.subject,
            detail: detail + (to.length ? `. ${plural(to.length, "recipient")}` : "") });
          if (outsideOf(g.ip)) { const o = outs.get(g.ip); if (o) note(o, g.state === "delivered" ? 3 : 2, `sent a mail with ${thing}`); }
        }
        // Programs from bare addresses.
        for (const d of [...loads.values()].sort(strongest).slice(0, 50))
          put(d, { kind: "sensor-download", what: "A program or script was fetched over plain HTTP from a bare address", host: d.ip, sign: "program", level: "medium", received: d.received,
            detail: `${d.src || "a machine"} fetched ${[...d.urls].join(", ")} from ${d.ip}, ${plural(d.n, "time")}` });
        // Far more to one address than to the others.
        const totals = [...moved].map(([ip, o]) => ({ ip, o, v: o.sent })).sort((a, b) => b.v - a.v || (a.ip < b.ip ? -1 : 1));
        const middle = totals.length ? totals[totals.length >> 1].v : 0;
        for (const { ip, o, v } of totals.slice(0, 3)) {
          if (v < 1e8 || (totals.length >= 5 && v < middle * 10)) continue;
          put(o, { kind: "sensor-big", what: "Far more was sent out to one internet address", host: ip, sign: "sent", level: v >= 1e9 ? "medium" : "low", sent: o.sent, received: o.received,
            detail: `${size(v)} went out to ${ip} and ${size(o.received)} came in` + (totals.length >= 5 ? `. Half of all addresses got less than ${size(Math.max(1, middle))}` : "") });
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
        if (beats.length > 30) notes.push(`${count(beats.length - 30)} more pairs of addresses at even intervals are not listed.`);
        for (const p of beats.slice(0, 30)) {
          const every = p.mean >= 5400 ? `${(p.mean / 3600).toFixed(1)} hours` : p.mean >= 100 ? `${Math.round(p.mean / 60)} minutes` : `${Math.round(p.mean)} seconds`;
          put(p, { kind: "sensor-beacon", what: "An inside machine called one internet address at very even intervals", host: p.ip, sign: "beat", level: "low",
            detail: `${p.src} reached ${p.ip}${p.port ? " on " + portText(p.port) : ""} about every ${every}, ${plural(p.n, "time")} over ${Math.round((p.last - p.first) / 3600)} hours. Programs that wait for orders do this, and so do updates and monitoring` });
        }
        // One inside machine to very many.
        for (const x of [...inner.values()].filter((x) => x.hosts.size >= 20).sort((a, b) => b.hosts.size - a.hosts.size || strongest(a, b)).slice(0, 30))
          put(x, { kind: "sensor-inside", what: "One inside machine reached very many inside machines", host: x.ip, sign: "lateral", level: "medium",
            detail: `${x.ip} reached ${plural(x.hosts.size, "inside machine")} on ${portText(x.port)}, ${plural(x.n, "time")}. Moving from machine to machine looks like this, and so do management and inventory tools` });
        // Names used to carry data.
        for (const [domain, d] of [...domains].filter(([, d]) => d.names.size >= 100).sort((a, b) => b[1].names.size - a[1].names.size).slice(0, 20))
          put(d, { kind: "sensor-dns", what: "Very many long names were asked for under one domain", host: domain, sign: "tunnel", level: "medium",
            detail: `${d.names.size >= MOST.longs ? count(MOST.longs) + " or more" : count(d.names.size)} different long names under ${domain}, asked ${plural(d.n, "time")} by ${[...d.clients].slice(0, 5).join(", ") || "addresses not given"}` + (d.text > d.n / 2 ? ", mostly for text records" : "") + ". Data can be carried out in names like these" });
        events.sort((a, b) => a.t - b.t || a.first - b.first || (a.kind < b.kind ? -1 : a.kind > b.kind ? 1 : 0) || (a.host < b.host ? -1 : a.host > b.host ? 1 : 0) || (a.detail < b.detail ? -1 : 1));

        // Lists.
        const show = (title, rows) => { if (rows.length) lists.push({ title, who: "", from: file, t: fix(to) || 0, rows: rows.slice(0, MOST.rows) }); };
        const most = (map, much) => [...map].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).slice(0, much || 50);
        const byRule = new Map();
        for (const a of alerts.values()) byRule.set(a.name, (byRule.get(a.name) || 0) + a.n);
        show("Alerts by name", most(byRule, 100).map(([k, v]) => ({ text: k, note: plural(v, "time") })));
        show("Busiest outside addresses", [...outs].sort((a, b) => b[1].n - a[1].n || (a[0] < b[0] ? -1 : 1)).slice(0, 50).map(([ip, o]) => ({ text: `${ip}: ${plural(o.n, "line")}`, note: [o.sent ? size(o.sent) + " sent to it" : "", o.note].filter(Boolean).join(", ") })));
        show("Names asked for most", most(names).map(([k, v]) => ({ text: k, note: plural(v, "time") })));
        show("Web hosts visited most", most(hosts).map(([k, v]) => ({ text: k, note: plural(v, "time") })));
        show("Files and shares opened over the network", most(shares, 100).map(([k, v]) => ({ text: k, note: plural(v, "time") })));
        show("Sign-ins refused most", most(refused).map(([k, v]) => ({ text: k, note: plural(v, "time") })));
        show("Odd things Zeek noted", most(weird).map(([k, v]) => ({ text: k, note: plural(v, "time") })));
        show("Addresses handed out", [...leases.values()].sort((a, b) => b.last - a.last).map((l) => ({ text: `${l.ip}: ${l.name || "no name"}`, note: [l.mac, plural(l.n, "time")].filter(Boolean).join(", ") })));

        const seen = [...outs].map(([ip, o]) => ({ ip, n: o.n, first: fix(o.first), last: fix(o.last), allowed: o.allowed, refused: o.refused, sent: o.sent, received: o.received, note: o.note }));
        seen.sort((a, b) => b.n - a.n || (a.ip < b.ip ? -1 : 1));
        if (left) notes.push("There are too many addresses or names to keep them all, so some are not counted.");
        if (lost) notes.push(`${plural(lost, "more alert")} are not looked at one by one.`);
        if (nAlerts) notes.push("An alert means a packet or a request matched a rule. Rules are often wrong, and an attempt is not a break-in.");
        if (nConns && !bytes) notes.push("This log does not record how much was sent, so a large transfer cannot be seen in it.");
        return { events, lists, seen };
      }
      const name = () => { let best = "", most = 0; for (const [k, v] of kinds) if (v > most) { best = k; most = v; } return best; };
      return { see, finish, name, get n() { return n; }, get from() { return from; }, get to() { return to; }, get locals() { return locals; }, get zoned() { return zoned; } };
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
      return { name: String(g.name || ""), modified: +g.modified || 0 };
    }

    const RADIUS = /^(?:Windows NPS|Cisco ISE|FreeRADIUS)$/, MAIL = /^(?:Cisco Secure Email Gateway|FortiMail|Barracuda Email Security|Proofpoint|Mimecast|Postfix with amavis|rspamd|Exim)$/;
    // ---- reading. each(r, line number, where it starts, the kind) is told about every record that was read.
    function reading(where, each, order) {
      const work = analysis(), lines = parser(order), r = record(), notes = [], feed = feeder(block);
      let number = 0, odd = 0, wide = null, first = true, started = null, undated = 0;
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
          const line = text.slice(c, stop);
          let kind = "";
          try { kind = lines.parse(line, r); } catch (x) { kind = ""; }
          if (kind === "-") continue;
          if (kind === "+") { started = { number, start }; continue; }
          if (kind) {
            const begun = started || { number, start };
            started = null;
            // A line with no time of its own, as CoreDNS writes, is put at the time the file was last changed.
            if (!r.t && r.sort && where.modified > REAL) { r.t = where.modified; undated++; }
            work.see(r, begun.number, kind);
            if (each) each(r, begun.number, begun.start, kind);
          } else odd++;
        }
      }
      const pass = (b) => {
        if (first) { first = false; const w = widths(b); if (w) wide = new TextDecoder(w); }
        feed.push(wide ? new TextEncoder().encode(wide.decode(b, { stream: true })) : b);
      };
      return {
        push: pass,
        next() { feed.end(); first = true; wide = started = null; return number; },
        end() {
          feed.end();
          if (!work.n) return null;
          let now = where.modified > REAL ? where.modified : 0;
          const yearless = work.to >= FAR;
          if (yearless && !now) { now = Math.floor(Date.now() / 1000); notes.push("The lines give no year and the file has no date, so the year is a guess: the last one that is not in the future."); }
          else if (yearless) notes.push("The lines give no year. It is taken from when the file was last changed.");
          const fix = lines.clock.fix(now || 0), file = where.name || "network log", kind = work.name();
          if (undated) notes.push("Some lines give no time. They are put at the time the file was last changed.");
          if (work.locals > work.zoned) notes.push("This log is written in the local time of the machine that wrote it and does not say which time zone, so its times can be hours away from UTC.");
          else notes.push("The times are in UTC.");
          if (order && order.note && lines.slashed()) notes.push(order.note);
          const out = work.finish(file, fix, notes);
          if (odd) notes.push(`${plural(odd, "line")} ${odd === 1 ? "was" : "were"} not a line this reader knows.`);
          const result = { what: `${RADIUS.test(kind) ? "Sign-in server log" : MAIL.test(kind) ? "Mail gateway log" : "Network sensor, proxy or name server log"} (${kind})`, records: work.n, notes, events: out.events, lists: out.lists, seen: out.seen };
          if (work.from) { const a = fix(work.from), b = fix(work.to); result.from = Math.min(a, b); result.to = Math.max(a, b); }
          return { result, fix };
        },
      };
    }
    // Records laid out over many lines are put one to a line first.
    function oneALine(bytes) {
      const b = narrow(bytes);
      if (!laidOut(new TextDecoder("utf-8").decode(b.subarray(0, 200)))) return b;
      let all;
      try { all = JSON.parse(new TextDecoder("utf-8").decode(b)); } catch (e) { return b; }
      let list = Array.isArray(all) ? all : all && Array.isArray(all.events) ? all.events : null;
      if (!list && all && Object.keys(TAPPED).some((k) => Array.isArray(all[k]))) list = Object.entries(TAPPED).flatMap(([k, kind]) => (Array.isArray(all[k]) ? all[k] : []).map((x) => ({ ...x, event_type: kind })));
      return list ? new TextEncoder().encode(list.map((x) => JSON.stringify(x)).join("\n") + "\n") : b;
    }
    // Small files are held until the end, because records laid out over many lines must be read as one.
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
          if (have > MOST.whole) { const all = join(); log = reading(where, each, orderIn(all)); log.push(all); }
        },
        next() {
          if (!log) { const all = have ? oneALine(join()) : new Uint8Array(0); log = reading(where, each, orderIn(all)); if (all.length) log.push(all); }
          return log.next();
        },
        end() {
          if (log) return log.end();
          if (!have) return null;
          const all = oneALine(join());
          log = reading(where, each, orderIn(all));
          log.push(all);
          const got = log.end();
          return got ? { ...got, bytes: all } : null;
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
    const SORTS = { alert: "Alert", conn: "Connection", http: "Web request", dns: "Name asked for", tls: "Encrypted connection", file: "File", smb: "File sharing", rdp: "Remote Desktop", ssh: "SSH", krb: "Kerberos", rpc: "Windows RPC", mail: "Mail", weird: "Odd traffic", lease: "Address handed out", signin: "Sign-in", audit: "Admin change", "": "Other" };
    const SORT_IDS = Object.keys(SORTS);
    const ACTIONS = ["Not said", "Let through", "Stopped or refused"];
    function look(bytes, given) {
      if (!bytes || !bytes.length) return null;
      const file = placed(given);
      const text = oneALine(bytes);
      let room = Math.max(1024, Math.min(text.length >> 6, 1 << 22)), n = 0;
      const types = { at: Float64Array, line: Uint32Array, t: Float64Array, sort: Uint8Array, src: Uint32Array, dst: Uint32Array, port: Uint16Array, action: Uint8Array, what: Uint32Array };
      const col = {};
      for (const k of Object.keys(types)) col[k] = new types[k](room);
      const grow = () => { room *= 2; for (const k of Object.keys(types)) { const next = new types[k](room); next.set(col[k]); col[k] = next; } };
      const table = (most) => { const ids = new Map([["", 0]]), list = [""]; return { list, of(v) { let i = ids.get(v); if (i === undefined) { if (list.length >= most) return 0; i = list.length; v = own(v); ids.set(v, i); list.push(v); } return i; } }; };
      const hosts = table(1 << 20), whats = table(300000);
      const whatOf = (r) => (r.sort === "http" ? (r.method ? r.method + " " : "") + r.host + r.url : r.sort === "tls" ? r.host : r.sort === "lease" ? r.host : r.sort === "alert" && r.host ? r.name + " at " + r.host + r.url : r.name || r.host);
      const each = (r, number, at) => {
        if (n >= room) grow();
        col.at[n] = at; col.line[n] = number; col.t[n] = r.t; col.sort[n] = Math.max(0, SORT_IDS.indexOf(r.sort));
        col.src[n] = hosts.of(r.src); col.dst[n] = hosts.of(r.dst); col.port[n] = r.dport; col.action[n] = r.act; col.what[n] = whats.of(mask(cut(whatOf(r), MOST.cell)));
        n++;
      };
      const log = reading(file, each, orderIn(text));
      log.push(text);
      const got = log.end();
      if (!got) return null;
      const { result, fix } = got;
      for (let i = 0; i < n; i++) col.t[i] = fix(col.t[i]);

      const tallies = (from, size_) => { const c = new Uint32Array(size_); for (let i = 0; i < n; i++) c[from[i]]++; return c; };
      const top = (counts, most) => { const out = []; for (let i = 1; i < counts.length; i++) if (counts[i]) out.push(i); return out.sort((a, b) => counts[b] - counts[a] || a - b).slice(0, most); };
      const sorts = tallies(col.sort, SORT_IDS.length), actions = tallies(col.action, 3), froms = tallies(col.src, hosts.list.length), tos = tallies(col.dst, hosts.list.length), ports = tallies(col.port, 65536), said = tallies(col.what, whats.list.length);
      const options = (counts, list) => top(counts, 60).map((i) => ({ value: list[i], label: list[i], n: counts[i] }));
      const portList = [];
      for (let p = 1; p < 65536; p++) if (ports[p]) portList.push(p);
      portList.sort((a, b) => ports[b] - ports[a] || a - b);
      const filters = [
        { id: "sort", label: "Kind", options: SORT_IDS.map((id, i) => ({ value: String(i), label: SORTS[id], n: sorts[i] })).filter((o) => o.n) },
        { id: "action", label: "Action", options: ACTIONS.map((label, i) => ({ value: String(i), label, n: actions[i] })).filter((o) => o.n) },
        { id: "src", label: "From", options: options(froms, hosts.list) },
        { id: "dst", label: "To", options: options(tos, hosts.list) },
        { id: "port", label: "Port", options: portList.slice(0, 60).map((p) => ({ value: String(p), label: PORT_WORDS[p] ? `${p} ${PORT_WORDS[p]}` : String(p), n: ports[p] })) },
        { id: "what", label: "Name", options: options(said, whats.list) },
      ].filter((f) => f.options.length);
      const columns = [{ id: "t", label: "When", type: "time" }, { id: "sort", label: "Kind", type: "text" }, { id: "src", label: "From", type: "text" }, { id: "dst", label: "To", type: "text" }, { id: "port", label: "Port", type: "number" }, { id: "action", label: "Action", type: "text" }, { id: "what", label: "What", type: "code" }];

      const utf8 = new TextDecoder("utf-8"), byte = new TextDecoder("latin1"), r = record(), lines = parser();
      // Zeek and ProxySG say their columns at the top.
      const heads = utf8.decode(text.subarray(0, MOST.head)).split("\n").slice(0, 50).map((l) => l.replace(/\r$/, "")).filter((l) => l.charCodeAt(0) === 35);
      for (const l of heads) lines.parse(l, r);
      // One record is the lines up to where the next one starts.
      function textOf(row) {
        const a = col.at[row];
        let e = text.indexOf(10, a);
        const next = row + 1 < n ? col.at[row + 1] : text.length;
        // A FreeRADIUS detail record goes on while its lines are indented, and Snort's full form until an empty line.
        while (e >= 0 && e + 1 < next && text[e + 1] === 9 && e - a < 4000) e = text.indexOf(10, e + 1);
        if (text[a] === 91) { while (e >= 0 && e + 1 < next && text[e + 1] !== 10 && text[e + 1] !== 13 && e - a < 2000) e = text.indexOf(10, e + 1); }
        if (e < 0 || e > a + MOST.carry) e = Math.min(text.length, a + MOST.carry);
        return utf8.decode(text.subarray(a, e)).replace(/^[\u0000\ufeff]+|\r/g, "");
      }
      function rowOf(row) {
        const raw = textOf(row);
        lines.parse(raw.split("\n")[0], r);
        let shown = raw;
        if (r.hide) { const v = raw.split("\t"); for (const i of r.hide) if (v[i] && v[i] !== "-") v[i] = HIDDEN; shown = v.join("\t"); }
        const more = [], add = (label, value) => { const v = tidy(value, 4000); if (v) more.push({ label, value: v }); };
        add("Line", count(col.line[row]));
        add("Whole line", mask(shown));
        if (r.sid) add("Rule", mask(r.sid));
        if (r.cls) add("Class", r.cls);
        if (r.user) add("Account", r.user);
        if (r.sport) add("Port it came from", String(r.sport));
        if (r.status) add("Answer", String(r.status));
        if (r.sent) add("Sent", size(r.sent));
        if (r.rcvd) add("Received", size(r.rcvd));
        if (col.port[row]) add("Port", portText(col.port[row]));
        for (const [label, id] of [["From is", col.src[row]], ["To is", col.dst[row]]]) if (id) add(label, INSIDE.test(hosts.list[id]) ? "An address inside the network" : GROUP.test(hosts.list[id]) ? "A broadcast or group address" : "An address on the internet");
        return { cells: [col.t[row], SORTS[SORT_IDS[col.sort[row]]], hosts.list[col.src[row]], hosts.list[col.dst[row]], col.port[row], ACTIONS[col.action[row]], whats.list[col.what[row]]], more };
      }

      // Text looked for in the bytes as they are, a block at a time.
      let lastQ = "", lastHits = null;
      function hitsOf(q) {
        if (lastHits && lastQ === q) return lastHits;
        const hits = new Uint8Array(n), re = new RegExp(byte.decode(new TextEncoder().encode(q)).replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "gi");
        const starts = (lo, hi, place) => { while (lo < hi) { const mid = (lo + hi) >> 1; if (col.at[mid] <= place) lo = mid + 1; else hi = mid; } return lo - 1; };
        const STEP = 1 << 22;
        for (let base = 0; base < text.length && n; base += STEP) {
          const part = byte.decode(text.subarray(base, Math.min(text.length, base + STEP + 1000)));
          re.lastIndex = 0;
          for (let m = re.exec(part); m && m.index < STEP; m = re.exec(part)) {
            const row = starts(0, n, base + m.index);
            if (row >= 0) hits[row] = 1;
            const e = part.indexOf("\n", m.index);
            if (e < 0) break;
            re.lastIndex = e + 1;
          }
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
        else if (id === "what") { const rank = ranks(whats.list, String); value = (i) => rank[col.what[i]]; }
        else if (id === "port" || id === "action" || id === "sort") value = (i) => col[id][i];
        else value = (i) => col.t[i];
        const out = new Uint32Array(n);
        for (let i = 0; i < n; i++) out[i] = i;
        out.sort((a, b) => value(a) - value(b) || a - b);
        orders.set(id, out);
        return out;
      }
      let lastKey = "", lastRows = null;
      function rowsOf(ask) {
        const picked = {}, q = String(ask.q || "").trim().slice(0, 500), desc = ask.desc !== false;
        for (const f of filters) { const v = ask.filters && ask.filters[f.id]; if (v && v.length) picked[f.id] = new Set([].concat(v).map(String)); }
        const sort = columns.some((c) => c.id === ask.sort) ? ask.sort : "t";
        const key = JSON.stringify([q, Object.entries(picked).map(([k, v]) => [k, [...v]]), sort, desc]);
        if (key === lastKey) return lastRows;
        const flags = (set, list) => { const t = new Uint8Array(list.length); for (let i = 1; i < t.length; i++) if (set.has(list[i])) t[i] = 1; return t; };
        const src = picked.src && flags(picked.src, hosts.list), dst = picked.dst && flags(picked.dst, hosts.list), what = picked.what && flags(picked.what, whats.list), hits = q ? hitsOf(q) : null;
        const all = orderOf(sort), out = new Uint32Array(n);
        let k = 0;
        for (let j = 0; j < n; j++) {
          const i = all[j];
          if (picked.sort && !picked.sort.has(String(col.sort[i]))) continue;
          if (picked.action && !picked.action.has(String(col.action[i]))) continue;
          if (picked.port && !picked.port.has(String(col.port[i]))) continue;
          if (src && !src[col.src[i]]) continue;
          if (dst && !dst[col.dst[i]]) continue;
          if (what && !what[col.what[i]]) continue;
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
  (root.TRAWL_READERS || (root.TRAWL_READERS = {})).sensor = reader;
})(typeof window !== "undefined" ? window : globalThis);
