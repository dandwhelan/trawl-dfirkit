// Windows event logs (.evtx): Security, System, PowerShell, Remote Desktop, Defender and the rest.
//
// A log is a 4,096 byte header ("ElfFile") and then blocks of 65,536 bytes ("ElfChnk"). A block holds
// whole events and everything needed to read them: the names its events use and their templates. An
// event is binary XML, nearly always "use template T with these values", so the reader turns a
// template into a short list of steps once per block and plays it for each event, straight into
// { provider, id, t, channel, computer, sid, data }. No XML text is built.
//
//   TRAWL_READERS.evtx().read(bytes, where)        the result, or null when the bytes are not an event log
//   TRAWL_READERS.evtx().open(where)               { push(bytes), end() } for a log too large to hold whole
//   TRAWL_READERS.evtx().look(bytes, where)        { view(ask) } to page through every event of any log, or null
//   TRAWL_READERS.evtx().about(start, blocks)      which logs and computers a file has, from its header and a few blocks, or null
//
// The first two take a function as a last argument, which is then given every event with all its values. The
// tests use it; without it only the events in TABLE below have their values read, which is much faster.
//
// look() goes over the log once and notes where each event is, when it was and what kind it is. view() then
// reads only the events it shows, except for a search, which has to read them all.
//
// A password, key, token or cookie in a command or a script is never given back: "(hidden)" takes its place.
(function (root) {
  "use strict";
  function reader() {
    const CHUNK = 65536, KEEP = 200000, DEEP = 64, VALUES = 16384, MOST_COMPUTERS = 20000, MOST_SPANS = 50000;
    // The most steps and bytes of values one event may take, and one block: a damaged event can ask for the
    // same value over and over. An honest event takes under 100,000 and an honest block not much more.
    const WORK = 1000000, BLOCK = 4000000;
    const OPEN = 1, CLOSE = 2, EMPTY = 3, END = 4, TEXT = 5, ATTR = 6, SUB = 7;
    // A computer that sends its events to another adds a third part to each, with the event put into words and its log, level and
    // provider over again. Only the words are kept, for look(): the rest would read as the event's own values.
    const SENT = "RenderingInfo";
    const ENTITY = { amp: "&", lt: "<", gt: ">", quot: "\"", apos: "'" };
    const BAD = new Error("This event cannot be read."); // never leaves the reader: the event is counted and left out
    const utf16 = new TextDecoder("utf-16le", { ignoreBOM: true });

    // ---- what to say about an event

    const has = (v) => v !== undefined && v !== null && v !== false && v !== "" && v !== "-";
    const account = (domain, name) => (!has(name) ? "" : has(domain) ? domain + "\\" + name : name);
    const SYSTEM = { "S-1-5-18": "SYSTEM", "S-1-5-19": "LOCAL SERVICE", "S-1-5-20": "NETWORK SERVICE" };
    const owner = (sid) => SYSTEM[sid] || sid || "";
    const list = (...parts) => parts.filter(has).join(", ");
    const line = (...parts) => { const s = list(...parts); return s ? s[0].toUpperCase() + s.slice(1) : ""; }; // only for words written here: a name is left as it was
    const flat = (s) => String(s || "").replace(/\s+/g, " ").trim();
    const subject = (d) => account(d.SubjectDomainName, d.SubjectUserName);
    const address = (ip) => (has(ip) ? String(ip).replace(/^::ffff:/i, "") : "");
    const hostOf = (computer) => String(computer || "").toLowerCase().split(".")[0]; // one computer writes its name with its domain and without

    // ---- what must not be shown (evtx.js and links.js have the same lines, and a test compares them)
    // A command or a script can have a password, key, token or cookie in it. Each pattern finds one kind of
    // place for one and leaves the words around it, so that the line still reads as it did. A variable, another
    // option or a call is left alone: it is not the secret itself. When in doubt the value is hidden. No pattern
    // may look far for its end, because a script can be a megabyte with no space in it.
    const HID = "(hidden)";
    const NAMED = "(?:pass(?:words?|wd|phrase|code)|pwd|secret|token|cookies?|(?:api|access|account|auth|client|encryption|licen[cs]e|master|private|product|secret|shared|signing|storage)[-_ ]?key)";
    const WORTH_HIDING = /pass|obscure|pwd|secret|token|key|cookie|credential|authorization|bearer|securestring|(?:^|\s)["']?[-/]{1,2}(?:p|rp|hp|u|ntlm|rc4|lm|aes|hash)|\bnet1?(?:\.exe)?["']?(?:\s{1,50}|<\/Command>\s{0,50}<Arguments>)use|[?&](?:sig|signature|code|auth)=|:\/\/[^\s\/@]{1,300}@|eyJ|gh[pousr]_|glpat-|AKIA|ASIA|AIza|xox|sk-|(?:[A-Z0-9]{5}-){4}[A-Z0-9]{5}/i;
    // A value is in quotes (written &quot; inside XML) or goes on to the next space, or to the end of its XML element.
    const INXML = "&quot;(?:[^&<\\r\\n]|&(?!quot;)){0,300}(?:&quot;)?", QUOTED = "\\\\?\"[^\"\\r\\n]*\"?|'[^'\\r\\n]*'?|" + INXML, VALUE = "(" + QUOTED + "|(?:[^\\s\"'<]|<(?!/))+)", PART = "(" + QUOTED + "|(?:[^\\s\"';<]|<(?!/))+)";
    const isCode = (v) => v.length < 300 && (/^\(hidden/.test(v) || /^(?:\*|\$?(?:true|false|null)|0x[0-9a-f]{1,16}|%\w+%|<[^<>]*>|--?[a-z][\w-]*(?:[:=].*)?|\/[a-z?]{1,12}(?::.*)?|\([a-z$[(].*|\[[a-z].*|@[({].*|\$[({].*|\$(?:\w+:)?\w*(?:pass|pwd|cred|secret|token|key|cookie|auth|_|input|args)\w*(?:[.[].*)?)$/i.test(v));
    // On the right of an equals sign there may also be a command (Read-Host), a call (f.x()) or the start of a list.
    const isCall = (v) => v.length < 300 && /^(?:[{[(].*|none|(?:add|convertfrom|convertto|get|import|invoke|join|new|out|read|select|set)-[a-z]+\)?|[a-z_][\w.]*\(.*|\$\w+(?:[.:[].*)?)$/i.test(v);
    const put = (v, call) => {
      const q = /^(?:\\?["']|&quot;)/.exec(v), inside = q ? v.slice(q[0].length) : v;
      if (q ? !inside || /^["']|^[\s),;]|^(?:\$\w+|\$\([^)]*\)|\(hidden\)|%\w+%)(?:\\?["']|&quot;)?$/.test(inside) : isCode(v) || (call && isCall(v))) return v; // an empty value, one that ends something else, or a variable in quotes
      return q ? q[0] + HID + (/(?:["']|&quot;)$/.test(inside) ? q[0] : "") : HID;
    };
    const after = (all, before, v) => before + put(v), set = (all, before, v) => before + put(v, true), gone = (all, before) => before + HID;
    const GAP = "(?:\\s{0,20}[:=]\\s{0,20}|[ \\t]{1,40})", WORD = "(?:\"[^\"\\r\\n]*\"|" + INXML + "|[^\\s\"/][^\\s\"]*)", TYPED = "(\"[^\"\\r\\n]*\"?|" + INXML + "|[^\\s\"/*(|&<>](?:[^\\s<]|<(?!/))*)";
    const TO = "[\"']?(?:\\s{1,20}|</Command>\\s{0,50}<Arguments>)", NET = "\\bnet1?(?:\\.exe)?" + TO; // from a program to its arguments, also as a task writes them
    const many = (text) => new RegExp(text, "gi");
    // Programs that take a password as -p. The rest of the line is read with that in mind.
    const TAKES_P = many("\\b(?:p[as]exec(?:64|svc)?|ps(?:kill|list|service|loggedon|info|shutdown)(?:64)?|wmic|schtasks|sqlcmd|osql|bcp|sshpass|plink|pscp|psftp|winscp|cmdkey|runas|crackmapexec|netexec|nxc|evil-winrm|xfreerdp|mysql\\w{0,12}|curl|(?:win|un)?rar|7z[arg]?)(?:\\.exe|\\.com)?" + TO + "[^\\r\\n]{0,4000}");
    const APART = many("([\\s>][\"']?[-/](?:rp|pw|p)" + GAP + ")" + VALUE);
    const withP = (line) => (/^(?:mysql|(?:win|un)?rar|7z)/i.test(line) ? line.replace(/(\s"-h?p)([^"\r\n]+)/g, gone).replace(/([\s>]'?-h?p)("[^"\r\n]*"?|(?:[^\s"'<]|<(?!\/))+)/g, gone)
      : /^curl/i.test(line) ? line.replace(/(\s(?:-u|-U|--(?:proxy-)?user)\s{0,20}["']?[^\s:"']{1,200}:)([^\s"']+)/g, after) : line.replace(APART, after));
    const HIDE = [
      [/-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----[^-]*(?:-----END [A-Z ]{0,40}PRIVATE KEY-----)?/g, HID],
      // tokens that are known by their shape, and Windows product keys
      [/\b(?:eyJ[\w-]{8,}\.[\w-]{4,}(?:\.[\w-]*)?|gh[pousr]_\w{20,}|github_pat_\w{20,}|glpat-[\w-]{16,}|A[KS]IA[0-9A-Z]{16}|AIza[\w-]{30,}|xox[a-z]-[\w-]{10,}|sk-[\w-]{20,}|(?:[A-Z0-9]{5}-){4}[A-Z0-9]{5})/g, HID],
      [/(:\/\/[^\s:@\/"']{1,200}:)([^\s@"']{1,200})(?=@)/g, after],                                          // https://name:password@host
      [many("([?&][\\w.-]{0,40}?(?:" + NAMED + "|sig|signature|code|auth|key)=)([^\\s&\"'<>]+)"), after],
      [/(\bauthorization["']?\]?\s{0,20}[:=,]\s{0,20}["']?(?:(?:bearer|basic|token|digest|ntlm|negotiate)\s{1,20})?)([^\s"',;]+)/gi, (all, before, v) => before + (/^(?:bearer|basic|token|digest|ntlm|negotiate)$/i.test(v) ? v : put(v, true))],
      [/(\bbearer\s{1,20})([\w.~+/=-]{16,})/gi, gone],
      [/(\bcookie["']?\s{0,20}:\s{0,20}["']?)([^"'\s$(:][^"'\r\n]*)/gi, gone],
      [/((?:"[^"\r\n]{1,300}"|'[^'\r\n]{1,300}'))(?=\s{0,20}\|\s{0,20}ConvertTo-SecureString)/gi, (v) => put(v)],
      [many("(ConvertTo-SecureString\\s{1,20}(?:-String\\s{1,20})?)" + VALUE), after],
      [many("((?:Network|PS)Credential[\"']?\\]?(?:::new)?\\s{0,20}(?:-ArgumentList\\s{0,20})?\\(?\\s{0,20}(?:\"[^\"\\r\\n]*\"|'[^'\\r\\n]*'|[^\\s\"',()]{1,200})\\s{0,20},\\s{0,20})" + PART), set],
      [many("(<[\\w:.-]{0,60}?" + NAMED + "(?:\\s[^<>]{0,300})?>\\s{0,50}(?:<value>)?)([^<]+)"), gone],
      [many("(" + NET + "user\\s{1,20}" + WORD + "\\s{1,20})" + TYPED), after],                               // net user name password /add
      [many("(" + NET + "use\\s{1,20}(?:[^\\s\\\\]{1,20}\\s{1,20})?\"?\\\\\\\\[^\\s\"]+\"?\\s{1,20})" + TYPED), after], // net use X: \\server\share password
      [many("(" + NET + "use\\s[^\\r\\n]{0,400}?/user:(?:\"[^\"\\r\\n]*\"|\\S+)\\s{1,20})" + TYPED), after],
      [TAKES_P, withP],
      // rclone takes its settings as pairs of words: rclone config create name sftp host x pass y
      [many("\\brclone(?:\\.exe)?[\"']?\\s{1,20}(?:config\\s{1,20}(?:create|update|password)|obscure)\\s[^\\r\\n]{0,4000}"),
        (line) => line.replace(many("(\\s(?:obscure|\\w{0,30}pass(?:word)?2?|token|bearer_token|key_pem|\\w{0,30}secret\\w{0,20}|api_key|key|\\w{0,30}credentials)\\s{1,20})" + VALUE), after)],
      [/((?:^|\s)["']?[-/](?:ntlm|rc4|lm|aes128|aes256|hashes|hash|pth)(?:[:=]|\s{1,20}))((?:[0-9a-f]{32})?:[0-9a-f]{32}|[0-9a-f]{32,64})(?![\w])/gi, (all, before, v) => (/hash["']?.$/i.test(before) && !v.includes(":") ? all : before + HID)], // a password's hash, used in place of it
      [many("((?:^|[\\s\"'(,;=|&`>])[-/]{1,2}(?!no[-_]?pass)(?!bypass)[\\w-]{0,40}?(?:" + NAMED + "|pass|pw)" + GAP + ")" + VALUE), after],   // -Password x, /password:x, --api-key=x
      [many("((?:PublicKey)?(?:" + NAMED + "|\\bpass)\\\\?[\"']?\\]?\\s{0,20}(?:=(?!=)|:(?![:/\\\\]))\\s{0,20})" + PART), (all, before, v) => (/^publickey/i.test(before) ? all : set(all, before, v))],                          // password=x, "token": "x", $secret = 'x'
      [many("((?:^|[\\s>])[\"']?[-/]p:)" + VALUE), (all, before, v) => (/^\w+=/.test(v) ? all : before + put(v))],                 // /p:x, but /p:Name=Value is a build setting
    ];
    function hide(text) {
      let s = String(text === undefined || text === null ? "" : text);
      if (WORTH_HIDING.test(s)) for (const [find, put] of HIDE) s = s.replace(find, put);
      return s;
    }
    // A value whose own name says it is a secret. A number that points at one (a token's handle) is not one.
    const SECRET_NAME = new RegExp("^(?!.*public).{0,200}(?:" + NAMED + "|credentials?)$", "i");
    const shown = (name, value) => (typeof name === "string" && SECRET_NAME.test(name) && value && !/^(?:-|%%\d+|\d{1,3}|0x[0-9a-f]+|true|false|\{[^}]*\}|\(hidden\))$/i.test(value) ? HID : value);

    // powershell -EncodedCommand <Base64 of UTF-16 text>, in any of the ways it may be shortened: -e, -enc, -ec.
    // Gives back the command and what it says. When what it says has a secret in it, that is hidden and the
    // Base64 is cut before it.
    const ENCODED = /((?:^|[\s"'>;])[-/\u2013\u2014\u2015](e[a-z]{0,13})["']?(?:\s{1,2000}|:)["']?)([A-Za-z0-9+/]{8,})(={0,2})/gi;
    function unpack(code) {
      let text = "";
      try {
        const raw = atob(code.length % 4 === 1 ? code.slice(0, -1) : code);
        for (let i = 0; i + 1 < raw.length; i += 8192) {
          const units = [];
          for (let k = i; k + 1 < raw.length && k < i + 8192; k += 2) units.push(raw.charCodeAt(k) | raw.charCodeAt(k + 1) << 8);
          text += String.fromCharCode.apply(null, units);
        }
      } catch (e) { return ""; }
      // Anything can be read as Base64. Text is mostly letters of one alphabet and has no control characters.
      let odd = 0;
      for (let i = 0; i < text.length; i++) { const c = text.charCodeAt(i); if (c < 9 || (c > 13 && c < 32) || c > 0xfffc) return ""; if (c > 0x24f) odd++; }
      return text.length < 3 || odd * 3 > text.length ? "" : text;
    }
    function plainly(command) {
      const said = [];
      const s = String(command === undefined || command === null ? "" : command).replace(ENCODED, (all, before, name, code) => {
        const text = "encodedcommand".startsWith(name.toLowerCase()) || name.toLowerCase() === "ec" ? unpack(code) : "";
        if (!text) return all;
        const safe = hide(text);
        said.push(safe);
        if (safe === text) return all;
        let same = 0;
        while (same < safe.length && safe[same] === text[same]) same++;
        return before + code.slice(0, Math.floor(same * 2 / 3) * 4) + HID;
      });
      return { text: hide(s), decoded: said.join("\n") };
    }
    // ---- to here

    // The program at the start of a command line: "C:\Program Files\a\b.exe" -x, or C:\Windows\a.exe -k x.
    function program(command) {
      const c = String(command || "").trim();
      if (c[0] === "\"") { const end = c.indexOf("\"", 1); return end > 0 ? c.slice(1, end) : c.slice(1); }
      const m = /^[^\r\n]*?\.(?:exe|com|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|msi|scr|pif|dll|sys|cpl)(?=\s|$)/i.exec(c.slice(0, 600));
      return m ? m[0] : c.split(/\s/)[0];
    }
    const started = (command) => { const path = program(command); return { path, command: flat(command) === path ? "" : command }; };

    // What a service runs. A driver has no arguments, so all of what is recorded is its file, spaces and all.
    // Drivers are recorded in several ways: \SystemRoot\System32\drivers\a.sys, system32\drivers\a.sys and
    // \??\C:\a.sys. The path is given in full, and the command always as recorded, with or without arguments.
    const DRIVER = /driver|recognizer/i;
    function serviceRuns(image, type) {
      const raw = String(image || "").trim(), whole = raw.replace(/^"([^"]*)"$/, "$1");
      const path = (DRIVER.test(type || "") || (/\.sys$/i.test(whole) && !/\.(?:exe|com|bat|cmd)\b/i.test(whole)) ? whole : program(raw))
        .replace(/^\\(?:\?\?|\\\?)\\/, "").replace(/^\\?SystemRoot\\/i, "%SystemRoot%\\").replace(/^\\?(system32|syswow64)\\/i, "%SystemRoot%\\$1\\");
      return { path, command: raw };
    }
    const SERVICE = { "0x1": "kernel mode driver", "0x2": "file system driver", "0x8": "file system recognizer driver", "0x10": "user mode service", "0x20": "user mode service", "0x50": "user mode service", "0x60": "user mode service", "0x110": "user mode service", "0x120": "user mode service" };

    // The ways of signing in that Windows numbers (event 4624, LogonType).
    const WAYS = { 2: "at the keyboard", 3: "over the network", 4: "to run a scheduled task", 8: "over the network with a plain-text password",
      10: "by Remote Desktop", 11: "at the keyboard with a cached password", 12: "by Remote Desktop with a cached password" };
    // Why a sign-in failed (event 4625, SubStatus or Status).
    const WHY = { "0xc000005e": "no server could check the password", "0xc0000064": "no such account", "0xc000006a": "wrong password",
      "0xc000006d": "wrong name or password", "0xc000006e": "the account is restricted", "0xc000006f": "outside the hours allowed",
      "0xc0000070": "not allowed from that computer", "0xc0000071": "the password has expired", "0xc0000072": "the account is disabled",
      "0xc0000133": "the clocks are too far apart", "0xc000015b": "the account may not sign in this way", "0xc0000192": "the Netlogon service was not running",
      "0xc0000193": "the account has expired", "0xc0000224": "the password must be changed first", "0xc0000234": "the account is locked out",
      "0xc0000413": "stopped by the authentication firewall" };
    const writtenAt = (e) => ({ computer: e.computer, channel: e.channel }); // for what is told later than the event it is from
    const from = (d) => { const ip = address(d.IpAddress); return [ip && "from " + ip, has(d.WorkstationName) && "workstation " + d.WorkstationName]; };
    const PRIVATE_IP = /^(?:10\.|127\.|169\.254\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|0\.0\.0\.0$|::1$|fe80:|f[cd][0-9a-f]{2}:)/i;
    const MOST_DOLLAR = 5000;

    function signedIn(d, e, memory) {
      const type = +d.LogonType, name = d.TargetUserName || "";
      if (type === 0 || type === 5 || SYSTEM[d.TargetUserSid] || /^(?:DWM|UMFD)-/i.test(name)) return null;
      if (/\$$/.test(name)) {
        if (type === 3 && memory && memory.dollarLogons) {
          const ip = address(d.IpAddress);
          if (ip && !PRIVATE_IP.test(ip)) {
            const ev = { what: "Signed in over the network", who: account(d.TargetDomainName, name), detail: line(...from(d), d.ElevatedToken === "%%1842" && "with administrator rights"), ...writtenAt(e) };
            if (memory.createdUsers.has(name.toLowerCase())) return ev;
            if (memory.dollarLogons.length < MOST_DOLLAR) memory.dollarLogons.push([e.t, name.toLowerCase(), ev, e.id, e.record]);
            else memory.dollarDropped = (memory.dollarDropped || 0) + 1;
          }
        }
        return null;
      }
      const what = type === 7 ? "Unlocked the computer" : type === 13 ? "Unlocked the computer with a cached password"
        : type === 9 ? "Signed in with other credentials for the network" : "Signed in " + (WAYS[type] || "(logon type " + d.LogonType + ")");
      return { what, who: account(d.TargetDomainName, name), detail: line(...from(d), d.ElevatedToken === "%%1842" && "with administrator rights") };
    }
    function signInFailed(d) {
      const type = +d.LogonType, why = WHY[String(d.SubStatus).toLowerCase()] || WHY[String(d.Status).toLowerCase()] || (has(d.Status) ? "status " + d.Status : "");
      const what = type === 7 || type === 13 ? "Failed to unlock the computer" : WAYS[type] ? "Failed to sign in " + WAYS[type] : "Failed to sign in";
      return { what, who: account(d.TargetDomainName, d.TargetUserName), detail: line(why, ...from(d)) };
    }
    const signedInAs = (d) => ({ what: "Signed in with other credentials", who: subject(d), path: has(d.ProcessName) ? d.ProcessName : "",
      detail: line("as " + account(d.TargetDomainName, d.TargetUserName), has(d.TargetServerName) && d.TargetServerName !== "localhost" && "to " + d.TargetServerName, address(d.IpAddress) && "from " + address(d.IpAddress)) });
    const accountChange = (what) => (d) => ({ what, who: subject(d), detail: list(account(d.TargetDomainName, d.TargetUserName), d.TargetSid) });
    const dsrmPassword = (d) => ({ what: "Directory restore password change tried", who: subject(d), detail: has(d.Status) && !/^0x0$/i.test(d.Status) ? "Status " + d.Status : "" });
    const sidHistory = (d) => ({ what: "SID history added to an account", who: subject(d), detail: list(account(d.TargetDomainName, d.TargetUserName), d.TargetSid, has(d.SidList) && "added " + flat(d.SidList)) });
    const ON_4826 = /^(?:%%1842|1|true|yes)$/i;
    function bootOptions(d) {
      const opts = String(d.LoadOptions || ""), flags = [];
      if (ON_4826.test(d.TestSigning || "") || /\bTESTSIGNING\b/i.test(opts)) flags.push("test signing");
      if (ON_4826.test(d.KernelDebug || "") || /\bDEBUG\b/i.test(opts)) flags.push("kernel debugging");
      if (ON_4826.test(d.DisableIntegrityChecks || "") || /\bNOINTEGRITYCHECKS\b/i.test(opts)) flags.push("integrity checks off");
      return flags.length ? { what: "Windows started with boot protections lowered", who: subject(d), detail: line(flags.join(", "), has(opts) && "options: " + flat(opts)) } : null;
    }
    const anonComputerPassword = (d) => ((/^ANONYMOUS LOGON$/i.test(d.SubjectUserName || "") || /^S-1-5-7$/i.test(d.SubjectUserSid || "")) && has(d.PasswordLastSet)
      ? { what: "Computer account password changed anonymously", who: subject(d) || "ANONYMOUS LOGON", detail: list(account(d.TargetDomainName, d.TargetUserName), d.TargetSid) } : null);
    const addedToGroup = (d) => ({ what: "Added to a group", who: subject(d),
      detail: (has(d.MemberName) ? d.MemberName : d.MemberSid || "An account") + " added to " + (account(d.TargetDomainName, d.TargetUserName) || d.TargetSid || "a group") });
    function programStarted(d) {
      // The account in the event is the one that asked. When the program runs as another, that one is named too.
      const as = has(d.TargetUserName), who = as ? account(d.TargetDomainName, d.TargetUserName) : subject(d);
      return { what: "Program started", who, path: d.NewProcessName || "", command: has(d.CommandLine) ? d.CommandLine : "",
        detail: line(has(d.ParentProcessName) && "started by " + d.ParentProcessName, as && subject(d) && "asked for by " + subject(d), d.TokenElevationType === "%%1937" && "as administrator") };
    }
    // A task is written out as XML; what it runs is in <Command> and <Arguments>.
    function taskAction(xml) {
      const pick = (tag) => { const m = new RegExp("<" + tag + ">([^<]*)</" + tag + ">", "i").exec(xml || ""); return m ? m[1].replace(/&(amp|lt|gt|quot|apos);/g, (_, n) => ENTITY[n]).trim() : ""; };
      const path = pick("Command"), rest = pick("Arguments");
      return { path, command: rest ? path + " " + rest : "" };
    }
    const taskSet = (what) => (d) => ({ what, who: subject(d), detail: d.TaskName || "", ...taskAction(d.TaskContent || d.TaskContentNew) });
    const STARTS = { 0: "starts at boot", 1: "starts with the system", 2: "starts with Windows", 3: "starts when asked", 4: "disabled" };
    const serviceAudited = (d) => ({ what: "Service installed", who: subject(d), ...serviceRuns(d.ServiceFileName, SERVICE[d.ServiceType]),
      detail: list(d.ServiceName, has(d.ServiceAccount) && "runs as " + d.ServiceAccount, STARTS[d.ServiceStartType], SERVICE[d.ServiceType]) });
    const shareOpened = (d) => ({ what: "Shared folder opened", who: subject(d), path: String(d.ShareLocalPath || "").replace(/^\\\?\?\\/, ""),
      detail: list(d.ShareName, address(d.IpAddress) && "from " + address(d.IpAddress)) });

    const serviceInstalled = (d, e) => ({ what: "Service installed", who: owner(e.sid), ...serviceRuns(d.ImagePath, d.ServiceType),
      detail: list(d.ServiceName, has(d.AccountName) && "runs as " + d.AccountName, d.StartType, d.ServiceType) });
    const logCleared = (d) => ({ what: (has(d.Channel) ? d.Channel : "Event") + " log cleared", who: subject(d), detail: has(d.BackupPath) ? "Saved first to " + d.BackupPath : "" });
    function shutdownAsked(d) {
      return { what: /restart/i.test(d.param5) ? "Restart asked for" : "Shutdown asked for", who: has(d.param7) ? d.param7 : "",
        path: String(d.param1 || "").slice(0, 1000).trim().replace(/ ?\([^()]*\)$/, ""), detail: list(flat(d.param3), flat(d.param6)) };
    }
    const windowsStarted = (d) => ({ what: "Computer started", detail: has(d.MajorVersion) ? "Windows " + [d.MajorVersion, d.MinorVersion, d.BuildVersion].filter(has).join(".") + " started" : "Windows started" });
    const guardStopped = (d) => (/stopped/i.test(d.param2) && /defender|antimalware|windows firewall/i.test(d.param1) ? { what: "Protection service stopped", detail: d.param1 } : null);

    // Remote Desktop sessions. A session at the computer itself has the address LOCAL and is not one of these;
    // a sign-out has no address, so it is only told when the same log showed where the session came from.
    // Every computer has a session 2, so in a log that several sent theirs to the number says nothing without the computer.
    const remote = (d) => (has(d.Address) && !/^local$/i.test(d.Address) ? d.Address : ""), seat = (d, e) => hostOf(e.computer) + "|" + d.SessionID;
    const session = (what, starts) => (d, e, m) => {
      const where = remote(d);
      if (starts) { if (where) { if (m.sessions.size > 5000) m.sessions.clear(); m.sessions.set(seat(d, e), where); } else m.sessions.delete(seat(d, e)); }
      return where ? { what, who: d.User || "", detail: line("from " + where, has(d.SessionID) && "session " + d.SessionID) } : null;
    };
    function sessionOver(d, e, m) {
      const where = m.sessions.get(seat(d, e));
      if (!where) return null;
      m.sessions.delete(seat(d, e));
      return { what: "Remote Desktop session signed out", who: d.User || "", detail: line("from " + where, "session " + d.SessionID) };
    }
    // 1149 is written when the connection is let in, which on some set-ups is before the password is checked.
    const rdpAccepted = (d) => ({ what: "Remote Desktop connection accepted", who: account(d.Param2, d.Param1), detail: has(d.Param3) ? "From " + d.Param3 : "" });
    const rdpOut = (what) => (d, e) => (has(d.Value) ? { what, who: owner(e.sid), detail: "To " + d.Value } : null);

    // PowerShell writes a long script as several events with the same ScriptBlockId. They are joined here.
    const scriptRan = (b, who) => ({ what: "PowerShell script ran", who, path: b.path, command: b.text, detail: flat(plainly(b.text).text.slice(0, 1200)).slice(0, 300) });
    function scriptBlock(d, e, m) {
      const total = +d.MessageTotal || 1, text = String(d.ScriptBlockText || ""), path = has(d.Path) ? d.Path : "";
      if (total <= 1 || !has(d.ScriptBlockId)) return scriptRan({ path, text }, owner(e.sid));
      let b = m.blocks.get(d.ScriptBlockId);
      if (!b) {
        if (m.blocks.size >= 2000) { const first = m.blocks.keys().next().value; m.late.push(m.blocks.get(first).done()); m.blocks.delete(first); }
        b = { t: e.t, who: owner(e.sid), at: writtenAt(e), path, parts: [], records: [], got: 0, kept: 0,
          done() { return [this.t, "powershell", { ...scriptRan({ path: this.path, text: this.parts.sort((x, y) => x[0] - y[0]).map((x) => x[1]).join("") }, this.who), ...this.at, records: this.records }, 4104, this.records[0]]; } };
        m.blocks.set(d.ScriptBlockId, b);
      }
      b.got++;
      if (e.record && b.records.length < 64) b.records.push(e.record);
      if (b.kept < 4000) { b.parts.push([+d.MessageNumber || b.got, text.slice(0, 4000)]); b.kept += text.length; }
      if (b.got < total) return null;
      m.blocks.delete(d.ScriptBlockId);
      return b.done()[2];
    }
    // The older "Windows PowerShell" log: 600 is written as each part of PowerShell starts and 400 when it is
    // ready, all with the command line that started it. One line is kept for each start: the 400, or a 600
    // when the log has no 400 for it.
    function hostStarted(d, e, m) {
      // The third text is lines of name=value: HostName, HostVersion, HostId, HostApplication, EngineVersion...
      const field = {};
      let last = "";
      for (const row of String(d[2] || "").slice(0, 20000).split(/\r?\n/)) {
        const f = /^\s*([A-Za-z]+)=(.*)$/.exec(row);
        if (f) field[last = f[1]] = f[2].trim(); else if (last === "HostApplication" && row.trim()) field[last] += "\n" + row; // a command of several lines
      }
      const command = field.HostApplication || "";
      if (!command) return null;
      const id = field.HostId || command, engine = field.EngineVersion, version = field.HostVersion;
      const made = { what: "PowerShell started", who: owner(e.sid), ...writtenAt(e), ...started(command),
        detail: list(field.HostName, version && "version " + version, engine && engine !== version && "engine version " + engine) };
      if (!made.command) made.command = command;
      if (e.id === 400) { m.hosts.delete(id); if (m.ready.size > 20000) m.ready.clear(); m.ready.add(id); return made; }
      if (m.ready.has(id) || m.hosts.has(id)) return null;
      if (m.hosts.size >= 2000) { const first = m.hosts.keys().next().value; m.late.push(m.hosts.get(first)); m.hosts.delete(first); }
      m.hosts.set(id, [e.t, "powershell", made, 600, e.record]);
      return null;
    }

    // Defender writes what it found as "file:_C:\a\b.exe; process:_pid:12,ProcessStart:13...". A file inside an
    // archive is "containerfile:_C:\a.zip; file:_C:\a.zip->b.exe", a download "webfile:_C:\a.exe|https://...|pid:12",
    // a command "CmdLine:_C:\a.exe -x". The file comes first; when only a program did something, that is the path.
    const FOUND = ["file", "containerfile", "webfile", "folder", "amsi", "startup", "taskscheduler", "driver", "cmdline", "internalcmdline", "behavior", "process", ""];
    function threatPlace(d) {
      const parts = String(d.Path || "").slice(0, 20000).split(/;\s*(?=[a-z]+:_)/i).map((p) => { const m = /^\s*([a-z]+):_([^]*)$/i.exec(p); return m ? [m[1].toLowerCase(), m[2].trim()] : ["", p.trim()]; });
      const isPath = (p) => /^(?:"?[a-z]:\\|\\|%\w+%\\)/i.test(p);
      for (const kind of FOUND) {
        for (const [k, v] of parts) {
          if (k !== kind) continue;
          if (/cmdline$/.test(k)) { if (isPath(v)) return { path: program(v), command: v }; continue; }
          const at = /^(?:behavior|process|)$/.test(k) ? /[a-z]:\\[^,|;]*/i.exec(v) : null, whole = at ? at[0].trim() : v.split("|")[0], cut = whole.indexOf("->");
          if (!isPath(whole)) continue;
          const web = k === "webfile" && /\|(https?:\/\/[^|]*)/i.exec(v);
          return { path: cut > 0 ? whole.slice(0, cut) : whole, inside: cut > 0 ? "inside it: " + whole.slice(cut + 2) : "", web: web ? "from " + web[1] : "" };
        }
      }
      const by = d["Process Name"];
      return has(by) && isPath(by) ? { path: by } : {};
    }
    const threat = (what) => (d) => {
      const place = threatPlace(d);
      const by = has(d["Process Name"]) ? String(d["Process Name"]).trim() : "";
      const byText = by && !/^unknown$/i.test(by) && (!place.path || by.toLowerCase() !== place.path.toLowerCase()) ? "by " + by : "";
      return { what, who: has(d["Detection User"]) ? d["Detection User"] : "", path: place.path || "", command: place.command || "", ref: has(d["Detection ID"]) ? String(d["Detection ID"]) : "",
        detail: list(d["Threat Name"], d["Severity Name"], d["Category Name"], has(d["Action Name"]) && "action: " + d["Action Name"], place.inside, place.web, byText) };
    };
    const EXCLUDED = { paths: "folder or file", extensions: "file ending", processes: "program", ipaddresses: "address" };
    function exclusion(d) {
      // "HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\Tools = 0x0" as the new value, or as the old one when it is taken away
      const cut = (v) => { const text = String(v || "").slice(0, 2000).trim().replace(/ ?= ?0x[0-9a-f]+$/i, ""), at = text.toLowerCase().indexOf("\\exclusions\\"), rest = at < 0 ? "" : text.slice(at + 12), to = rest.indexOf("\\"); return to > 0 ? [rest.slice(0, to), rest.slice(to + 1)] : null; };
      const now = cut(d["New Value"]), found = now || cut(d["Old Value"]);
      if (!found) return null;
      return { what: now ? "Defender exclusion added" : "Defender exclusion removed", path: found[1], detail: line(EXCLUDED[found[0].toLowerCase()] || found[0]) };
    }
    const say = (what, detail) => () => ({ what, detail: detail || "" });

    const sysmonStart = (d) => ({ what: "Program started", who: d.User || "", path: d.Image || "", command: has(d.CommandLine) ? d.CommandLine : "",
      detail: line(has(d.ParentImage) && "started by " + d.ParentImage + (has(d.ParentCommandLine) && /\s[-/]embedding\b/i.test(d.ParentCommandLine) ? " -Embedding" : "")) });
    // Initiated says which end began it: this computer, or the other one.
    const place = (ip, port) => address(ip) + (has(port) ? ":" + port : "");
    const sysmonNet = (d) => ({ what: d.Initiated === "false" ? "Network connection accepted" : "Network connection made", who: d.User || "", path: d.Image || "",
      detail: line((d.Initiated === "false" ? "from " + place(d.SourceIp, d.SourcePort) + " to " : "to ") + place(d.DestinationIp, d.DestinationPort), d.DestinationHostname, d.Protocol) });
    const sysmonFile = (d) => ({ what: "File created", who: d.User || "", path: d.TargetFilename || "", detail: has(d.Image) ? "By " + d.Image : "" });
    const sysmonDns = (d) => ({ what: "Name looked up", who: d.User || "", path: d.Image || "", detail: list(d.QueryName, has(d.QueryResults) && "answer: " + String(d.QueryResults).slice(0, 1000).replace(/;$/, "")) });

    // ---- events the JWDFIR field notes (https://jwdfir.com/field-notes/) say to look for. Most of these logs hold
    // far more ordinary events than telling ones, so each function gives null for the ordinary ones.
    const ipOf = (d) => address(d.IpAddress || d.ClientAddress || d.ClientIPAddress);
    // The numbers Kerberos answers with (4768, 4769 and 4771), for the ones that mean something to a reader.
    const KERBEROS = { "0x6": "no such account", "0x7": "no such service", "0x9": "the account has no key", "0xc": "not allowed from there or at that hour", "0x12": "the account is locked, disabled or expired", "0x17": "the password has expired",
      "0x18": "wrong password", "0x25": "the clocks are too far apart" };
    const RC4 = /^0x(?:17|18)$/i, isMachine = (name) => /\$(?:@|$)/.test(name || "");
    // The name is often written "j.example@EXAMPLE.TEST" with the domain beside it: once is enough.
    const asker = (d) => account(d.TargetDomainName, String(d.TargetUserName || "").split("@")[0]);
    // 4768: a sign-in ticket. Kept when no password was needed for it (AS-REP roasting asks for these) or when it
    // was asked for with a certificate.
    function ticketAsked(d) {
      const name = asker(d), status = String(d.Status).toLowerCase();
      if (status !== "0x0") return KERBEROS[status] && /^0x(?:6|12|17)$/.test(status) && !isMachine(d.TargetUserName) ? { what: "Failed to sign in (Kerberos)", who: name, detail: line(KERBEROS[status], ipOf(d) && "from " + ipOf(d)), as: "logon-failed" } : null;
      if (has(d.CertIssuerName) || has(d.CertThumbprint)) return { what: "Kerberos ticket given for a certificate", who: name, detail: line("certificate from " + (has(d.CertIssuerName) ? d.CertIssuerName : "an issuer not given"), has(d.CertSerialNumber) && "serial number " + d.CertSerialNumber, ipOf(d) && "from " + ipOf(d)) };
      return d.PreAuthType === "0" && !isMachine(d.TargetUserName) ? { what: "Kerberos ticket given with no password asked for", who: name, detail: line(RC4.test(d.TicketEncryptionType) && "with old RC4 encryption", ipOf(d) && "from " + ipOf(d)) } : null;
    }
    // 4769: a ticket for a service. A service's account that is a person's kind of account, asked for with RC4, is
    // what Kerberoasting leaves. Computers' own accounts and krbtgt are the ordinary traffic of a domain.
    const serviceTicket = (d) => (/^0x0$/i.test(d.Status) && RC4.test(d.TicketEncryptionType) && has(d.ServiceName) && !isMachine(d.ServiceName) && !/^krbtgt$/i.test(d.ServiceName) && !isMachine(d.TargetUserName)
      ? { what: "Kerberos ticket for a service, with old RC4 encryption", who: asker(d), detail: line("for " + d.ServiceName, ipOf(d) && "from " + ipOf(d)) } : null);
    const kerberosFailed = (d) => (isMachine(d.TargetUserName) ? null : { what: "Failed to sign in (Kerberos)", who: asker(d), detail: line(KERBEROS[String(d.Status).toLowerCase()] || "code " + d.Status, ipOf(d) && "from " + ipOf(d)) });
    const ntlmFailed = (d) => (/^0x0$/i.test(d.Status) || !has(d.TargetUserName) || isMachine(d.TargetUserName) ? null : { what: "Failed to sign in (NTLM)", who: d.TargetUserName, detail: line(WHY[String(d.Status).toLowerCase()] || "status " + d.Status, has(d.Workstation) && "workstation " + d.Workstation) });
    const lockedOut = (d) => ({ what: "Account locked out", who: d.TargetUserName || "", detail: has(d.TargetDomainName) ? "Tries came from " + d.TargetDomainName : "" });
    // Windows' setup "renames" every built-in group to the name it has.
    const renamed = (d) => (d.OldTargetUserName === d.NewTargetUserName ? null : { what: "Account renamed", who: subject(d), detail: list(d.OldTargetUserName + " became " + d.NewTargetUserName, d.TargetSid) });
    const removedFromGroup = (d) => ({ what: "Removed from a group", who: subject(d), detail: (has(d.MemberName) ? d.MemberName : d.MemberSid || "An account") + " removed from " + (account(d.TargetDomainName, d.TargetUserName) || d.TargetSid || "a group") });
    const windowMoved = (what) => (d) => (address(d.ClientAddress) && !/^local$/i.test(d.ClientAddress) ? { what, who: account(d.AccountDomain, d.AccountName), detail: line("from " + address(d.ClientAddress), has(d.ClientName) && "workstation " + d.ClientName) } : null);
    // 4662: the rights to copy every password hash out of a domain controller, named by number. Domain controllers do
    // this to each other all day, with their computer accounts; any other account doing it is DCSync.
    const COPIES = /1131f6a[ad]-9c07-11d1-f79f-00c04fc2dcd2|89e95b76-444d-4c62-991a-0facbeda640c/i;
    const directoryUsed = (d) => (COPIES.test(d.Properties) && !isMachine(d.SubjectUserName) ? { what: "Asked a domain controller for its secrets", who: subject(d), detail: "Used the right to copy the whole directory, password hashes included" } : null);
    // 5136 and 5137: a change to the directory. Kept for the parts an intruder changes.
    const TELLING = { gpcmachineextensionnames: "what a Group Policy does to computers", gpcuserextensionnames: "what a Group Policy does to people", gplink: "which computers a Group Policy reaches", "msds-allowedtoactonbehalfofotheridentity": "who may act as anyone on this computer", "msds-allowedtodelegateto": "where this account may act as others",
      "msds-keycredentiallink": "a sign-in key added to the account", serviceprincipalname: "a service name on the account", scriptpath: "the script that runs at sign-in", ntsecuritydescriptor: "who has rights over it", altsecurityidentities: "which certificates may sign in as it", "mspki-certificate-name-flag": "whose name a certificate may be asked for in" };
    function directoryChanged(d) {
      const about = TELLING[String(d.AttributeLDAPDisplayName).toLowerCase()];
      if (!about || d.OperationType === "%%14675") return null; // the old value going away; the new one has an event of its own
      const policy = /^groupPolicyContainer$/i.test(d.ObjectClass) || /^gplink$/i.test(d.AttributeLDAPDisplayName);
      // Rights over the whole domain or over the object that guards the administrators are worth a line; over anything else, no.
      if (/^ntsecuritydescriptor$/i.test(d.AttributeLDAPDisplayName) && !/^(?:DC=|CN=AdminSDHolder,)/i.test(d.ObjectDN || "")) return null;
      return { what: policy ? "Group Policy changed" : "Directory object changed", who: subject(d), detail: list(d.ObjectDN, d.AttributeLDAPDisplayName + " (" + about + ")", !policy && has(d.AttributeValue) && !/^ntsecuritydescriptor$/i.test(d.AttributeLDAPDisplayName) && String(d.AttributeValue).slice(0, 120)) };
    }
    const directoryMade = (d) => (/^groupPolicyContainer$/i.test(d.ObjectClass) ? { what: "Group Policy created", who: subject(d), detail: d.ObjectDN || "" } : null);
    // 5145: one line for each file asked for in a share. Kept for writing to the administrators' shares and to SYSVOL,
    // which is how a tool is put on another machine, and for the pipes that remote control tools talk through.
    const PIPES = /^(?:svcctl|atsvc|psexesvc|remcom_\w+|paexec\w*|csexec\w*|winreg)$/i;
    function shareFile(d) {
      const share = String(d.ShareName || "").replace(/^\\\\\*\\/, ""), wrote = (parseInt(d.AccessMask, 16) || 0) & 0x6, file = String(d.RelativeTargetName || ""), from = ipOf(d);
      if (isMachine(d.SubjectUserName) || !has(file) || file === "\\") return null;
      if (/^IPC\$$/i.test(share)) return PIPES.test(file) ? { what: "Reached a control pipe over the network", who: subject(d), detail: line(file + (/svcctl/i.test(file) ? " (services)" : /atsvc/i.test(file) ? " (scheduled tasks)" : /winreg/i.test(file) ? " (registry)" : ""), from && "from " + from) } : null;
      if (!wrote || !/^(?:admin\$|[a-z]\$|sysvol)$/i.test(share)) return null;
      const place = String(d.ShareLocalPath || "").replace(/^\\\?\?\\/, "").replace(/\\$/, "");
      return { what: "File written through an administrators' share", who: subject(d), path: place ? place + "\\" + file : "", detail: line(share, from && "from " + from) };
    }
    const POLICY = { "0cce9215": "sign-ins", "0cce922b": "programs starting", "0cce9210": "security state changes", "0cce9227": "other object access", "0cce923b": "directory object use", "0cce923c": "directory changes", "0cce9235": "account changes", "0cce9237": "group changes", "0cce9242": "Kerberos sign-ins", "0cce9240": "Kerberos tickets", "0cce9224": "file shares", "0cce9244": "files in shares" };
    function auditPolicy(d) {
      // 8448 is success removed, 8449 success added, 8450 failure removed, 8451 failure added
      const removed = /%%8448|%%8450/.test(d.AuditPolicyChanges);
      return removed ? { what: "Windows told to record less in the Security log", who: subject(d), detail: "No longer records " + (/%%8448/.test(d.AuditPolicyChanges) ? "success" : "failure") + " of " + (POLICY[String(d.SubcategoryGuid).slice(1, 9).toLowerCase()] || "category " + d.SubcategoryGuid) } : null;
    }
    // 4616: the clock. Windows sets it by seconds all the time, so it takes ten minutes to be worth a line.
    function clockSet(d) {
      const was = Date.parse(d.PreviousTime), now = Date.parse(d.NewTime), by = Math.abs(now - was) / 1000;
      if (!(by >= 600) || SYSTEM[d.SubjectUserSid]) return null;
      return { what: "Computer's clock changed by hand", who: subject(d), path: has(d.ProcessName) ? d.ProcessName : "", detail: "From " + new Date(was).toISOString().slice(0, 19).replace("T", " ") + " to " + new Date(now).toISOString().slice(0, 19).replace("T", " ") };
    }
    const taskDeleted = (d, e) => (/^\\Microsoft\\/i.test(d.TaskName || "") ? null : { what: "Scheduled task deleted", who: subject(d) || (has(d.UserName) ? d.UserName : owner(e.sid)), detail: d.TaskName || "" });
    const madeComputer = (d) => ({ what: "Computer account created", who: subject(d), detail: account(d.TargetDomainName, d.TargetUserName) });
    // 4887: a certificate given out. The name asked for is in Attributes as "SAN:upn=...".
    const certificate = (d) => { const san = /san:([^\r\n]+)/i.exec(d.Attributes || ""), kind = /CertificateTemplate:([^\r\n]+)/i.exec(d.Attributes || ""); return { what: san ? "Certificate given out in another name" : "Certificate given out", who: d.Requester || "", detail: list(san && "for " + san[1].trim(), kind && "template " + kind[1].trim(), has(d.RequestId) && "request " + d.RequestId, has(d.Subject) && d.Subject) }; };
    const networkPolicy = (ok) => (d) => ({ what: ok ? "Signed in through the network policy server" : "Failed to sign in (network policy server)", who: account(d.SubjectDomainName, d.SubjectUserName), detail: line(!ok && has(d.Reason) && flat(d.Reason).slice(0, 120), has(d.CallingStationID) && "from " + d.CallingStationID, has(d.ClientIPAddress) && "through " + d.ClientIPAddress) });

    // 7040: how a service starts was changed. Kept for the ones that protect, record or restore.
    const GUARDS = /defender|antimalware|\bsense\b|firewall|event ?log|sysmon|volume shadow|backup|system restore|security (?:center|health)|veeam/i;
    const guardChanged = (d, e) => (/disabled/i.test(d.param3) && GUARDS.test(d.param1 + " " + d.param4) ? { what: "Protection or recovery service turned off", who: owner(e.sid), detail: d.param1 + ": was " + d.param2 + ", now " + d.param3 } : null);
    const FIREWALL = "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall";
    // The settings and profiles as numbers: type 1 is whether the firewall is on; its value is four bytes.
    const firewallSetting = (d) => (String(d.SettingType) === "1" && /^0*$/.test(String(d.SettingValue || "").replace(/^0x/i, "")) ? { what: "Windows Firewall turned off", who: owner(d.ModifyingUser), path: has(d.ModifyingApplication) ? d.ModifyingApplication : "", detail: "" } : null);
    // Windows, its Store apps and installers add rules all day. One for incoming traffic, added by a command or for a
    // program out of its place, is worth a line.
    const BY_COMMAND = /\\(?:netsh|powershell|pwsh|wmiprvse|cmd)\.exe$/i, HAND_MADE = /\\(?:users|programdata|temp|perflogs|windows\\temp)\\/i;
    const firewallRule = (d) => (String(d.Direction) === "1" && String(d.Action) !== "2" && (BY_COMMAND.test(d.ModifyingApplication) || (HAND_MADE.test(d.ApplicationPath) && !/\\appdata\\local\\(?:microsoft|programs)\\/i.test(d.ApplicationPath)))
      ? { what: "Firewall opened to let something in", who: owner(d.ModifyingUser), path: has(d.ApplicationPath) && /[\\/]/.test(d.ApplicationPath) ? d.ApplicationPath : "", detail: list(d.RuleName, has(d.LocalPorts) && d.LocalPorts !== "*" && "port " + d.LocalPorts, has(d.ModifyingApplication) && "added by " + d.ModifyingApplication) } : null);
    // 5861: a WMI subscription that stays. Two come with Windows: SCM Event Log and, on some makers' machines, BVT.
    const WMI_OWN = /SCM Event Log (?:Filter|Consumer)|BVT(?:Filter|Consumer)/i;
    const wmiStays = (d) => (WMI_OWN.test(d.ESS + " " + d.CONSUMER) ? null : { what: "WMI set to run something by itself", command: String(d.PossibleCause || "").slice(0, 4000), detail: list(d.CONSUMER, has(d.ESS) && "when " + d.ESS, d.Namespace) });
    const remoteShell = (what, out) => (d, e) => { const to = String(d.connection || "").split("/")[0]; return out && (!to || /^(?:localhost|127\.|\[?::1)/i.test(to)) ? null : isMachine(owner(e.sid)) ? null : { what, who: owner(e.sid), detail: out ? "To " + to : flat(d.resourceUri || d.ResourceUri || "").split("/").pop() }; };
    // The Remote Desktop gateway: who came through it, from where, to which machine, and how much was carried.
    const gateway = (what) => (d) => ({ what, who: d.Username || "", detail: line("from " + address(String(d.IpAddress || "").replace(/:\d+$/, "")), has(d.Resource) && "to " + d.Resource, has(d.SessionDuration) && "for " + d.SessionDuration + " seconds", has(d.BytesReceived) && count(d.BytesReceived) + " bytes in and " + count(d.BytesTransfered || d.BytesTransferred || 0) + " out", has(d.ErrorCode) && d.ErrorCode !== "0" && "error " + d.ErrorCode) });
    // 325 to 327: the database engine made, opened or closed a file. A copy of ntds.dit has every hash in the domain.
    function databaseUsed(what) {
      return (d) => {
        const file = Object.values(d).find((v) => /\\ntds[^\\]*\.dit$|\\[^\\]*\.dit$/i.test(String(v)));
        return file && !/^(?:[a-z]:)?\\windows\\ntds\\ntds\.dit$/i.test(file) && !/^\\\\\?\\(?:globalroot|volume)/i.test(file) ? { what, path: file, detail: "The database engine wrote this down, whatever made the copy" } : null;
      };
    }
    const SQL = /^MSSQL(?:SERVER|\$)/i, sqlAt = (v) => { const m = /CLIENT: ([^\]]+)/i.exec(v || ""); return m && !/local machine/i.test(m[1]) ? address(m[1].trim()) : ""; };
    const sqlSetting = (d, e) => (SQL.test(e.provider) && /^(?:xp_cmdshell|Ole Automation Procedures|clr enabled|external scripts enabled|Ad Hoc Distributed Queries)$/i.test(String(d[0]).trim()) && String(d[2]).trim() === "1" && String(d[1]).trim() !== "1" ? { what: "SQL Server allowed to run other programs", detail: String(d[0]).trim() + " turned on" } : null);
    const sqlBlocked = (d, e) => (SQL.test(e.provider) && /\bxp_cmdshell\b/i.test(String(d[1] || d[2] || "")) ? { what: "SQL Server blocked xp_cmdshell", detail: "xp_cmdshell blocked because it is turned off" } : null);
    const sqlFailed = (d, e) => (SQL.test(e.provider) ? { what: "Failed to sign in (SQL Server)", who: String(d[0] || ""), detail: line(flat(d[1]).replace(/^Reason: /i, "").replace(/\.\s*$/, "").slice(0, 120), sqlAt(d[2]) && "from " + sqlAt(d[2])) } : null);
    const remoteMsi = (d, e) => { const url = String(d[0] || "").trim(); return /^https?:\/\//i.test(url) ? { what: "Installer package loaded from a web address", who: owner(e.sid), detail: url } : null; };
    const exitMonitor = (d, e) => { const watched = String(d.param1 || d[0] || "").trim(), by = String(d.param2 || d[1] || "").trim(); return /(?:^|\\)lsass\.exe$/i.test(watched) ? { what: "Windows was told to watch lsass.exe exit", who: owner(e.sid), path: by, detail: line("watched " + watched, by && "using " + by) } : null; };
    // ScreenConnect's own service writes in the Application log who joined, and what was run or sent.
    const CONNECT = /^ScreenConnect(?: Client| Security Manager)?\b/i;
    const connect = (what) => (d, e) => (CONNECT.test(e.provider) ? { what, detail: flat(Object.values(d).join(" ")).slice(0, 280) } : null);
    // The Exchange log of management commands. A web address to export a mailbox to, or a new virtual directory, is how
    // the well-known attacks left a web shell.
    const MAIL = /^(?:New-MailboxExportRequest|New-ManagementRoleAssignment|Set-(?:Oab|Owa|Ecp|WebServices|ActiveSync)VirtualDirectory|New-(?:Oab|Owa|Ecp)VirtualDirectory|New-(?:Inbox|Transport)Rule|Set-(?:Inbox|Transport)Rule|Add-MailboxPermission|Add-RecipientPermission|Remove-MailboxExportRequest|New-ExchangeCertificate|Install-TransportAgent|Enable-TransportAgent)$/i;
    const mailCommand = (d) => { const name = String(d[0] || "").trim(); return MAIL.test(name) ? { what: "Exchange management command worth reading", who: String(d[2] || ""), command: (name + " " + flat(d[1])).slice(0, 4000), detail: name } : null; };
    // Sysmon: a program opened the one that holds passwords, with rights to read its memory.
    const HELD = /\\(?:windows\\(?:system32|syswow64)\\(?:wbem\\)?(?:svchost|wininit|csrss|services|lsm|wmiprvse|msiexec|taskmgr)|program files(?: \(x86\))?\\[^:]*|programdata\\microsoft\\windows defender\\[^:]*)\.exe$/i;
    const lsassRead = (d) => (/\\lsass\.exe$/i.test(d.TargetImage) && (parseInt(d.GrantedAccess, 16) || 0) & 0x10 && !HELD.test(d.SourceImage || "") ? { what: "A program read the memory that holds passwords", who: d.SourceUser || "", path: d.SourceImage || "", detail: "Opened lsass.exe with access " + d.GrantedAccess } : null);
    const timeChanged = (d) => { const was = Date.parse(String(d.PreviousCreationUtcTime).replace(" ", "T") + "Z"), now = Date.parse(String(d.CreationUtcTime).replace(" ", "T") + "Z"); return was - now > 86400000 ? { what: "File given an older creation time", who: d.User || "", path: d.TargetFilename || "", detail: line("from " + d.PreviousCreationUtcTime + " to " + d.CreationUtcTime, has(d.Image) && "by " + d.Image) } : null; };
    const threadMade = (d) => (has(d.TargetImage) && !/\\windows\\system32\\(?:csrss|wininit|winlogon|services|svchost|wbem\\wmiprvse)\.exe$/i.test(d.SourceImage || "") ? { what: "A program started code inside another", who: d.SourceUser || "", path: d.SourceImage || "", detail: "Inside " + d.TargetImage } : null);
    const sysmonWmi = (what) => (d) => (WMI_OWN.test(list(d.Name, d.Consumer, d.Filter)) ? null : { what, who: d.User || "", command: has(d.Destination) ? d.Destination : has(d.Query) ? d.Query : "", detail: list(d.Name, d.Type, d.Consumer, d.Filter) });
    const tampered = (d) => ({ what: "A running program's code was swapped", who: d.User || "", path: d.Image || "", detail: d.Type || "" });
    // Sysmon writes the hash of the whole file beside a program or driver that starts, and a file that is made or deleted. Each
    // file is noted once for each of these, however often it happened, for the worker to hold against its list of known drivers.
    // In a log that several computers can have written, it is noted for each of them.
    const HASHED = { 1: ["started", "Image"], 6: ["loaded", "ImageLoaded"], 23: ["deleted", "TargetFilename"], 26: ["deleted", "TargetFilename"], 29: ["made", "TargetFilename"] }, MOST_HASHED = 100000;
    const hashed = (d, e, memory) => {
      const [how, at] = HASHED[e.id], sha1 = (/(?:^|,)\s?SHA1=([0-9a-f]{40})(?![0-9a-f])/i.exec(String(d.Hashes || "").slice(0, 400)) || [])[1], path = String(d[at] || "").slice(0, 2000);
      if (!memory.hashes || !sha1 || !has(path) || !(e.t > 0)) return null;
      const key = [how, sha1, path, memory.apart ? e.computer : ""].join("|").toLowerCase(), one = memory.hashes.get(key);
      if (one) { one.count++; one.first = Math.min(one.first, e.t); one.last = Math.max(one.last, e.t); }
      else if (memory.hashes.size < MOST_HASHED) memory.hashes.set(key, { sha1: sha1.toLowerCase(), path, how, computer: e.computer, channel: e.channel, who: String(d.User || "").slice(0, 300), first: e.t, last: e.t, count: 1, id: e.id,
        detail: how === "loaded" ? (d.Signed === "false" ? "not signed" : has(d.Signature) ? "signed by " + flat(d.Signature).slice(0, 100) : "") : how !== "started" && has(d.Image) ? "by " + flat(d.Image).slice(0, 200) : "" });
      else memory.unhashed = true;
      return null; // not a line on the time line by itself
    };
    // A program library the DNS server loads as itself, which on a domain controller is SYSTEM.
    const dnsServer = (d, e) => (/serverlevelplugindll/i.test(d.Setting || d.PropertyKey || "") && has(d.NewValue) ? { what: "DNS server told to load a plug-in", who: owner(e.sid), path: flat(d.NewValue), detail: "ServerLevelPluginDll" } : null);

    // Sysmon 17 and 18: a named pipe was made or opened. These are the names attack tools give theirs unless they are told
    // otherwise, from the Sigma rules (THREAT-DATA.md). Names that programs share by chance, such as "mojo", are left out.
    const TOOL_PIPES = [[/^\\(?:msse-[0-9a-f]+-server|postex_(?:ssh_)?[0-9a-f]+|msagent_[0-9a-f]+)$/i, "Cobalt Strike"], [/^\\(?:gruntsvc)$/i, "Covenant"], [/^\\(?:demon_pipe)$/i, "Havoc"], [/^\\(?:merlinpipe)$/i, "Merlin"],
      [/^\\(?:wceservicepipe|cachedump\w*|lsadump\w*|gsecdump\w*|hashdump\w*)$/i, "a tool that takes passwords"], [/^\\coerced\\/i, "a tool that turns a service into SYSTEM"], [/^\\(?:remcom_\w+|csexec\w*|paexec\w*|ahexec)/i, "a tool that runs commands from another computer"]];
    const pipeUsed = (what) => (d) => { const name = String(d.PipeName || "").slice(0, 300), tool = TOOL_PIPES.find(([rx]) => rx.test(name)); return tool ? { what, who: d.User || "", path: has(d.Image) ? d.Image : "", detail: `${name}, a name used by ${tool[1]}` } : null; };
    // Sysmon 12 and 13: high-signal registry changes (UAC hijacks and defense settings turned off).
    const SYSMON_UAC_REG = /^(?:HKU|HKCU)\\.*(?:(?:_classes|\\software\\classes)\\(?:mscfile|ms-settings|exefile|folder|launcher\.systemsettings|appx[a-z0-9]+)\\shell\\(?:open|runas)\\command(?:\\(?:delegateexecute|isolatedcommand|\(default\)))?$|\\(?:volatile )?environment\\(?:windir|systemroot)$|\\software\\microsoft\\windows\\currentversion\\app paths\\control\.exe(?:\\|$))/i;
    const SYSMON_DEF_REG = /\\(?:policies\\system\\enablelua|powershell\\scriptblocklogging\\enablescriptblocklogging|session manager\\environment\\__pslockdownpolicy)$/i;
    const SYSMON_PERS_REG = /\\windows nt\\currentversion\\winlogon\\(?:shell|userinit)$|\\explorer\\user shell folders\\(?:common )?startup$|\\currentversion\\run\\(?:\(default\))?$/i;
    const SYSMON_SAM_F = /^hklm\\sam\\sam\\domains\\account\\users\\[0-9a-f]{8}\\f$/i;
    const ZERO_VAL = /^(?:dword \(0x0+\)|0x0+|0)$/i;
    function sysmonReg(d, e) {
      const target = String(d.TargetObject || "").trim(), val = String(d.Details || "").trim(), type = String(d.EventType || "").trim(), img = has(d.Image) ? String(d.Image).trim() : "";
      if (!target) return null;
      if (e.id === 13 && SYSMON_UAC_REG.test(target)) {
        if (/\\delegateexecute$/i.test(target) && val && !/^\(empty\)$/i.test(val)) return null;
        if (/\\folder\\shell\\(?:open|runas)\\command(?:\\\(default\))?$/i.test(target) && /^c:\\program files(?: \(x86\))?\\/i.test(img) && program(val).toLowerCase() === img.toLowerCase()) return null;
        return { what: "User Account Control registry hijack written", who: d.User || "", path: img, command: val, detail: line(target, has(val) && "set to " + flat(val).slice(0, 140)), as: "sysmon-uac" };
      }
      if (SYSMON_DEF_REG.test(target) && ((e.id === 13 && ZERO_VAL.test(val)) || (e.id === 12 && /^delete/i.test(type)))) {
        if (e.id === 12 && /\\enablescriptblocklogging$/i.test(target) && /^c:\\windows\\system32\\svchost\.exe$/i.test(img)) return null;
        return { what: "A Windows protection setting was turned off", who: d.User || "", path: img, detail: line(target, e.id === 12 ? type : "set to " + val), as: "sysmon-def-off" };
      }
      if (e.id === 13 && SYSMON_PERS_REG.test(target)) {
        if (/\\winlogon\\shell$/i.test(target) && /^explorer\.exe$/i.test(val)) return null;
        if (/\\winlogon\\userinit$/i.test(target) && /^(?:c:\\windows\\system32\\)?userinit\.exe,?$/i.test(val)) return null;
        if (/\\user shell folders\\startup$/i.test(target) && /^%userprofile%\\appdata\\roaming\\microsoft\\windows\\start menu\\programs\\startup$/i.test(val)) return null;
        if (/\\user shell folders\\common startup$/i.test(target) && /^%(?:allusersprofile|programdata)%\\microsoft\\windows\\start menu\\programs\\startup$/i.test(val)) return null;
        return { what: "Persistence registry value changed", who: d.User || "", path: img, command: val, detail: line(target, has(val) && "set to " + flat(val).slice(0, 140)), as: "sysmon-persist" };
      }
      if (e.id === 13 && SYSMON_SAM_F.test(target) && !/^c:\\windows\\system32\\lsass\.exe$/i.test(img)) {
        return { what: "Local account SAM record changed outside lsass.exe", who: d.User || "", path: img, detail: target, as: "sysmon-persist" };
      }
      return null;
    }
    // Windows checks each driver and library before it loads. 3021 to 3023 are drivers whose maker's right to sign was taken
    // back; 3077 is one stopped by a policy, and Microsoft's list of drivers that attackers bring with them is such a policy.
    const driver = (what) => (d) => { const file = String(d.FileNameBuffer || d["File Name"] || d.FileName || Object.values(d).find((v) => /\.sys$/i.test(String(v))) || "").slice(0, 1000); return /\.sys$/i.test(file) ? { what, path: file, detail: has(d.PolicyName) ? "By the policy " + d.PolicyName : "" } : null; };
    // Defender 1121 and 1122: a rule about behaviour, not about a file, stopped something or would have. Named by number.
    const RULES = { "56a863a9": "writing a driver with a known weakness", "7674ba52": "Adobe Reader starting another program", "d4f940ab": "an Office program starting another program", "9e6c4e1f": "reading the memory that holds passwords", "be9ba2d9": "a program run from an email",
      "01443614": "a program that few others have", "5beb7efe": "a script written to hide what it does", "d3e037e1": "a script running something it downloaded", "3b576869": "an Office program writing a program", "75668c1f": "an Office program putting code into another", "26190899": "Outlook or Teams starting another program",
      "e6db77e5": "WMI set to run something by itself", "d1e49aac": "a program started by PsExec or WMI", "33ddedf1": "a restart into Safe Mode", "b2b3f03d": "an unsigned program run from a USB drive", "c0033c00": "a copied or renamed Windows tool", "a8f5898e": "a web shell written to a server", "92e97fa1": "an Office macro calling Windows directly", "c1db55ab": "something that behaves like ransomware" };
    // The one about passwords is set off all day by programs that only look at the list of what is running.
    const ORDINARY_READ = /^(?:[a-z]:\\)?(?:program files(?: \(x86\))?|windows)\\(?!temp\\|tasks\\)/i;
    const defenderRule = (what) => (d) => {
      const rule = RULES[String(d.ID || d["Rule ID"] || "").replace(/[{}]/g, "").slice(0, 8).toLowerCase()], by = String(d["Process Name"] || "");
      if (!rule || (rule.endsWith("holds passwords") && ORDINARY_READ.test(by))) return null;
      return { what, who: has(d.User) ? d.User : "", path: has(d.Path) ? d.Path : by, command: has(d["Target Commandline"]) ? d["Target Commandline"] : "", detail: line(rule, by && has(d.Path) && "by " + by) };
    };

    // One row for each event worth a line on the time line: the log it is in (its channel), its number, the
    // provider when the number alone is not enough ("" for any), the kind, and a function that is given the
    // event's named values and the event, and says what happened or returns null to leave it out. To add an
    // event, add a row.
    const LSM = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational", DEFENDER = "Microsoft-Windows-Windows Defender/Operational";
    const SYSMON = "Microsoft-Windows-Sysmon/Operational", SCM = "Service Control Manager", KERNEL = "Microsoft-Windows-Kernel-General";
    const TABLE = [
      ["Security", 4624, "", "logon", signedIn],
      ["Security", 4625, "", "logon-failed", signInFailed],
      ["Security", 4648, "", "logon-as", signedInAs],
      ["Security", 4720, "", "account", accountChange("Account created")],
      ["Security", 4722, "", "account", accountChange("Account enabled")],
      ["Security", 4724, "", "account", accountChange("Account password reset")],
      ["Security", 4726, "", "account", accountChange("Account deleted")],
      ["Security", [4728, 4732, 4756], "", "group", addedToGroup],
      ["Security", 1102, "", "log-cleared", (d) => ({ what: "Security log cleared", who: subject(d) })],
      ["Security", 4688, "", "process", programStarted],
      ["Security", 4698, "", "task", taskSet("Scheduled task created")],
      ["Security", 4702, "", "task", taskSet("Scheduled task changed")],
      ["Security", 4697, "", "service-installed", serviceAudited],
      ["Security", 5140, "", "share", shareOpened],
      ["Security", 4616, "", "clock", clockSet],
      ["Security", 4662, "", "directory-copy", directoryUsed],
      ["Security", 4699, "", "task-deleted", taskDeleted],
      ["Security", 4719, "", "audit-policy", auditPolicy],
      ["Security", 4725, "", "account", accountChange("Account disabled")],
      ["Security", [4729, 4733, 4757], "", "group", removedFromGroup],
      ["Security", 4740, "", "lockout", lockedOut],
      ["Security", 4741, "", "computer-account", madeComputer],
      ["Security", 4742, "", "anon-computer-pw", anonComputerPassword],
      ["Security", 4765, "", "sid-history", sidHistory],
      ["Security", 4794, "", "dsrm-password", dsrmPassword],
      ["Security", 4826, "", "boot-options", bootOptions],
      ["Security", 4768, "", "ticket", ticketAsked],
      ["Security", 4769, "", "ticket", serviceTicket],
      ["Security", 4771, "", "logon-failed", kerberosFailed],
      ["Security", 4776, "", "logon-failed", ntlmFailed],
      ["Security", 4778, "", "rdp-in", windowMoved("Remote Desktop session reconnected")],
      ["Security", 4779, "", "rdp-in", windowMoved("Remote Desktop session disconnected")],
      ["Security", 4781, "", "account", renamed],
      ["Security", 4887, "", "certificate", certificate],
      ["Security", 5136, "", "directory", directoryChanged],
      ["Security", 5137, "", "directory", directoryMade],
      ["Security", 5145, "", "share-file", shareFile],
      ["Security", 6272, "", "gateway", networkPolicy(true)],
      ["Security", 6273, "", "logon-failed", networkPolicy(false)],
      ["System", 7045, SCM, "service-installed", serviceInstalled],
      ["System", 104, "Microsoft-Windows-Eventlog", "log-cleared", logCleared],
      ["System", 6005, "EventLog", "power", say("Computer started", "The event log service started")],
      ["System", 6006, "EventLog", "power", say("Computer shut down", "The event log service stopped")],
      ["System", 1074, "User32", "power", shutdownAsked],
      ["System", 12, KERNEL, "power", windowsStarted],
      ["System", 13, KERNEL, "power", say("Computer shut down", "Windows shut down")],
      ["System", 7036, SCM, "service-stopped", guardStopped],
      ["System", 7040, SCM, "service-stopped", guardChanged],
      ["Application", 325, "ESENT", "database-copy", databaseUsed("Copy of a directory database made")],
      ["Application", 326, "ESENT", "database-copy", databaseUsed("Copy of a directory database opened")],
      ["Application", 327, "ESENT", "database-copy", databaseUsed("Copy of a directory database closed")],
      ["Application", 15457, "", "sql-setting", sqlSetting],
      ["Application", 15281, "", "sql-blocked", sqlBlocked],
      ["Application", 18456, "", "logon-failed", sqlFailed],
      ["Application", [1040, 1042], "MsiInstaller", "remote-msi", remoteMsi],
      ["Application", 3001, "Microsoft-Windows-ProcessExitMonitor", "lsass-exit", exitMonitor],
      ["Application", 100, "", "remote-session", connect("ScreenConnect: someone came in")],
      ["Application", 101, "", "remote-session", connect("ScreenConnect: someone left")],
      ["Application", 200, "", "remote-session", connect("ScreenConnect: a command was run")],
      ["Application", 201, "", "remote-session", connect("ScreenConnect: a file transfer")],
      [LSM, 21, "", "rdp-in", session("Remote Desktop session started", true)],
      [LSM, 22, "", "rdp-in", session("Remote Desktop session ready", true)],
      [LSM, 23, "", "rdp-in", sessionOver],
      [LSM, 24, "", "rdp-in", session("Remote Desktop session disconnected", false)],
      [LSM, 25, "", "rdp-in", session("Remote Desktop session reconnected", true)],
      ["Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational", 1149, "", "rdp-in", rdpAccepted],
      ["Microsoft-Windows-TerminalServices-RDPClient/Operational", 1024, "", "rdp-out", rdpOut("Remote Desktop connection to another computer started")],
      ["Microsoft-Windows-TerminalServices-RDPClient/Operational", 1102, "", "rdp-out", rdpOut("Remote Desktop connected to another computer")],
      ["Microsoft-Windows-PowerShell/Operational", 4104, "", "powershell", scriptBlock],
      ["PowerShellCore/Operational", 4104, "", "powershell", scriptBlock],
      ["Windows PowerShell", [400, 600], "", "powershell", hostStarted],
      [DEFENDER, 1116, "", "defender-found", threat("Defender found a threat")],
      [DEFENDER, 1117, "", "defender-found", threat("Defender acted on a threat")],
      [DEFENDER, 1118, "", "defender-found", threat("Defender could not act on a threat")],
      [DEFENDER, 1119, "", "defender-found", threat("Defender could not act on a threat")],
      [DEFENDER, 5001, "", "defender-off", say("Defender real-time protection turned off")],
      [DEFENDER, 5010, "", "defender-off", say("Defender spyware scanning turned off")],
      [DEFENDER, 5012, "", "defender-off", say("Defender virus scanning turned off")],
      [DEFENDER, 5007, "", "defender-exclusion", exclusion],
      [DEFENDER, 1121, "", "defender-rule", defenderRule("Defender blocked something by its behaviour")],
      [DEFENDER, 1122, "", "defender-rule", defenderRule("Defender would have blocked something by its behaviour")],
      ["Microsoft-Windows-CodeIntegrity/Operational", [3021, 3022], "", "driver-check", driver("Driver loaded although its signature was taken back")],
      ["Microsoft-Windows-CodeIntegrity/Operational", 3023, "", "driver-check", driver("Driver stopped because its signature was taken back")],
      ["Microsoft-Windows-CodeIntegrity/Operational", 3077, "", "driver-check", driver("Driver stopped by a policy")],
      ["Microsoft-Windows-TaskScheduler/Operational", 106, "", "task", (d) => ({ what: "Scheduled task registered", who: has(d.UserContext) ? d.UserContext : "", detail: d.TaskName || "" })],
      ["Microsoft-Windows-TaskScheduler/Operational", 200, "", "task-ran", (d) => ({ what: "Scheduled task started a program", path: d.ActionName || "", detail: d.TaskName || "" })],
      ["Microsoft-Windows-TaskScheduler/Operational", 141, "", "task-deleted", taskDeleted],
      ["Microsoft-Windows-Bits-Client/Operational", 59, "", "download", (d, e) => (has(d.url) ? { what: "Background download started", who: owner(e.sid), detail: d.url } : null)],
      [SYSMON, 1, "", "process", sysmonStart],
      [SYSMON, [1, 6, 23, 26, 29], "", "hashed", hashed],
      [SYSMON, 3, "", "connection", sysmonNet],
      [SYSMON, 11, "", "file-made", sysmonFile],
      [SYSMON, 22, "", "dns", sysmonDns],
      [SYSMON, 2, "", "time-changed", timeChanged],
      [SYSMON, 8, "", "injected", threadMade],
      [SYSMON, 10, "", "memory-read", lsassRead],
      [SYSMON, 19, "", "wmi", sysmonWmi("WMI filter added")],
      [SYSMON, 20, "", "wmi", sysmonWmi("WMI consumer added")],
      [SYSMON, 21, "", "wmi", sysmonWmi("WMI filter tied to a consumer")],
      [SYSMON, 25, "", "injected", tampered],
      [SYSMON, 17, "", "tool-pipe", pipeUsed("A pipe with an attack tool's name was made")],
      [SYSMON, 18, "", "tool-pipe", pipeUsed("A pipe with an attack tool's name was opened")],
      [SYSMON, [12, 13], "", "sysmon-reg", sysmonReg],
      ["Microsoft-Windows-WMI-Activity/Operational", 5861, "", "wmi", wmiStays],
      ["Microsoft-Windows-WinRM/Operational", 6, "", "remote-shell", remoteShell("Remote PowerShell or WinRM to another computer", true)],
      ["Microsoft-Windows-WinRM/Operational", 91, "", "remote-shell", remoteShell("Remote PowerShell or WinRM shell opened here", false)],
      ["Microsoft-Windows-TerminalServices-Gateway/Operational", 302, "", "gateway", gateway("Came through the Remote Desktop gateway")],
      ["Microsoft-Windows-TerminalServices-Gateway/Operational", 303, "", "gateway", gateway("Left the Remote Desktop gateway")],
      ["Microsoft-Windows-TerminalServices-Gateway/Operational", [201, 301, 304], "", "logon-failed", gateway("Failed to sign in (Remote Desktop gateway)")],
      [FIREWALL, [2003, 2082], "", "firewall", firewallSetting],
      [FIREWALL, [2004, 2071, 2097], "", "firewall", firewallRule],
      ["Microsoft-Windows-Backup", 524, "", "backup", say("The system's backup catalogue was deleted")],
      ["Application", 524, "Microsoft-Windows-Backup", "backup", say("The system's backup catalogue was deleted")],
      ["System", 524, "Microsoft-Windows-Backup", "backup", say("The system's backup catalogue was deleted")],
      ["Microsoft-Windows-DNSServer/Audit", 541, "", "dns-server", dnsServer],
      ["MSExchange Management", [1, 6], "", "mail-command", mailCommand],
    ];
    const BY_CHANNEL = new Map();
    for (const [channel, ids, provider, kind, make] of TABLE) {
      const key = channel.toLowerCase(), rows = BY_CHANNEL.get(key) || BY_CHANNEL.set(key, new Map()).get(key);
      for (const id of [].concat(ids)) (rows.get(id) || rows.set(id, []).get(id)).push({ provider: provider.toLowerCase(), kind, make });
    }
    // Plain names for the logs people ask about. Any other is its channel and "event log".
    const LOGS = { security: "Security event log", system: "System event log", application: "Application event log", setup: "Setup event log",
      "windows powershell": "Windows PowerShell event log", "microsoft-windows-powershell/operational": "PowerShell script event log",
      "microsoft-windows-terminalservices-localsessionmanager/operational": "Remote Desktop sessions event log",
      "microsoft-windows-terminalservices-remoteconnectionmanager/operational": "Remote Desktop connections event log",
      "microsoft-windows-terminalservices-rdpclient/operational": "Remote Desktop client event log",
      "microsoft-windows-windows defender/operational": "Windows Defender event log", "microsoft-windows-taskscheduler/operational": "Task Scheduler event log",
      "microsoft-windows-bits-client/operational": "Background downloads (BITS) event log", "microsoft-windows-sysmon/operational": "Sysmon event log",
      "microsoft-windows-wmi-activity/operational": "WMI event log", "microsoft-windows-winrm/operational": "Remote management (WinRM) event log", "microsoft-windows-terminalservices-gateway/operational": "Remote Desktop gateway event log",
      "microsoft-windows-windows firewall with advanced security/firewall": "Windows Firewall event log", "microsoft-windows-dnsserver/audit": "DNS server event log", "msexchange management": "Exchange management event log", "microsoft-windows-backup": "Windows Backup event log", "microsoft-windows-codeintegrity/operational": "Code Integrity event log" };
    const logName = (channel) => (channel ? LOGS[channel.toLowerCase()] || channel + " event log" : "Windows event log");
    const count = (n) => String(n).replace(/\B(?=(\d{3})+$)/g, ",");

    // ---- reading

    // each, when given, gets every event with its values. note, when given, gets every event as it was before its
    // values were read, and nothing else is made of it: that is how look() finds its way round a log.
    function log(where, each, note) {
      const fileName = (where && where.name) || "the event log", apart = !!(where && where.apart), numbered = apart || !!(where && where.numbered); // apart: the name does not say whose log it is, or which. numbered: another file can have the same events
      const carry = new Uint8Array(CHUNK), codes = new Uint16Array(32);
      const names = new Map(), templates = new Map();              // of the block being read, by where they are in it
      const vAt = new Int32Array(VALUES), vLen = new Int32Array(VALUES), vType = new Uint8Array(VALUES); // the values an event gives its template
      const el = new Array(DEEP + 1), as = new Array(DEEP + 1), body = new Array(DEEP + 1), many = new Array(DEEP + 1), kids = new Uint8Array(DEEP + 1);
      const channels = new Map(), spans = new Map(), origins = new Map(), machines = new Set(), met = new Map(), events = []; // channels: how often each has each event number
      const memory = { sessions: new Map(), blocks: new Map(), hosts: new Map(), ready: new Set(), late: [], hashes: new Map(), createdUsers: new Set(), dollarLogons: [], apart }; // what one event needs to know of another
      let b = carry, size = 0;                                       // the block being read and how much of it there is
      let stage = 0, need = 44, have = 0, headSize = 4096;           // 0 the header, 1 the blocks, 2 not an event log
      let records = 0, oldest = 0, newest = 0, damaged = 0, unread = 0, cut = false, dropped = 0;
      let spent = 0, compiled = 0;                                   // the work done on the block being read, and the bytes of templates read
      let lastChannel = null, lastRows = null, span = null, ids = null;
      let sent = false, own = true;                                  // events were sent here from another computer, with their words; every event has the number it was given when it was written
      let blockAt = 0, loaded = -1, everything = false, sys = null;  // where the block is in the file; for again(): the block it has open, read every value, and the System part
      // The event being read.
      let rProvider, rChannel, rComputer, rSid, rId, rNumber, rLevel, rT, rFrac, rWords, pairs, depth, part, attr, attrText, attrGone, stop, work;

      const u16 = (o) => b[o] | b[o + 1] << 8;
      const u32 = (o) => (b[o] | b[o + 1] << 8 | b[o + 2] << 16 | b[o + 3] << 24) >>> 0;
      const magic = (o, word) => { for (let i = 0; i < 8; i++) if (b[o + i] !== (i < 7 ? word.charCodeAt(i) : 0)) return false; return true; };

      // UTF-16 text, up to the first zero.
      function wide(at, len) {
        const end = at + (len & ~1);
        if (len <= 0) return "";
        if (at < 0 || end > size) throw BAD;
        if (len <= 64) {
          let n = 0;
          for (let i = at; i < end; i += 2) { const c = b[i] | b[i + 1] << 8; if (!c) break; codes[n++] = c; }
          return n === 32 ? String.fromCharCode.apply(null, codes) : String.fromCharCode.apply(null, codes.subarray(0, n));
        }
        let stopAt = at;
        while (stopAt < end && (b[stopAt] || b[stopAt + 1])) stopAt += 2;
        return utf16.decode(b.subarray(at, stopAt));
      }
      function ansi(at, len) {
        if (at < 0 || at + len > size) throw BAD;
        let s = "";
        for (let i = at; i < at + len && b[i]; i++) s += String.fromCharCode(b[i]);
        return s;
      }
      const two = (n) => (n < 10 ? "0" : "") + n;
      const hexOf = (at, len) => { let s = ""; for (let i = at; i < at + len; i++) s += (b[i] < 16 ? "0" : "") + b[i].toString(16); return s; };
      function big(at, signed) {
        const lo = u32(at), hi = u32(at + 4);
        if (hi < 0x200000 && !(signed && hi & 0x80000000)) return String(hi * 4294967296 + lo);
        const v = (BigInt(hi) << 32n) | BigInt(lo);
        return String(signed ? BigInt.asIntN(64, v) : v);
      }
      // A Windows time is 100 nanosecond steps since 1601. Seconds since 1970, and what is left over.
      function seconds(at) {
        const lo = u32(at), hi = u32(at + 4), rest = hi * 4967296 + lo; // 2^32 is 429 * 10^7 + 4,967,296
        return [hi * 429 + Math.floor(rest / 1e7) - 11644473600, rest % 1e7];
      }
      function stamp(at) {
        const [t, frac] = seconds(at);
        if (t > 0 && t < 4102444800) { rT = t; rFrac = frac; }
      }
      function when(at) {
        const [t, frac] = seconds(at), d = new Date(t * 1000);
        if (isNaN(d)) return "";
        return d.toISOString().slice(0, 19) + "." + String(frac).padStart(7, "0") + "Z";
      }
      function sid(at, len) {
        const n = b[at + 1];
        if (len < 8 || len < 8 + n * 4) return "";
        let s = "S-" + b[at] + "-" + (b[at + 2] * 1099511627776 + b[at + 3] * 4294967296 + (b[at + 4] << 24 >>> 0) + (b[at + 5] << 16 | b[at + 6] << 8 | b[at + 7]));
        for (let i = 0; i < n; i++) s += "-" + u32(at + 8 + i * 4);
        return s;
      }
      const guid = (at) => "{" + hexOf(at + 3, 1) + hexOf(at + 2, 1) + hexOf(at + 1, 1) + hexOf(at, 1) + "-" + hexOf(at + 5, 1) + hexOf(at + 4, 1) + "-" + hexOf(at + 7, 1) + hexOf(at + 6, 1) + "-" + hexOf(at + 8, 2) + "-" + hexOf(at + 10, 6) + "}";
      // A float as Windows writes it, which is C's %.7g or %.15g with three digits of exponent: 0.1, 1.234568e+008.
      function float(at, len) {
        const view = new DataView(b.buffer, b.byteOffset + at, len), v = len === 4 ? view.getFloat32(0, true) : view.getFloat64(0, true), digits = len === 4 ? 7 : 15;
        if (!isFinite(v) || !v) return String(v);
        const [shown, power] = v.toExponential(digits - 1).split("e");
        if (+power >= -4 && +power < digits) return String(+v.toPrecision(digits));
        return shown.replace(/\.?0+$/, "") + "e" + (+power < 0 ? "-" : "+") + String(Math.abs(+power)).padStart(3, "0");
      }

      // One value as Windows would write it in the event's XML.
      function text(type, at, len) {
        if (at < 0 || len < 0 || at + len > size || (work += len) > WORK) throw BAD;
        switch (type) {
          case 0x01: case 0x23: return wide(at, len);
          case 0x02: return ansi(at, len);
          case 0x03: return len < 1 ? "" : String(b[at] << 24 >> 24);
          case 0x04: return len < 1 ? "" : String(b[at]);
          case 0x05: return len < 2 ? "" : String(u16(at) << 16 >> 16);
          case 0x06: return len < 2 ? "" : String(u16(at));
          case 0x07: return len < 4 ? "" : String(u32(at) | 0);
          case 0x08: return len < 4 ? "" : String(u32(at));
          case 0x09: return len < 8 ? "" : big(at, true);
          case 0x0a: return len < 8 ? "" : big(at, false);
          case 0x0b: return len < 4 ? "" : float(at, 4);
          case 0x0c: return len < 8 ? "" : float(at, 8);
          case 0x0d: return len < 1 ? "" : (len >= 4 ? u32(at) : b[at]) ? "true" : "false";
          case 0x0e: return hexOf(at, len).toUpperCase();
          case 0x0f: return len < 16 ? "" : guid(at);
          case 0x10: case 0x14: case 0x15: return len >= 8 ? "0x" + (u32(at + 4) ? u32(at + 4).toString(16) + u32(at).toString(16).padStart(8, "0") : u32(at).toString(16)) : len >= 4 ? "0x" + u32(at).toString(16) : "";
          case 0x11: return len < 8 ? "" : when(at);
          case 0x12: return len < 16 ? "" : u16(at) + "-" + two(u16(at + 2)) + "-" + two(u16(at + 6)) + "T" + two(u16(at + 8)) + ":" + two(u16(at + 10)) + ":" + two(u16(at + 12)) + "." + String(u16(at + 14)).padStart(3, "0") + "0000Z";
          case 0x13: return sid(at, len);
          case 0x00: return "";
          default: return hexOf(at, Math.min(len, 4096)).toUpperCase();
        }
      }
      // A value that is several: text is one after another with a zero between, the rest are all one size.
      const WIDTH = { 3: 1, 4: 1, 5: 2, 6: 2, 7: 4, 8: 4, 9: 8, 10: 8, 11: 4, 12: 8, 13: 4, 15: 16, 17: 8, 18: 16, 20: 4, 21: 8 };
      function several(type, at, len) {
        const out = [];
        if (at < 0 || len < 0 || at + len > size || (work += len) > WORK) throw BAD;
        if (type === 1) {
          for (let p = at, from = at; p + 1 < at + len && out.length < 4096; p += 2) if (!(b[p] | b[p + 1])) { out.push(wide(from, p - from)); from = p + 2; } else if (p + 2 >= at + len) out.push(wide(from, p + 2 - from));
        } else if (type === 2) {
          for (let p = at, from = at; p < at + len && out.length < 4096; p++) if (!b[p]) { out.push(ansi(from, p - from)); from = p + 1; } else if (p + 1 === at + len) out.push(ansi(from, p + 1 - from));
        } else if (type === 0x13) {
          for (let p = at; p + 8 <= at + len && out.length < 4096; p += 8 + b[p + 1] * 4) out.push(sid(p, at + len - p));
        } else {
          const w = type === 0x10 ? (len % 8 ? 4 : 8) : WIDTH[type];
          if (!w) return [text(type, at, len)];
          for (let p = at; p + w <= at + len && out.length < 4096; p += w) out.push(text(type, p, w));
        }
        return out;
      }
      const whole = (type, at, len) => (len === 1 ? b[at] : len === 2 ? u16(at) : len === 4 ? u32(at) : len === 8 ? u32(at + 4) * 4294967296 + u32(at) : parseInt(text(type, at, len), 10));

      // A name from the block's table of names: where the next with the same hash is, the hash, the length, the text.
      function name(at) {
        let s = names.get(at);
        if (s !== undefined) return s;
        if (at < 512 || at + 8 > size) throw BAD;
        s = wide(at + 8, u16(at + 6) * 2);
        names.set(at, s);
        return s;
      }
      const pastName = (p) => p + 10 + u16(p + 6) * 2; // a name is written out where it is first used
      // Does an element's length, and its name after it, make sense at q?
      const fits = (q, end) => { const at = u32(q + 4); return q + 4 + u32(q) <= end && at >= 512 && at + 8 <= size; };

      // Binary XML from p to the token that ends it, as a list of steps [what, a, b] for run() to play.
      function compile(p, end, ops) {
        let open = 0;
        while (p < end) {
          const token = b[p];
          if (token & 0xb0) throw BAD;
          switch (token & 0x0f) {
            case 0x00: return p + 1;
            case 0x01: {
              // In a template an element starts with the number of the value it depends on, then its length.
              // Outside one the number is not there, and then the length read after it makes no sense.
              let q = p + 3, dep = u16(p + 1);
              if (!fits(q, end)) { q = p + 1; dep = 0xffff; if (!fits(q, end)) throw BAD; }
              const at = u32(q + 4);
              q += 8;
              if (at === q) q = pastName(q);
              ops.push(OPEN, name(at), dep === 0xffff ? -1 : dep);
              if (open < 2 && ops[ops.length - 2] === SENT) sent = true;
              p = token & 0x40 ? q + 4 : q; // then how long its attributes are, which the tokens say too
              if (++open > DEEP) throw BAD;
              break;
            }
            case 0x02: ops.push(CLOSE, 0, 0); p++; break;
            case 0x03: ops.push(EMPTY, 0, 0); p++; open--; break;
            case 0x04: ops.push(END, 0, 0); p++; open--; break;
            case 0x05: {
              const n = u16(p + 2) * 2;
              if (b[p + 1] !== 1 || p + 4 + n > end) throw BAD;
              ops.push(TEXT, wide(p + 4, n), 0);
              p += 4 + n;
              break;
            }
            case 0x06: case 0x09: case 0x0a: {
              const at = u32(p + 1), kind = token & 0x0f;
              p += 5;
              if (at === p) p = pastName(p);
              if (kind === 0x06) ops.push(ATTR, name(at), 0);
              else if (kind === 0x09) { const n = name(at); ops.push(TEXT, ENTITY[n] || "&" + n + ";", 0); } // &amp; and the like
              break;                                                                                       // 0x0a is a processing instruction: nothing to keep
            }
            case 0x07: {
              const n = u16(p + 1) * 2;
              if (p + 3 + n > end) throw BAD;
              ops.push(TEXT, wide(p + 3, n), 0);
              p += 3 + n;
              break;
            }
            case 0x08: ops.push(TEXT, String.fromCharCode(u16(p + 1)), 0); p += 3; break;
            case 0x0b: p += 3 + u16(p + 1) * 2; break;
            case 0x0d: case 0x0e: ops.push(SUB, u16(p + 1), (token & 0x0f) === 0x0e ? 1 : 0); p += 4; break;
            case 0x0f: p += 4; break;
            default: throw BAD; // a template inside a template is not something Windows writes
          }
          if (ops.length > 300000) throw BAD;
        }
        return p;
      }

      // A template: where the next with the same hash is, its id (16 bytes), its length, then binary XML.
      function template(at) {
        let ops = templates.get(at);
        if (ops) return ops;
        if (ops === null) throw BAD;
        templates.set(at, null); // until it has been read, so that a damaged one is not tried again for every event
        if (at < 512 || at + 24 > size) throw BAD;
        const end = at + 24 + u32(at + 20);
        if (end > size || (compiled += end - at) > CHUNK * 4) throw BAD; // a block's templates are in the block, so they are no longer than it
        ops = [];
        compile(at + 24, end, ops);
        templates.set(at, ops);
        return ops;
      }

      // One piece of binary XML: an event, or a value of an event that is XML itself.
      function fragment(p, end, base, level) {
        if (level > 16 || end > size || (work += 64) > WORK) throw BAD;
        while (p + 4 <= end && b[p] === 0x0f) p += 4;
        if (p >= end) return;
        if (b[p] === 0x0c) {
          if (p + 14 > end) throw BAD;
          const at = u32(p + 6);
          p += 10;
          const ops = template(at);
          if (at === p) p += 24 + u32(p + 20); // the template is written out here, the first time the block uses it
          if (p + 4 > end) throw BAD;
          const n = u32(p);
          let q = p + 4 + n * 4;
          if (n > 4096 || base + n > VALUES || q > end) throw BAD;
          for (let i = 0, d = p + 4; i < n; i++, d += 4) {
            const len = u16(d);
            vAt[base + i] = q; vLen[base + i] = len; vType[base + i] = b[d + 2];
            q += len;
          }
          if (q > end) throw BAD;
          run(ops, base, n, level);
        } else if ((b[p] & 0xbf) === 0x01) {
          const ops = [];
          work += end - p;
          compile(p, end, ops);
          run(ops, base, 0, level);
        } else throw BAD;
      }

      // Is this event one the table has a row for? Asked once its System part has been read.
      function rows(channel, id) {
        if (channel !== lastChannel) { lastChannel = channel; lastRows = BY_CHANNEL.get(channel.toLowerCase()) || null; }
        return lastRows === null ? undefined : lastRows.get(id);
      }
      function wanted() {
        if (pairs !== null) return true;
        if (note && !everything) { if (rId === 4104) pairs = []; else stop = true; return !stop; } // a PowerShell script says here whether it goes on in another event
        if (everything || each || rows(rChannel, rId)) { pairs = []; return true; }
        stop = true;
        return false;
      }
      // The few values of the System part that the reader keeps. s is text from the template, or null for a value.
      function system(s, type, at, len) {
        if (depth !== 3) return;
        const e = el[3];
        if (sys !== null) sys.push(attr === null ? e : e + " " + attr, s === null ? text(type, at, len) : s);
        if (attr === null) {
          if (e === "EventID") rId = s === null ? whole(type, at, len) : parseInt(s, 10);
          else if (e === "EventRecordID") rNumber = s === null ? whole(type, at, len) : parseInt(s, 10);
          else if (e === "Channel") rChannel = s === null ? text(type, at, len) : s;
          else if (e === "Computer") rComputer = s === null ? text(type, at, len) : s;
          else if (e === "Level") rLevel = s === null ? whole(type, at, len) : parseInt(s, 10);
        } else if (attr === "SystemTime") {
          if (e !== "TimeCreated") return;
          if (s === null && type === 0x11 && len >= 8) stamp(at);
          else { const t = Date.parse(s === null ? text(type, at, len) : s); if (t > 0 && t < 4102444800000) { rT = Math.floor(t / 1000); rFrac = (t % 1000) * 10000; } }
        } else if (attr === "Name") { if (e === "Provider") rProvider = s === null ? text(type, at, len) : s; }
        else if (attr === "UserID") { if (e === "Security") rSid = s === null ? text(type, at, len) : s; }
      }
      function attrEnd() {
        if (attr === null) return;
        if (pairs !== null && part > 1 && part < 5 && depth > 2 && !attrGone) {
          if (attr === "Name" && el[depth] === "Data") as[depth] = attrText;
          else if (attr !== "xmlns" && !attr.startsWith("xmlns:")) pairs.push(attr, attrText);
        }
        attr = null;
      }
      // An element has ended. One with no elements inside it is a value: <Data Name="x">, or <x> in UserData.
      function close() {
        if (depth <= 0) return;
        if (part === 5) { if (depth === 3 && el[3] === "Message") rWords = body[3]; }
        else if (pairs !== null && part > 1 && depth > 2 && !kids[depth]) {
          const nm = as[depth] !== null ? as[depth] : el[depth] === "Data" ? null : el[depth], list = many[depth];
          if (list !== null && list.length) for (let i = 0; i < list.length; i++) pairs.push(nm, list[i]); // Windows writes the element once for each
          else if (part === 2 || depth > 3 || body[depth] !== "") pairs.push(nm, body[depth]);
        }
        if (depth === 2) part = 0;
        depth--;
      }
      // Where the element that starts at step i ends.
      function past(ops, i) {
        let open = 0;
        for (; i < ops.length; i += 3) {
          const what = ops[i];
          if (what === OPEN) open++;
          else if ((what === END || what === EMPTY) && --open === 0) return i;
        }
        return i;
      }

      // Plays a template's steps for one event: base is where its n values are in vAt, vLen and vType.
      function run(ops, base, n, level) {
        if ((work += ops.length) > WORK) throw BAD;
        for (let i = 0; i < ops.length && !stop; i += 3) {
          switch (ops[i]) {
            case OPEN: {
              const dep = ops[i + 2], nm = ops[i + 1];
              if (dep >= 0 && dep < n && vType[base + dep] === 0 && depth > 0) { i = past(ops, i); break; } // Windows leaves out an element whose value is not there
              if (depth === 1) {
                if (nm === SENT && !everything) { i = past(ops, i); break; }
                part = nm === "System" ? 1 : nm === "EventData" ? 2 : nm === "UserData" ? 3 : nm === SENT ? 5 : 4;
                if (part !== 1 && !wanted()) return;
              }
              if (++depth > DEEP) throw BAD;
              kids[depth - 1] = 1;
              el[depth] = nm; as[depth] = null; body[depth] = ""; many[depth] = null; kids[depth] = 0;
              attr = null;
              break;
            }
            case ATTR: attrEnd(); attr = ops[i + 1]; attrText = ""; attrGone = false; break;
            case CLOSE: attrEnd(); break;
            case EMPTY: attrEnd(); close(); break;
            case END: close(); break;
            case TEXT:
              if (part === 1) system(ops[i + 1], 0, 0, 0);
              else if (pairs !== null && depth > 0) { if (attr !== null) attrText += ops[i + 1]; else body[depth] += ops[i + 1]; }
              break;
            case SUB: {
              const k = ops[i + 1];
              if (k >= n) break;
              const type = vType[base + k], at = vAt[base + k], len = vLen[base + k];
              if (type === 0) { if (ops[i + 2]) { if (attr !== null) attrGone = true; else kids[depth] = 1; } } // not there: Windows leaves out the attribute, or the element
              else if (type === 0x21) { if (attr === null && (depth !== 1 || wanted())) fragment(at, at + len, base + n, level + 1); }
              else if (part === 1) system(null, type, at, len);
              else if (pairs === null || depth === 0) break;
              else if (type & 0x80) {
                const list = several(type & 0x7f, at, len);
                if (attr !== null) attrText += list.join(", "); else many[depth] = many[depth] === null ? list : many[depth].concat(list);
              } else if (attr !== null) attrText += text(type, at, len);
              else body[depth] += text(type, at, len);
              break;
            }
          }
        }
      }

      // The file and the event's number, and which log it is where the file's name does not say so.
      const called = fileName.toLowerCase().replace("%254", "%4"), says = (channel) => called === channel.toLowerCase().replace(/\//g, "%4") + ".evtx";
      const origin = (id, channel) => {
        const at = apart ? id + channel : id;
        return origins.get(at) || origins.set(at, fileName + (apart && channel && !says(channel) ? " (" + logName(channel).replace(/ event log$/, "") + ")" : "") + ", event " + id).get(at);
      };
      // ``nth`` is the number Windows gave the event in its log. Another tool names it by that too, and it stays the same in a copy.
      function add(t, kind, made, id, nth) {
        const e = { t, kind, what: made.what, who: String(made.who || "").slice(0, 300), path: String(made.path || "").slice(0, 2000), detail: flat(hide(made.detail)).slice(0, 300), from: origin(id, made.channel || rChannel) };
        if (made.ref) e.ref = String(made.ref).slice(0, 60);
        if (made.records && made.records.length > 1) e.record = made.records; else if (nth) e.record = nth;
        if (made.command) {
          const said = plainly(made.command);
          e.command = said.text.slice(0, 4000);
          if (said.decoded && (kind === "powershell" || kind === "process")) e.decoded = said.decoded.slice(0, 2000);
        }
        // A log can have the events of several computers, sent to it or from before the machine was renamed.
        if (machines.size > 1) e.computer = made.computer || rComputer;
        if (numbered) e.channel = made.channel || rChannel;
        events.push(e);
        if (events.length >= KEEP * 2) trim();
      }
      function trim() {
        events.sort((x, y) => x.t - y.t);
        if (events.length > KEEP) { dropped += events.length - KEEP; events.splice(0, events.length - KEEP); }
      }
      // One event: "**", its length, its number, when it was written, binary XML, its length again.
      function parse(p, len) {
        rProvider = rChannel = rComputer = rSid = rWords = "";
        rId = -1; rNumber = 0; rLevel = 0; rT = 0; rFrac = 0;
        pairs = null; depth = 0; part = 0; attr = null; stop = false; work = 0;
        fragment(p + 24, p + len - 4, 0, 0);
        if (!(rId >= 0)) throw BAD;
        if (!rT) stamp(p + 16);
      }
      const number = (p) => u32(p + 12) * 4294967296 + u32(p + 8);
      // Whose number an account's number is, as a sign-in or a change to an account says it. The newest name is kept.
      const NAMED = new Set([4624, 4720, 4722, 4724, 4725, 4726]);
      function meet(sid, name) {
        if (!has(name) || !/^S-1-(?:5-21|12-1)-[\d-]+$/i.test(sid || "") || /\$$/.test(name)) return;
        const old = met.get(sid);
        if (old ? rT >= old.t : met.size < 5000 || /-500$/.test(sid)) met.set(sid, { name: name.slice(0, 80), t: rT });
      }
      // How often each log has each event number, and which of a log's records each computer wrote. In a computer that was given
      // another name the numbers go on from one name to the next, and two computers have numbers of their own.
      function tally(nth) {
        if (span === null || span.computer !== rComputer || span.channel !== rChannel) {
          const key = rChannel + "\n" + rComputer;
          span = spans.get(key) || { channel: rChannel, computer: rComputer, first: nth, last: nth, from: rT, to: rT };
          if (spans.size < MOST_SPANS) spans.set(key, span);
          ids = channels.get(rChannel) || new Map();
          if (channels.size < 500) channels.set(rChannel, ids);
        }
        if (nth < span.first) span.first = nth;
        if (nth > span.last) span.last = nth;
        if (rT) { if (!span.from || rT < span.from) span.from = rT; if (rT > span.to) span.to = rT; }
        ids.set(rId, (ids.get(rId) || 0) + 1);
      }
      function record(p, len) {
        parse(p, len);
        records++;
        if (rNumber !== number(p)) own = false; // a copy that somebody saved, and a log that events are sent to, are numbered anew
        if (!rNumber) rNumber = number(p);
        tally(rNumber);
        if (rT) { if (!oldest || rT < oldest) oldest = rT; if (rT > newest) newest = rT; }
        if (rComputer && machines.size < MOST_COMPUTERS) machines.add(rComputer);
        if (note) { note({ at: blockAt + p, size: len, id: rId, t: rT, frac: rFrac, level: rLevel, provider: rProvider, channel: rChannel, computer: rComputer, record: rNumber, values: pairs }); return; }
        const list = rows(rChannel, rId);
        if (!list && !each) return;
        const e = { provider: rProvider, id: rId, t: rT, channel: rChannel, computer: rComputer, sid: rSid, record: rNumber, data: named(pairs || []) };
        if (rChannel === "Security" && NAMED.has(rId)) meet(rId === 4624 ? e.data.TargetUserSid : e.data.TargetSid, e.data.TargetUserName);
        if (rChannel === "Security" && rId === 4720 && has(e.data.TargetUserName) && /\$$/.test(e.data.TargetUserName)) memory.createdUsers.add(e.data.TargetUserName.toLowerCase());
        if (each) each(Object.assign({ level: rLevel, frac: rFrac, values: pairs || [] }, e));
        if (!list || !rT) return;
        for (const row of list) {
          if (row.provider && row.provider !== rProvider.toLowerCase()) continue;
          const made = row.make(e.data, e, memory);
          if (made) add(rT, made.as || row.kind, made, rId, e.record);
        }
        while (memory.late.length) add(...memory.late.pop()); // what a row was holding back and has let go of
      }

      // One block: a header of 512 bytes with its table of names and of templates, then events one after another.
      function chunk(bytes, n) {
        b = bytes; size = n;
        if (!magic(0, "ElfChnk")) {
          for (let i = 0; i < n; i++) if (b[i]) { damaged++; return; } // a block of zeros is one Windows has not used yet
          return;
        }
        names.clear(); templates.clear();
        spent = 0; compiled = 0;
        let free = u32(48), p = 512;
        if (free < 512 || free > n) free = n;
        const event = (at) => { const len = u32(at + 4); return u32(at) === 0x2a2a && len >= 28 && at + len <= n && u32(at + len - 4) === len; };
        while (p + 28 <= free) {
          if (event(p)) {
            const len = u32(p + 4);
            if (spent > BLOCK) unread++;
            else { try { record(p, len); } catch (e) { unread++; } spent += work; }
            p += len;
            continue;
          }
          // Not a whole event. Look for the next one: they start on a multiple of 8. What follows the last
          // event of a file that was cut short is not counted, because the note about the file says so.
          const lost = p;
          do p += 8; while (p + 28 <= free && !event(p));
          if (p + 28 <= free || (u32(lost) === 0x2a2a && n === CHUNK)) unread++;
        }
      }

      function push(bytes) {
        let p = 0;
        if (stage === 2) return;
        if (stage === 0) {
          while (p < bytes.length) {
            const take = Math.min(need - have, bytes.length - p);
            carry.set(bytes.subarray(p, p + take), have);
            have += take; p += take;
            if (have < need) return;
            if (need === 44) {
              b = carry; size = 44;
              if (!magic(0, "ElfFile")) { stage = 2; return; }
              headSize = u16(40);
              if (headSize < 128 || headSize > CHUNK) headSize = 4096;
              need = headSize;
            } else { stage = 1; have = 0; blockAt = headSize; break; }
          }
          if (stage !== 1) return;
        }
        while (p < bytes.length) {
          if (!have && bytes.length - p >= CHUNK) { chunk(bytes.subarray(p, p + CHUNK), CHUNK); p += CHUNK; blockAt += CHUNK; continue; }
          const take = Math.min(CHUNK - have, bytes.length - p);
          carry.set(bytes.subarray(p, p + take), have);
          have += take; p += take;
          if (have === CHUNK) { have = 0; chunk(carry, CHUNK); blockAt += CHUNK; }
        }
      }

      function end() {
        if (stage === 2) return null;
        if (stage === 0) {
          b = carry; size = have;
          if (have < 8 || !magic(0, "ElfFile")) return null;
          cut = true;
        } else if (have) {
          cut = true;
          carry.fill(0, have);
          if (have >= 512) chunk(carry, have);
          have = 0;
        }
        for (const block of memory.blocks.values()) memory.late.push(block.done());
        for (const host of memory.hosts.values()) memory.late.push(host);
        for (const [t, low, ev, id, nth] of memory.dollarLogons) if (memory.createdUsers.has(low)) memory.late.push([t, "logon", ev, id, nth]);
        memory.dollarLogons.length = 0; memory.createdUsers.clear();
        while (memory.late.length) add(...memory.late.pop());
        memory.blocks.clear(); memory.hosts.clear();
        trim();
        if (machines.size > 1) { const [first] = machines; for (const e of events) if (!e.computer) e.computer = first; }
        const logs = [...channels].map(([name, by]) => [name, [...by.values()].reduce((n, x) => n + x, 0)]);
        let channel = "", most = 0;
        for (const [name, n] of logs) if (n > most) { most = n; channel = name; }
        const notes = [], several = logs.filter(([name]) => name).length > 1;
        if (!records) notes.push("The log has no events in it.");
        if (cut) notes.push("The file ends part-way through, so the events after that are missing.");
        if (damaged) notes.push(damaged === 1 ? "1 block of the log is damaged and was skipped." : count(damaged) + " blocks of the log are damaged and were skipped.");
        if (unread) notes.push(unread === 1 ? "1 event could not be read." : count(unread) + " events could not be read.");
        if (memory.unhashed) notes.push("The log has the hashes of more than " + count(MOST_HASHED) + " files. The ones after that were not compared with the list of known drivers.");
        if (memory.dollarDropped) notes.push("The log has more than " + count(MOST_DOLLAR) + " network sign-ins from internet addresses for names ending in $. The " + count(memory.dollarDropped) + " after that were not checked as user accounts.");
        if (dropped) notes.push(count(dropped) + " older events were left out of the time line. The newest " + count(KEEP) + " are kept.");
        if (several) notes.push("It has events of " + count(logs.length) + " logs: " + logs.sort((x, y) => y[1] - x[1]).slice(0, 8).map(([name]) => logName(name).replace(/ event log$/, "")).join(", ") + (logs.length > 8 ? " and " + count(logs.length - 8) + " more" : "") + ".");
        return { what: sent ? "Forwarded events" : several ? "Events of several logs" : logName(channel || (records ? "" : String(fileName).replace(/\.evtx$/i, "").replace(/%4/g, "/").replace(/^the event log$/, ""))),
          records, from: oldest, to: newest, notes, events, computers: [...machines], logs, known: logs.some(([name]) => BY_CHANNEL.has(name.toLowerCase())), sent, own: own && !sent, spans: [...spans.values()],
          ...(met.size ? { accounts: [...met].map(([sid, a]) => ({ sid, name: a.name, t: a.t })) } : {}),
          counts: [...channels].flatMap(([name, by]) => [...by].map(([id, n]) => [id, n, name])).sort((x, y) => y[1] - x[1] || x[0] - y[0]).slice(0, several ? 400 : 40),
          ...(memory.hashes.size ? { hashes: [...memory.hashes.values()].map(({ id, channel, ...one }) => ({ ...one, from: origin(id, channel) })) } : {}) };
      }

      // One event once more, from the whole file: every value, and with whole its System part too. A damaged one
      // gives what was read before the damage.
      function again(bytes, at, len, whole) {
        const block = at - (at - headSize) % CHUNK;
        if (block !== loaded) { loaded = block; b = bytes.subarray(block, block + CHUNK); size = b.length; names.clear(); templates.clear(); compiled = 0; }
        const p = at - block;
        let bad = false;
        everything = true; sys = whole ? [] : null;
        try { parse(p, len); } catch (e) { bad = true; }
        everything = false;
        return { provider: rProvider, id: rId, t: rT, channel: rChannel, computer: rComputer, sid: rSid, level: rLevel, record: rNumber || number(p), values: pairs || [], words: rWords, sys: sys || [], bad, work };
      }

      return { push, end, again };
    }
    // The values by name; one with no name by its place; one whose name comes twice has both, with a comma.
    function named(list) {
      const data = {};
      for (let i = 0, place = 0; i < list.length; i += 2) {
        const nm = list[i] === null ? place++ : list[i];
        data[nm] = nm in data ? data[nm] + ", " + list[i + 1] : list[i + 1];
      }
      return data;
    }

    function open(where, each) {
      const { push, end } = log(where, each);
      return { push, end };
    }
    function read(bytes, where, each) {
      const log = open(where, each);
      log.push(bytes);
      return log.end();
    }

    // Which logs and computers a file has, from its header with the first block of events, and other blocks when somebody wants to
    // be surer. ``known`` says whether TABLE looks for something in one of its logs. A log says its own name in every event, so this
    // holds whatever the file is called.
    function about(start, blocks = []) {
      const { push, end } = log(null, null, () => {});
      push(start);
      for (const block of blocks) push(block);
      const got = end();
      return got && { records: got.records, logs: got.logs.map(([name]) => name), known: got.known, computers: got.computers, sent: got.sent };
    }

    // ---- opening one log
    // What the well-known events mean, by the program that writes them and the event's number. An event that is
    // not here is shown with its program's name. To add one, add a number and a few plain words.
    const WORDS = {
      "Microsoft-Windows-Security-Auditing": { 4608: "Windows started", 4616: "Computer's clock changed", 4624: "Signed in", 4625: "Failed to sign in", 4634: "Signed out", 4647: "Asked to sign out", 4648: "Signed in with other credentials",
        4656: "Asked for a file, key or other object", 4657: "Registry value changed", 4658: "Closed a file, key or other object", 4660: "Object deleted", 4662: "Something done to a directory object", 4663: "File, key or other object used", 4670: "Permissions changed",
        4672: "Signed in with special rights", 4673: "Special right used", 4674: "Special right used on an object", 4688: "Program started", 4689: "Program ended", 4696: "Account given to a program", 4697: "Service installed",
        4698: "Scheduled task created", 4699: "Scheduled task deleted", 4700: "Scheduled task turned on", 4701: "Scheduled task turned off", 4702: "Scheduled task changed", 4703: "A program's rights changed", 4704: "Right given to an account", 4705: "Right taken from an account",
        4719: "Audit policy changed", 4720: "Account created", 4722: "Account enabled", 4723: "Password change tried", 4724: "Password reset tried", 4725: "Account disabled", 4726: "Account deleted", 4727: "Global group created", 4728: "Added to a global group", 4729: "Removed from a global group",
        4731: "Local group created", 4732: "Added to a local group", 4733: "Removed from a local group", 4734: "Local group deleted", 4735: "Local group changed", 4738: "Account changed", 4740: "Account locked out", 4741: "Computer account created", 4742: "Computer account changed", 4743: "Computer account deleted",
        4756: "Added to a universal group", 4757: "Removed from a universal group", 4767: "Account unlocked", 4768: "Kerberos sign-in ticket asked for", 4769: "Kerberos ticket for a service asked for", 4770: "Kerberos ticket renewed", 4771: "Kerberos sign-in failed", 4776: "Password checked (NTLM)",
        4778: "Session reconnected", 4779: "Session disconnected", 4781: "Account renamed", 4794: "Directory restore password set", 4797: "Checked for a blank password", 4798: "An account's groups were listed", 4799: "A group's members were listed", 4800: "Screen locked", 4801: "Screen unlocked",
        4826: "Start-up settings loaded", 4902: "Audit policy table made", 4907: "Audit settings of an object changed", 4946: "Firewall rule added", 4947: "Firewall rule changed", 4948: "Firewall rule deleted", 4950: "Firewall setting changed", 4964: "Member of a watched group signed in",
        5024: "Windows Firewall started", 5025: "Windows Firewall stopped", 5058: "Key file used", 5059: "Key moved or copied", 5061: "Key used", 5136: "Directory object changed", 5137: "Directory object created", 5140: "Shared folder opened", 5142: "Shared folder added", 5143: "Shared folder changed", 5144: "Shared folder removed",
        5145: "File in a shared folder asked for", 5152: "Network packet blocked", 5154: "Program allowed to listen", 5156: "Network connection allowed", 5157: "Network connection blocked", 5158: "Program took a network port", 5376: "Saved credentials backed up", 5377: "Saved credentials restored", 5379: "Saved credentials read", 5382: "Saved vault credentials read", 6416: "New device connected" },
      "Microsoft-Windows-Eventlog": { 104: "Event log cleared", 1100: "Event log service stopped", 1102: "Security log cleared", 1104: "Security log is full", 1105: "Event log backed up" },
      EventLog: { 6005: "Event log service started", 6006: "Event log service stopped", 6008: "Last shutdown was unexpected", 6009: "Windows version at start-up", 6013: "Time since start-up" },
      "Service Control Manager": { 7000: "Service failed to start", 7001: "Service failed because another did", 7009: "Service took too long to connect", 7011: "Service did not answer in time", 7022: "Service hung while starting", 7023: "Service ended with an error", 7024: "Service ended with its own error", 7026: "Driver did not load",
        7031: "Service ended unexpectedly", 7034: "Service ended unexpectedly", 7035: "Service sent a command", 7036: "Service started or stopped", 7040: "Service start type changed", 7045: "Service installed" },
      "Microsoft-Windows-Kernel-General": { 1: "Computer's clock changed", 12: "Windows started", 13: "Windows shut down", 16: "Registry hive's access history cleared" },
      "Microsoft-Windows-Kernel-Power": { 41: "Restarted without shutting down properly", 42: "Going to sleep", 105: "Power source changed", 107: "Woke from sleep", 109: "Shutdown begun by Windows", 506: "Modern Standby started", 507: "Modern Standby ended" },
      "Microsoft-Windows-Kernel-Boot": { 20: "How the last shutdown went", 27: "How Windows was started" },
      User32: { 1074: "Shutdown or restart asked for", 1076: "Reason given for an unexpected shutdown" },
      "Microsoft-Windows-WER-SystemErrorReporting": { 1001: "Restarted after a blue screen" },
      "Microsoft-Windows-Winlogon": { 7001: "Signed in", 7002: "Signed out" },
      "Microsoft-Windows-WindowsUpdateClient": { 19: "Update installed", 20: "Update failed", 41: "Update downloaded", 43: "Update installation started", 44: "Update download started" },
      "Microsoft-Windows-DNS-Client": { 1014: "Name lookup timed out", 3008: "Name looked up" },
      "Microsoft-Windows-UserPnp": { 20001: "Device driver installed", 20003: "Service added for a device" },
      "Microsoft-Windows-DriverFrameworks-UserMode": { 2003: "Device connected", 2100: "Device power or removal request", 2102: "Device power or removal request passed on" },
      "Microsoft-Windows-Kernel-PnP": { 400: "Device set up", 410: "Device started", 420: "Device deleted" },
      "Microsoft-Windows-Partition": { 1006: "Disk connected or removed" },
      "Microsoft-Windows-VHDMP": { 1: "Disk image attached", 2: "Disk image detached" },
      "Microsoft-Windows-DistributedCOM": { 10010: "Program part did not start in time", 10016: "Program part refused permission", 10028: "Could not reach another computer (DCOM)" },
      "Microsoft-Windows-Time-Service": { 35: "Clock set from a time server", 37: "Time server is answering" },
      "Microsoft-Windows-NetworkProfile": { 10000: "Network connected", 10001: "Network disconnected" },
      "Microsoft-Windows-WLAN-AutoConfig": { 8001: "Wi-Fi connected", 8002: "Wi-Fi failed to connect", 8003: "Wi-Fi disconnected" },
      "Microsoft-Windows-Shell-Core": { 9707: "Start-up command run", 9708: "Start-up command finished" },
      "Microsoft-Windows-User Profiles Service": { 1: "Sign-in reached the profile service", 2: "Sign-in handled by the profile service", 5: "An account's registry file loaded", 67: "An account's profile opened" },
      "Application Error": { 1000: "Program crashed" }, "Application Hang": { 1002: "Program stopped responding" }, "Windows Error Reporting": { 1001: "Crash or fault reported" }, ".NET Runtime": { 1026: ".NET program crashed" },
      MsiInstaller: { 1033: "Program installed", 1034: "Program removed", 1035: "Program settings changed by its installer", 1040: "Installer started", 1042: "Installer finished", 11707: "Program installed", 11708: "Program failed to install", 11724: "Program removed" },
      ESENT: { 102: "Database engine started", 103: "Database engine stopped", 216: "Database location changed", 325: "Database created", 326: "Database attached", 327: "Database detached" },
      "Microsoft-Windows-PowerShell": { 4100: "PowerShell error", 4103: "PowerShell command ran", 4104: "PowerShell script ran", 4105: "PowerShell script started", 4106: "PowerShell script ended", 40961: "PowerShell window starting", 40962: "PowerShell window ready", 53504: "PowerShell opened to other programs" },
      PowerShellCore: { 4100: "PowerShell error", 4103: "PowerShell command ran", 4104: "PowerShell script ran", 40961: "PowerShell window starting", 40962: "PowerShell window ready" },
      PowerShell: { 400: "PowerShell started", 403: "PowerShell ended", 600: "Part of PowerShell started", 800: "PowerShell command ran" },
      "Microsoft-Windows-TaskScheduler": { 100: "Task started", 101: "Task failed to start", 102: "Task finished", 103: "Task's action failed to start", 106: "Task registered", 107: "Task started by its time", 108: "Task started by an event", 110: "Task started by an account", 111: "Task stopped", 118: "Task started at start-up", 119: "Task started at sign-in",
        129: "Task's program started", 140: "Task changed", 141: "Task deleted", 142: "Task turned off", 200: "Task started a program", 201: "Task's program finished", 203: "Task's program failed to start", 322: "Task skipped, still running", 325: "Task queued", 332: "Task skipped, account not signed in" },
      "Microsoft-Windows-TerminalServices-LocalSessionManager": { 21: "Session started", 22: "Session ready", 23: "Session signed out", 24: "Session disconnected", 25: "Session reconnected", 39: "Session disconnected by another", 40: "Session disconnected, with a reason", 41: "Session being set up", 42: "Session set up" },
      "Microsoft-Windows-TerminalServices-RemoteConnectionManager": { 261: "Remote Desktop connection arrived", 1149: "Remote Desktop connection accepted" },
      "Microsoft-Windows-TerminalServices-ClientActiveXCore": { 1024: "Remote Desktop to another computer started", 1025: "Remote Desktop connected", 1026: "Remote Desktop disconnected", 1027: "Remote Desktop connected to a domain", 1029: "Remote Desktop account used, scrambled", 1102: "Remote Desktop address of the other computer" },
      "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS": { 98: "Remote Desktop connection made", 102: "Remote Desktop connection ended", 103: "Why Remote Desktop disconnected", 131: "Remote Desktop connection arrived", 140: "Remote Desktop refused, wrong name or password" },
      "Microsoft-Windows-Windows Defender": { 1000: "Scan started", 1001: "Scan finished", 1002: "Scan stopped early", 1005: "Scan failed", 1006: "Threat found", 1007: "Threat acted on", 1008: "Threat could not be acted on", 1009: "Restored from quarantine", 1011: "Deleted from quarantine", 1013: "Threat history deleted", 1015: "Suspicious behaviour found",
        1116: "Threat found", 1117: "Threat acted on", 1118: "Threat could not be acted on", 1119: "Threat could not be acted on, critical", 1121: "Blocked by an attack surface rule", 1122: "Would have been blocked by an attack surface rule", 1123: "Change to a protected folder blocked", 1125: "Would have blocked a network address", 1126: "Network address blocked", 1127: "Change to a protected disk blocked",
        1150: "Defender is healthy", 1151: "Defender health report", 1160: "Unwanted program found", 2000: "Threat list updated", 2001: "Threat list update failed", 2002: "Scanning engine updated", 2010: "Cloud protection used", 2050: "File sent to Microsoft", 3002: "Real-time protection failed", 5000: "Real-time protection turned on", 5001: "Real-time protection turned off", 5004: "Real-time protection changed",
        5007: "Defender setting changed", 5008: "Scanning engine failed", 5009: "Spyware scanning turned on", 5010: "Spyware scanning turned off", 5011: "Virus scanning turned on", 5012: "Virus scanning turned off", 5013: "Tamper protection stopped a change" },
      "Microsoft-Windows-Bits-Client": { 3: "Background download created", 4: "Background download finished", 5: "Background download cancelled", 59: "Background download started", 60: "Background download stopped", 61: "Background download failed" },
      "Microsoft-Windows-WMI-Activity": { 5857: "WMI part loaded", 5858: "WMI request failed", 5859: "WMI event filter started", 5860: "Temporary WMI subscription", 5861: "Permanent WMI subscription" },
      "Microsoft-Windows-SMBServer": { 551: "Sign-in to file sharing failed", 1006: "Shared folder refused access", 1007: "Shared folder refused a visitor with no name", 1009: "File sharing refused a visitor with no name", 3000: "Old file sharing (SMB1) used" },
      "Microsoft-Windows-SMBClient": { 30803: "Could not reach a file server", 30804: "Connection to a file server ended", 30805: "Session with a file server lost", 30806: "Session with a file server back", 30807: "Shared folder lost", 30808: "Shared folder back", 31001: "File server sign-in failed", 31010: "Could not open a shared folder", 31017: "Guest sign-in to a file server refused" },
      "Microsoft-Windows-Windows Firewall With Advanced Security": { 2002: "Firewall setting changed", 2003: "Firewall profile setting changed", 2004: "Firewall rule added", 2005: "Firewall rule changed", 2006: "Firewall rule deleted", 2010: "Network profile changed", 2011: "Program blocked from listening", 2032: "Firewall reset to its defaults", 2033: "All firewall rules deleted", 2052: "Firewall rule deleted",
        2071: "Firewall rule added", 2073: "Firewall rule changed", 2082: "Firewall profile setting changed", 2083: "Firewall setting changed", 2097: "Firewall rule added", 2099: "Firewall rule changed" },
      "Microsoft-Windows-Sysmon": { 1: "Program started", 2: "File's creation time changed", 3: "Network connection", 4: "Sysmon started or stopped", 5: "Program ended", 6: "Driver loaded", 7: "Program library loaded", 8: "Thread started in another program", 9: "Disk read directly", 10: "Program opened another program", 11: "File created", 12: "Registry key added or deleted", 13: "Registry value set", 14: "Registry key renamed", 15: "File stream created",
        16: "Sysmon settings changed", 17: "Pipe created", 18: "Pipe connected", 19: "WMI filter added", 20: "WMI consumer added", 21: "WMI filter tied to a consumer", 22: "Name looked up", 23: "File deleted and kept", 24: "Clipboard changed", 25: "Program tampered with", 26: "File deleted", 27: "Program file blocked", 28: "File shredding blocked", 29: "Program file created", 255: "Sysmon error" },
      "Microsoft-Windows-AppLocker": { 8001: "AppLocker policy applied", 8002: "Program allowed", 8003: "Program would have been blocked", 8004: "Program blocked", 8005: "Script or installer allowed", 8006: "Script or installer would have been blocked", 8007: "Script or installer blocked", 8020: "App allowed", 8022: "App blocked" },
      "Microsoft-Windows-CodeIntegrity": { 3001: "Unsigned driver loaded", 3002: "File's signature could not be checked", 3004: "File's signature not found", 3023: "Withdrawn driver blocked", 3033: "File not signed well enough", 3063: "File broke a security rule", 3076: "File would have been blocked", 3077: "File blocked", 3089: "Signature details for another event", 3099: "Code integrity policy loaded" },
      "Microsoft-Windows-PrintService": { 307: "Document printed", 316: "Printer driver added or updated", 800: "Print job queued", 801: "Print job printing", 805: "Print job being prepared", 808: "Print plug-in failed to load", 842: "Print job sent to the printer" },
      "Microsoft-Windows-WinRM": { 6: "Remote management session started", 8: "Remote management session closing", 11: "Remote shell created", 33: "Remote management session closed", 91: "Remote shell opened on this computer", 142: "Remote management request failed", 162: "Remote management sign-in failed" },
      OpenSSH: { 4: "SSH message", 3: "SSH warning", 2: "SSH error" },
    };
    const WORDS_OF = new Map(Object.entries(WORDS).map(([provider, words]) => [provider.toLowerCase(), words]));
    const wordsFor = (provider, id) => { const w = WORDS_OF.get(provider.toLowerCase()); return (w && w[id]) || ""; };
    const short = (provider) => provider.replace(/^Microsoft-Windows-/i, "");
    const LEVELS = { 1: "Critical", 2: "Error", 3: "Warning", 4: "Information", 5: "Verbose" };

    // What some values stand for, shown after them in brackets.
    const LOGON = { 0: "Windows itself", 5: "a service", 7: "to unlock the computer", 9: "with other credentials for the network", 13: "to unlock the computer with a cached password", ...WAYS };
    const CODES = { "%%1537": "delete", "%%1538": "read the permissions", "%%1539": "change the permissions", "%%1541": "wait for it", "%%1832": "identification", "%%1833": "impersonation", "%%1840": "delegation", "%%1842": "yes", "%%1843": "no", "%%1936": "the usual rights", "%%1937": "as administrator", "%%1938": "with its rights held back",
      "%%2305": "the account has expired", "%%2307": "the account is locked out", "%%2308": "the account may not sign in this way", "%%2309": "the password has expired", "%%2310": "the account is disabled", "%%2313": "wrong name or password", "%%4416": "read", "%%4417": "write", "%%4418": "add to the end", "%%4423": "read the attributes", "%%14592": "inbound", "%%14593": "outbound" };
    function meaning(name, v) {
      const said = name === "LogonType" ? LOGON[v] : /^(?:Sub)?Status$|^FailureCode$/.test(name) ? WHY[String(v).toLowerCase()] : /^%%\d+$/.test(v) ? CODES[v] : SYSTEM[v];
      return said ? v + " (" + said + ")" : v;
    }

    const NOBODY = /^(?:|-|S-1-0-0|\{0{8}-0{4}-0{4}-0{4}-0{12}\})$/;
    // The account an event is about. In a sign-in that is the one signing in, and otherwise the one that acted.
    const ABOUT_TARGET = new Set([4624, 4625, 4634, 4647, 4740, 4767, 4768, 4769, 4770, 4771, 4776]);
    function accountOf(d, e) {
      const target = account(d.TargetDomainName, d.TargetUserName), acted = account(d.SubjectDomainName, d.SubjectUserName);
      const named = ABOUT_TARGET.has(e.id) ? target || acted : acted || target;
      if (named) return named;
      for (const [name, domain] of [["User", "Domain"], ["UserName", "DomainName"], ["AccountName", "AccountDomain"], ["Detection User"], ["UserContext"], ["UserID"], ["SamAccountName"]]) if (has(d[name])) return meaning(name, account(domain ? d[domain] : "", d[name])).replace(/^S-1-\S+ \((.*)\)$/, "$1");
      return owner(e.sid);
    }
    // An event in one line: what the time line would say of it, or else its most telling values. The kinds in
    // TELLS say more in the time line's words (which way someone signed in) than the event's own words do.
    const TELLS = new Set(["logon", "logon-failed", "defender-exclusion", "service-stopped"]);
    const FIRST = /^(?:command(?:line)?|(?:new|parent)?processname|image(?:path)?|servicename|taskname|actionname|path|file(?:name|path)|(?:target|original)filename|url|queryname|threat name|app(?:lication)?name|param1|hostapplication|logontype|ipaddress|payload|new value|devicename|sharename|error(?:message|code)?|message|reason)$/i;
    const SECOND = /name$|path|file|url|address|ip$|host|server|client|command|status|result|state|user|query|operation|value|description/i, LAST = /guid|sid$|logonid|version|handle|^(?:pid|tid|processid|threadid)$|hash|reserved|flags?$|mask|correlation|activity|instance|length|count|size|time$|^product name$|^detection id$|unused|privilegelist|binary/i;
    function summary(values, who) {
      const seen = [];
      for (let i = 0, place = 0; i < values.length; i += 2) {
        const name = values[i], v = flat(values[i + 1].slice(0, 2000));
        if (name === null) place++;
        if (NOBODY.test(v) || v === "0x0" || /^S-1-\d/.test(v) || /LogonId$/i.test(name || "") || (/User(?:Name|Context)?$|DomainName$|^Domain$/i.test(name || "") && who && who.toLowerCase().includes(v.toLowerCase()))) continue;
        const bare = name === null || /^param\d+$/i.test(name);
        seen.push([bare ? 1 : FIRST.test(name) ? 0 : LAST.test(name) ? 3 : SECOND.test(name) ? 1 : 2, seen.length, (bare ? "" : name + ": ") + cutTo(meaning(name || "", v), 160)]);
      }
      let line = "";
      for (const [, , text] of seen.sort((x, y) => x[0] - y[0] || x[1] - y[1])) { if (line.length > 300) break; line += (line ? "; " : "") + text; }
      return line;
    }
    const CODE = /^(?:scriptblocktext|(?:parent)?commandline|imagepath|servicefilename|taskcontent(?:new)?|payload)$/i; // shown in a fixed-width letter
    const cutTo = (s, most) => (s.length > most ? s.slice(0, most - 1) + "\u2026" : s);

    function look(bytes, where) {
      if (!bytes || bytes.length < 8) return null;
      const at = [], size = [], when = [], part = [], ids = [], level = [], from = [], programs = [], program = new Map(), channels = new Set(), computers = new Set();
      const scripts = new Map(), pieces = new Map(); // a PowerShell script written as several events: its first event's row has them all
      let joined = 0;
      const index = log(where, null, (e) => {
        const row = at.length;
        if (channels.size < 100) channels.add(e.channel);
        if (computers.size < 100) computers.add(e.computer);
        if (e.values !== null) {
          const d = named(e.values), total = +d.MessageTotal || 1, n = +d.MessageNumber || 1;
          if (total > 1 && has(d.ScriptBlockId)) {
            const key = d.ScriptBlockId, known = scripts.get(key);
            if (known && !known.some((x) => x.n === n)) { known.push({ n, at: e.at, size: e.size, record: e.record }); joined++; return; }
            const parts = [{ n, at: e.at, size: e.size, record: e.record }];
            parts.total = total;
            scripts.set(key, parts); pieces.set(row, parts);
          }
        }
        let p = program.get(e.provider);
        if (p === undefined) { p = programs.length; programs.push(e.provider); program.set(e.provider, p); }
        at.push(e.at); size.push(e.size); when.push(e.t); part.push(e.frac); ids.push(e.id); from.push(p);
        level.push(LEVELS[e.level] ? e.level : 4); // 0 is what the Security log has, and Event Viewer calls it Information
      });
      index.push(bytes);
      const sum = index.end();
      if (!sum) return null;
      const n = at.length, notes = sum.notes.slice(), severalPlaces = channels.size > 1, severalComputers = computers.size > 1;
      if (pieces.size) notes.push((pieces.size === 1 ? "1 long PowerShell script was" : count(pieces.size) + " long PowerShell scripts were") + " written as several events. Each is one row here, with its parts put together.");

      const again = (row, whole) => index.again(bytes, at[row], size[row], whole);
      // A script's parts in order, as one text.
      function joinScript(row) {
        const parts = pieces.get(row).slice().sort((x, y) => x.n - y.n), text = [];
        let kept = 0;
        for (const p of parts) { if (kept > 2000000) break; const s = named(index.again(bytes, p.at, p.size, false).values).ScriptBlockText || ""; text.push(s); kept += s.length; }
        return text.join("");
      }
      const label = (row) => { const w = wordsFor(programs[from[row]], ids[row]); return ids[row] + " " + (w || short(programs[from[row]]) || "Event"); };

      // Everything about one event, for its row.
      // A value is cut at 200,000 characters, and once a page holds 30 million (only a damaged log's can), at 200.
      let room = 0;
      const long = (s) => { const most = room > 0 ? 200000 : 200; room -= Math.min(most, s.length); return s.length > most ? s.slice(0, most) + "\u2026 (" + count(s.length - most) + " more characters)" : s; };
      function rowOf(row) {
        const e = again(row, true), d = named(e.values), parts = pieces.get(row), id = ids[row], provider = programs[from[row]], words = wordsFor(provider, id);
        const more = [{ label: "Time (UTC)", value: when[row] ? new Date(when[row] * 1000).toISOString().slice(0, 19).replace("T", " ") + "." + String(part[row]).padStart(7, "0") : "not given" }];
        const values = e.values.slice();
        if (parts) {
          d.ScriptBlockText = joinScript(row);
          for (let i = 0; i < values.length; i += 2) if (values[i] === "ScriptBlockText") values[i + 1] = d.ScriptBlockText;
        }
        // What the time line would say of this event, when it has something to say.
        let line = "", made = null, kind = "";
        const rows = BY_CHANNEL.get(e.channel.toLowerCase()), memory = { sessions: new Map(), blocks: new Map(), hosts: new Map(), ready: new Set(), late: [] };
        try {
          if (/^PowerShell$/i.test(provider) && /HostApplication=/.test(d[2] || "")) { made = hostStarted(d, { ...e, id: 400 }, memory); if (made && id !== 400) made.what = has(d[0]) && id === 800 ? d[0] : words; }
          else if (id === 4104 && has(d.ScriptBlockText)) made = scriptRan({ path: has(d.Path) ? d.Path : "", text: d.ScriptBlockText.slice(0, 6000) }, "");
          else for (const r of (rows && rows.get(id)) || []) if (!made && (!r.provider || r.provider === provider.toLowerCase())) { made = r.make(d, e, memory); kind = r.kind; }
        } catch (x) { made = null; }
        if (made) {
          const command = made.command ? flat(plainly(made.command).text) : "", what = TELLS.has(kind) || (id === 800 && made.what !== words) ? made.what : "";
          line = [what, id === 4104 ? made.path : command || made.path, hide(made.detail)].filter(has).join(". ");
        }
        const who = made && has(made.who) ? made.who : accountOf(d, e);
        if (!line) { // the most useful values, each with nothing in it that must not be shown
          const safe = [];
          for (let i = 0; i < values.length; i += 2) safe.push(values[i], shown(values[i], plainly(values[i + 1].slice(0, 4000)).text));
          line = summary(safe, who);
        }
        const decoded = new Set();
        for (let i = 0, place = 0; i < values.length; i += 2) {
          const name = values[i] === null ? "Value " + ++place : values[i], said = plainly(values[i + 1]), v = shown(values[i], said.text);
          more.push({ label: name, value: long(meaning(name, v)), ...(CODE.test(name) ? { type: "code" } : {}) });
          if (said.decoded && !decoded.has(said.decoded)) { decoded.add(said.decoded); more.push({ label: "Decoded", value: long(said.decoded), type: "code" }); }
        }
        if (e.words) more.push({ label: "In words, as the computer that sent it put it", value: long(plainly(e.words).text) });
        if (parts) {
          const have = new Set(parts.map((x) => x.n)), missing = [];
          for (let k = 1; k <= parts.total && missing.length < 20; k++) if (!have.has(k)) missing.push(k);
          more.push({ label: "Written as", value: parts.length + " of " + parts.total + " parts, record numbers " + cutTo(parts.map((x) => x.record).join(", "), 300) + (missing.length ? ". Not in this log: part " + missing.join(", ") : "") });
        }
        if (e.bad) more.push({ label: "Damaged", value: "The rest of this event could not be read." });
        const sys = {};
        for (let i = 0; i < e.sys.length; i += 2) sys[e.sys[i]] = (sys[e.sys[i]] || "") + e.sys[i + 1];
        const add = (label, value) => { if (has(value) && !NOBODY.test(value)) more.push({ label, value }); };
        add("Level", LEVELS[e.level] || "Information"); add("Provider", provider); add("Channel", e.channel); add("Computer", e.computer);
        add("Record number", sys.EventRecordID || String(e.record)); add("Process", sys["Execution ProcessID"]); add("Thread", sys["Execution ThreadID"]);
        add("Written by account", meaning("", e.sid));
        const keys = /^0x[0-9a-f]+$/i.test(sys.Keywords || "") ? BigInt(sys.Keywords) : 0n;
        if (keys & 0x30000000000000n) add("Result", keys & 0x10000000000000n ? "Audit failure" : "Audit success");
        if (sys.Task !== "0") add("Task", sys.Task);
        if (sys.Opcode !== "0") add("Opcode", sys.Opcode);
        if (keys) add("Keywords", sys.Keywords);
        if (sys.Version !== "0") add("Version", sys.Version);
        add("Activity", sys["Correlation ActivityID"]); add("Related activity", sys["Correlation RelatedActivityID"]); add("Provider id", sys["Provider Guid"]);
        return { cells: [when[row], label(row), cutTo(who, 200), cutTo(flat(line), 300)], more };
      }

      // Every row that has q in it: in the event's number and words, its provider, its account, or any value. A
      // value with something hidden in it is searched as it is shown, so a search cannot find what is not shown.
      let lastQ = "", lastHits = null, givenUp = 0;
      function search(q) {
        if (q === lastQ) return lastHits;
        const hits = new Uint8Array(n), named = programs.map((p) => p.toLowerCase().includes(q)), labels = new Map();
        givenUp = 0;
        const inText = (name, v) => { if (!v) return false; const plain = v.toLowerCase().includes(q); if (!plain && !/["'\s][-/\u2013\u2014\u2015]e/i.test(v)) return false; const said = plainly(v); return shown(name, said.text).toLowerCase().includes(q) || said.decoded.toLowerCase().includes(q); };
        let block = -1, spent = 0;
        for (let row = 0; row < n; row++) {
          const key = from[row] * 100000 + ids[row];
          let same = labels.get(key);
          if (same === undefined) labels.set(key, same = named[from[row]] || label(row).toLowerCase().includes(q));
          if (same) { hits[row] = 1; continue; }
          const b = Math.floor(at[row] / CHUNK);
          if (b !== block) { block = b; spent = 0; }
          if (spent > BLOCK) { givenUp++; continue; } // a damaged block that asks for the same text over and over
          const e = again(row, false);
          spent += e.work;
          if (pieces.has(row)) { if (inText("ScriptBlockText", joinScript(row))) { hits[row] = 1; continue; } }
          const v = e.values;
          for (let i = 1; i < v.length; i += 2) if (inText(v[i - 1], v[i])) { hits[row] = 1; break; }
          if (!hits[row] && inText("", e.words)) hits[row] = 1;
          if (!hits[row] && ((e.sid && (e.sid.toLowerCase().includes(q) || owner(e.sid).toLowerCase().includes(q))) || String(e.record) === q || (severalPlaces && e.channel.toLowerCase().includes(q)) || (severalComputers && e.computer.toLowerCase().includes(q)))) hits[row] = 1;
        }
        lastQ = q; lastHits = hits;
        return hits;
      }

      let byTime = null, last = "", found = null;
      function order(sort, desc) {
        if (!byTime) byTime = Uint32Array.from({ length: n }, (_, i) => i).sort((x, y) => when[x] - when[y] || part[x] - part[y] || x - y);
        const list = desc || sort === "id" ? byTime.slice().reverse() : byTime;
        return sort === "id" ? list.sort((x, y) => (desc ? ids[y] - ids[x] : ids[x] - ids[y])) : list; // the same event newest first
      }
      function view(ask) {
        const a = ask || {}, q = String(a.q || "").trim().toLowerCase(), sort = a.sort === "id" ? "id" : "t", desc = a.desc !== false;
        const offset = Math.max(0, Math.floor(+a.offset) || 0), limit = a.limit >= 0 ? Math.min(1000, Math.floor(+a.limit)) : 200;
        const picked = (id) => { const list = a.filters && a.filters[id]; return Array.isArray(list) && list.length ? new Set(list.map(String)) : null; };
        const chosen = { id: picked("id"), level: picked("level"), provider: picked("provider") }, key = JSON.stringify([q, sort, desc, ...Object.values(chosen).map((s) => s && [...s])]);
        if (key !== last) {
          const hits = q ? search(q) : null, seen = { id: new Map(), level: new Map(), provider: new Map() }, rows = [], up = (m, k, words) => { const x = m.get(k); if (x) x.n++; else m.set(k, { n: 1, words }); };
          for (const row of order(sort, desc)) {
            if (hits && !hits[row]) continue;
            const id = !chosen.id || chosen.id.has(String(ids[row])), lev = !chosen.level || chosen.level.has(String(level[row])), pro = !chosen.provider || chosen.provider.has(programs[from[row]]);
            // A choice's number counts what the other choices leave, so it says what ticking it would show.
            if (lev && pro) up(seen.id, ids[row], from[row]);
            if (id && pro) up(seen.level, level[row], 0);
            if (id && lev) up(seen.provider, programs[from[row]], 0);
            if (id && lev && pro) rows.push(row);
          }
          const kept = (m, set) => { for (const v of set || []) if (![...m.keys()].some((k) => String(k) === v)) m.set(v, { n: 0, words: -1 }); return [...m]; }; // what was chosen stays in the list
          const most = (x, y) => y[1].n - x[1].n || (x[0] < y[0] ? -1 : 1);
          const filters = [
            { id: "id", label: "Event number", options: kept(seen.id, chosen.id).sort(most).filter((x, i) => i < 60 || (chosen.id && chosen.id.has(String(x[0])))).map(([id, x]) => {
              const p = x.words < 0 ? programs.find((name) => wordsFor(name, id)) || "" : programs[x.words];
              return { value: String(id), label: (id + " " + (wordsFor(p, id) || short(p))).trim(), n: x.n };
            }) },
            { id: "level", label: "Level", options: kept(seen.level, chosen.level).sort((x, y) => x[0] - y[0]).map(([v, x]) => ({ value: String(v), label: LEVELS[v] || String(v), n: x.n })) },
          ];
          if (programs.length > 1) filters.push({ id: "provider", label: "Provider", options: kept(seen.provider, chosen.provider).sort(most).filter((x, i) => i < 60 || (chosen.provider && chosen.provider.has(x[0]))).map(([v, x]) => ({ value: v, label: short(v) || "(no name)", n: x.n })) });
          last = key; found = { rows, filters };
        }
        const says = notes.slice();
        room = 30000000;
        if (q && givenUp) says.push(count(givenUp) + " events in damaged parts of the log were not searched.");
        return { title: sum.what, at: "", unit: "events", sort, desc, columns: [{ id: "t", label: "When", type: "time" }, { id: "id", label: "Event", type: "text" }, { id: "who", label: "Account", type: "text", sort: false }, { id: "says", label: "What it says", type: "text", sort: false }],
          rows: Array.from(found.rows.slice(offset, offset + limit), rowOf), total: found.rows.length, filters: found.filters, notes: says };
      }
      return { view };
    }

    // ---- one event for a rule somebody added
    // One event as read() gives it, in the words the time line and look() use, with nothing in it that must not be
    // shown. people and computers are the names in it, so that the AI export can swap them for stand-ins.
    function tell(e) {
      const values = e.values || [], d = named(values), provider = e.provider, id = e.id, words = wordsFor(provider, id);
      const rows = BY_CHANNEL.get(String(e.channel).toLowerCase()), memory = { sessions: new Map(), blocks: new Map(), hosts: new Map(), ready: new Set(), late: [] };
      let made = null, kind = "";
      try {
        if (id === 4104 && has(d.ScriptBlockText)) made = scriptRan({ path: has(d.Path) ? d.Path : "", text: d.ScriptBlockText.slice(0, 6000) }, "");
        else for (const r of (rows && rows.get(id)) || []) if (!made && (!r.provider || r.provider === String(provider).toLowerCase())) { made = r.make(d, e, memory); kind = r.kind; }
      } catch (x) { made = null; }
      const who = flat(made && has(made.who) ? made.who : accountOf(d, e)).slice(0, 200);
      const raw = (made && made.command) || [d.CommandLine, d.ScriptBlockText, d.HostApplication, d.ServiceFileName, d.ImagePath, d.TaskContent, d.TaskContentNew, d.Payload, d.Details].find(has) || "";
      const said = plainly(String(raw).slice(0, 6000));
      const safe = [], people = [], computers = [e.computer];
      for (let i = 0; i < values.length; i += 2) {
        const name = values[i], v = String(values[i + 1]);
        safe.push(name, shown(name, plainly(v.slice(0, 4000)).text));
        if (!has(v) || v.length > 80) continue;
        if (/(?:user(?:name|context)?|accountname|requester)$/i.test(name || "")) people.push(v);
        else if (/(?:workstation(?:name)?|computer(?:name)?|host(?:name)?|servername)$/i.test(name || "")) computers.push(v);
      }
      const path = String((made && made.path) || d.Image || d.NewProcessName || d.TargetFilename || "");
      return { what: flat((made && TELLS.has(kind) ? made.what : words) || short(provider)).slice(0, 120), who, path: hide(path).slice(0, 1000),
        command: said.text.slice(0, 1200), decoded: said.decoded.slice(0, 1200), detail: flat(summary(safe, who)).slice(0, 400), people, computers: computers.filter(has) };
    }

    return { read, open, look, tell, about };
  }
  (root.TRAWL_READERS || (root.TRAWL_READERS = {})).evtx = reader;
})(typeof window !== "undefined" ? window : globalThis);
