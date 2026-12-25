// Reads the text records of a Linux machine or a VMware ESXi host that say who signed in and what was typed:
//   shell histories (bash, with or without its #times, zsh, fish and the plain sh of NAS boxes and ESXi), auth.log
//   and secure (SSH, sudo, su, accounts), the audit log (programs started, sign-ins, accounts, protection switched
//   off), and ESXi's shell.log, auth.log, hostd.log and vobd.log. Older copies (auth.log.1) are read the same way;
//   the worker unpacks the ones that end in .gz.
// Each command is held against SIGNS below, a table of what is worth a look and why. The rules in docs/worker.js
// (EV_RULES, ev-nix-* and ev-esxi-*) only ask for a sign by its name, so a command is judged in one place.
// docs/evidence/README.md has the contract.
//
// Times. The audit log, ESXi's logs and newer syslog lines say which time zone they mean. Older syslog lines
// ("Mar 13 22:14:01") are the machine's own time and leave the year out: the year is worked back from the day the file
// was last changed, one less each time the months start again. A history often has no times at all: its commands are
// then a list, not events.
//
// Passwords. A command can hold one, so every command goes through ``safe`` before anything else sees it: ``hide``,
// the same lines as the other readers, and MORE_HIDE for what Linux programs take.
(function (root) {
  "use strict";
  function reader() {
    const MOST = { events: 200000, rows: 200, line: 8000, command: 4000, whole: 256 * 1024 ** 2, shown: 200000 };
    const count = (n) => String(n).replace(/\B(?=(\d{3})+$)/g, ",");
    const cut = (s, most) => (s.length > most ? s.slice(0, most) + "…" : s);
    const tidy = (s, most) => cut(String(s === undefined || s === null ? "" : s).replace(/[\u0000-\u001f\u007f]+/g, " ").trim(), most || 200);
    const source = (w) => w.name + (w.folder ? ", in " + w.folder : "");

    // ---- what must not be shown (text.js, evtx.js and links.js have the same lines, and a test compares them)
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

    // What Linux programs take a password as, where the lines above do not look.
    const SHUT = "(?=[\\s;&|)`\"']|$)", OPEN = "(?:^|[\\s;&|(`{\"'=/])";
    const at = (names) => OPEN + "(?:" + names + ")(?=[\\s;&|)`}\"']|$)";
    const ONE = "(\"[^\"\\n]{0,500}\"?|'[^'\\n]{0,500}'?|[^\\s;&|]{1,500})";
    const all = (text) => new RegExp(text, "gi");
    const TAKES = "(?:chpasswd|passwd|smbpasswd|kinit|cryptsetup|vncpasswd|gpg|sshpass|su|openssl\\s{1,5}passwd|mkpasswd|sudo\\s{1,5}(?:-\\S{1,20}\\s{1,5}){0,4}-\\w{0,5}S\\w{0,5}|docker\\s{1,5}login)";
    const MORE_HIDE = [
      [/\$(?:1|2[abxy]?|5|6|7|y|gy|apr1)\$[.\/A-Za-z0-9$,=+-]{8,300}/g, () => HID],                                              // a password's hash, as shadow keeps it
      [all("(" + at("echo|printf") + "\\s{1,9}(?:-\\w{1,5}\\s{1,9}){0,3})([^|\\n]{1,600}?)(\\s{0,9}\\|\\s{0,9}(?:sudo\\s{1,9}(?!-))?(?:/\\S{0,30}/)?" + TAKES + SHUT + ")"), (x, a, v, b) => a + HID + b],
      [all("(" + at("chpasswd|passwd|smbpasswd|kinit|cryptsetup|gpg|su|sudo") + "[^|;\\n<]{0,200}<<<\\s{0,9})" + ONE), (x, a) => a + HID],
      ...[["useradd|usermod|adduser|mongo\\w{0,12}|hydra|medusa|ncrack|smbmap", "-p|--password"], ["(?:docker|podman|helm|oc|az|vault)\\s{1,5}login", "-p|--password"], ["sshpass|mariadb\\w{0,12}|mysql\\w{0,12}", "-p(?=\\S)"], ["zip|unzip", "-P"], ["ssh-keygen", "-[NP]"],
        ["ldap\\w{1,12}", "-w"], ["redis-cli", "-a"], ["esxcli\\s.{0,60}\\baccount", "-p|-c|--password|--password-confirmation"], ["openssl", "-k|-K|-pass(?:in|out)?\\s{1,9}pass:|pass:"]]
        .map(([names, flags]) => { const flag = new RegExp("(\\s(?:" + flags + ")[\\s=]{0,9})" + ONE, "g"); return [all(at(names) + "[^|;\\n]{0,4000}"), (line) => line.replace(flag, (x, a) => a + HID)]; }),
      [all("(" + at("smbclient|rpcclient|net|mount\\.cifs|crackmapexec|nxc|netexec|smbget|wmic|winexe") + "[^|;\\n]{0,400}?\\s(?:-U|--user(?:name)?)[\\s=]{0,9}[\"']?[^\\s%\"']{1,200}%)([^\\s\"';&|]{1,300})"), (x, a) => a + HID],
      [all("(\\b(?:secretsdump|wmiexec|psexec|smbexec|atexec|dcomexec|getuserspns|getnpusers|gettgt|mssqlclient|smbclient|ntlmrelayx|evil-winrm|impacket-\\w{2,20})(?:\\.py)?\\s[^|;\\n]{0,300}?[\\w.-]{1,80}(?:/[\\w.$-]{1,80})?:)([^\\s@\"']{1,300})(?=@|[\\s\"']|$)"), (x, a) => a + HID],
      [all("(" + at("openssl\\s{1,9}passwd|mkpasswd") + "(?:\\s{1,9}-(?:salt\\s{1,9}\\S{1,60}|\\w{1,12})){0,4}\\s{1,9})(?!-)" + ONE), (x, a) => a + HID],
      [all("(" + at("htpasswd") + "\\s{1,9}-\\w{0,6}b\\w{0,6}\\s{1,9}(?:-\\w{1,4}\\s{1,9}){0,3}(?:\\S{1,300}\\s{1,9})?\\S{1,100}\\s{1,9})" + ONE + "(?=\\s{0,9}(?:$|[;&|]))"), (x, a) => a + HID],
      [all("(" + at("vault") + "\\s{1,9}login\\s{1,9})(?!-)" + ONE), (x, a) => a + HID],
      [all("(\\bconfigure\\s{1,9}set\\s{1,9}\\S{0,60}(?:key|token|secret|password)\\S{0,20}\\s{1,9})" + ONE), (x, a) => a + HID],
      [all("(\\b(?:requirepass|identified\\s{1,9}by|auth_pass)\\s{1,9})" + ONE), (x, a) => a + HID],
    ];
    const safe = (text) => {
      let s = String(text || "").slice(0, MOST.line);
      for (const [find, put] of MORE_HIDE) s = s.replace(find, put);
      return hide(s);
    };

    // ---- what a command does, when it is worth a look
    // [sign, why, pattern, what makes it something else]. The first that fits gives the sign, so the worst come first.
    // Every wait between two words has a limit, so a long line cannot hold the page up.
    const SH = "(?:/\\S{0,30}/)?(?:ba|z|da|k|a|c|tc)?sh", RUN = "(?:" + SH + "|(?:/\\S{0,30}/)?(?:python[\\d.]{0,5}|perl|php|ruby|node))", SUDO = "(?:sudo\\s{1,9}(?:-\\S{1,20}\\s{1,9}){0,3})?";
    const FIRST = "(?:^|[;&|(]\\s{0,9})(?:(?:sudo|nohup|exec|setsid|time|busybox)\\s{1,9}(?:-\\S{1,20}\\s{1,9}){0,3}){0,3}";
    const TMP = "(?:/tmp|/var/tmp|/dev/shm|/run/shm|/scratch|/vmfs/volumes)", INTO = "(?:>\\|?|>>|\\btee(?:\\s{1,9}-\\w{1,3}){0,2})\\s{0,9}[\"']?";
    const LOG = "/var/(?:run/)?log(?:/(?:\\*|audit(?:/\\*|/audit\\.log)?|journal(?:/\\S{0,80})?|(?:auth\\.log|secure|syslog|messages|wtmp|btmp|lastlog|kern\\.log|cron|faillog|shell\\.log|hostd\\.log|vobd\\.log|vmkernel\\.log|audit\\.log|(?:nginx|apache2|httpd)/(?:\\*|\\w{0,20}access[._]log))))?/?" + SHUT;
    const GUARDS = "(?:apparmor|auditd|firewalld|ufw|ip6?tables|nftables|rsyslogd?|syslog(?:-ng)?|systemd-journald|fail2ban|clamav-daemon|clamd|osqueryd|falcon-sensor|cbdaemon|cbagentd|mdatp|sentinel(?:one|d)|wazuh-agent|ossec\\w{0,12}|filebeat|auditbeat|elastic-agent|ds_agent|esets|sophos\\S{0,20}|sav-protect|xagt|cybereason\\S{0,20}|traps_pmd|kesl(?:-supervisor)?|aliyun\\S{0,20}|aegis|cloudmonitor)(?:\\.service)?";
    const START_UP = "/(?:etc/(?:crontab|cron\\.\\w{1,10}/|rc\\.local|rc\\.d/|profile|bash\\.bashrc|bashrc|ld\\.so\\.preload|systemd/system/|systemd/system-generators/|init\\.d/|udev/rules\\.d/|update-motd\\.d/)|var/spool/cron|(?:usr/)?lib/systemd/system/)";
    const HOME = "(?:~|\\$HOME|/root|/home/[^/\\s]{1,60})", OWN_START = "(?:" + HOME + "/)?\\.(?:bashrc|profile|bash_profile|bash_login|zshrc|config/systemd/user/|config/autostart/)";
    const HISTORY = "[^\\s;|&]{0,80}(?:\\.\\w{0,4}sh_history|fish_history|\\$HISTFILE)\\b", TOOLS = "(?:linpeas\\w{0,20}|linenum|linux-exploit-suggester\\S{0,5}|pspy(?:32|64)?s?|mimipenguin|deepce|pwnkit|dirtypipe|traitor-amd64|gs-netcat|nxc|netexec|crackmapexec|bloodhound-python|bloodhound\\.py|evil-winrm|msfconsole|msfvenom|villain|hoaxshell|sliver-client|sliver-server|merlin-agent|kerbrute|certipy\\S{0,3}|coercer|responder\\.py|ntlmrelayx|secretsdump|wmiexec|smbexec|atexec|dcomexec|getuserspns|getnpusers|impacket-\\w{2,20}|ebpfkit|bpfdos)";
    const CMD = (names) => FIRST + "(?:/\\S{0,30}/)?(?:" + names + ")(?=\\s|$)";
    const any = (...parts) => new RegExp(parts.join("|"), "i");
    const LEAVES = /^\s{0,9}(?:sudo\s{1,9})?(?:pkill|killall|kill|[pef]?grep|find|locate|which|whereis|rm|ps|ls|apt(?:-get)?|yum|dnf|man|systemctl\s{1,9}(?:stop|disable|status))\b/i; // looking for a thing, or removing it, is not running it
    // curl ... | python3 -m json.tool: what was fetched is read by a program written on the line, and not run.
    const ONLY_READS = "(?:(?<=sh)|(?!\\s{1,9}-\\w{0,3}[cemnpr]\\s(?![^|]{0,400}(?:\\b(?:exec|eval|system|popen|subprocess|spawn|child_process)\\b|`))))";
    const SIGNS = [
      // ---- VMware ESXi
      ["esxi-stop", "Switches virtual machines off by force", any(at("esxcli") + ".{0,120}\\bvm\\s{1,9}process\\s{1,9}kill\\b", at("vim-cmd") + ".{0,60}vmsvc/power\\.off\\b", at("kill|pkill|killall") + ".{0,80}\\bvmx", "\\bvmx\\w{0,9}\\b.{0,160}\\bxargs\\s{1,9}(?:-\\S{1,9}\\s{1,9}){0,3}kill\\b")],
      ["esxi-encrypt", "Starts a program on the storage that holds the virtual machines", any(FIRST + "(?:" + TMP + "/\\S{1,200}|\\./\\S{1,100})\\s.{0,200}/vmfs/volumes"), /\/ghettovcb\.sh\s+(?:\S+\s+){0,4}-[afgm]\b/i],
      ["esxi-wipe", "Deletes virtual machines' disks", any(at("rm") + "[^;|]{0,300}\\.(?:vmdk|vmem|vmsn|vbk|vib|vrb)\\b", at("rm") + "\\s{1,9}(?:-\\S{1,9}\\s{1,9}){0,3}-\\w{0,5}r\\w{0,5}\\s[^;|]{0,200}/vmfs/volumes/", at("vmkfstools") + "\\s.{0,40}(?:-U|--deletevirtualdisk)\\b", at("dd") + "\\s.{0,200}\\bof=/(?:vmfs|dev/disks)/", at("find") + "\\s{1,9}/vmfs/volumes.{0,200}\\s-delete\\b")],
      ["esxi-snapshots", "Removes virtual machines' snapshots", any(at("vim-cmd") + ".{0,60}vmsvc/snapshot\\.remove")],
      ["esxi-package", "Lets in a package nobody has vouched for", any(at("esxcli") + ".{0,60}\\bsoftware\\s{1,9}acceptance\\s{1,9}set\\b.{0,60}community", at("esxcli") + ".{0,60}\\bsoftware\\s{1,9}(?:vib|component)\\s{1,9}(?:install|update|apply)\\b.{0,400}(?:--no-sig-check|--force|\\s-f\\b)")],
      ["esxi-guard", "Switches off a protection or a log of the ESXi host", any("execinstalledonly\\b.{0,60}(?:-i|-v|--int-value|--value)[\\s=]{1,3}(?:0|false)\\b", at("esxcfg-advcfg") + "\\s{1,9}(?:-s|--set)\\s{1,3}0\\s{1,9}/user/execinstalledonly",
        at("esxcli") + ".{0,60}\\bnetwork\\s{1,9}firewall\\s{1,9}(?:unload\\b|set\\b.{0,80}(?:(?:-e|--enabled)[\\s=]{1,3}(?:false|0|no)|(?:-d|--default-action)[\\s=]{1,3}(?:true|1|pass))\\b)", at("esxcli") + ".{0,60}\\bsystem\\s{1,9}syslog\\s{1,9}config\\s{1,9}set\\b.{0,200}(?:--loghost=(?:''|\"\"|127\\.|\\s|$)|--logdir=/(?:tmp|dev/null))",
        at("esxcli") + ".{0,60}\\bsystem\\s{1,9}auditrecords\\s{1,9}(?:local|remote)\\s{1,9}disable\\b", "/etc/init\\.d/(?:vmsyslogd|firewall)\\s{1,9}stop\\b", "vimsvc/auth/lockdown_mode_exit")],
      // ---- a way in, or a program from outside
      ["reverse", "Hands a shell to another machine", any(">&\\s{0,3}/dev/(?:tcp|udp)/(?!localhost|127\\.)", SH + "\\s{1,9}-i.{0,40}/dev/(?:tcp|udp)/", "\\d<>\\s{0,3}/dev/(?:tcp|udp)/(?!localhost|127\\.|\\$)", at("nc|ncat|netcat|nc\\.\\w{1,12}") + "[^;|]{0,200}\\s-(?:e|c|\\w{0,6}e)\\s{0,3}[\"']?" + SH + "\\b",
        "\\bmk(?:fifo|nod)\\b.{0,300}\\b(?:nc|ncat|netcat|telnet|s_client)\\b", at("python[\\d.]{0,5}") + ".{0,40}\\s-c\\b(?=.{0,600}\\bsocket\\b).{0,600}(?:dup2|pty\\.spawn|subprocess)", at("perl") + ".{0,20}\\s-\\w{0,5}e(?=.{0,600}\\bsocket\\b).{0,600}(?:exec|fdopen)", at("php\\d{0,2}") + ".{0,20}\\s-r.{0,300}\\bfsockopen\\b", at("ruby") + ".{0,20}\\s-\\w{0,6}.{0,300}\\btcpsocket\\b",
        at("socat") + "(?=.{0,300}\\bexec:).{0,300}\\b(?:tcp|udp|openssl)", "\\bs_client\\b.{0,200}\\|\\s{0,9}" + SH + "\\b", at("telnet") + "\\s.{0,200}\\|\\s{0,9}" + SH + "\\b", "/inet/(?:tcp|udp)/0/")],
      ["coded", "Turns coded text back into commands and runs it", any("\\bbase64\\s{1,9}(?:-d|-di|--decode)\\b.{0,400}\\|\\s{0,9}" + SUDO + RUN + "\\b", SH + "\\s{1,9}-\\w{0,3}c\\s.{0,600}\\bbase64\\s{1,9}(?:-d|-di|--decode)\\b", "\\beval\\b.{0,600}\\bbase64\\s{1,9}(?:-d|-di|--decode)\\b", "\\bexec\\(.{0,120}b64decode", "\\bxxd\\s{1,9}(?:-\\w{1,4}\\s{1,9}){0,3}-r\\b.{0,300}\\|\\s{0,9}" + SUDO + RUN + "\\b", "\\bopenssl\\s.{0,100}\\s-d\\b.{0,200}\\|\\s{0,9}" + SUDO + RUN + "\\b", "\\bpython[\\d.]{0,5}\\s{1,9}-c\\b(?=.{0,600}(?:\\b(?:exec|eval|system|popen|subprocess)\\b|\\|\\s{0,9}" + SUDO + RUN + "\\b)).{0,300}(?:b64decode|fromhex)\\(")],
      ["miner", "Mines cryptocurrency", any("\\bstratum\\d?\\+(?:tcp|udp|ssl|tls)://", "(?:^|[\\s/])xmrig\\b", "--donate-level\\b", "\\s--nicehash\\b", "--algo[=\\s](?:rx/|cn/|cryptonight|randomx)", "\\b(?:kinsing|kdevtmpfsi|kthreaddk)\\b", "\\b(?:minexmr|supportxmr|moneroocean|c3pool|hashvault|nanopool|2miners|xmrpool)\\.(?:com|org|pro|stream|eu)\\b"), LEAVES],
      ["tool", "Names a known attack tool", any(OPEN + "(?:" + TOOLS + ")(?:\\.sh|\\.py|\\.pl)?(?=[\\s;&|)`\"']|$)", "\\bgsocket\\.io/"), LEAVES],
      ["fetch-run", "Downloads something and runs it in one go", any(at("curl|wget|fetch|lwp-download") + "[^|]{0,600}\\|\\s{0,9}" + SUDO + "(?:env\\s.{0,60})?" + RUN + "\\b" + ONLY_READS, SH + "\\s{1,9}(?:-\\w{1,6}\\s{1,9}){0,2}(?:<\\(|[\"']?\\$\\(|[\"']?`)\\s{0,9}(?:curl|wget)\\b", at("curl|wget") + ".{0,400}(?:;|&&)\\s{0,9}" + SUDO + "chmod\\s.{0,200}(?:;|&&|&)\\s{0,9}(?:(?:sudo|nohup)\\s{1,9}){0,2}(?:\\./|" + TMP + "/|" + SH + "\\s)", "\\beval\\s.{0,20}\\b(?:curl|wget)\\b", "\\bexec\\(.{0,80}urlopen")],
      // ---- hiding, and switching things off
      ["wipe", "Wipes the machine", any(at("rm") + "\\s[^;|&]{0,100}--no-preserve-root\\b", at("dd") + "\\s(?=[^;|&]{0,200}\\bif=/dev/(?:zero|u?random)\\b)[^;|&]{0,200}\\bof=/dev/(?:[sv]da|xvda|nvme0n1)" + SHUT)],
      ["spawn", "Opens a shell from inside another program", any("\\bpython[\\d.]{0,5}\\s.{0,120}\\bpty\\.spawn\\s{0,3}\\(\\s{0,3}\\\\?[\"']" + SH + "\\b", at("find") + "\\s.{0,200}-exec\\s{1,9}" + SH + "\\s{0,3}(?:-p\\s{0,3})?\\\\?;", at("g?awk|nawk|mawk") + "\\s.{0,40}\\bBEGIN\\s{0,3}\\{\\s{0,3}system\\(\\s{0,3}\\\\?[\"']" + SH + "[\"'\\\\]", at("vim?|rvim") + "\\s.{0,60}-c\\s{1,3}[\"']:?!?\\s{0,3}" + SH + "\\b", at("script") + "\\s{1,9}(?:-\\w{1,3}\\s{1,9}){0,2}(?:-\\w{0,2}c\\s{1,3}[\"']?" + SH + "[\"']?\\s{1,9})?/dev/null" + SHUT)],
      ["logs", "Empties, changes or deletes a log", any("\\bjournalctl\\s.{0,60}--vacuum-time=0(?![\\d.])", at("dd") + "\\s.{0,200}\\bof=" + LOG, at("mv") + "\\s{1,9}(?:-\\S{1,9}\\s{1,9}){0,3}" + LOG + "\\s{0,9}(?:/dev/null|/tmp|/dev/shm)", at("rm|shred|unlink|truncate|wipe|srm") + "\\s[^;|&]{0,200}" + LOG, "(?:^|[^>\\d&])>\\|?\\s{0,9}" + LOG, at("cp|ln") + "\\s{1,9}(?:-\\S{1,9}\\s{1,9}){0,3}/dev/null\\s{1,9}" + LOG, at("sed") + "\\s[^;|]{0,40}-i[^;|]{0,300}\\s[\"']?/var/(?:run/)?log/[\\w./*{},-]{1,200}[\"']?(?=\\s{0,9}(?:$|[;&|])|\\s{1,9}(?:/|\\d?>))", "\\bjournalctl\\s.{0,60}--vacuum-(?:time=\\d{1,2}s\\b|size=\\d{1,3}K?(?![\\dKMGT])|files=1\\b)", at("find") + "\\s{1,9}/var/log\\b(?!.{0,300}\\s-[cma](?:time|min)\\s)(?![^;|&]{0,300}-name\\s{1,9}[\"']?\\*[\\w.*-]{0,12}\\.(?:gz|xz|bz2|zip|old|\\d)).{0,300}(?:\\s-delete\\b|\\brm\\s)")],
      ["creds", "Reads passwords or keys", any(at("find") + "\\s.{0,200}(?:-i?name|-i?path)\\s{1,9}[\"']?\\S{0,60}(?:\\.netrc|\\.git-credentials|\\.vault-token|\\.npmrc|\\.pgpass|\\.aws/credentials|\\.docker/config\\.json)[\"']?\\s.{0,100}-exec\\s{1,9}(?:sh\\s{1,9}-c|cat|cp)\\b", at("cat|grep") + "\\s[^;]{0,200}\\.(?:bash|zsh|mysql)_history\\b[^;]{0,200}>\\s{0,3}(?:/tmp|/dev/shm)/", at("cat|cp|less|more|head|tail|strings|base64|tar|scp|curl|vi|vim|nano|xxd") + "\\s[^;|]{0,200}/etc/(?:g?shadow|krb5\\.keytab)-?" + SHUT, at("unshadow"), "\\b169\\.254\\.169\\.254/\\S{0,200}(?:\\biam/|security-credentials|identity/oauth2|user-data)", "\\bmetadata\\.google\\.internal/\\S{0,200}service-accounts", "\\b169\\.254\\.170\\.2/",
        at("cat|less|more|base64|strings") + "\\s(?:2>|[^;|>]){0,200}/(?:\\.aws/credentials|\\.ssh/id_[a-z0-9]{2,12}|\\.kube/config|\\.docker/config\\.json|\\.git-credentials|\\.pgpass|\\.my\\.cnf)" + SHUT, at("curl") + "\\s[^;|]{0,300}(?:@|file://|-T\\s{0,3}|--upload-file\\s{1,3})[\"']?\\S{0,100}/(?:\\.aws/credentials|\\.ssh/id_[a-z0-9]{2,12}|\\.kube/config|\\.docker/config\\.json|\\.git-credentials|\\.pgpass|\\.my\\.cnf)" + SHUT, at("find") + "\\s.{0,200}-i?name\\s{1,9}[\"']?\\*?(?:id_rsa|id_dsa|id_ed25519|id_ecdsa|\\.pem|\\.kdbx|\\.ppk|credentials)")],
      ["guard", "Switches off a firewall, a log or a security program", any("\\bsystemctl\\s{1,9}(?:-\\S{1,20}\\s{1,9}){0,4}(?:stop|disable|mask|kill)\\s{1,9}(?:[\\w@.-]{1,60}\\s{1,9}){0,6}(?<stopped>" + GUARDS + ")" + SHUT + "(?!.{0,200}\\bsystemctl\\s{1,9}(?:re)?start\\s{1,9}\\k<stopped>)", "\\bservice\\s{1,9}" + GUARDS + "\\s{1,9}stop\\b", "/etc/init\\.d/" + GUARDS + "\\s{1,9}stop\\b", "\\bchkconfig\\s{1,9}(?:\\S{1,30}\\s{1,9}){0,3}" + GUARDS + "\\s{1,9}off\\b", "\\bupdate-rc\\.d\\s{1,9}(?:-f\\s{1,9})?" + GUARDS + "\\s{1,9}(?:remove|disable)\\b",
        "\\bsetenforce\\s{1,9}(?:0|permissive)\\b", "\\bselinux=(?:disabled|permissive|0)\\b", "\\baa-teardown\\b", "\\bauditctl\\s.{0,20}-(?:e\\s{0,3}0|D)\\b(?!.{0,100}(?:\\baugenrules\\b|\\bauditctl\\s{1,9}-R))", "\\bufw\\s{1,9}(?:--force\\s{1,9})?(?:disable|reset)\\b", "\\bip6?tables\\s{1,9}(?:-t\\s{1,9}\\w{1,20}\\s{1,9})?(?:-F|--flush)\\s{0,9}(?:$|[;&|])", "\\bip6?tables\\s{1,9}(?:-P|--policy)\\s{1,9}INPUT\\s{1,9}ACCEPT\\b", "\\bnft\\s{1,9}flush\\s{1,9}ruleset\\b",
        at("pkill|killall") + "\\s{1,9}(?:-\\S{1,9}\\s{1,9}){0,3}" + GUARDS + SHUT, at("apt|apt-get|yum|dnf|rpm|dpkg") + "\\s.{0,60}(?:remove|purge|erase|\\s-e|\\s-r)\\s.{0,60}\\b(?:falcon-sensor|mdatp|sentinel\\w{0,8}|wazuh-agent|auditd|aegis|fail2ban)\\b", "\\bmdatp\\s{1,9}config\\s{1,9}real-time-protection\\s.{0,20}disabled\\b")],
      ["guard", "Switches off a protection of the kernel, or the journal", any("\\brandomize_va_space\\s{0,3}=\\s{0,3}0\\b", "\\bStorage=none\\b.{0,200}journald\\.conf")],
      ["backdated", "Gives a file a time that is not its own", any(at("touch") + "\\s(?:.{0,60}\\s)?(?:-\\w{0,4}r|--reference)[\\s=]{0,3}(?:/usr)?/(?:s?bin|etc|lib)/", at("touch") + "\\s(?:.{0,60}\\s)?(?:-\\w{0,4}[tdr]|--date|--reference)[\\s=].{0,100}\\s/(?:etc|usr|s?bin|lib|boot)/")],
      ["history", "Switches off or empties the shell's history", any("\\bunset\\s{1,9}(?:\\w{1,20}\\s{1,9}){0,4}HIST(?:FILE|SIZE)\\b", "\\bHISTFILE=(?:[\"']?/dev/null|\"\"|''|\\s|;|$)", "\\bHIST(?:FILE)?SIZE=0(?!\\d)", "\\bhistory\\s{1,9}-\\w{0,3}c\\w{0,3}\\b", "\\bset\\s{1,9}\\+o\\s{1,9}history\\b", "\\bshopt\\s{1,9}-\\w{0,3}u\\w{0,3}\\s{1,9}history\\b", at("rm|shred|unlink|truncate|srm|wipe") + "\\s(?:[^\\s;|&]{1,80}\\s{1,9}){0,6}" + HISTORY, "(?:^|[^>])>\\|?\\s{0,9}" + HISTORY, at("ln") + "\\s{1,9}-\\S{1,9}\\s{1,9}/dev/(?:null|zero)\\s{1,9}" + HISTORY, at("chattr") + "\\s{1,9}\\+\\w{1,3}\\s{1,9}" + HISTORY)],
      // ---- staying
      ["root", "Gives an account the rights of root", any(CMD("useradd|usermod|adduser") + "(?:\\s.{0,200})?\\s(?:-\\w{0,6}u|--uid)[\\s=]{0,3}0" + SHUT, CMD("usermod|useradd") + "(?:\\s.{0,200})?\\s(?:-\\w{0,5}G|--groups)[\\s=]{1,9}\\S{0,80}\\b(?:sudo|wheel|root|admin|docker|lxd)\\b", CMD("adduser") + "\\s{1,9}[\\w.-]{1,60}\\s{1,9}(?:sudo|wheel|root|admin|docker|lxd)" + SHUT, at("gpasswd") + "\\s{1,9}-a\\s{1,9}\\S{1,60}\\s{1,9}(?:sudo|wheel|root|admin|docker|lxd)" + SHUT, ":0:0:.{0,300}" + INTO + "/etc/passwd\\b", "\\bNOPASSWD\\b.{0,300}" + INTO + "/etc/sudoers", INTO + "/etc/(?:passwd|shadow|sudoers)",
        at("esxcli") + ".{0,60}\\bsystem\\s{1,9}permission\\s{1,9}set\\b.{0,200}\\badmin\\b", at("vim-cmd") + ".{0,60}vimsvc/auth/entity_permission_add\\b.{0,200}\\badmin\\b")],
      ["root", "Lets an account act as root, or anyone in, without a password", any(INTO + "/etc/doas\\.conf\\b", at("sed") + "\\s(?=[^;&]{0,200}(?:NOPASSWD|!authenticate|timestamp_timeout=-))[^;&]{0,40}-i[^;&]{0,300}/etc/sudoers", "\\bpam_(?:permit|exec)\\.so\\b.{0,200}/etc/pam\\.d/")],
      ["account", "Makes an account or sets a password", any(CMD("useradd|adduser") + "\\s", "(?:\\|\\s{0,9}(?:sudo\\s{1,9})?|^)(?:/\\S{0,30}/)?chpasswd" + SHUT, CMD("passwd") + "(?!\\s{1,9}(?:-S|--status|-l|--lock)\\b)", at("esxcli") + ".{0,60}\\bsystem\\s{1,9}account\\s{1,9}(?:add|set)\\b", at("vim-cmd") + ".{0,60}vimsvc/auth/")],
      ["account", "Gives a service's account a shell to sign in with", any(CMD("chsh|usermod") + "(?:\\s.{0,60})?\\s(?:-s|--shell)[\\s=]{1,3}" + SH + "\\s{1,9}(?:nobody|daemon|bin|sys|games|man|lp|mail|news|www-data|apache|nginx|mysql|postgres|sync)" + SHUT)],
      ["suid", "Makes a program run as its owner, whoever starts it", any(at("chmod") + "\\s{1,9}(?:-\\S{1,12}\\s{1,9}){0,3}(?:0?[4567]\\d{3}|(?:ug?|a)?\\+[rwx]{0,3}s[rwx]{0,3})\\s", at("setcap") + "\\s.{0,60}cap_(?:setuid|sys_admin|dac_override|sys_ptrace)\\b", at("install") + "\\s.{0,60}-m\\s{0,3}0?[4567]\\d{3}\\b")],
      ["key", "Adds a key that can sign in", any(INTO + "\\S{0,200}authorized_keys2?\\b", at("curl|wget") + "\\s.{0,300}-[oO]\\s{0,3}\\S{0,200}authorized_keys2?\\b", at("cp|mv") + "\\s[^;|&]{0,300}authorized_keys2?\\b")],
      ["stay", "Sets something to start by itself", any(INTO + START_UP, at("cp|mv|install|ln|curl|wget") + "\\s[^;|&]{0,300}\\s[\"']?" + START_UP, "\\|\\s{0,9}" + SUDO + "(?:/\\S{0,30}/)?crontab\\s{1,9}(?:-u\\s{1,9}\\S{1,60}\\s{1,9})?-(?=[\\s;&|)\"']|$)", at("crontab") + "\\s{1,9}(?:-u\\s{1,9}\\S{1,60}\\s{1,9})?(?:/|\\./)\\S", "(?:\\bcurl|\\bwget|\\bnc\\b|base64|/tmp/|/dev/shm/|nohup|/dev/tcp).{0,300}" + INTO + OWN_START, at("insmod") + "\\s")],
      ["locked", "Locks a file so that it cannot be changed or deleted", any(at("chattr") + "\\s{1,9}(?:-\\w{1,3}\\s{1,9}){0,3}\\+\\w{0,4}i\\w{0,4}\\s")],
      ["locked", "Takes the lock off a file that says who can sign in or what starts by itself", any(at("chattr") + "\\s{1,9}(?:-\\w{1,3}\\s{1,9}){0,3}-\\w{0,4}[ia]\\w{0,4}\\s{1,9}(?:\\S{1,200}\\s{1,9}){0,3}\\S{0,100}(?:/etc/(?:passwd|shadow|sudoers|cron)|/var/spool/cron|/\\.ssh\\b|authorized_keys)")],
      // ---- moving on, and out
      ["sent", "Sends files to another place", any(at("curl") + "\\s(?:.{0,300}\\s)?(?:-d|--data(?:-\\w{1,10})?|--form)[\\s=]{0,3}[\"']?(?:\\w{1,40}=)?@(?:/etc/|/root/|\\S{0,80}/\\.(?:ssh|aws|kube|gnupg|bash_history))", at("rclone") + "\\s.{0,60}\\b(?:copy|sync|move|copyto)\\s", at("curl") + "(?:\\s.{0,300})?(?:\\s-T\\s|\\s--upload-file\\b|\\s-F\\s{0,3}[\"']?\\w{1,40}=@|--data-binary\\s{1,3}[\"']?@)", "\\b(?:transfer\\.sh|gofile\\.io|0x0\\.st|temp\\.sh|bashupload\\.com|oshi\\.at|anonfiles\\.com|catbox\\.moe)\\b", at("mega-?put|mega-sync|megacopy"), "\\baws\\s{1,9}s3\\s{1,9}(?:cp|sync|mv)\\s{1,9}(?!s3://)\\S{1,300}\\s{1,9}s3://", at("scp|rsync") + "\\s.{0,300}@(?!10\\.|127\\.|192\\.168\\.|172\\.(?:1[6-9]|2\\d|3[01])\\.)(?:\\d{1,3}\\.){3}\\d{1,3}:", at("wget") + "\\s.{0,100}--post-file\\b")],
      ["tunnel", "Opens a tunnel to or through another machine", any(at("ssh") + "\\s(?:.{0,300}\\s)?-\\w{0,6}[RD]\\s{0,3}(?:[\\w.*-]{1,60}:)?\\d{2,5}\\b", at("chisel\\S{0,20}") + "\\s{1,9}(?:client|server)\\b", at("frp[cs]") + "\\s{1,9}-c\\b", at("ngrok|localtonet|bore|cloudflared") + "\\s{1,9}(?:tcp|http|tunnel|local)\\b", at("socat") + "\\s.{0,80}tcp\\d?-listen:.{0,200}\\b(?:tcp|udp)\\d?:", at("(?:ligolo\\S{0,12}|revsocks|gost|rathole|wstunnel)") + "\\s{1,9}-", at("iox") + "\\s{1,9}(?:fwd|proxy)\\b"), LEAVES],
      ["esxi-open", "Switches on SSH or the shell of the ESXi host", any(at("vim-cmd") + ".{0,60}hostsvc/(?:enable|start)_(?:ssh|esx_shell)\\b", "/etc/init\\.d/SSH\\s{1,9}start\\b")],
      ["tmp-run", "Runs something from a folder anyone can write to, or makes it ready to", any("\\bLD_PRELOAD=[\"']?(?:/tmp|/var/tmp|/dev/shm)/", at("cp") + "\\s{1,9}(?:-\\S{1,9}\\s{1,9}){0,2}(?:/usr)?/bin/(?:ba|da)?sh\\s{1,9}(?:/tmp|/var/tmp|/dev/shm)/", at("chmod") + "\\s{1,9}(?:-\\S{1,9}\\s{1,9}){0,2}(?:[ugoa]{0,3}\\+[rwx]{0,3}x|0?[75][0-7]{2})\\s{1,9}(?:\\S{1,200}\\s{1,9}){0,2}" + TMP + "/\\S", FIRST + "(?:" + SH + "\\s{1,9}(?:-\\w{1,5}\\s{1,9})?|python[\\d.]{0,5}\\s{1,9}|perl\\s{1,9}|\\.\\s{1,9})?" + TMP + "/\\S", "(?:^|[;&|]\\s{0,9})cd\\s{1,9}" + TMP + "[^\\s;&|]{0,100}\\s{0,9}(?:;|&&)(?:.{0,300}(?:;|&&))?\\s{0,9}(?:(?:sudo|nohup)\\s{1,9}){0,2}\\./\\S")],
      ["esxi-list", "Lists the virtual machines on the host", any(at("esxcli") + ".{0,60}\\bvm\\s{1,9}process\\s{1,9}list\\b", at("vim-cmd") + ".{0,60}vmsvc/getallvms\\b")],
    ];
    // What coded text on a command line says, when it is text.
    function uncoded(s) {
      if (!/base64|b64decode/i.test(s)) return "";
      for (const m of s.matchAll(/[A-Za-z0-9+\/]{24,4000}={0,2}/g)) {
        try {
          const raw = atob(m[0].slice(0, m[0].length - (m[0].includes("=") ? 0 : m[0].length % 4)));
          if (/^[\t\n\r\x20-\x7e]{12,}$/.test(raw)) return raw;
        } catch { /* not coded after all */ }
      }
      return "";
    }
    // A line cut into its commands: at ; & and |, but not inside quotes.
    const commands = (s) => s.match(/(?:"[^"]*"|'[^']*'|[^;&|"'])+|["']/g) || [];
    // The signs of one command. ``sign`` is the first, ``note`` says them all in words.
    function judge(command) {
      const said = uncoded(command), s = (command + (said ? " ; " + said : "")).replace(/[\r\n]+/g, " ; ");
      const parts = commands(s), found = SIGNS.filter(([, , rx, not]) => rx.test(s) && (not !== LEAVES || parts.some((c) => rx.test(c) && !LEAVES.test(c))) && !(not && not !== LEAVES && not.test(s)));
      let note = found.length ? found[0][1] : "";
      for (const [, words] of found.slice(1)) if (note.length + words.length + 2 <= 120) note += "; " + words.toLowerCase();
      return { sign: found.length ? found[0][0] : "", note, decoded: said };
    }
    // The command as it may be shown, with what it was found to do. Judged before anything is hidden from it.
    // People and programs type the same short commands again and again, so those are only worked out once.
    const before = new Map();
    function told(raw) {
      const line = cut(String(raw).trim(), MOST.command), old = before.get(line);
      if (old) return old;
      const c = tell(line);
      if (line.length <= 300) { if (before.size >= 5000) before.clear(); before.set(line, c); }
      return c;
    }
    function tell(line) {
      const j = judge(line);
      let command = safe(line), decoded = j.decoded ? safe(j.decoded) : "";
      // Coded text with a password in it would still have it.
      if (decoded !== j.decoded) command = command.replace(/[A-Za-z0-9+\/]{24,4000}={0,2}/g, HID);
      return { command: cut(command, MOST.command), decoded: cut(decoded, MOST.command), sign: j.sign, note: j.note };
    }
    // The program a command starts, when its whole path is there.
    function programOf(command, home) {
      const m = /^\s*(?:(?:sudo|nohup|exec|setsid|time|env)\s+(?:-\S+\s+)*)*((?:~|\/)[^\s;&|<>"'`$()]{1,300})/.exec(command.slice(0, 500));
      if (!m) return "";
      return m[1][0] === "~" ? (home ? home + m[1].slice(1) : "") : m[1];
    }

    // ---- times and lines
    const MONTHS = { jan: 1, feb: 2, mar: 3, apr: 4, may: 5, jun: 6, jul: 7, aug: 8, sep: 9, oct: 10, nov: 11, dec: 12 };
    // Unix seconds from the parts of a date as written, or 0 when there is no such date.
    function time(y, mo, d, h, mi, s) {
      const t = Date.UTC(+y, mo - 1, +d, +h, +mi, +(s || 0)) / 1000, back = new Date(t * 1000);
      return +y >= 1980 && +y < 2100 && back.getUTCMonth() === mo - 1 && back.getUTCDate() === +d && +h < 24 && +mi < 60 && +(s || 0) < 61 ? t : 0;
    }
    const sane = (t) => t > 315532800 && t < 4102444800;
    const BSD = /^(?:<\d{1,3}>)?([A-Z][a-z]{2})\s{1,2}(\d{1,2})\s(?:(\d{4})\s)?(\d\d):(\d\d):(\d\d)(?:\.\d{1,9})?\s/, ISO = /^(?:<\d{1,3}>)?(?:\d\s)?(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d):(\d\d)(?:[.,]\d{1,9})?(?:(Z)|([+-])(\d\d):?(\d\d))?:?\s/;
    // The time at the start of a line: { t } or, with no year, { mo, d, h, mi, s }. ``end`` is where the words start.
    function stamp(line) {
      let m = ISO.exec(line);
      if (m) { const t = time(m[1], +m[2], m[3], m[4], m[5], m[6]); return t ? { t: t - (m[8] ? (m[8] === "-" ? -1 : 1) * (+m[9] * 3600 + +m[10] * 60) : 0), zoned: !!(m[7] || m[8]), end: m[0].length } : null; }
      m = BSD.exec(line);
      const mo = m && MONTHS[m[1].toLowerCase()];
      if (!mo) return null;
      if (m[3]) { const t = time(m[3], mo, m[2], m[4], m[5], m[6]); return t ? { t, zoned: false, end: m[0].length } : null; }
      const day = time(2024, mo, m[2], m[4], m[5], m[6]) / 86400 - 19723; // of the year. 2024 had a 29 February
      return day >= 0 ? { t: 0, day, mo, d: +m[2], h: +m[4], mi: +m[5], s: +m[6], zoned: false, end: m[0].length } : null;
    }
    const address = (s) => { const m = /^\[?(?:::ffff:)?((?:\d{1,3}\.){3}\d{1,3}|[0-9a-f]{0,4}:[0-9a-f:]{1,40}(?:\d{1,3}(?:\.\d{1,3}){3})?)(?:%\w{1,20})?\]?$/i.exec(String(s || "").trim()); return m ? m[1] : ""; };

    // A list of events that never grows past what is kept: the newest stay. Ordinary commands and the failed sign-ins,
    // of which a machine on the internet has thousands a day, make room for the rest first.
    const ORDINARY = (e) => !e.sign && /^(?:process|logoff|logon-failed)$/.test(e.kind);
    function keeper() {
      let marked = [], plain = [], left = 0;
      const trim = (list) => { const n = list.length - MOST.events; if (n <= 0) return list; left += n; return list.slice(n); };
      return {
        add(e) {
          const list = ORDINARY(e) ? plain : marked;
          list.push(e);
          if (list.length >= MOST.events * 2) { if (list === marked) marked = trim(marked); else plain = trim(plain); }
        },
        done(when) {
          marked = trim(marked);
          const room = MOST.events - marked.length;
          if (plain.length > room) { left += plain.length - room; plain = room ? plain.slice(-room) : []; }
          const events = [...marked, ...plain].filter(when);
          events.sort((a, b) => a.t - b.t);
          return { events, left };
        },
      };
    }

    // One reader for each kind of file: ``line`` is given every line in order, ``end`` gives the result.
    // ---- what somebody typed
    const KEY_START = /-----BEGIN [A-Z ]{0,30}PRIVATE KEY/, KEY_END = /-----END [A-Z ]{0,30}PRIVATE KEY/;
    const NO_TIMES = "This file keeps no times: it has the order the commands were typed in, not when.";
    function history(where, shell) {
      const events = keeper(), undated = [], home = where.user === "root" ? "/root" : where.user ? "/home/" + where.user : "", base = source(where);
      let t = 0, n = 0, total = 0, dated = 0, more = null, dropped = 0, worthOld = [], key = 0;
      function put(raw, when, at) {
        if (!raw.trim()) return;
        total++;
        const c = told(raw);
        if (when) {
          dated++;
          events.add({ t: when, kind: "process", what: "Typed into the shell", who: where.user, path: programOf(raw, home), command: c.command, decoded: c.decoded, detail: c.note, sign: c.sign, from: `${where.name}, line ${at}` });
          return;
        }
        undated.push({ text: cut(c.command, 499), note: c.note });
        // Only the newest are listed. An older one worth a look is kept for a list of its own.
        if (undated.length > MOST.rows * 4) { const old = undated.splice(0, MOST.rows * 2); dropped += old.length; worthOld.push(...old.filter((r) => r.note)); if (worthOld.length > MOST.rows * 4) worthOld = worthOld.slice(-MOST.rows * 2); }
      }
      return {
        line(line) {
          n++;
          // A private key pasted into a shell is one line after another of nothing but key.
          if (key) { key = KEY_END.test(line) ? 0 : key - 1; return; }
          if (KEY_START.test(line) && !KEY_END.test(line)) key = 120;
          if (shell === "fish") {
            const m = /^- cmd: (.*)$/.exec(line), when = !m && /^\s+when: (\d{9,11})\s*$/.exec(line);
            if (m) { if (more) put(more.raw, 0, more.at); more = { raw: m[1].replace(/\\n/g, "\n").replace(/\\\\/g, "\\"), at: n }; }
            else if (when && more) { put(more.raw, sane(+when[1]) ? +when[1] : 0, more.at); more = null; }
            return;
          }
          const stamped = /^#(\d{9,11})\s*$/.exec(line);
          if (stamped) { t = sane(+stamped[1]) ? +stamped[1] : 0; return; }
          const z = !more && /^: (\d{9,11}):\d{1,9};(.*)$/.exec(line);
          let raw = z ? z[2] : line, when = z ? (sane(+z[1]) ? +z[1] : 0) : t, from = n;
          if (more) { raw = more.raw + "\n" + raw; when = more.when; from = more.at; more = null; }
          // zsh writes a command of several lines with a backslash at the end of each but the last.
          if ((z || from !== n) && raw.endsWith("\\") && raw.length < MOST.command) { more = { raw: raw.slice(0, -1), when, at: from }; return; }
          put(raw, when, from);
        },
        end() {
          if (more) put(more.raw, more.when || 0, more.at);
          const what = { zsh: "zsh history", fish: "fish history", bash: "bash history" }[shell] || "Shell history", out = { what, records: total, notes: [] };
          if (!total) { out.notes.push("The history is empty. That can be somebody covering their tracks, or an account that was never used."); return out; }
          finish(out, events.done(() => true));
          const list = (title, rows) => (out.lists || (out.lists = [])).push({ title, who: where.user, from: base, t: sane(where.modified) ? where.modified : 0, rows });
          if (undated.length) {
            out.notes.push(dated ? "Only some of its commands have a time. The others are in a list, in the order they were typed." : NO_TIMES);
            const older = undated.slice(0, -MOST.rows).filter((r) => r.note), old = [...worthOld, ...older].slice(-MOST.rows).reverse();
            if (undated.length + dropped > MOST.rows) out.notes.push(`Only the newest ${MOST.rows} of ${count(undated.length + dropped)} commands with no time are listed.`);
            list("Shell commands typed", undated.slice(-MOST.rows).reverse());
            if (old.length) list("Older shell commands worth a look", old);
          }
          return out;
        },
      };
    }
    function finish(out, { events, left }) {
      if (left) out.notes.push(`Only ${count(MOST.events)} events are kept: ${count(left)} older ones were left out, failed sign-ins and ordinary commands first.`);
      if (events.length) { out.events = events; out.from = events[0].t; out.to = events[events.length - 1].t; }
      return out;
    }

    // ---- syslog lines: auth.log, secure, and ESXi's auth.log, shell.log, hostd.log and vobd.log
    const LOCAL = "These times are the machine's own local time, so they can be hours away from UTC.";
    const RIGHTS = /^(?:root|sudo|wheel|admin|adm|docker|lxd|shadow|disk)$/;
    const how = (s) => (s === "publickey" ? "a key" : /^keyboard/.test(s) ? "a typed answer" : s === "password" ? "a password" : tidy(s, 40));
    const OPENS = { login: "at the machine's screen", gdm: "at the desktop", "gdm-password": "at the desktop", lightdm: "at the desktop", sddm: "at the desktop", cockpit: "by the Cockpit web page", "xrdp-sesman": "by Remote Desktop (xrdp)", vsftpd: "by FTP", proftpd: "by FTP", dovecot: "to the mail server" };
    function syslog(where, label) {
      const events = keeper(), hosts = new Map(), failed = new Set(), switched = new Set(), said = new Map(), signs = new Map();
      let n = 0, records = 0, turn = 0, was = -1, final = null, yearless = 0, zoned = 0, local = 0;
      const put = (s, e) => {
        const at = { ...e, from: `${where.name}, line ${n}` };
        if (s.t) at.t = s.t; else { at.t = 1; at.bare = [turn, s.mo, s.d, s.h, s.mi, s.s]; }
        if (!s.zoned) at.local = true;
        events.add(at);
      };
      // The same thing written twice, as vobd does, is one event.
      const twice = (s, key) => { const t = s.t || s.mo * 2678400 + s.d * 86400 + s.h * 3600 + s.mi * 60 + s.s, old = said.get(key); said.set(key, t); if (said.size > 5000) said.clear(); return old !== undefined && Math.abs(t - old) <= 5; };
      const remember = (set, key) => { if (set.size > 50000) set.clear(); set.add(key); };
      function ssh(s, pid, msg) {
        let g, times = 1;
        if ((g = /^message repeated (\d{1,6}) times: \[ ?(.*)\]\s*$/.exec(msg))) { times = Math.min(200, +g[1]); msg = g[2]; }
        if ((g = /^(Accepted|Failed) ([\w\/-]{1,40}) for (invalid user |illegal user )?(.{0,100}?) from (\S{2,60}) port \d{1,5}(?: ssh2)?(?::\s(.{0,120}))?/.exec(msg))) {
          const host = address(g[5]) || tidy(g[5], 60), who = tidy(g[4], 100);
          if (g[1] === "Accepted") put(s, { kind: "logon", what: "Signed in over SSH", who, host, detail: `From ${host}, with ${how(g[2])}${g[6] ? " (" + tidy(g[6], 100) + ")" : ""}` });
          else if (g[2] !== "none") { remember(failed, pid); for (let i = 0; i < times; i++) put(s, { kind: "logon-failed", what: "SSH sign-in failed", who, host, detail: `From ${host}, wrong ${g[2] === "publickey" ? "key" : "password"}${g[3] ? " and no such account" : ""}` }); }
        } else if ((g = /^error: PAM: .{0,80}? for (illegal user |invalid user )?(.{0,100}?) from (\S{2,60})\s*$/.exec(msg))) {
          const host = address(g[3]) || tidy(g[3], 60);
          remember(failed, pid);
          put(s, { kind: "logon-failed", what: "SSH sign-in failed", who: tidy(g[2], 100), host, detail: `From ${host}, wrong password${g[1] ? " and no such account" : ""}` });
        } else if ((g = /^(?:Connection (?:closed|reset) by|Disconnected from) (authenticating|invalid) user (.{0,100}?) (\S{2,60}) port \d{1,5}/.exec(msg)) && !failed.has(pid)) {
          const host = address(g[3]) || tidy(g[3], 60);
          put(s, { kind: "logon-failed", what: "SSH sign-in given up", who: tidy(g[2], 100), host, detail: `From ${host}, before any password or key was accepted${g[1] === "invalid" ? ", and no such account" : ""}` });
        } else if ((g = /^pam_unix\(sshd:session\): session closed for user (\S{1,100})/.exec(msg))) put(s, { kind: "logoff", what: "SSH session ended", who: tidy(g[1], 100), host: "", detail: "" });
      }
      function sudo(s, msg) {
        const g = /^\s*(\S{1,100}) : (.*)$/.exec(msg), at = g ? g[2].indexOf("COMMAND=") : -1;
        if (at < 0) return;
        const before = g[2].slice(0, at), raw = g[2].slice(at + 8), of = (name) => tidy((new RegExp("(?:^|; )" + name + "=([^;]{1,300}?) ;").exec(before) || [])[1], 200), c = told(raw), as = of("USER") || "root";
        const bad = /^(?:command not allowed|user NOT in sudoers|(?:\d{1,3} )?incorrect password attempts?|a password is required|user NOT authorized)/i.exec(before);
        if (bad) put(s, { kind: "logon-failed", what: "Refused to run a command as " + as, who: tidy(g[1], 100), host: "", detail: `${bad[0][0].toUpperCase()}${bad[0].slice(1)}: ${cut(c.command, 200)}` });
        else put(s, { kind: "process", what: `Ran a command as ${as} (sudo)`, who: tidy(g[1], 100), path: programOf(raw, ""), command: c.command, decoded: c.decoded, sign: c.sign, detail: [c.note, of("PWD") && "in " + of("PWD")].filter(Boolean).join("; ") });
      }
      function accounts(s, prog, msg) {
        let g;
        if ((g = /^new user: name=([^,]{1,100}), UID=(\d{1,10}), GID=(\d{1,10}), home=([^,]{0,200}), shell=([^,]{0,100})/.exec(msg))) {
          // Packages make accounts nobody can sign in to. They are said, and are no finding.
          const service = +g[2] > 0 && +g[2] < 1000 && /(?:nologin|false)$/.test(g[5]), strong = g[2] === "0" || g[3] === "0";
          put(s, { kind: service ? "service-account" : "account", what: service ? "Account made for a service" : g[2] === "0" ? "Account made with the rights of root" : "Account made", who: tidy(g[1], 100), detail: `Number ${g[2]}${g[2] === "0" ? ", which is root" : ""}${strong && g[2] !== "0" ? ", in the group of root" : ""}, home ${tidy(g[4], 100)}, shell ${tidy(g[5], 60)}` });
        } else if ((g = /^add '([^']{1,100})' to group '([^']{1,100})'/.exec(msg))) put(s, { kind: "group", what: RIGHTS.test(g[2]) ? `Put in ${g[2]}, a group with extra rights` : `Put in the group ${tidy(g[2], 60)}`, who: tidy(g[1], 100), detail: `By ${prog}` });
        else if ((g = /^user (\S{1,100}) added by (\S{1,100}) to group (\S{1,100})/.exec(msg))) put(s, { kind: "group", what: RIGHTS.test(g[3]) ? `Put in ${g[3]}, a group with extra rights` : `Put in the group ${tidy(g[3], 60)}`, who: tidy(g[1], 100), detail: `By ${tidy(g[2], 100)}, with ${prog}` });
        else if ((g = /^change user '([^']{1,100})' UID from '(\d{1,10})' to '(\d{1,10})'/.exec(msg))) put(s, { kind: "account", what: g[3] === "0" ? "Account given the number of root" : "Account given another number", who: tidy(g[1], 100), detail: `From ${g[2]} to ${g[3]}` });
        else if ((g = /^delete user '([^']{1,100})'/.exec(msg))) put(s, { kind: "account", what: "Account deleted", who: tidy(g[1], 100), detail: "" });
        else if ((g = /^pam_unix\((?:passwd|chpasswd|usermod):chauthtok\): password changed for (\S{1,100})/.exec(msg)) || (g = /^change user '([^']{1,100})' password/.exec(msg))) { if (!twice(s, "password " + g[1])) put(s, { kind: "account", what: "Password changed", who: tidy(g[1], 100), detail: `By ${prog}` }); }
      }
      function su(s, pid, msg) {
        let g;
        if ((g = /^(FAILED SU )?\(to (\S{1,100})\) (\S{1,100}) on (\S{1,40})/.exec(msg))) {
          remember(switched, pid);
          put(s, { kind: g[1] ? "logon-failed" : "explicit-logon", what: g[1] ? "Switching account failed (su)" : `Switched to ${tidy(g[2], 60)} (su)`, who: tidy(g[3], 100), host: "", detail: `${g[1] ? "To " + tidy(g[2], 60) + ", on" : "On"} ${tidy(g[4], 40)}` });
        } else if ((g = /^pam_unix\(su(?:-l)?:session\): session opened for user (\S{1,100}?)(?:\(uid=\d{1,10}\))? by (\S{0,100}?)\(uid=(\d{1,10})\)/.exec(msg)) && !switched.has(pid) && g[3] !== "0")
          put(s, { kind: "explicit-logon", what: `Switched to ${tidy(g[1], 60)} (su)`, who: tidy(g[2], 100), host: "", detail: "" });
      }
      function esxi(s, prog, msg) {
        let g;
        if (/^shell$/i.test(prog) && (g = /^\[([^\]]{1,100})\]:\s?(.*)$/.exec(msg))) {
          if (!g[2].trim()) return;
          const c = told(g[2]);
          put(s, { kind: "process", what: "Typed into the ESXi shell", who: tidy(g[1], 100), path: programOf(g[2], ""), command: c.command, decoded: c.decoded, sign: c.sign, detail: c.note });
        } else if ((g = /\bUser (?:\S{1,60}\\)?(\S{1,100}?)@(\S{2,60}) logged in as (.{0,200})/.exec(msg))) {
          const host = address(g[2]) || tidy(g[2], 60);
          // vCenter's own account and the host's screen sign in from morning to night.
          if (/^(?:vpxuser|dcui)$/i.test(g[1]) || /^(?:127\.|::1$|localhost$)/.test(host)) return;
          put(s, { kind: "logon", what: "Signed in to the ESXi host", who: tidy(g[1], 100), host, detail: `From ${host}, with ${tidy(g[3].replace(/["\]]+$/, ""), 100)}` });
        } else if ((g = /\bCannot login (?:\S{1,60}\\)?(\S{0,100}?)@(\S{2,60})/.exec(msg))) {
          const host = address(g[2]) || tidy(g[2].replace(/["\].,]+$/, ""), 60);
          put(s, { kind: "logon-failed", what: "Sign-in to the ESXi host failed", who: tidy(g[1], 100), host, detail: `From ${host}` });
        } else if ((g = /\bAccount (\S{1,100}) was (created|removed|updated) on host\b/.exec(msg))) put(s, { kind: "account", what: g[2] === "created" ? "Account made" : g[2] === "removed" ? "Account deleted" : "Account changed", who: tidy(g[1], 100), detail: "On the ESXi host" });
        else if ((g = /\[esx\.audit\.(ssh\.enabled|shell\.enabled|lockdownmode\.disabled|net\.firewall\.disabled|account\.locked)\]\s?(.{0,300})/.exec(msg))) {
          if (twice(s, g[1])) return;
          const open = /^s/.test(g[1]);
          if (g[1] === "account.locked") put(s, { kind: "lockout", what: "Account locked after wrong passwords", who: tidy((/'([^']{1,100})'/.exec(g[2]) || [])[1], 100), detail: tidy(g[2], 200) });
          else put(s, { kind: "setting", what: g[1] === "ssh.enabled" ? "SSH was switched on" : g[1] === "shell.enabled" ? "The ESXi shell was switched on" : g[1] === "net.firewall.disabled" ? "The host's firewall was switched off" : "Lockdown mode was switched off", who: "", detail: tidy(g[2], 200), sign: open ? "esxi-open" : "esxi-guard" });
        }
      }
      return {
        line(line) {
          n++;
          const s = stamp(line);
          if (!s) return;
          records++;
          if (!s.t) {
            // A log goes forward, so a day more than a month earlier is in the next year. A smaller step back is a clock
            // that was put right, or two lines out of order. Those can go back over a New Year as well.
            if (was >= 0 && s.day < was - 31) turn++; else if (was >= 0 && was < 2 && s.day > 363) turn--;
            was = s.day;
            final = [turn, s.mo, s.d, s.h, s.mi, s.s];
            yearless++;
          }
          if (s.zoned) zoned++; else local++;
          const rest = line.slice(s.end), m = /^(?:\w{1,8}\(\d{1,4}\)\s)?(?:([\w.:-]{1,100})\s{1,3})?([\w.\/-]{1,60}?)(?:\([\w:-]{1,40}\))?(?:\[(\d{1,10})\])?:\s?(.*)$/.exec(rest);
          if (!m) { esxi(s, "", rest); return; }
          const [, host, whole, pid = "", msg] = m, prog = whole.slice(whole.lastIndexOf("/") + 1);
          if (host && !/^(?:info|warning|error|verbose|panic|trivia|No|Db|In|Wa|Er)$/.test(host)) { if (hosts.has(host) || hosts.size < 200) hosts.set(host, (hosts.get(host) || 0) + 1); }
          let g;
          if (/^sshd(?:-session|-auth)?$/i.test(prog)) ssh(s, pid, msg);
          else if (prog === "sudo") sudo(s, msg);
          else if (prog === "su") su(s, pid, msg);
          else if (/^(?:useradd|usermod|userdel|adduser|groupadd|gpasswd|passwd|chpasswd|chage)$/.test(prog)) accounts(s, prog, msg);
          else if (prog === "dropbear" && (g = /^(?:(?:Password|Pubkey|PAM password) auth succeeded|(Bad (?:PAM )?password attempt|Login attempt for nonexistent user)) (?:for )?'?([^']{0,100}?)'? ?(?:with .{0,120} )?from ([^\s]{2,60}):\d{1,5}\s*$/.exec(msg))) {
            const host = address(g[3]) || tidy(g[3], 60);
            put(s, { kind: g[1] ? "logon-failed" : "logon", what: g[1] ? "SSH sign-in failed" : "Signed in over SSH", who: tidy(g[2], 100), host, detail: `From ${host}${g[1] ? "" : ", with " + (/^Pubkey/.test(msg) ? "a key" : "a password")}` });
          } else if ((g = /^pam_unix\(([\w-]{1,40}):session\): session opened for user (\S{1,100}?)(?:\(uid=\d{1,10}\))? by /.exec(msg))) { if (OPENS[g[1]]) put(s, { kind: "logon", what: "Signed in " + OPENS[g[1]], who: tidy(g[2], 100), host: "", detail: "" }); }
          else esxi(s, prog, msg);
        },
        end() {
          if (!records) return null;
          // ESXi writes no name of the machine, and always says its times are UTC.
          const out = { what: !hosts.size && !local && /^Sign-in/.test(label) ? "ESXi sign-in log (auth.log)" : label, records, notes: [] }, now = sane(where.modified) ? where.modified : 0;
          // The last line belongs to the year the file was last changed in, or the one before when that would put it later.
          let y0 = 0;
          const done = events.done(() => true);
          const bare = done.events.filter((e) => e.bare);
          if (bare.length && now) {
            const year = new Date(now * 1000).getUTCFullYear() + 1;
            for (let y = year; y > year - 6 && !y0; y--) { const t = time(y, ...final.slice(1)); if (t && t <= now + 86400) y0 = y; }
            for (const e of bare) e.t = y0 ? time(y0 - (final[0] - e.bare[0]), ...e.bare.slice(1)) : 0;
          }
          // With no dates there is a list, newest first. When it is too long, the ordinary ones make room here as well.
          const inOrder = (a, b) => { for (let i = 0; i < 6; i++) if (a.bare[i] !== b.bare[i]) return a.bare[i] - b.bare[i]; return 0; };
          const listed = () => {
            const first = bare.filter((e) => !ORDINARY(e)).sort(inOrder).slice(-MOST.rows), room = MOST.rows - first.length;
            return [...first, ...(room ? bare.filter(ORDINARY).sort(inOrder).slice(-room) : [])].sort(inOrder).reverse();
          };
          const shown = bare.length && !now ? listed().map((e) => ({ text: cut(`${Object.keys(MONTHS)[e.bare[1] - 1].replace(/^./, (c) => c.toUpperCase())} ${e.bare[2]} ${e.bare.slice(3).map((v) => String(v).padStart(2, "0")).join(":")}  ${e.what}${e.who ? ", " + e.who : ""}${e.command ? ": " + e.command : e.detail ? ": " + e.detail : ""}`, 499), note: e.sign ? cut(e.detail, 120) : "" })) : [];
          const events2 = done.events.filter((e) => !(e.bare && (!now || !e.t)));
          for (const e of events2) delete e.bare;
          events2.sort((a, b) => a.t - b.t);
          finish(out, { events: events2, left: done.left });
          if (shown.length) { out.lists = [{ title: "Log lines with no year", who: "", from: source(where), t: 0, rows: shown }]; out.notes.push("Its lines leave the year out, and it is not known when the file was last changed, so they have no dates. They are in a list instead."); }
          if (yearless && now) out.notes.push("Its lines leave the year out. It was worked out from the day the file was last changed.");
          if (local && events2.length) out.notes.push(LOCAL);
          if (!done.events.length) out.notes.push("The log has no sign-in, command or change to an account that Trawl can read.");
          const name = [...hosts].sort((a, b) => b[1] - a[1])[0];
          if (name && name[1] > records / 2 && !/^localhost$/i.test(name[0])) out.machine = [{ label: "Computer name", value: name[0], from: source(where) }];
          return out;
        },
      };
    }

    // ---- the audit log
    // type=EXECVE msg=audit(1710367921.123:456): argc=2 a0="cat" a1=2F6574632F736861646F77
    // Everything with one number is one thing that happened. A value with a space in it is written as hex.
    const unhex = (v) => {
      if (!/^(?:[0-9A-F]{2}){1,8000}$/i.test(v)) return v;
      const b = new Uint8Array(v.length / 2);
      for (let i = 0; i < b.length; i++) b[i] = parseInt(v.substr(i * 2, 2), 16);
      return new TextDecoder().decode(b).replace(/\0+$/, "").replace(/\0/g, " ");
    };
    const PAIR = /([\w\[\]-]{1,40})=(?:"([^"]{0,8000})"|'([^']{0,8000})'|([^\s\x1d]{0,16000}))/g;
    function pairs(text) {
      const out = new Map();
      for (const m of text.matchAll(PAIR)) { if (out.size > 2000) break; if (!out.has(m[1])) out.set(m[1], m[2] !== undefined ? [m[2], true] : m[3] !== undefined ? [m[3], true] : [m[4], false]); }
      return out;
    }
    const NOBODY = /^(?:unset|4294967295|-1|\?|)$/;
    function audit(where) {
      const events = keeper(), open = new Map(), stops = [], label = "Linux audit log";
      let n = 0, records = 0;
      const quoted = (a) => (/^[\w@%+=:,.\/-]+$/.test(a) ? a : /^[\w-]{1,40}=/.test(a) || a.includes("'") ? '"' + a + '"' : "'" + a + "'");
      // Only what a person can choose is written as hex. "1000" is a number, not two letters.
      const CODED = /^(?:exe|comm|cwd|cmd|acct|proctitle)$/, said = (p, name) => { const v = p.get(name); return v ? (v[1] || !CODED.test(name) ? v[0] : unhex(v[0])) : ""; };
      // The account by name where the log has it (newer ones add AUID="sam"), or its number.
      const person = (p) => {
        const auid = said(p, "auid"), uid = said(p, "uid"), name = said(p, "AUID"), now = said(p, "UID");
        if (!NOBODY.test(name) && !NOBODY.test(auid)) return name;
        if (!NOBODY.test(auid)) return auid === "0" ? "root" : "account number " + tidy(auid, 12);
        return !NOBODY.test(now) ? now : uid === "0" ? "root" : NOBODY.test(uid) ? "" : "account number " + tidy(uid, 12);
      };
      function close(x) {
        if (!x.args) return;
        const words = [];
        for (let i = 0; i < 400 && x.args.has(i); i++) words.push(x.args.get(i));
        // sh -c "..." is read as what is inside it as well: quoting it would hide it from the signs.
        const raw = words.map((a, i) => (i && !/^-/.test(a) && /^-\w*c$/.test(words[i - 1]) ? "'" + a + "'" : quoted(a))).join(" ");
        if (!raw.trim() || x.ok === false) return;
        const c = told(raw), inside = !c.sign && words.length > 2 && /^-\w*c$/.test(words[1]) ? told(words.slice(2).join(" ")) : null, best = inside && inside.sign ? inside : c;
        events.add({ t: x.t, kind: "process", what: x.as === "root" && x.who && x.who !== "root" ? "Program started as root" : "Program started", who: x.who || "", path: x.exe || "", command: c.command, decoded: best.decoded, sign: best.sign, detail: [best.note, x.cwd && "in " + tidy(x.cwd, 150)].filter(Boolean).join("; "), from: `${where.name}, line ${x.n}` });
      }
      const from = () => `${where.name}, line ${n}`;
      return {
        line(line) {
          n++;
          const head = /^(?:node=\S{1,200}\s)?type=(\w{1,40})\smsg=audit\((\d{9,11})\.\d{1,6}:(\d{1,20})\):\s?/.exec(line);
          if (!head) return;
          records++;
          const [, type, when, id] = head, t = +when;
          if (!sane(t)) return;
          const body = line.slice(head[0].length);
          if (type === "SYSCALL" || type === "EXECVE" || type === "CWD") {
            let x = open.get(id);
            if (!x) {
              if (type === "CWD") return;
              open.set(id, x = { t, n, args: null, who: "", exe: "", cwd: "", ok: undefined });
              if (open.size > 64) { const first = open.keys().next().value; close(open.get(first)); open.delete(first); }
            }
            const p = pairs(body);
            if (type === "SYSCALL") { x.who = person(p); x.exe = said(p, "exe"); x.ok = said(p, "success") !== "no"; x.as = said(p, "euid") === "0" ? "root" : ""; if (said(p, "exe") && !x.args) x.maybe = true; }
            else if (type === "CWD") x.cwd = said(p, "cwd");
            else {
              if (!x.args) x.args = new Map();
              for (const [name, v] of p) {
                const g = /^a(\d{1,4})(?:\[(\d{1,4})\])?$/.exec(name);
                if (!g) continue;
                const text = v[1] ? v[0] : unhex(v[0]);
                x.args.set(+g[1], g[2] && x.args.has(+g[1]) ? (x.args.get(+g[1]) + text).slice(0, MOST.line) : text);
              }
            }
            return;
          }
          if (!/^(?:USER_|ADD_|DEL_|ACCT_|GRP_|CRED_|MAC_|CONFIG_|DAEMON_|SERVICE_|SYSTEM_)/.test(type)) return;
          const outer = pairs(body.replace(/\smsg='[^']{0,8000}'/, " ")), inner = /\smsg='(.{0,8000}?)'(?:\x1d|$|\s)/.exec(" " + body), p = inner ? pairs(inner[1]) : outer;
          const op = said(p, "op"), res = said(p, "res") || said(outer, "res"), exe = said(p, "exe"), sshd = /\/sshd(?:-session|-auth)?$/.test(exe), host = address(said(p, "addr")) || address(said(p, "hostname"));
          const acct = said(p, "acct") || said(outer, "ID") || (said(p, "id") && !NOBODY.test(said(p, "id")) ? (said(p, "id") === "0" ? "root" : "account number " + tidy(said(p, "id"), 12)) : ""), who = tidy(acct.replace(/^\((?:unknown user|invalid user|unknown)\)$/, "a name that is not here"), 100), by = person(outer);
          const good = /^(?:success|yes|1)$/.test(res);
          if (type === "USER_LOGIN" && good) events.add({ t, kind: "logon", what: sshd ? "Signed in over SSH" : "Signed in at the machine", who, host, detail: host ? `From ${host}` : `On ${tidy(said(p, "terminal"), 40)}`, from: from() });
          else if (type === "USER_AUTH" && !good && /^PAM:/.test(op)) events.add({ t, kind: "logon-failed", what: sshd ? "SSH sign-in failed" : "Wrong password", who, host, detail: host ? `From ${host}` : `For ${tidy(exe, 100)}`, from: from() });
          else if (type === "USER_CMD") {
            const raw = said(p, "cmd");
            if (!raw || !good) return;
            const c = told(raw);
            events.add({ t, kind: "process", what: "Ran a command as root (sudo)", who: by, path: programOf(raw, ""), command: c.command, decoded: c.decoded, sign: c.sign, detail: [c.note, said(p, "cwd") && "in " + tidy(said(p, "cwd"), 150)].filter(Boolean).join("; "), from: from() });
          } else if (type === "ADD_USER" && good && /^add(?:ing)?[- ]user$/.test(op)) events.add({ t, kind: "account", what: "Account made", who, detail: by ? `By ${by}, with ${tidy(exe, 60)}` : `With ${tidy(exe, 60)}`, from: from() });
          else if (type === "DEL_USER" && good && /^delet(?:e|ing)[- ]user(?: entries)?$/.test(op)) events.add({ t, kind: "account", what: "Account deleted", who, detail: by ? "By " + by : "", from: from() });
          else if (type === "USER_MGMT" && good && /^add(?:ing)?[- ](?:user[- ]to[- ](?!shadow)|to[- ])group/.test(op)) { const group = tidy(said(p, "grp"), 60); events.add({ t, kind: "group", what: RIGHTS.test(group) ? `Put in ${group}, a group with extra rights` : `Put in the group ${group}`, who, detail: by ? "By " + by : "", from: from() }); }
          else if (type === "USER_CHAUTHTOK" && good && /chauthtok|password/i.test(op)) events.add({ t, kind: "account", what: "Password changed", who, detail: by ? `By ${by}, with ${tidy(exe, 60)}` : "", from: from() });
          else if (type === "MAC_STATUS" && said(p, "enforcing") === "0" && said(p, "old_enforcing") === "1") events.add({ t, kind: "setting", what: "SELinux was told to stop blocking", who: by, detail: "It still writes down what it would have blocked", sign: "guard", from: from() });
          else if (type === "CONFIG_CHANGE" && said(p, "audit_enabled") === "0" && said(p, "old") !== "0") events.add({ t, kind: "setting", what: "The audit log was switched off", who: by, detail: "", sign: "guard", from: from() });
          else if (type === "DAEMON_END" && !NOBODY.test(said(p, "auid")) && by) events.add({ t, kind: "setting", what: "The audit log's program was stopped by an account", who: by, detail: "", sign: "guard", from: from() });
          else if (type === "SERVICE_STOP") stops.push({ t, unit: tidy(said(p, "unit"), 60), at: from() });
        },
        end() {
          if (!records) return null;
          for (const x of open.values()) close(x);
          // At a shutdown every service stops. One that stops while the others go on was stopped by somebody.
          for (let i = 0, a = 0, b = 0; i < stops.length; i++) {
            while (stops[a].t < stops[i].t - 60) a++;
            while (b < stops.length && stops[b].t <= stops[i].t + 60) b++;
            if (b - a < 8 && GUARD_UNIT.test(stops[i].unit)) events.add({ t: stops[i].t, kind: "setting", what: "A service that protects or keeps a log was stopped", who: "", detail: stops[i].unit, sign: "guard", from: stops[i].at });
          }
          const out = finish({ what: label, records, notes: [] }, events.done(() => true));
          if (!out.events) out.notes.push("The log has no program, sign-in or change to an account that Trawl can read. Which programs are written down depends on the rules in /etc/audit.");
          return out;
        },
      };
    }
    const GUARD_UNIT = new RegExp("^" + GUARDS + "$", "i");

    // ---- which file is which
    // The folder is written with backslashes and no drive. A file by itself is known by its name.
    const OLDER = "(?:[.-]\\d{1,8})?(?:\\.gz)?", IN_LOG = "(?:^|\\\\)(?:var\\\\(?:run\\\\)?log|scratch\\\\log|vmfs\\\\volumes\\\\[^\\\\]+\\\\log|var\\\\log\\\\audit)\\\\|^";
    const ROUTES = [
      [new RegExp("(?:^|\\\\)\\.?(bash|zsh|ash|ksh|sh|fish)_history$"), (w, m) => history(w, m[1]), "Shell history"],
      [new RegExp("(?:" + IN_LOG + ")auth(?:\\.log|\\.\\d{1,3})" + OLDER + "$"), (w) => syslog(w, "Sign-in log (auth.log)"), "Sign-in log (auth.log)"],
      [new RegExp("(?:" + IN_LOG + ")secure" + OLDER + "$"), (w) => syslog(w, "Sign-in log (secure)"), "Sign-in log (secure)"],
      [new RegExp("(?:" + IN_LOG + ")audit\\.log" + OLDER + "$"), (w) => audit(w), "Linux audit log"],
      [new RegExp("(?:" + IN_LOG + ")shell(?:\\.log|\\.\\d{1,3})" + OLDER + "$"), (w) => syslog(w, "ESXi shell log"), "ESXi shell log"],
      [new RegExp("(?:" + IN_LOG + ")hostd(?:\\.log|\\.\\d{1,3})" + OLDER + "$"), (w) => syslog(w, "ESXi host log (hostd)"), "ESXi host log (hostd)"],
      [new RegExp("(?:" + IN_LOG + ")vobd(?:\\.log|\\.\\d{1,3})" + OLDER + "$"), (w) => syslog(w, "ESXi events log (vobd)"), "ESXi events log (vobd)"],
    ];
    function placed(given) {
      const g = given || {}, where = { name: String(g.name || ""), folder: String(g.folder || "").replace(/\//g, "\\").replace(/\\+$/, ""), user: String(g.user || ""), modified: Math.floor(+g.modified) || 0 };
      const at = ((where.folder ? where.folder + "\\" : "") + where.name).toLowerCase();
      for (const [rx, make, title] of ROUTES) { const m = rx.exec(at); if (m) return { where, title, start: () => make(where, m) }; }
      return null;
    }
    const knows = (at) => ROUTES.some(([rx]) => rx.test(String(at).toLowerCase()));

    // Text that is not text: a zero among the first characters. A log can end in zeros after a crash, and they are dropped.
    const notText = (b) => { let n = 0; const most = Math.min(b.length, 4096); for (let i = 0; i < most; i++) if (!b[i]) n++; return !b.length || n > most / 10; };
    // Reads a file in pieces, in order, of any size. A line too long to be real is cut.
    function open(given) {
      const way = placed(given), decoder = new TextDecoder();
      const one = way && way.start();
      let rest = "", first = true, bad = !way, skip = false;
      const feed = (text) => {
        let from = 0;
        for (let end; (end = text.indexOf("\n", from)) >= 0; from = end + 1) {
          if (skip) { skip = false; rest = ""; continue; }
          let line = rest + text.slice(from, Math.min(end, from + MOST.line));
          rest = "";
          if (line.endsWith("\r")) line = line.slice(0, -1);
          one.line(line.includes("\0") ? line.replace(/\0+/g, "") : line);
        }
        if (skip) return;
        rest += text.slice(from, from + MOST.line);
        if (rest.length >= MOST.line) { one.line(rest.replace(/\0+/g, "")); rest = ""; skip = true; } // the rest of this line is passed over
      };
      return {
        push(bytes) {
          if (bad || !bytes.length) return;
          if (first && notText(bytes)) { bad = true; return; }
          first = false;
          for (let at = 0; at < bytes.length; at += 1 << 20) feed(decoder.decode(bytes.subarray(at, at + (1 << 20)), { stream: true }));
        },
        end() {
          if (bad || first) return null;
          const last = (rest + decoder.decode()).replace(/\0+/g, "");
          if (last && !skip) one.line(last);
          const out = one.end();
          if (out && !out.notes.length) delete out.notes;
          return out;
        },
      };
    }
    function read(bytes, given) {
      if (!bytes || !bytes.length) return null;
      const into = open(given);
      into.push(bytes);
      return into.end();
    }

    // ---- opening one file: every line, with its time, and what a command does
    function look(bytes, given) {
      const way = placed(given);
      if (!way || !bytes || !bytes.length || notText(bytes)) return null;
      const over = bytes.length > MOST.whole, text = new TextDecoder().decode(over ? bytes.subarray(bytes.length - MOST.whole) : bytes), typed = /history/i.test(way.title), rows = [], notes = [];
      let at = 0, n = 0, t = 0, left = 0, key = 0;
      while (at < text.length) {
        let end = text.indexOf("\n", at);
        if (end < 0) end = text.length;
        const line = text.slice(at, Math.min(end, at + MOST.line)).replace(/[\r\0]+/g, "");
        at = end + 1;
        n++;
        if (!line.trim()) continue;
        if (key) { key = KEY_END.test(line) ? 0 : key - 1; continue; }
        if (KEY_START.test(line) && !KEY_END.test(line)) key = 120;
        if (typed) {
          const stamped = /^#(\d{9,11})\s*$/.exec(line), z = /^: (\d{9,11}):\d{1,9};(.*)$/.exec(line);
          if (stamped) { t = sane(+stamped[1]) ? +stamped[1] : 0; continue; }
          rows.push({ n, t: z ? +z[1] : t, raw: z ? z[2] : line });
        } else rows.push({ n, t: -1, raw: line });
        if (rows.length >= MOST.shown * 2) { left += MOST.shown; rows.splice(0, MOST.shown); }
      }
      if (rows.length > MOST.shown) left += rows.splice(0, rows.length - MOST.shown).length;
      if (over || left) notes.push(`Only the last ${count(rows.length)} lines are shown.`);
      if (typed && !rows.some((r) => r.t)) notes.push(NO_TIMES);
      if (!typed) notes.push("Each line is shown as it was written, with its own time. Passwords and keys that Trawl knows by their place are hidden.");
      // A line is made ready when it is first needed: a log can have hundreds of thousands.
      const ready = (r) => {
        if (r.said !== undefined) return r;
        const enc = /^(?:node=\S{1,200}\s)?type=(?:EXECVE|USER_CMD|PROCTITLE)\s/.test(r.raw) ? r.raw.replace(/\b(a\d{1,4}(?:\[\d{1,4}\])?|cmd|proctitle)=((?:[0-9A-F]{2}){2,8000})(?=\s|$)/g, (x, k, v) => `${k}="${unhex(v)}"`) : "";
        const plain = enc ? enc.replace(/\ba\d{1,4}="([^"]*)"/g, "$1").replace(/^.*?\bargc=\d+\s/, "") : r.raw;
        r.note = judge(cut(typed ? plain : plain.replace(/^.{0,200}?(?:COMMAND=|\]:\s\[[^\]]{1,100}\]:\s?|proctitle=|cmd=)/, ""), MOST.command)).note;
        // Where sudo was used from is in "PWD=", which is no password there.
        const said = safe((enc ? plain : r.raw).replace(/(TTY=\S{1,40} ; )PWD=(?=[^;]{1,300} ; USER=)/, "$1\u0001")).replace("\u0001", "PWD=");
        // The audit log's own way of writing arguments keeps a password apart from the word before it.
        r.said = enc ? (/^.*?\bargc=\d+\s/.exec(enc) || [""])[0] + said : said;
        r.raw = null;
        return r;
      };
      const COLUMNS = typed ? [{ id: "n", label: "Line", type: "number" }, { id: "t", label: "When", type: "time" }, { id: "said", label: "Command", type: "code" }, { id: "note", label: "Worth a look", type: "text" }] : [{ id: "n", label: "Line", type: "number" }, { id: "said", label: "Line as written", type: "code" }, { id: "note", label: "Worth a look", type: "text" }];
      return {
        view(ask) {
          const a = ask || {}, q = String(a.q || "").trim().toLowerCase(), offset = Math.max(0, Math.floor(+a.offset) || 0), limit = a.limit >= 0 ? Math.min(1000, Math.floor(+a.limit)) : 200, want = a.filters && Array.isArray(a.filters.worth) && a.filters.worth.length ? new Set(a.filters.worth) : null;
          const kind = (r) => (ready(r).note ? "Worth a look" : "Ordinary"), hits = q ? rows.filter((r) => ready(r).said.toLowerCase().includes(q)) : rows, n = { "Worth a look": 0, Ordinary: 0 };
          for (const r of hits) n[kind(r)]++;
          const list = want ? hits.filter((r) => want.has(kind(r))) : hits.slice(), by = COLUMNS.some((c) => c.id === a.sort) ? a.sort : "n", down = a.sort ? a.desc !== false : true;
          list.sort((x, y) => { const p = by === "n" ? x.n : ready(x)[by], w = by === "n" ? y.n : ready(y)[by]; return (p < w ? -1 : p > w ? 1 : x.n - y.n) * (down ? -1 : 1); });
          return { title: way.title, at: "", unit: typed ? "commands" : "lines", sort: by, desc: down, columns: COLUMNS, total: list.length, notes,
            rows: list.slice(offset, offset + limit).map((r) => { ready(r); return { cells: COLUMNS.map((c) => (c.id === "t" ? Math.max(0, r.t) : typeof r[c.id] === "string" ? cut(r[c.id], 299) : r[c.id])), more: r.said.length > 299 ? [{ label: "In full", value: r.said }] : [] }; }),
            filters: n["Worth a look"] ? [{ id: "worth", label: "Worth a look", options: Object.keys(n).map((v) => ({ value: v, label: v, n: n[v] })) }] : [] };
        },
      };
    }

    return { read, open, look, knows, judge, safe };
  }
  (root.TRAWL_READERS || (root.TRAWL_READERS = {})).linux = reader;
})(typeof window !== "undefined" ? window : globalThis);
