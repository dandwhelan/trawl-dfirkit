// Reads the text records of a Linux machine or a VMware ESXi host that say who signed in and what was typed:
//   shell histories (bash, with or without its #times, zsh, fish and the plain sh of NAS boxes and ESXi), auth.log
//   and secure (SSH, sudo, su, accounts), the audit log (programs started, sign-ins, accounts, protection switched
//   off), and ESXi's shell.log, auth.log, hostd.log and vobd.log. Older copies (auth.log.1) are read the same way;
//   the worker unpacks the ones that end in .gz.
// And: the time zone the machine's clock is in, what vim remembers of the files it opened, who signed in to OpenVPN, and
//   the questions dnsmasq, Pi-hole or BIND were asked, for data that was sent out in them and for tunnels through DNS.
// And from UAC: what was running, the open ports and connections, and what a rootkit keeps from the other lists.
// Each command is held against SIGNS below, a table of what is worth a look and why. The rules in docs/worker.js
// (EV_RULES, ev-nix-* and ev-esxi-*) only ask for a sign by its name, so a command is judged in one place.
// docs/evidence/README.md has the contract.
//
// Times. The audit log, ESXi's logs and newer syslog lines say which time zone they mean. Older syslog lines
// ("Mar 13 22:14:01") are the machine's own time and leave the year out: the year is worked back from the day the file
// was last changed, one less each time the months start again. A history often has no times at all: its commands are
// then a list, not events. The machine's own time is marked ``local``, and the worker turns it into UTC with the time zone
// that ``clock`` finds.
//
// Passwords. A command can hold one, so every command goes through ``safe`` before anything else sees it: ``hide``,
// the same lines as the other readers, and MORE_HIDE for what Linux programs take.
(function (root) {
  "use strict";
  function reader() {
    const MOST = { events: 200000, rows: 200, line: 8000, command: 4000, whole: 256 * 1024 ** 2, shown: 200000, machines: 300 };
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

    // ---- what Linux programs take a password as, where the lines above do not look
    // What is hidden is one character until the end, so that a line below that finds it again does not hide half of "(hidden)".
    const GONE = "\ue106";
    const SHUT = "(?=[\\s;&|)`\"']|$)", OPEN = "(?:^|[\\s;&|(`{\"'=/])";
    const at = (names) => OPEN + "(?:" + names + ")(?=[\\s;&|)`}\"']|$)";
    const all = (text) => new RegExp(text, "gi");
    // One word as the shell sees it: in quotes, put together from pieces, what another command says, or bare. A quote or a
    // bracket at the end of a bare word closes something that began before it.
    const PIECES = "(?:\\$?'[^'\\s]{0,200}'|\"[^\"\\s]{0,200}\"|\\\\.|[^\\s;&|\"'\\\\)`]){0,100}";
    const ONE = "(\\\\\"[^\"\\n]{0,500}\"?|\\$?\"(?:[^\"\\\\]|\\\\[^]){0,500}\"" + PIECES + "|\\$?'[^']{0,500}'" + PIECES + "|[\"'][^\"'\\n]{1,500}|\\$\\((?:[^()\\n]|\\([^()\\n]{0,300}\\)){0,500}\\)?|`[^`\\n]{0,500}`?|(?:\\\\.|[^\\s;&|\\\\\"'`)]|[\"'`)](?![)\"'`]{0,9}(?:[\\s;&|]|$))){1,500})";
    const SAY = "(?:echo|printf|yes)\\s{1,9}(?:-\\w{1,5}\\s{1,9}){0,3}", SAYS = new RegExp("(^|[\\s(`\"'])(" + SAY + ")([^]+?)(\\)?\\\\?[\"'`)]?)$");
    // A variable, or what another command says, is not the password itself, unless that command is an echo.
    const said = (v) => v.replace(SAYS, (x, a, say, w, z) => a + say + GONE + z);
    const VARIABLE = /^"?\$\{?(?:[A-Z_\d]{1,60}|[a-z_\d]{1,60})\}?"?$/;
    const mask = (v) => (/^(?:\\?"|''|"")$/.test(v) || VARIABLE.test(v) ? v : /^\\?"?(?:\$\(|`)/.test(v) ? said(v) : GONE);
    const last = (x, a, v) => a + mask(v);
    // name:password in one word: what is before the mark stays.
    const pair = (mark) => { const rx = new RegExp("^([^" + mark + "]{1,300}[" + mark + "])([^]+?)(\\\\?[\"']?)$"); return (x, a, v) => a + v.replace(rx, (y, name, w, end) => (VARIABLE.test(w) ? y : name + GONE + end)); };
    // What echo prints, up to a pipe or a redirect. It can go on over "; echo", for a password that is asked for twice.
    const TEXT = "((?:\"(?:[^\"\\\\]|\\\\[^]){0,600}\"|'[^']{0,600}'|\\\\[^]|[^|;&\\n\"'\\\\]|(?:;|&&?)\\s{0,9}(?=(?:echo|printf|sleep)\\b|\\})){1,600}?)";
    // Programs that take a password from what is fed to them. ``su`` takes one from a pipe, and commands from a <<EOF.
    const FED = "(?:chpasswd|newusers|passwd|smbpasswd|kinit|kadmin\\S{0,6}|cryptsetup|vncpasswd|gpg2?|mkpasswd|grub2?-mkpasswd\\S{0,8}|htpasswd|ansible-vault|openconnect|anydesk|openssl\\s{1,5}passwd|openssl\\s[^|;\\n]{0,200}?\\bstdin|sudo\\s{1,5}(?:-\\S{1,30}\\s{1,5}(?:[\\w.-]{1,40}\\s{1,5})?){0,4}(?:-\\w{0,5}S\\w{0,5}|--stdin)"
      + "|(?:docker|podman|nerdctl|helm|oc|az|gh|glab)\\s[^|;\\n]{0,80}?\\blogin|docker\\s{1,5}secret\\s{1,5}create|(?:gcloud|wrangler)\\s{1,5}secrets?|(?:realm|adcli|net\\s{1,5}ads)\\s{1,5}join)", TAKES = "(?:su|sshpass|(?:md5|sha\\d{1,3})sum|" + FED + ")";
    const THROUGH = "(?:(?:sudo|doas|env|ssh|docker|podman|kubectl|nohup|timeout|chroot|nsenter|lxc\\S{0,12}|pct)\\s(?:[^|;&\\n]{0,160}?\\s)?[\"']?)?(?:/\\S{0,30}/)?";
    // Files that are there to hold passwords, by name. Not the ones that say who may do what, and not a program or a page.
    const CRED = "[\"']?(?![^\\s;&|<>\"']{0,200}(?:/etc/(?:sudoers|pam\\.d|cron|(?:passwd|group)-?(?=[\\s;&|<>\"')]|$))|/proc/|/sys/|\\.(?:php\\d?|phtml|jspx?|aspx?|sh|py|pl|rb|js|html?|service|pub)\\b))[^\\s;&|<>\"']{0,200}?(?:passw|passphrase|credential|creds?(?![a-z])|secrets?(?![a-z])|netrc|pgpass|vault[._-]?pass|sasl|userlist\\.txt|/(?:auth|pass)(?:\\.txt)?(?=[\\s;&|<>\"')]|$)|\\.pass\\b|\\bpwd|token|private[_-]?key|shadow)[^\\s;&|<>\"')]{0,60}[\"']?";
    const TO_CRED = "(?:>{1,2}\\|?\\s{0,9}|\\|\\s{0,9}(?:sudo\\s{1,9}(?:-\\S{1,20}\\s{1,9}){0,3})?tee\\s{1,9}(?:-\\w{1,3}\\s{1,9}){0,2})" + CRED;
    // A line of a file of names and passwords: the name stays. In any other file the whole text is the password.
    const kept = (v, file) => { const m = /passwd|pgpass|credential|creds|shadow|users/i.test(file) && /^(\\?["']?[\w.@\\*-]{1,80}:(?!\/\/))[^]*?(\\?["']?\s{0,9})$/.exec(v); return m ? m[1] + GONE + (/["']/.test(m[1]) ? m[2] : "") : GONE; };
    // Names of settings that are a password.
    const NAME = "[a-z_][\\w.-]{0,80}", isSecret = (name) => /(?:^|[._-])pin$|[._-](?:pat|auth)$|(?:^|[._-])(?:pw|psw|pwd|psk)$|creds?$|credentials?$|secret(?:[._-]?key)?(?:_base)?$|token$|masterauth$|passw[\w]{0,4}$|passphrase$|passcode$|pass\d?$|(?:api|access|account|auth|client|encryption|private|secret|shared|signing|master)[._-]?key$/i.test(name) && !/(?:ask|by|com|tres|sur|en)pass$|^(?:OLD)?PWD$/i.test(name);
    const setTo = (name, v) => (/^["']?(?:[01]|true|false|yes|no|none|null)["']?$/i.test(v) || (/credentials$/i.test(name) && /^["']?[~.]{0,2}\//.test(v)) ? v : mask(v));
    // Programs, and the options they take a password with. "-p" is a word of its own, "-p+" can have the password straight
    // after it, and "-*p" can also stand behind other letters (useradd -mp x).
    const OPTIONS = [["useradd|usermod|adduser", "--password -*p"], ["(?:docker|podman|nerdctl|buildah|skopeo|oc|az|vault|helm\\s{1,5}registry|crane\\s{1,5}auth)\\s{1,5}login", "--password -p+"], ["mongo\\w{0,12}|rdesktop|ncftp\\w{0,3}", "--password -p+"], ["sshpass", "-*p"], ["(?:mariadb|mysql)[\\w-]{0,20}", "-p(?=\\S)"], ["7z\\w{0,2}|(?:un)?rar", "-h?p(?=\\S)"],
      ["hydra|medusa|ncrack|smbmap|enum4linux\\S{0,4}|ldapdomaindump|bloodhound(?:-python|\\.py)|certipy\\S{0,3}|crackmapexec|nxc|netexec|evil-winrm|cqlsh|cypher-shell|beeline|influx|elasticsearch-\\w{1,20}|rabbitmqadmin|twine|mega\\w{1,12}|steghide|veracrypt|truecrypt|aescrypt|racadm|az\\s{1,5}vm\\s{1,5}user", "--password --pass -password -p"], ["crackmapexec|nxc|netexec|evil-winrm", "-H"], ["sqlcmd|bcp", "-P+"],
      ["zip|unzip", "-*P"], ["ssh-keygen", "-N+ -P+"], ["ldap\\w{1,12}|ipa-\\S{1,20}|kadmin\\S{0,6}", "-*w -pw"], ["ldappasswd|slappasswd", "-s -a"], ["redis-cli", "--pass -a+"], ["esxcli\\s.{0,60}\\baccount", "--password-confirmation --password -p+ -c+"], ["openssl", "-k -K -hmac [\"']?pass:"], ["snmp\\w{2,12}", "-c+ -A+ -X+"], ["ipmitool", "-P+"], ["iodined?", "-P+"], ["knife", "-P"], ["pk12util", "-W -K"], ["cc(?:rypt|encrypt|decrypt)|mcrypt", "-K -k"],
      ["swaks", "-ap"], ["sendemail", "-xp"], ["doctl", "-t"], ["dir-cli", "--new"], ["curl", "--oauth2-bearer"], ["aws\\s{1,5}secretsmanager", "--secret-string"], ["aws\\s{1,5}ssm(?=[^\\n]{0,400}securestring)|az\\s{1,5}keyvault\\s{1,5}secret", "--value"], ["netbird", "--setup-key"], ["subscription-manager|rhnreg_ks", "--activationkey"]]
      .map(([names, flags]) => {
        const one = (f) => { const m = /^-(\*?)(\w)(\+?)$/.exec(f); return m ? "-" + (m[1] ? "\\w{0,6}" : "") + m[2] + (m[1] || m[3] ? "[\\s=]{0,9}" : "[\\s=]{1,9}") : /[=:)]$/.test(f) ? f : f + "[\\s=]{1,9}"; };
        return { names, find: new RegExp("(\\s(?:" + flags.split(" ").map(one).join("|") + ")(?!-))" + ONE, "g") };
      });
    // The rest of a command, to the next one. What is in quotes is part of it.
    const REST = "(?:\"(?:[^\"\\\\\\n]|\\\\.){0,600}\"|'[^'\\n]{0,600}'|&(?!&)|[^|;&\\n]){0,4000}";
    const WITH_OPTIONS = OPTIONS.map(({ names, find }) => [all(at(names) + REST), (part) => part.replace(find, last)]), HAS_OPTIONS = new RegExp(at(OPTIONS.map((o) => o.names).join("|")), "i");
    // What stands right before a password that is a word of its own.
    const BEFORE = ["mysqladmin\\s[^|;\\n]{0,200}?\\s?password", "rabbitmqctl\\s[^|;\\n]{0,100}?\\b(?:add_user|change_password)\\s{1,9}\\S{1,100}", "samba-tool\\s{1,9}user\\s{1,9}(?:create|add)\\s{1,9}\\S{1,100}", "wpa_passphrase\\s{1,9}(?:\"[^\"\\n]{0,100}\"|'[^'\\n]{0,100}'|\\S{1,100})", "neo4j-admin\\s[^|;\\n]{0,60}?set-initial-password", "redis-cli\\s[^|;\\n]{0,200}?\\bauth",
      "vault\\s{1,9}(?:login|unwrap|operator\\s{1,9}unseal)", "consul\\s{1,9}(?:acl\\s{1,9}set-agent-token\\s{1,9}\\w{1,30}|kv\\s{1,9}put\\s{1,9}\\S{0,200}(?:pass|secret|token|key)\\S{0,60})", "ngrok\\s{1,9}(?:config\\s{1,9}add-)?authtoken", "cloudflared\\s{1,9}service\\s{1,9}install", "(?:pro|ua)\\s{1,9}attach", "mega-login\\s{1,9}\\S{1,200}", "b2\\s{1,9}(?:authorize-account|account\\s{1,9}authorize)\\s{1,9}\\S{1,100}", "mc\\s{1,9}(?:alias\\s{1,9}set|config\\s{1,9}host\\s{1,9}add)\\s{1,9}\\S{1,100}\\s{1,9}\\S{1,300}\\s{1,9}\\S{1,200}",
      "ipmitool\\s[^|;\\n]{0,300}?\\bset\\s{1,9}password\\s{1,9}\\d{1,3}", "drush\\s[^|;\\n]{0,60}?(?:upwd|user:password|user-password)\\s{1,9}\\S{1,100}", "salt\\s[^|;\\n]{0,200}?shadow\\.set_password\\s{1,9}\\S{1,100}", "nmcli\\s[^|;\\n]{0,300}?(?:\\bpassword|\\.psk)", "dscl\\s[^|;\\n]{0,60}?-passwd\\s{1,9}\\S{1,200}", "teamviewer\\s{1,9}(?:--)?passwd", "sentinelctl\\s[^|;\\n]{0,60}?set-token", "composer\\s{1,9}config\\s[^|;\\n]{0,80}?(?:http-basic\\.\\S{1,200}\\s{1,9}\\S{1,200}|(?:oauth|bearer|token)\\.\\S{1,200})",
      "pdftk\\s[^|;\\n]{0,600}?\\b(?:user_pw|owner_pw|input_pw)", "ansible-vault\\s{1,9}encrypt_string\\s(?:[^|;\\n]{0,200}?\\s)?--name\\s{1,9}\\S{1,100}", "ansible-vault\\s{1,9}encrypt_string", "(?:openssl\\s{1,9}passwd|mkpasswd)(?:\\s{1,9}-(?:salt|m|-method|S|R|-salt|-rounds)[\\s=]{1,9}\\S{1,60}|\\s{1,9}-[\\w-]{1,12}(?:=\\S{1,60})?){0,5}", "oathtool(?:\\s{1,9}-(?:[dws]\\s{1,9}\\S{1,30}|[\\w-]{1,30}(?:=\\S{1,60})?)){0,6}"];
    const PW = "(?:pass(?:word|wd|phrase)?|pwd|secret|token)", QUOTE = "(?:'\\\\''|\\\\?[\"'])", INSIDE = "([^\"'\\n]{1,300}?)(?=\\\\?[\"'\\n]|$)";
    const MORE_HIDE = [
      [/-----BEGIN [A-Z ]{0,40}PRIVATE KEY(?: BLOCK)?-----(?!["'])[^]*?(?:-----END [A-Z ]{0,40}PRIVATE KEY(?: BLOCK)?-----|$)/g, () => GONE],
      [/\$(?:1|2[abxy]?|5|6|7|y|gy|apr1)\$[.\/A-Za-z0-9$,=+-]{8,300}/g, () => GONE],                                              // a password's hash, as shadow keeps it
      [/(^|[^\w:.])(?:[0-9a-f]{32})?:[0-9a-f]{32}(?!\w)/gi, (x, a) => a + GONE],                                                  // and as Windows does
      [/((?:^|[^\w.:-])[a-z_][\w.-]{0,31}:)([^:\s"'\\]{2,200})(?=:\d{1,10}:\d{1,10}:[^:\n]{0,200}:\/)/gi, last],                      // the second part of a line of /etc/passwd
      // printed into a program that takes a password, or into a file that keeps one
      [all("(" + at("echo|printf|yes") + "\\s{1,9}(?:-\\w{1,5}\\s{1,9}){0,3})" + TEXT + "(\\s{0,9}(?:\\|[^|\\n]{1,100}){0,2}\\|\\s{0,9}" + THROUGH + TAKES + SHUT + ")"), (x, a, v, b) => a + GONE + b],
      [all("(" + at("echo|printf") + "\\s{1,9}(?:-\\w{1,5}\\s{1,9}){0,3})" + TEXT + "(\\s{0,9}" + TO_CRED + ")"), (x, a, v, b) => a + kept(v, b) + b],
      [all("(>{1,2}\\s{0,9}" + CRED + "\\s{1,9}(?:echo|printf)\\s{1,9}(?:-\\w{1,5}\\s{1,9}){0,3})" + ONE), (x, a, v) => a + kept(v, a)],
      [all("(" + at("echo|printf") + "\\s{1,9}(?:-\\w{1,5}\\s{1,9}){0,3})" + ONE + "(?=[^\\n]{0,400}\\b(?:chpasswd|newusers)\\b)"), (x, a, v) => (/^\\?["']?[\w.-]{1,40}:[^:\s\/]/.test(v) ? a + kept(v, "passwd") : x)],
      [all("(" + at(TAKES) + "[^|;\\n<]{0,200}<<<\\s{0,9})" + ONE), last],
      [all("((?:" + at("tee") + "\\s{1,9}(?:-\\w{1,3}\\s{1,9}){0,2}" + CRED + "|" + at("cat") + "\\s{0,9}>{1,2}\\s{0,9}" + CRED + ")\\s{0,9}<<<\\s{0,9})" + ONE), (x, a, v) => a + kept(v, a)],
      [all("((?:(?:pass|key|secret|token|cred)[\\w-]{0,20}|\\s-p)[\\s=]{1,3}<\\(\\s{0,3}" + SAY + ")([^)]{1,300})"), (x, a) => a + GONE],
      [all("(pass(?:word)?[-_]?command[\\s=]{1,9})" + ONE), (x, a, v) => a + said(v)],                              // --password-command "echo x"
      // SQL, and code
      [all("(\\b(?:(?:create|alter)\\s{1,9}(?:user|role|login)\\s[^;\\n]{0,200}?\\bpassword|set\\s{1,9}password\\s{1,9}for\\s[^=\\n]{1,200}=|password\\s{0,5}=|pragma\\s{1,9}(?:re)?key\\s{0,5}=)\\s{0,5}(?:=\\s{0,5})?(?:password\\s{0,3})?\\(?\\s{0,3}" + QUOTE + ")" + INSIDE), last],
      [all("(\\b(?:requirepass|masterauth|rootpw|auth_pass|identified\\s{1,9}(?:with\\s{1,9}\\S{1,60}\\s{1,9})?(?:by|as)(?:\\s{1,9}password)?|login\\s{1,9}\\S{1,200}\\s{1,9}password)\\s{1,9})" + ONE), last],
      [all("(" + at("echo|printf") + "\\s{1,9}(?:-\\w{1,5}\\s{1,9}){0,3}[\"']\\s{0,20}(?:password|passwd|passphrase|secret|psk)\\s{1,20})" + INSIDE), last],
      [all("(\\b(?:crypt|password_hash|hashpw|md5|sha\\d{1,3})\\(\\s{0,3}b?" + QUOTE + "|\\.auth\\(\\s{0,3}" + QUOTE + "[^\"'\\n]{1,100}" + QUOTE + "\\s{0,3},\\s{0,3}" + QUOTE + "|(?:" + PW + "|[a-z]_key|_salt)" + QUOTE + "\\s{0,5}(?:,|=>)\\s{0,5}" + QUOTE + ")" + INSIDE), last],
      [all("(assword[^\\n]{0,80}?\\bsend\\s{1,9}(?:--\\s{1,9})?\\\\{0,3}[\"'])([^\"'\\n]{1,200}?)(?=\\\\{0,3}[\"']|\\\\{1,3}[rn]|\\n|$)"), last],          // expect
      [all("(" + OPEN + "(?:" + BEFORE.join("|") + ")\\s{1,9})(?!-)" + ONE), last],
      [all("(" + QUOTE + "(" + NAME + ")" + QUOTE + "\\s{0,3}:\\s{0,3}" + QUOTE + ")" + INSIDE), (x, a, name, v) => (isSecret(name) ? a + mask(v) : x)],                    // {"db_pass": "x"}
      // name=password, in quotes as a whole or not
      [all("((?:^|\\s)(?:-d|-F|-o|-e|-var|--data(?:-\\w{1,12}){0,2}|--form(?:-string)?|--post-data|--env|--extra-vars|echo|printf)[\\s=]{1,9}(?:-\\w{1,5}\\s{1,9}){0,3}([\"'])(?:(?!\\2)[^\\n]){0,300}?" + PW + "=)((?:(?!\\2)[^\\n]){1,300}?)(?=[&,;\\s]{1,3}[\\w.-]{1,40}=|\\\\[nr]|\\2|\\n|$)"), (x, a, q, v) => a + mask(v)],
      [all("(\\s([\"'])--?[\\w-]{0,40}" + PW + "=)((?:(?!\\2)[^\\n]){1,300})"), (x, a, q, v) => a + mask(v)],
      [all("((?:^|\\s)-{1,2}(?!no-?pass)[\\w-]{0,40}" + PW + "[\\s=]{1,9})(?!-)" + ONE), last],
      [all("(\\s(?:-H|--header)[\\s=]{0,9}([\"'])([\\w-]{1,60})\\s{0,3}:\\s{0,3}(?:(?:bearer|basic|token|digest|negotiate)\\s{1,9})?)((?:(?!\\2)[^\\n]){1,2000})"), (x, a, q, name, v) => (isSecret(name) || /(?:^|-)(?:authorization|cookie|auth|key)$/i.test(name) ? a + (q === "'" ? GONE : mask(v)) : x)],
      [all("((?:^|[\\s;&|(`{\"'?,])(" + NAME + ")=)" + ONE), (x, a, name, v) => (isSecret(name) ? a + setTo(name, v) : x)],
      [all("(\\b(?:set(?:env)?|config|modify\\s{1,9}\\S{1,60})\\s{1,9}(?!set\\s)(?:-{1,2}\\S{1,20}\\s{1,9}){0,4}(\\S{1,120})\\s{1,9}(?![-=]))" + ONE), (x, a, name, v) => (isSecret(name) ? a + setTo(name, v) : x)],
      // https://name:password@host, where the password can have an @ of its own, and https://token@host
      [/(:\/\/[^\s:\/"']{1,200}:)(?!\d{1,5}\/)([^\s"']{1,300})(?=@)/g, last],
      [/(:\/\/)([\w~.-]{20,300})(?=@)/g, (x, a, v) => (/\d/.test(v) ? a + GONE : x)],
      [all("((?:" + at("sshuttle|govc") + "[^|;\\n]{0,200}?[\\s\"']|\\bGOVC_URL=[\"']?)[\\w.\\\\-]{1,60}:)([^\\s\"'\\/]{1,300})(?=@)"), last],
      [all("(" + at("qpdf") + "[^|;\\n]{0,300}?\\s--encrypt\\s{1,9})" + ONE + "\\s{1,9}" + ONE), (x, a) => a + GONE + " " + GONE],
      [all("(" + at("htpasswd") + "(?=(?:\\s{1,9}-\\w{1,6}){0,4}\\s{1,9}-\\w{0,6}b)(?:\\s{1,9}-\\w{1,6}){1,5}\\s{1,9}(?:[^\\s;&|]{1,300}\\s{1,9})?[^\\s;&|]{1,100}\\s{1,9})" + ONE + "(?=\\s{0,9}(?:$|[;&|>)\"'`]))"), last],
      // name:password, name%password and name,password as one word
      [all("(" + at("curl") + "[^|;\\n]{0,2000}?\\s(?:-\\w{0,8}[uUE]\\s{0,9}|--(?:proxy-)?user[\\s=]{1,9}|--cert[\\s=]{1,9}))" + ONE), pair(":")],
      [all("(\\s(?:--(?:src-|dest-)?creds|-auth|--auth)[\\s=]{1,9}|" + at("https?|httpie") + "[^|;\\n]{0,300}?\\s-a\\s{1,9})" + ONE), pair(":")],
      [all("(" + at("curl") + "[^|;\\n]{0,2000}?\\s(?:-b\\s{0,9}|--cookie[\\s=]{1,9}))" + ONE), (x, a, v) => (v.includes("=") ? a + GONE : x)],
      [all("(" + at("lftp") + "[^|;\\n]{0,400}?\\s-u\\s{0,9})" + ONE), pair(",")],
      [all("(" + at("smbclient|rpcclient|net|crackmapexec|nxc|netexec|smbget|wmic|winexe|wbinfo") + "[^|;\\n]{0,400}?\\s(?:-U\\s{0,9}|-a\\s{1,9}|--user(?:name)?[\\s=]{1,9}|--authenticate[\\s=]{1,9}))" + ONE), pair("%")],
      [all("(" + at("mount(?:\\.cifs)?") + "[^|;\\n]{0,400}?\\buser(?:name)?=[^\\s%\"',]{1,200}%)([^\\s\"';&|,]{1,300})"), last],
      [all("(" + at("smbclient") + "\\s{1,9}[\"']?//[^\\s\"']{1,200}[\"']?\\s{1,9})(?!-)" + ONE), last],
      [all("(\\b(?:secretsdump|wmiexec|psexec|smbexec|atexec|dcomexec|getuserspns|getnpusers|gettgt|mssqlclient|smbclient|ntlmrelayx|evil-winrm|impacket-\\w{2,20})(?:\\.py)?\\s[^|;\\n]{0,300}?[\\w.-]{1,80}(?:/[\\w.$-]{1,80})?:[\"']?)([^\\s\"']{1,300}?)(?=[\"']?@[^\\s@\"']{0,100}(?:[\\s\"']|$)|[\\s\"']|$)"), last],
      [all("(" + at("sqlplus|expdp|impdp|exp|imp|sqlldr") + "(?:\\s{1,9}-\\w{1,3}){0,3}\\s{1,9}[\"']?[\\w.$]{1,60}/)(\\\\?\"[^\"\\n]{1,200}\"?|[^\\s@;&|\"']{1,200})"), last],
      [all("(" + at("i?sql") + "(?:\\s{1,9}-\\w{1,3}){0,3}\\s{1,9}(?!-)\\S{1,100}\\s{1,9}(?!-)\\S{1,100}\\s{1,9})(?![-<>])" + ONE), last],
      [all("(" + at("esxcli") + "(?:\\s{1,9}--?[\\w-]{1,20}[\\s=]{1,3}\\S{1,200}){0,6}?\\s{1,9}-p[\\s=]{0,9})(?!-)" + ONE), last],
      [all("(" + at("flyctl|fly|heroku") + "\\s{1,9}(?:secrets\\s{1,9}set|config:set)\\s{1,9}" + NAME + "=)" + ONE), last],
      [all("(\\bcreate\\s{1,9}secret\\s[^|;\\n]{0,400}?--from-literal[\\s=]{1,9}[\"']?[\\w.-]{1,80}=)" + ONE), last],
      [all("(" + at("vault") + "\\s{1,9}(?:kv\\s{1,9}(?:put|patch)|write)\\s[^|;\\n]{0,300}?\\s" + NAME + "=)" + ONE), last],
    ];
    // What was pasted after a command, line by line: a private key, and what is between <<EOF and EOF for a command that
    // takes passwords or fills a file that keeps them. Says 1 for a line of a key, 2 for one to hide, 0 for the rest.
    const KEY_START = /-----BEGIN [A-Z ]{0,30}PRIVATE KEY(?: BLOCK)?-----\s*\\?$/, KEY_END = /-----END [A-Z ]{0,30}PRIVATE KEY/, KEY_LINE = /^\s*(?:[\w+\/=-]{0,200}|[\w-]{1,30}: .{0,200})\\?$/;
    const HERE = /(?:^|[^<])<<-?\s{0,3}\\?(["']?)([\w.-]{1,60})\1/, FILLS = new RegExp(at(FED) + "|" + TO_CRED + "|" + at("tee") + "\\s{1,9}(?:-\\w{1,3}\\s{1,9}){0,2}" + CRED, "i");
    function pastes() {
      let key = 0, end = "", n = 0;
      return (line) => {
        if (key) {
          if (KEY_END.test(line)) { key = 0; return 1; }
          if (KEY_LINE.test(line)) { key--; return 1; }
          key = 0; // a command: the key was cut short, or was only looked for
        }
        if (end) { if (line.replace(/\\$/, "").trim() === end || ++n > 200) end = ""; else return 2; }
        if (KEY_START.test(line)) key = 120;
        const m = line.includes("<<") && HERE.exec(line);
        if (m && FILLS.test(line)) { end = m[2]; n = 0; }
        return 0;
      };
    }
    // sudo writes the words of a command with nothing around them, so that ";" or "|" in one is only a character, unless
    // a shell was given the rest to read.
    const PLAIN = ";|&<>$", asWords = (text) => { const m = /(?:^|\/|\s)(?:ba|z|da|k|a)?sh\s{1,9}(?:-\w{1,9}\s{1,9}){0,3}-\w{0,5}c\s/.exec(text), end = m ? m.index : text.length; return text.slice(0, end).replace(/\$(?:1|2[abxy]?|5|6|7|y|gy|apr1)\$[.\/A-Za-z0-9$,=+-]{8,300}|[;|&<>$]/g, (c) => (c.length > 1 ? c : String.fromCharCode(0xe100 + PLAIN.indexOf(c)))) + text.slice(end); };
    const asWritten = (text) => text.replace(/[\ue100-\ue105]/g, (c) => PLAIN[c.charCodeAt(0) - 0xe100]);
    const over = (text) => {
      // "PWD=/home/sam" is a folder and "NOPASSWD:ALL" a right, whatever the names look like.
      let s = String(text || "").slice(0, MOST.line).replace(/[\u0001\u0002]/g, " ").replace(/(^|[^\w])((?:OLD)?)PWD=(?=~?\/)/g, "$1$2\u0001").replace(/\bNOPASSWD:/g, "\u0002");
      if (s.includes("\n") && s.includes("<<")) { const pasted = pastes(); s = s.split("\n").map((line) => (pasted(line) ? GONE : line)).join("\n"); }
      for (const [find, put] of MORE_HIDE) s = s.replace(find, put);
      if (HAS_OPTIONS.test(s)) for (const [find, put] of WITH_OPTIONS) s = s.replace(find, put);
      return hide(s).split(HID).join(GONE).replace(/\u0001/g, "PWD=").replace(/\u0002/g, "NOPASSWD:");
    };
    // Nothing to hide is shorter than "pw=x".
    const safe = (text, bySudo) => (!text ? "" : text.length < 4 ? text : bySudo ? asWritten(over(asWords(over(text)))) : over(text)).split(GONE).join(HID);

    // ---- what a command does, when it is worth a look
    // [sign, why, pattern, what makes it something else]. The first that fits gives the sign, so the worst come first.
    // Every wait between two words has a limit, so a long line cannot hold the page up.
    const SH = "(?:/\\S{0,30}/)?(?:ba|z|da|k|a|c|tc)?sh", RUN = "(?:" + SH + "|(?:/\\S{0,30}/)?(?:python[\\d.]{0,5}|perl|php|ruby|node))", SUDO = "(?:sudo\\s{1,9}(?:-\\S{1,20}\\s{1,9}){0,3})?";
    const FIRST = "(?:^|[;&|(]\\s{0,9})(?:(?:sudo|nohup|exec|setsid|time|busybox)\\s{1,9}(?:-\\S{1,20}\\s{1,9}){0,3}){0,3}";
    const TMP = "(?:/tmp|/var/tmp|/dev/shm|/run/shm|/(?:run|var)/lock|/scratch|/vmfs/volumes)", INTO = "(?:>\\|?|>>|\\btee(?:\\s{1,9}-\\w{1,3}){0,2})\\s{0,9}[\"']?";
    const LOG = "/var/(?:run/)?log(?:/(?:\\*|audit(?:/\\*|/audit\\.log)?|journal(?:/\\S{0,80})?|(?:auth\\.log|secure|syslog|messages|wtmp|btmp|lastlog|kern\\.log|cron|faillog|shell\\.log|hostd\\.log|vobd\\.log|vmkernel\\.log|audit\\.log|(?:nginx|apache2|httpd)/(?:\\*|\\w{0,20}access[._]log))))?/?" + SHUT;
    const GUARDS = "(?:apparmor|auditd|firewalld|ufw|ip6?tables|nftables|rsyslogd?|syslog(?:-ng)?|systemd-journald|fail2ban|clamav-daemon|clamd|osqueryd|falcon-sensor|cbdaemon|cbagentd|mdatp|sentinel(?:one|d)|wazuh-agent|ossec\\w{0,12}|filebeat|auditbeat|elastic-agent|ds_agent|esets|sophos\\S{0,20}|sav-protect|xagt|cybereason\\S{0,20}|traps_pmd|kesl(?:-supervisor)?|aliyun\\S{0,20}|aegis|cloudmonitor)(?:\\.service)?";
    const START_UP = "/(?:etc/(?:crontab|cron\\.\\w{1,10}/|rc\\.local|rc\\.d/|profile|bash\\.bashrc|bashrc|ld\\.so\\.preload|systemd/system/|systemd/system-generators/|init\\.d/|udev/rules\\.d/|update-motd\\.d/)|var/spool/cron|(?:usr/)?lib/systemd/system/)";
    const HOME = "(?:~|\\$HOME|/root|/home/[^/\\s]{1,60})", OWN_START = "(?:" + HOME + "/)?\\.(?:bashrc|profile|bash_profile|bash_login|zshrc|config/systemd/user/|config/autostart/)";
    const HISTORY = "[^\\s;|&]{0,80}(?:\\.\\w{0,4}sh_history|fish_history|\\$HISTFILE)\\b", TOOLS = "(?:linpeas\\w{0,20}|linenum|linux-exploit-suggester\\S{0,5}|pspy(?:32|64)?s?|mimipenguin|deepce|pwnkit|dirtypipe|traitor-amd64|gs-netcat|nxc|netexec|crackmapexec|bloodhound-python|bloodhound\\.py|evil-winrm|msfconsole|msfvenom|villain|hoaxshell|sliver-client|sliver-server|merlin-agent|kerbrute|certipy\\S{0,3}|coercer|responder\\.py|ntlmrelayx|secretsdump|wmiexec|smbexec|atexec|dcomexec|getuserspns|getnpusers|impacket-\\w{2,20}|ebpfkit|bpfdos)";
    const EDITS = "vim?|nvim|nano|pico|emacs|joe|mcedit|hexedit|gedit";
    const CMD = (names) => FIRST + "(?:/\\S{0,30}/)?(?:" + names + ")(?=\\s|$)";
    const any = (...parts) => new RegExp(parts.join("|"), "i");
    const LEAVES = /^\s{0,9}(?:sudo\s{1,9})?(?:pkill|killall|kill|[pef]?grep|find|locate|which|whereis|rm|ps|ls|apt(?:-get)?|yum|dnf|man|systemctl\s{1,9}(?:stop|disable|status))\b/i; // looking for a thing, or removing it, is not running it
    // curl ... | python3 -m json.tool: what was fetched is read by a program written on the line, and not run.
    const ONLY_READS = "(?:(?<=sh)|(?!\\s{1,9}-\\w{0,3}[cemnpr]\\s(?![^|]{0,400}(?:\\b(?:exec|eval|system|popen|subprocess|spawn|child_process)\\b|`))))";
    const ANY_NAME = FIRST + "(?!\\S{0,100}(?:term(?:inal)?(?:[-.]\\w{1,20})?|rxvt\\S{0,20}|konsole|kitty|alacritty|screen|tmux|ssh|su|sudo|runuser|docker|podman|kubectl)\\s)[^\\s;&|]{1,200}(?=\\s)", WITH_SHELL = "\\s(?:-[nvkulzr46]{0,6}e|--exec|--sh-exec)[\\s=]{1,3}[\"']?" + SH + "(?=[\\s;&|)\"']|$)";
    const SIGNS = [
      // ---- VMware ESXi
      ["esxi-stop", "Switches virtual machines off by force", any(at("esxcli") + ".{0,120}\\bvm\\s{1,9}process\\s{1,9}kill\\b", at("vim-cmd") + ".{0,60}vmsvc/power\\.off\\b", at("kill|pkill|killall") + ".{0,80}\\bvmx", "\\bvmx\\w{0,9}\\b.{0,160}\\bxargs\\s{1,9}(?:-\\S{1,9}\\s{1,9}){0,3}kill\\b")],
      ["esxi-encrypt", "Starts a program on the storage that holds the virtual machines", any(FIRST + "(?:" + TMP + "/\\S{1,200}|\\./\\S{1,100})\\s.{0,200}/vmfs/(?:volumes|\\s|$)"), /\/ghettovcb\.sh\s+(?:\S+\s+){0,4}-[afgm]\b/i],
      ["esxi-wipe", "Deletes virtual machines' disks", any(at("rm") + "[^;|]{0,300}\\.(?:vmdk|vmem|vmsn|vbk|vib|vrb)\\b", at("rm") + "\\s{1,9}(?:-\\S{1,9}\\s{1,9}){0,3}-\\w{0,5}r\\w{0,5}\\s[^;|]{0,200}/vmfs/volumes/", at("vmkfstools") + "\\s.{0,40}(?:-U|--deletevirtualdisk)\\b", at("dd") + "\\s.{0,200}\\bof=/(?:vmfs|dev/disks)/", at("find") + "\\s{1,9}/vmfs/volumes.{0,200}\\s-delete\\b")],
      ["esxi-snapshots", "Removes virtual machines' snapshots", any(at("vim-cmd") + ".{0,60}vmsvc/snapshot\\.remove")],
      ["esxi-package", "Lets in a package nobody has vouched for", any(at("esxcli") + ".{0,60}\\bsoftware\\s{1,9}acceptance\\s{1,9}set\\b.{0,60}community", at("esxcli") + ".{0,60}\\bsoftware\\s{1,9}(?:vib|component)\\s{1,9}(?:install|update|apply)\\b.{0,400}(?:--no-sig-check|--force|\\s-f\\b)")],
      ["esxi-guard", "Switches off a protection or a log of the ESXi host", any("execinstalledonly\\b.{0,60}(?:-i|-v|--int-value|--value)[\\s=]{1,3}(?:0|false)\\b", at("esxcfg-advcfg") + "\\s{1,9}(?:-s|--set)\\s{1,3}0\\s{1,9}/user/execinstalledonly",
        at("esxcli") + ".{0,60}\\bnetwork\\s{1,9}firewall\\s{1,9}(?:unload\\b|set\\b.{0,80}(?:(?:-e|--enabled)[\\s=]{1,3}(?:false|0|no)|(?:-d|--default-action)[\\s=]{1,3}(?:true|1|pass))\\b)", at("esxcli") + ".{0,60}\\bsystem\\s{1,9}syslog\\s{1,9}config\\s{1,9}set\\b.{0,200}(?:--loghost=(?:''|\"\"|127\\.|\\s|$)|--logdir=/(?:tmp|dev/null))",
        at("esxcli") + ".{0,60}\\bsystem\\s{1,9}auditrecords\\s{1,9}(?:local|remote)\\s{1,9}disable\\b", "/etc/init\\.d/(?:vmsyslogd|firewall)\\s{1,9}stop\\b", "vimsvc/auth/lockdown_mode_exit")],
      ["esxi-note", "Writes over the page the ESXi host shows to whoever signs in", any(INTO + "/usr/lib/vmware/hostd/docroot/\\S{0,100}\\.html?\\b", at("cp|mv") + "\\s[^;|&]{0,300}\\s/usr/lib/vmware/hostd/docroot/\\S{0,100}\\.html?\\b")],
      // ---- a way in, or a program from outside
      // By what it is told and not by what it is called: a copy of netcat can have any name. Listening on a port with a
      // shell behind it, or an address and a port with one. Windows on a desktop also take "-e" and a shell.
      ["reverse", "Waits on a port and gives a shell to whoever connects", any(ANY_NAME + "(?=.{0,200}?\\s(?:-[nvkuptzr46]{0,6}l[nvkuptzr46]{0,6}|--listen)(?=\\s|\\d))(?=.{0,200}?(?:\\s|\\s-[nvkulzr46]{0,6}p)\\d{2,5}(?=\\s|$)).{0,200}?" + WITH_SHELL)],
      ["reverse", "Hands a shell to another machine", any(ANY_NAME + "(?=.{0,200}?\\s(?:\\d{1,3}\\.){3}\\d{1,3}\\s{1,9}\\d{2,5}(?=\\s|$)).{0,200}?" + WITH_SHELL, ">&\\s{0,3}/dev/(?:tcp|udp)/(?!localhost|127\\.)", SH + "\\s{1,9}-i.{0,40}/dev/(?:tcp|udp)/", "\\d<>\\s{0,3}/dev/(?:tcp|udp)/(?!localhost|127\\.|\\$)", at("nc|ncat|netcat|nc\\.\\w{1,12}") + "[^;|]{0,200}\\s-(?:e|c|\\w{0,6}e)\\s{0,3}[\"']?" + SH + "\\b",
        "\\bmk(?:fifo|nod)\\b.{0,300}\\b(?:nc|ncat|netcat|telnet|s_client)\\b", at("python[\\d.]{0,5}") + ".{0,40}\\s-c\\b(?=.{0,600}\\bsocket\\b).{0,600}(?:dup2|pty\\.spawn|subprocess)", at("perl") + ".{0,20}\\s-\\w{0,5}e(?=.{0,600}\\bsocket\\b).{0,600}(?:exec|fdopen)", at("php\\d{0,2}") + ".{0,20}\\s-r.{0,300}\\bfsockopen\\b", at("ruby") + ".{0,20}\\s-\\w{0,6}.{0,300}\\btcpsocket\\b",
        at("socat") + "(?=.{0,300}\\bexec:).{0,300}\\b(?:tcp|udp|openssl)", "\\bs_client\\b.{0,200}\\|\\s{0,9}" + SH + "\\b", at("telnet") + "\\s.{0,200}\\|\\s{0,9}" + SH + "\\b", "/inet/(?:tcp|udp)/0/")],
      ["coded", "Turns coded text back into commands and runs it", any("\\bbase64\\s{1,9}(?:-d|-di|--decode)\\b.{0,400}\\|\\s{0,9}" + SUDO + RUN + "\\b", SH + "\\s{1,9}-\\w{0,3}c\\s.{0,600}\\bbase64\\s{1,9}(?:-d|-di|--decode)\\b", "\\beval\\b.{0,600}\\bbase64\\s{1,9}(?:-d|-di|--decode)\\b", "\\bexec\\(.{0,120}b64decode", "\\bxxd\\s{1,9}(?:-\\w{1,4}\\s{1,9}){0,3}-r\\b.{0,300}\\|\\s{0,9}" + SUDO + RUN + "\\b", "\\bopenssl\\s.{0,100}\\s-d\\b.{0,200}\\|\\s{0,9}" + SUDO + RUN + "\\b", "\\bpython[\\d.]{0,5}\\s{1,9}-c\\b(?=.{0,600}(?:\\b(?:exec|eval|system|popen|subprocess)\\b|\\|\\s{0,9}" + SUDO + RUN + "\\b)).{0,300}(?:b64decode|fromhex)\\(")],
      ["coded", "Turns coded text into a page the web server runs", any("\\bbase64\\s{1,9}(?:-d|-di|--decode)\\b.{0,400}" + INTO + "[\"']?\\S{0,200}\\.(?:php\\d?|phtml|jspx?|aspx?|ashx|war)\\b")],
      ["miner", "Mines cryptocurrency", any("\\bstratum\\d?\\+(?:tcp|udp|ssl|tls)://", "(?:^|[\\s/])xmrig\\b", "--donate-level\\b", "\\s--nicehash\\b", "--algo[=\\s](?:rx/|cn/|cryptonight|randomx)", "\\b(?:kinsing|kdevtmpfsi|kthreaddk)\\b", "\\b(?:minexmr|supportxmr|moneroocean|c3pool|hashvault|nanopool|2miners|xmrpool)\\.(?:com|org|pro|stream|eu)\\b"), LEAVES],
      ["tool", "Names a known attack tool", any(OPEN + "(?:" + TOOLS + ")(?:\\.sh|\\.py|\\.pl)?(?=[\\s;&|)`\"']|$)", "\\bgsocket\\.io/"), LEAVES],
      ["tool", "Names a file by a number, as the public attacks on Exploit-DB are", any(OPEN + "(?!(?:19|20)\\d\\d\\.)(?:\\d{5}\\.(?:c|cc|cpp|py|pl|rb|sh)|\\d{4}\\.c)(?=[\\s;&|)`\"']|$)", "\\bexploit-db\\.com/(?:download|raw|exploits)/\\d", at("searchsploit") + "\\s",
        FIRST + "\\./\\d{5}" + SHUT, at("chmod") + "\\s{1,9}(?:[ugoa]{0,3}\\+[rw]{0,2}x|0?7\\d\\d)\\s{1,9}(?:\\./)?\\d{5}" + SHUT, at("gcc|cc|clang|g\\+\\+") + "\\s(?:.{0,200}\\s)?-o\\s{0,3}(?:\\./)?\\d{5}" + SHUT)],
      ["fetch-run", "Downloads something and runs it in one go", any(at("curl|wget|fetch|lwp-download") + "[^|]{0,600}\\|\\s{0,9}" + SUDO + "(?:env\\s.{0,60})?" + RUN + "\\b" + ONLY_READS, SH + "\\s{1,9}(?:-\\w{1,6}\\s{1,9}){0,2}(?:<\\(|[\"']?\\$\\(|[\"']?`)\\s{0,9}(?:curl|wget)\\b", at("curl|wget") + ".{0,400}(?:;|&&)\\s{0,9}" + SUDO + "chmod\\s.{0,200}(?:;|&&|&)\\s{0,9}(?:(?:sudo|nohup)\\s{1,9}){0,2}(?:\\./|" + TMP + "/|" + SH + "\\s)", "\\beval\\s.{0,20}\\b(?:curl|wget)\\b", "\\bexec\\(.{0,80}urlopen")],
      // ---- hiding, and switching things off
      ["wipe", "Wipes the machine", any(at("rm") + "\\s[^;|&]{0,100}--no-preserve-root\\b", at("dd") + "\\s(?=[^;|&]{0,200}\\bif=/dev/(?:zero|u?random)\\b)[^;|&]{0,200}\\bof=/dev/(?:[sv]da|xvda|nvme0n1)" + SHUT)],
      ["spawn", "Opens a shell from inside another program", any("\\bpython[\\d.]{0,5}\\s.{0,120}\\bpty\\.spawn\\s{0,3}\\(\\s{0,3}\\\\?[\"']" + SH + "\\b", at("find") + "\\s.{0,200}-exec\\s{1,9}" + SH + "\\s{0,3}(?:-p\\s{0,3})?\\\\?;", at("g?awk|nawk|mawk") + "\\s.{0,40}\\bBEGIN\\s{0,3}\\{\\s{0,3}system\\(\\s{0,3}\\\\?[\"']" + SH + "[\"'\\\\]", at("vim?|rvim") + "\\s.{0,60}-c\\s{1,3}[\"']:?!?\\s{0,3}" + SH + "\\b", at("script") + "\\s{1,9}(?:-\\w{1,3}\\s{1,9}){0,2}(?:-\\w{0,2}c\\s{1,3}[\"']?" + SH + "[\"']?\\s{1,9})?/dev/null" + SHUT)],
      ["logs", "Empties, changes or deletes a log", any("\\bjournalctl\\s.{0,60}--vacuum-time=0(?![\\d.])", at("dd") + "\\s.{0,200}\\bof=" + LOG, at("mv") + "\\s{1,9}(?:-\\S{1,9}\\s{1,9}){0,3}" + LOG + "\\s{0,9}(?:/dev/null|/tmp|/dev/shm)", at("rm|shred|unlink|truncate|wipe|srm") + "\\s[^;|&]{0,200}" + LOG, "(?:^|[^>\\d&])>\\|?\\s{0,9}" + LOG, at("cp|ln") + "\\s{1,9}(?:-\\S{1,9}\\s{1,9}){0,3}/dev/null\\s{1,9}" + LOG, at("sed") + "\\s[^;|]{0,40}-i[^;|]{0,300}\\s[\"']?/var/(?:run/)?log/[\\w./*{},-]{1,200}[\"']?(?=\\s{0,9}(?:$|[;&|])|\\s{1,9}(?:/|\\d?>))", "\\bjournalctl\\s.{0,60}--vacuum-(?:time=\\d{1,2}s\\b|size=\\d{1,3}K?(?![\\dKMGT])|files=1\\b)", at("find") + "\\s{1,9}/var/log\\b(?!.{0,300}\\s-[cma](?:time|min)\\s)(?![^;|&]{0,300}-name\\s{1,9}[\"']?\\*[\\w.*-]{0,12}\\.(?:gz|xz|bz2|zip|old|\\d)).{0,300}(?:\\s-delete\\b|\\brm\\s)")],
      ["logs", "Opens one of Linux's own records of sign-ins in an editor", any(at(EDITS) + "\\s[^;|&]{0,100}/(?:var/(?:run/)?log/(?:lastlog|wtmp|btmp|faillog)|(?:var/)?run/utmp)" + SHUT)],
      ["creds", "Reads passwords or keys", any(at("find") + "\\s.{0,200}(?:-i?name|-i?path)\\s{1,9}[\"']?\\S{0,60}(?:\\.netrc|\\.git-credentials|\\.vault-token|\\.npmrc|\\.pgpass|\\.aws/credentials|\\.docker/config\\.json)[\"']?\\s.{0,100}-exec\\s{1,9}(?:sh\\s{1,9}-c|cat|cp)\\b", at("cat|grep") + "\\s[^;]{0,200}\\.(?:bash|zsh|mysql)_history\\b[^;]{0,200}>\\s{0,3}(?:/tmp|/dev/shm)/", at("cat|cp|less|more|head|tail|strings|base64|tar|scp|curl|vi|vim|nano|xxd") + "\\s[^;|]{0,200}/etc/(?:g?shadow|krb5\\.keytab)-?" + SHUT, at("unshadow"), "\\b169\\.254\\.169\\.254/\\S{0,200}(?:\\biam/|security-credentials|identity/oauth2|user-data)", "\\bmetadata\\.google\\.internal/\\S{0,200}service-accounts", "\\b169\\.254\\.170\\.2/",
        at("cat|less|more|base64|strings") + "\\s(?:2>|[^;|>]){0,200}/(?:\\.aws/credentials|\\.ssh/id_[a-z0-9]{2,12}|\\.kube/config|\\.docker/config\\.json|\\.git-credentials|\\.pgpass|\\.my\\.cnf)" + SHUT, at("curl") + "\\s[^;|]{0,300}(?:@|file://|-T\\s{0,3}|--upload-file\\s{1,3})[\"']?\\S{0,100}/(?:\\.aws/credentials|\\.ssh/id_[a-z0-9]{2,12}|\\.kube/config|\\.docker/config\\.json|\\.git-credentials|\\.pgpass|\\.my\\.cnf)" + SHUT, at("find") + "\\s.{0,200}-i?name\\s{1,9}[\"']?\\*?(?:id_rsa|id_dsa|id_ed25519|id_ecdsa|\\.pem|\\.kdbx|\\.ppk|credentials)")],
      ["guard", "Switches off a firewall, a log or a security program", any("\\bsystemctl\\s{1,9}(?:-\\S{1,20}\\s{1,9}){0,4}(?:stop|disable|mask|kill)\\s{1,9}(?:[\\w@.-]{1,60}\\s{1,9}){0,6}(?<stopped>" + GUARDS + ")" + SHUT + "(?!.{0,200}\\bsystemctl\\s{1,9}(?:re)?start\\s{1,9}\\k<stopped>)", "\\bservice\\s{1,9}" + GUARDS + "\\s{1,9}stop\\b", "/etc/init\\.d/" + GUARDS + "\\s{1,9}stop\\b", "\\bchkconfig\\s{1,9}(?:\\S{1,30}\\s{1,9}){0,3}" + GUARDS + "\\s{1,9}off\\b", "\\bupdate-rc\\.d\\s{1,9}(?:-f\\s{1,9})?" + GUARDS + "\\s{1,9}(?:remove|disable)\\b",
        "\\bsetenforce\\s{1,9}(?:0|permissive)\\b", "\\bselinux=(?:disabled|permissive|0)\\b", "\\baa-teardown\\b", "\\bauditctl\\s.{0,20}-(?:e\\s{0,3}0|D)\\b(?!.{0,100}(?:\\baugenrules\\b|\\bauditctl\\s{1,9}-R))", "\\bufw\\s{1,9}(?:--force\\s{1,9})?(?:disable|reset)\\b", "\\bip6?tables\\s{1,9}(?:-t\\s{1,9}\\w{1,20}\\s{1,9})?(?:-F|--flush)\\s{0,9}(?:$|[;&|])", "\\bip6?tables\\s{1,9}(?:-P|--policy)\\s{1,9}INPUT\\s{1,9}ACCEPT\\b", "\\bnft\\s{1,9}flush\\s{1,9}ruleset\\b",
        at("pkill|killall") + "\\s{1,9}(?:-\\S{1,9}\\s{1,9}){0,3}" + GUARDS + SHUT, at("apt|apt-get|yum|dnf|rpm|dpkg") + "\\s.{0,60}(?:remove|purge|erase|\\s-e|\\s-r)\\s.{0,60}\\b(?:falcon-sensor|mdatp|sentinel\\w{0,8}|wazuh-agent|auditd|aegis|fail2ban)\\b", "\\bmdatp\\s{1,9}config\\s{1,9}real-time-protection\\s.{0,20}disabled\\b")],
      ["guard", "Switches off a protection of the kernel, or the journal", any("\\brandomize_va_space\\s{0,3}=\\s{0,3}0\\b", "\\bStorage=none\\b.{0,200}journald\\.conf")],
      ["backdated", "Gives a file a time that is not its own", any(at("touch") + "\\s(?:.{0,60}\\s)?(?:-\\w{0,4}r|--reference)[\\s=]{0,3}(?:/usr)?/(?:s?bin|etc|lib)/", at("touch") + "\\s(?:.{0,60}\\s)?(?:-\\w{0,4}[tdr]|--date|--reference)[\\s=].{0,100}\\s/(?:etc|usr|s?bin|lib|boot)/")],
      ["history", "Switches off or empties the shell's history", any("\\bunset\\s{1,9}(?:\\w{1,20}\\s{1,9}){0,4}HIST(?:FILE|SIZE)\\b", "\\bHISTFILE=(?:[\"']?/dev/null|\"\"|''|\\s|;|$)", "\\bHIST(?:FILE)?SIZE=0(?!\\d)", "\\bhistory\\s{1,9}-\\w{0,3}c\\w{0,3}\\b", "\\bset\\s{1,9}\\+o\\s{1,9}history\\b", "\\bshopt\\s{1,9}-\\w{0,3}u\\w{0,3}\\s{1,9}history\\b", at("rm|shred|unlink|truncate|srm|wipe") + "\\s(?:[^\\s;|&]{1,80}\\s{1,9}){0,6}" + HISTORY, "(?:^|[^>])>\\|?\\s{0,9}" + HISTORY, at("ln") + "\\s{1,9}-\\S{1,9}\\s{1,9}/dev/(?:null|zero)\\s{1,9}" + HISTORY, at("chattr") + "\\s{1,9}\\+\\w{1,3}\\s{1,9}" + HISTORY)],
      ["history", "Opens the shell's history in an editor", any(at(EDITS) + "\\s[^;|&]{0,100}" + HISTORY)],
      // ---- staying
      ["root", "Gives an account the rights of root", any(CMD("useradd|usermod|adduser") + "(?:\\s.{0,200})?\\s(?:-\\w{0,6}u|--uid)[\\s=]{0,3}0" + SHUT, CMD("usermod|useradd") + "(?:\\s.{0,200})?\\s(?:-\\w{0,5}G|--groups)[\\s=]{1,9}\\S{0,80}\\b(?:sudo|wheel|root|admin|docker|lxd)\\b", CMD("adduser") + "\\s{1,9}[\\w.-]{1,60}\\s{1,9}(?:sudo|wheel|root|admin|docker|lxd)" + SHUT, at("gpasswd") + "\\s{1,9}-a\\s{1,9}\\S{1,60}\\s{1,9}(?:sudo|wheel|root|admin|docker|lxd)" + SHUT, ":0:0:.{0,300}" + INTO + "/etc/passwd\\b", "\\bNOPASSWD\\b.{0,300}" + INTO + "/etc/sudoers", INTO + "/etc/(?:passwd|shadow|sudoers)",
        at("esxcli") + ".{0,60}\\bsystem\\s{1,9}permission\\s{1,9}set\\b.{0,200}\\badmin\\b", at("vim-cmd") + ".{0,60}vimsvc/auth/entity_permission_add\\b.{0,200}\\badmin\\b")],
      ["root", "Lets an account act as root, or anyone in, without a password", any(INTO + "/etc/doas\\.conf\\b", at("sed") + "\\s(?=[^;&]{0,200}(?:NOPASSWD|!authenticate|timestamp_timeout=-))[^;&]{0,40}-i[^;&]{0,300}/etc/sudoers", "\\bpam_(?:permit|exec)\\.so\\b.{0,200}/etc/pam\\.d/")],
      ["account", "Makes an account or sets a password", any(CMD("useradd|adduser") + "\\s", "(?:\\|\\s{0,9}(?:sudo\\s{1,9})?|^)(?:/\\S{0,30}/)?chpasswd" + SHUT, FIRST + "(?!/etc/)(?:/\\S{0,30}/)?passwd(?=\\s|$)(?!\\s{1,9}(?:-S|--status|-l|--lock)\\b)", at("esxcli") + ".{0,60}\\bsystem\\s{1,9}account\\s{1,9}(?:add|set)\\b", at("vim-cmd") + ".{0,60}vimsvc/auth/")],
      ["account", "Gives a service's account a shell to sign in with", any(CMD("chsh|usermod") + "(?:\\s.{0,60})?\\s(?:-s|--shell)[\\s=]{1,3}" + SH + "\\s{1,9}(?:nobody|daemon|bin|sys|games|man|lp|mail|news|www-data|apache|nginx|mysql|postgres|sync)" + SHUT)],
      ["account", "Opens the list of accounts, or of who may act as root, in an editor", any(at(EDITS) + "\\s[^;|&]{0,100}/etc/(?:passwd|group|sudoers(?:\\.d/[\\w.-]{1,60})?)" + SHUT)],
      ["suid", "Makes a program run as its owner, whoever starts it", any(at("chmod") + "\\s{1,9}(?:-\\S{1,12}\\s{1,9}){0,3}(?:0?[4567]\\d{3}|(?:ug?|a)?\\+[rwx]{0,3}s[rwx]{0,3})\\s", at("setcap") + "\\s.{0,60}cap_(?:setuid|sys_admin|dac_override|sys_ptrace)\\b", at("install") + "\\s.{0,60}-m\\s{0,3}0?[4567]\\d{3}\\b")],
      ["key", "Adds a key that can sign in", any(INTO + "\\S{0,200}authorized_keys2?\\b", at("curl|wget") + "\\s.{0,300}-[oO]\\s{0,3}\\S{0,200}authorized_keys2?\\b", at("cp|mv") + "\\s[^;|&]{0,300}authorized_keys2?\\b")],
      ["stay", "Sets something to start by itself", any(INTO + START_UP, at("cp|mv|install|ln|curl|wget") + "\\s[^;|&]{0,300}\\s[\"']?" + START_UP, "\\|\\s{0,9}" + SUDO + "(?:/\\S{0,30}/)?crontab\\s{1,9}(?:-u\\s{1,9}\\S{1,60}\\s{1,9})?-(?=[\\s;&|)\"']|$)", at("crontab") + "\\s{1,9}(?:-u\\s{1,9}\\S{1,60}\\s{1,9})?(?:/|\\./)\\S", "(?:\\bcurl|\\bwget|\\bnc\\b|base64|/tmp/|/dev/shm/|nohup|/dev/tcp).{0,300}" + INTO + OWN_START)],
      ["module", "Loads a part into the kernel from a file", any(at("insmod") + "\\s")],
      ["locked", "Locks a file so that it cannot be changed or deleted", any(at("chattr") + "\\s{1,9}(?:-\\w{1,3}\\s{1,9}){0,3}\\+\\w{0,4}i\\w{0,4}\\s")],
      ["locked", "Takes the lock off a file that says who can sign in or what starts by itself", any(at("chattr") + "\\s{1,9}(?:-\\w{1,3}\\s{1,9}){0,3}-\\w{0,4}[ia]\\w{0,4}\\s{1,9}(?:\\S{1,200}\\s{1,9}){0,3}\\S{0,100}(?:/etc/(?:passwd|shadow|sudoers|cron)|/var/spool/cron|/\\.ssh\\b|authorized_keys)")],
      // ---- moving on, and out
      ["sent", "Sends files to another place", any(at("curl") + "\\s(?:.{0,300}\\s)?(?:-d|--data(?:-\\w{1,10})?|--form)[\\s=]{0,3}[\"']?(?:\\w{1,40}=)?@(?:/etc/|/root/|\\S{0,80}/\\.(?:ssh|aws|kube|gnupg|bash_history))", at("rclone") + "\\s.{0,60}\\b(?:copy|sync|move|copyto)\\s", at("curl") + "(?:\\s.{0,300})?(?:\\s-T\\s|\\s--upload-file\\b|\\s-F\\s{0,3}[\"']?\\w{1,40}=@|--data-binary\\s{1,3}[\"']?@)", "\\b(?:transfer\\.sh|gofile\\.io|0x0\\.st|temp\\.sh|bashupload\\.com|oshi\\.at|anonfiles\\.com|catbox\\.moe)\\b", at("mega-?put|mega-sync|megacopy"), "\\baws\\s{1,9}s3\\s{1,9}(?:cp|sync|mv)\\s{1,9}(?!s3://)\\S{1,300}\\s{1,9}s3://", at("scp|rsync") + "\\s.{0,300}@(?!10\\.|127\\.|192\\.168\\.|172\\.(?:1[6-9]|2\\d|3[01])\\.)(?:\\d{1,3}\\.){3}\\d{1,3}:", at("wget") + "\\s.{0,100}--post-file\\b")],
      ["tunnel", "Opens a tunnel to or through another machine", any(at("ssh") + "\\s(?:.{0,300}\\s)?-\\w{0,6}[RD]\\s{0,3}(?:[\\w.*-]{1,60}:)?\\d{2,5}\\b", at("chisel\\S{0,20}") + "\\s{1,9}(?:client|server)\\b", at("frp[cs]") + "\\s{1,9}-c\\b", at("ngrok|localtonet|bore|cloudflared") + "\\s{1,9}(?:tcp|http|tunnel|local)\\b", at("socat") + "\\s.{0,80}tcp\\d?-listen:.{0,200}\\b(?:tcp|udp)\\d?:", at("(?:ligolo\\S{0,12}|revsocks|gost|rathole|wstunnel)") + "\\s{1,9}-", at("iox") + "\\s{1,9}(?:fwd|proxy)\\b"), LEAVES],
      ["tunnel", "Hides a connection in questions to a name server (DNS)", any(FIRST + "(?:[~.]?/(?:\\S{0,60}/)?)?(?:iodined?|dnscat2?|dns2tcp[cd]|dnstt-(?:client|server))(?=\\s|$)", "(?:^|[\\s/])dnscat2?\\.(?:rb|py|ps1)\\b"), LEAVES],
      ["tunnel", "Installs a program that hides a connection in questions to a name server (DNS)", any(at("apt|apt-get|yum|dnf|zypper|apk|pacman") + "\\s(?:.{0,60}\\s)?(?:install|add|-S\\w{0,3})\\s(?:.{0,200}\\s)?(?:iodine(?:-server|-client)?|dns2tcp|dnscat2?)" + SHUT)],
      ["esxi-open", "Switches on SSH or the shell of the ESXi host", any(at("vim-cmd") + ".{0,60}hostsvc/(?:enable|start)_(?:ssh|esx_shell)\\b", "/etc/init\\.d/SSH\\s{1,9}start\\b")],
      ["tmp-run", "Runs something from a folder anyone can write to, or makes it ready to", any("\\bLD_PRELOAD=[\"']?(?:/tmp|/var/tmp|/dev/shm|/(?:run|var)/lock)/", at("cp") + "\\s{1,9}(?:-\\S{1,9}\\s{1,9}){0,2}(?:/usr)?/bin/(?:ba|da)?sh\\s{1,9}(?:/tmp|/var/tmp|/dev/shm|/(?:run|var)/lock)/", at("chmod") + "\\s{1,9}(?:-\\S{1,9}\\s{1,9}){0,2}(?:[ugoa]{0,3}\\+[rwx]{0,3}x|0?[75][0-7]{2})\\s{1,9}(?:\\S{1,200}\\s{1,9}){0,2}" + TMP + "/\\S", FIRST + "(?:" + SH + "\\s{1,9}(?:-\\w{1,5}\\s{1,9})?|python[\\d.]{0,5}\\s{1,9}|perl\\s{1,9}|\\.\\s{1,9})?" + TMP + "/\\S", "(?:^|[;&|]\\s{0,9})cd\\s{1,9}" + TMP + "[^\\s;&|]{0,100}\\s{0,9}(?:;|&&)(?:.{0,300}(?:;|&&))?\\s{0,9}(?:(?:sudo|nohup)\\s{1,9}){0,2}\\./\\S")],
      ["esxi-list", "Lists the virtual machines on the host", any(at("esxcli") + ".{0,60}\\bvm\\s{1,9}process\\s{1,9}list\\b", at("vim-cmd") + ".{0,60}vmsvc/getallvms\\b")],
    ];
    // What coded text on a command line says, when it is text: each piece with its words.
    function uncoded(s, least) {
      const out = [];
      if (/base64|b64decode/i.test(s)) for (const m of s.matchAll(least < 24 ? /[A-Za-z0-9+\/]{12,4000}={0,2}/g : /[A-Za-z0-9+\/]{24,4000}={0,2}/g)) {
        try {
          const raw = atob(m[0].slice(0, m[0].length - (m[0].includes("=") ? 0 : m[0].length % 4)));
          if (/^[\t\n\r\x20-\x7e]{6,}$/.test(raw) && raw.length * 2 >= least) out.push([m[0], raw]);
        } catch { /* not coded after all */ }
        if (out.length >= 20) break;
      }
      return out;
    }
    // A line cut into its commands: at ; & and |, but not inside quotes.
    const commands = (s) => s.match(/(?:"[^"]*"|'[^']*'|[^;&|"'])+|["']/g) || [];
    // The signs of one command. ``sign`` is the first, ``note`` says them all in words.
    function judge(command) {
      const said = (uncoded(command, 24)[0] || ["", ""])[1], s = (command + (said ? " ; " + said : "")).replace(/[\r\n]+/g, " ; ");
      const parts = commands(s), found = SIGNS.filter(([, , rx, not]) => rx.test(s) && (not !== LEAVES || parts.some((c) => rx.test(c) && !LEAVES.test(c))) && !(not && not !== LEAVES && not.test(s)));
      let note = found.length ? found[0][1] : "";
      for (const [, words] of found.slice(1)) if (note.length + words.length + 2 <= 120) note += "; " + words.toLowerCase();
      return { sign: found.length ? found[0][0] : "", note, decoded: said };
    }
    // The command as it may be shown, with what it was found to do. Judged before anything is hidden from it.
    // People and programs type the same short commands again and again, so those are only worked out once.
    const before = new Map();
    function told(raw, bySudo) {
      const line = cut(String(raw).trim(), MOST.line), id = (bySudo ? "s" : "t") + line, old = before.get(id);
      if (old) return old;
      const c = tell(line, bySudo);
      if (line.length <= 300) { if (before.size >= 5000) before.clear(); before.set(id, c); }
      return c;
    }
    function tell(line, bySudo) {
      const j = judge(cut(line, MOST.command)), [piece] = uncoded(cut(line, MOST.command), 24);
      // What was hidden for where it goes, such as into chpasswd, is not said decoded either.
      return { command: cut(clean(line, bySudo), MOST.command), decoded: piece && safe(line).includes(piece[0]) ? cut(safe(piece[1]), MOST.command) : "", sign: j.sign, note: j.note };
    }
    // A command as it may be shown. Coded text with a password in it would still have it.
    function clean(text, bySudo) {
      let s = safe(text, bySudo);
      for (const [piece, words] of uncoded(text, 12)) if (safe(words) !== words) s = s.split(piece).join(HID);
      return s;
    }
    // The program a command starts, when its whole path is there.
    function programOf(command, home) {
      const m = /^\s*(?:(?:sudo|nohup|exec|setsid|time|env)\s+(?:-\S+\s+)*)*((?:~|\/)[^\s;&|<>"'`$()]{1,300})/.exec(command.slice(0, 500));
      if (!m) return "";
      return m[1][0] === "~" ? (home ? home + m[1].slice(1) : "") : m[1];
    }

    // ---- times and lines
    const MONTHS = { jan: 1, feb: 2, mar: 3, apr: 4, may: 5, jun: 6, jul: 7, aug: 8, sep: 9, oct: 10, nov: 11, dec: 12 };
    // Unix seconds from the parts of a date as written, or 0 when there is no such date. A log has the same day on thousands of
    // lines, so the last day is kept.
    let dayWas = 0, dayStart = 0;
    function time(y, mo, d, h, mi, s) {
      const day = y * 10000 + mo * 100 + +d, left = h * 3600 + mi * 60 + +(s || 0);
      if (day !== dayWas) {
        const t = Date.UTC(+y, mo - 1, +d) / 1000, back = new Date(t * 1000);
        dayWas = day;
        dayStart = +y >= 1980 && +y < 2100 && back.getUTCMonth() === mo - 1 && back.getUTCDate() === +d ? t : 0;
      }
      return dayStart && +h < 24 && +mi < 60 && +(s || 0) < 61 && left < 86400 ? dayStart + left : 0;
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
    // Lines that leave the year out. A log goes forward, so a day more than a month earlier is in the next year. A smaller step
    // back is a clock that was put right, or two lines out of order. Those can go back over a New Year as well.
    function noYear() {
      let turn = 0, was = -1, last = null;
      return {
        of(s) {
          if (was >= 0 && s.day < was - 31) turn++; else if (was >= 0 && was < 2 && s.day > 363) turn--;
          was = s.day;
          return (last = [turn, s.mo, s.d, s.h, s.mi, s.s]);
        },
        // The last line belongs to the year the file was last changed in, or the one before when that would put it later.
        from(now) {
          const year = new Date(now * 1000).getUTCFullYear() + 1;
          let y0 = 0;
          for (let y = year; last && y > year - 6 && !y0; y--) { const t = time(y, ...last.slice(1)); if (t && t <= now + 86400) y0 = y; }
          return (bare) => (y0 ? time(y0 - (last[0] - bare[0]), ...bare.slice(1)) : 0);
        },
      };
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
    const NO_TIMES = "This file keeps no times: it has the order the commands were typed in, not when.";
    // Whether what was typed goes on in the next line: something in quotes, after <<EOF or in a loop is not closed yet.
    function goesOn(s) {
      const here = HERE.exec(s), n = (rx) => (bare.match(rx) || []).length;
      if (here) return !s.slice(here.index).split("\n").slice(1).some((line) => line.trim() === here[2]);
      const bare = s.replace(/\\[^]/g, "").replace(/'[^']*'|"[^"]*"/g, "");
      return /["']|\\$/.test(bare) || n(/\b(?:do|then|case)\b|\{/g) > n(/\b(?:done|fi|esac)\b|\}/g);
    }
    // The lines of a shell history: gives each command with its time, or null for a line that is none. bash writes "#time"
    // before a command, when it was told to. One with no #time of its own was typed when bash was not, and has no time.
    function typed() {
      const pasted = pastes();
      let t = 0, open = null;
      return (line) => {
        const stamped = /^#(\d{9,11})\s*$/.exec(line);
        if (stamped) { t = sane(+stamped[1]) ? +stamped[1] : 0; open = ""; return null; }
        const z = /^: (\d{9,11}):\d{1,9};(.*)$/.exec(line), raw = z ? z[2] : line;
        if (open !== null && !z) { if (open && !goesOn(open)) { t = 0; open = null; } else open = (open + "\n" + raw).slice(0, MOST.command); }
        const what = pasted(raw);
        return what === 1 ? null : { raw: what ? HID : raw, t: z ? (sane(+z[1]) ? +z[1] : 0) : t, own: !!z };
      };
    }
    function history(where, shell) {
      const events = keeper(), next = typed(), undated = [], home = where.user === "root" ? "/root" : where.user ? "/home/" + where.user : "", base = source(where);
      let n = 0, total = 0, dated = 0, more = null, dropped = 0, worthOld = [];
      function put(raw, when, at) {
        if (!raw.trim()) return;
        total++;
        const c = told(raw);
        if (when) {
          dated++;
          events.add({ t: when, kind: "process", what: "Typed into the shell", who: where.user, path: programOf(c.command, home), command: c.command, decoded: c.decoded, detail: c.note, sign: c.sign, from: `${where.name}, line ${at}` });
          return;
        }
        undated.push({ text: cut(c.command, 499), note: c.note });
        // Only the newest are listed. An older one worth a look is kept for a list of its own.
        if (undated.length > MOST.rows * 4) { const old = undated.splice(0, MOST.rows * 2); dropped += old.length; worthOld.push(...old.filter((r) => r.note)); if (worthOld.length > MOST.rows * 4) worthOld = worthOld.slice(-MOST.rows * 2); }
      }
      return {
        line(line) {
          n++;
          if (shell === "fish") {
            const m = /^- cmd: (.*)$/.exec(line), when = !m && /^\s+when: (\d{9,11})\s*$/.exec(line);
            if (m) { if (more) put(more.raw, 0, more.at); more = { raw: m[1].replace(/\\([\\n])/g, (x, c) => (c === "n" ? "\n" : c)), at: n }; }
            else if (when && more) { put(more.raw, sane(+when[1]) ? +when[1] : 0, more.at); more = null; }
            return;
          }
          const got = next(line);
          if (!got) return;
          let { raw, t: when } = got, from = n;
          if (got.raw === HID && line.endsWith("\\")) raw += "\\";
          if (more) { raw = more.raw + "\n" + raw; when = more.when; from = more.at; more = null; }
          // zsh writes a command of several lines with a backslash at the end of each but the last.
          if ((got.own || from !== n) && raw.endsWith("\\") && raw.length < MOST.command) { more = { raw: raw.slice(0, -1), when, at: from }; return; }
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

    // ---- what is set to start by itself: scheduled jobs, services, rc.local and ld.so.preload
    // Everything in such a file is listed. Only what an honest job does not do is an event: backups, clean-ups, certificates
    // and tunnels that are meant to stay are ordinary here, so those signs of a typed command do not count.
    const TELLS_HERE = /^(?:reverse|coded|miner|tool|fetch-run|wipe|spawn|history|tmp-run|key|suid|root)$/;
    // What `flock` is given first is only a file to wait for, and never what is started.
    const STARTS = "(?:^|[;&|(]\\s{0,9})(?:(?:sudo|nohup|exec|setsid|nice|ionice|env|timeout|[A-Za-z_]{1,40}=\\S{0,200})\\s{1,9}(?:(?:-\\S{1,20}|\\d{1,6}[smhd]?)\\s{1,9}){0,4}|(?:/usr/bin/)?flock\\s{1,9}(?:-\\S{1,20}\\s{1,9}(?:\\d{1,6}\\s{1,9})?){0,4}(?![-\\d])\\S{1,200}\\s{1,9}(?:-c\\s{1,9})?){0,4}(?:(?:(?:/usr)?/bin/)?(?:(?:ba|da|z|k)?sh|python[\\d.]{0,5}|perl|php[\\d.]{0,4}|node|ruby)\\s{1,9}(?:-\\w{1,9}\\s{1,9}){0,3})?[\"']?";
    const FROM_TMP = new RegExp(STARTS + "(?:/tmp|/var/tmp|/dev/shm|/run/shm|/(?:run|var)/lock)/[^\\s/]");
    // A hidden folder or file, less those that tools people install for themselves are known to use.
    const FROM_HIDDEN = new RegExp(STARTS + "/(?:[^\\s/;&|\"']{1,80}/){0,12}\\.(?!(?:local|config|cache|nvm|rbenv|pyenv|cargo|npm[\\w-]{0,12}|venv|virtualenvs|rvm|asdf|linuxbrew|yarn|dotnet|sdkman|composer|docker|deno|bun|acme\\.sh|oh-my-zsh|vscode[\\w-]{0,16}|poetry|pnpm|volta|fnm|m2|gradle|rustup|foundry|krew|opam|ghcup|bin|scripts)/|\\.?/)[\\w-]");
    // Raspberry Pi OS lists this one itself.
    const PI_LIBRARY = /^\/usr\/lib\/arm-linux-gnueabihf\/libarmmem(?:-\$\{PLATFORM\}|-v[67]l|-a22)?\.so$/;
    function starts(where, way) {
      const events = keeper(), rows = [], t = sane(where.modified) ? where.modified : 0, own = way === "cron" && /(?:spool\\cron|\\crontabs)/i.test("\\" + where.folder) ? where.name : "";
      let n = 0, total = 0, begun = 0, held = "", user = "root", later = [];
      const asRoot = []; // the files root is made to run, which the worker holds beside the file list: who may change them
      const put = (raw, who, when, what, at) => {
        total++;
        const c = told(raw), odd = FROM_TMP.test(raw) ? "Runs from a folder anyone can write to" : FROM_HIDDEN.test(raw) ? "Runs from a hidden folder" : "", tells = TELLS_HERE.test(c.sign) ? c.note : "";
        if (who === "root" && t && asRoot.length < 2000) for (const m of [...raw.slice(0, 1000).matchAll(/(?:^|[\s;&|("'])(\/[^\s;&|<>"'`$()*]{2,300})/g)].slice(0, 6)) asRoot.push({ t, path: m[1], command: c.command, from: `${where.name}, line ${at}` });
        const note = way === "preload" ? (PI_LIBRARY.test(raw) ? "" : "Every program on this machine loads this library") : [tells, odd && !/anyone can write to/.test(tells) ? odd : ""].filter(Boolean).join("; ");
        if (rows.length < MOST.rows) rows.push({ text: cut(`${when ? when + "  " : ""}${who && way !== "preload" ? who + "  " : ""}${c.command}`, 499), note });
        if (note && t) events.add({ t, kind: "setting", what, who, path: way === "preload" ? raw : programOf(c.command, who === "root" ? "/root" : who ? "/home/" + who : ""), command: way === "preload" ? "" : c.command, decoded: c.decoded, sign: "set",
          detail: `${note}. ${when ? "It runs " + (when === "@reboot" ? "at every start" : "at " + when) + ". " : ""}The time is when ${where.collected ? "it was collected" : "the file last changed"}`, from: `${where.name}, line ${at}` });
      };
      const flush = () => { for (const [raw, at] of later) put(raw, user, "", "A service starts this", at); later = []; };
      return {
        line(line) {
          n++;
          const s = (held + line).trim(), at = held ? begun : n;
          held = "";
          if (!s || /^[#;]/.test(s)) return;
          if (/\\$/.test(s) && s.length < MOST.command) { held = s.slice(0, -1) + " "; begun = at; return; }
          if (way === "preload") { for (const one of s.split(/[\s:]+/)) if (one) put(one, "", "", "A library every program has to load", at); return; }
          if (way === "rc") { if (!/^(?:exit\b|fi\b|done\b|esac\b|then\b|else\b|:$)/.test(s)) put(s, "root", "", "Runs when the machine starts", at); return; }
          if (way === "unit") {
            const m = /^(User|Exec(?:Start|StartPre|StartPost|Reload|Stop|StopPost|Condition))\s*=\s*(.*)$/.exec(s);
            if (m && m[1] === "User") user = tidy(m[2], 60) || user;
            else if (m && m[2]) later.push([m[2].replace(/^[-@:+!|]{1,4}/, ""), at]);
            return;
          }
          if (/^[A-Za-z_]\w*\s*=/.test(s)) return; // MAILTO=, PATH=
          const m = own ? /^(@\w+|(?:[\d*,\/A-Za-z~-]+\s+){4}[\d*,\/A-Za-z~-]+)\s+()(.+)$/.exec(s) : /^(@\w+|(?:[\d*,\/A-Za-z~-]+\s+){4}[\d*,\/A-Za-z~-]+)\s+([\w.@$-]{1,60})\s+(.+)$/.exec(s);
          if (m) put(m[3], own || tidy(m[2], 60), m[1].replace(/\s+/g, " "), "Set to run by itself (cron)", at);
        },
        end() {
          flush();
          const out = { what: { cron: "Scheduled jobs (cron)", unit: "systemd service", rc: "Start-up script", preload: "Libraries every program loads" }[way], records: total, notes: [] };
          if (!total) { out.notes.push("Nothing is set to run in this file."); return out; }
          finish(out, events.done(() => true));
          if (asRoot.length) out.asRoot = asRoot;
          if (!t) out.notes.push("When the file last changed is not known, so nothing in it is on the time line.");
          out.lists = [{ title: SET_TO_START, who: own || (way === "unit" ? user : ""), from: source(where), t, rows }];
          return out;
        },
      };
    }
    const SET_TO_START = "Set to start by itself";
    // UAC also reads ld.so.preload straight from the disk, past the system, because a rootkit hides that file from everybody who asks
    // for it. ``beneath`` tells the worker, which knows whether the list of every file has it too.
    const text = (where, name) => ((where.beside || {})[name] || "");
    function beneath(where) {
      const g = /\|\/etc\/ld\.so\.preload\|(?:[^|\n]*\|){6}(\d{9,11})\|/.exec(text(where, "stat_etc_ld_so_preload.txt")), t = g && sane(+g[1]) ? +g[1] : 0;
      const into = starts({ ...where, modified: t || where.modified, collected: !t }, "preload");
      return { line: into.line, end() { const out = into.end(); if (out.records) out.beneath = { path: "/etc/ld.so.preload", t: sane(where.modified) ? where.modified : 0, from: `${where.name}, line 1` }; return out; } };
    }

    // ---- what was running when UAC collected, from its live_response/process: ls -l of /proc/*/exe, and ps with start times
    // Everything is listed. An event is a program that runs from where none belongs, has no file, poses as a part of the kernel, or was
    // started with a command that is one of the signs above.
    const RUNNING = "Running when it was collected", TMP_PATH = /^(?:\/tmp|\/var\/tmp|\/dev\/shm|\/run\/shm|\/(?:run|var)\/lock)\/[^\s/]/;
    // Names only the kernel's own threads have. ps shows those in brackets, and their parent is number 2.
    const KERNEL = /^(?:\[(?:jbd2|migration|cpuhp|rcu_(?:sched|bh|preempt|tasks\w*|par_gp|gp)|xfsaild|ext4-rsv-conver|ata_sff|scsi_eh_\d{1,4}|writeback|oom_reaper)(?![\w.-])[^\]]{0,60}\]|\[?(?:kworker|kthreadd|ksoftirqd|kswapd\d{0,3}|kdevtmpfs|khugepaged|kintegrityd|kblockd|kdmflush|kcompactd\d{0,3}|kauditd|khungtaskd|kthrotld)(?![\w.-])[^\]]{0,60}\]?)$/;
    const OWN_PS = /^ps -(?:eo (?:user,pid,ppid,pcpu,pmem,tty,stat,lstart,args|pid,user,lstart,args)|ef)\s*$/;
    // A shell given a script whose own name starts with a dot, in the folder it was started from.
    const HIDDEN_SCRIPT = /^(?:\/\S{1,40}\/)?(?:ba|da|z|k|a)?sh\s+(?:-[a-z]{1,10}\s+){0,3}(?:\.\/)?\.[\w-][\w.-]{0,80}(?:\s|$)/;
    // The two ways UAC has written ps with start times. The older has no parents: those are in the ps -ef beside it.
    const PS_NOW = /^\s*(\S{1,64})\s+(\d{1,10})\s+(\d{1,10})\s+[\d.,]{1,8}\s+[\d.,]{1,8}\s+\S{1,20}\s+(\S{1,10})\s+[A-Za-z]{3}\s+([A-Za-z]{3})\s+(\d{1,2})\s+(\d\d):(\d\d):(\d\d)\s+(\d{4})\s+(.+)$/;
    const PS_OLD = /^\s*(\d{1,10})\s+(\S{1,64})\s+[A-Za-z]{3}\s+([A-Za-z]{3})\s+(\d{1,2})\s+(\d\d):(\d\d):(\d\d)\s+(\d{4})\s+(.+)$/, PS_EF = /^\s*\S{1,64}\s+(\d{1,10})\s+(\d{1,10})\s+\d{1,4}\s+\S{1,10}\s+\S{1,12}\s+[\d:-]{1,16}\s+(.+)$/;
    function psLine(line) {
      let m = PS_NOW.exec(line), who, pid, parent, stat, mon, d, h, mi, s, y, raw;
      if (m) [, who, pid, parent, stat, mon, d, h, mi, s, y, raw] = m;
      else if ((m = PS_OLD.exec(line))) { [, pid, who, mon, d, h, mi, s, y, raw] = m; parent = ""; stat = /<defunct>\s*$/.test(raw) ? "Z" : ""; }
      else return null;
      const mo = MONTHS[mon.toLowerCase()];
      return { t: mo ? time(y, mo, d, h, mi, s) : 0, who, pid, parent, raw: raw.trim(), gone: stat[0] === "Z" };
    }
    const EXE = /\/proc\/(\d{1,10})\/exe -> (\/.{0,2000}?)( \(deleted\))?\s*$/;
    // The programs that UAC found in /proc and that ps does not show. ps was asked just before, so a program that is in /proc and has a
    // lower number than that very ps was there when it was asked. UAC asks again for each of them, and writes down those that ps
    // still leaves out: that list also has programs that only ended in between, so by itself it says nothing.
    function leftOut(where) {
      const again = new Set(text(where, "hidden_pids_for_ps_command.txt").split(/\s+/)), listed = new Set();
      let own = 0;
      if (again.size < 2 && !again.has("")) return () => false;
      for (const line of (text(where, "ps_auxwww.txt") || text(where, "ps_-ef.txt")).split("\n")) {
        const m = /^\s*\S{1,64}\s+(\d{1,10})\s/.exec(line);
        if (!m) continue;
        listed.add(m[1]);
        if (/\sps\s+(?:auxwww|-ef)\s*$/.test(line)) own = +m[1];
      }
      return (pid) => own > 0 && listed.size > 5 && +pid < own && !listed.has(pid) && again.has(pid);
    }
    const place = (path) => (TMP_PATH.test(path) ? "Runs from a folder anyone can write to" : FROM_HIDDEN.test(path) ? "Runs from a hidden folder" : "");
    function running(where, way) {
      const events = keeper(), all = [], t0 = sane(where.modified) ? where.modified : 0;
      let n = 0, undated = 0;
      const hides = way === "exe" ? leftOut(where) : null;
      return {
        line(line) {
          n++;
          if (way === "exe") {
            const m = EXE.exec(line), [, who = "", group = ""] = /^l\S{9,11}\s+\d{1,6}\s+(\S{1,64})\s+(\S{1,64})\s/.exec(line) || [];
            if (!m) return;
            const none = /^\/memfd:/.test(m[2]), odd = none ? "Its program was never a file on the disk, only in memory" : place(m[2]), hidden = hides(m[1]);
            all.push({ n, t: t0, who, path: none ? "" : tidy(m[2], 500), text: `${m[1]}  ${tidy(m[2], 500)}${m[3] ? "  (its file was deleted or replaced)" : ""}`, note: odd + (odd && m[3] && !none ? ", and that file was deleted" : ""), said: `Process ${m[1]}. The time is when it was collected`,
              ...(hidden ? { hidden: { pid: m[1], group: /^[1-9]\d{0,9}$/.test(group) ? group : "", none } } : {}) });
            return;
          }
          const p = psLine(line);
          if (!p) return;
          if (!p.t) undated++;
          all.push({ n, ...p });
        },
        end() {
          if (!all.length) return null;
          if (way === "ps") {
            // UAC itself often runs from a temporary folder. It is known by the ps that wrote this very file, and what started that.
            const by = new Map(all.map((p) => [p.pid, p])), own = new Set(), others = new Map();
            let from = null;
            for (const line of text(where, "ps_-ef.txt").split("\n")) { const m = PS_EF.exec(line); if (m) { others.set(m[1], m[2]); if (OWN_PS.test(m[3].trim())) from = m[2]; } }
            for (const p of all) if (!p.parent) p.parent = OWN_PS.test(p.raw) ? from || "" : others.get(p.pid) || "";
            for (let p = all.find((x) => OWN_PS.test(x.raw)); p && !own.has(p); p = by.get(p.parent)) own.add(p);
            // With no parents at all, UAC cannot be told from the rest, so where a program ran from says nothing.
            const alone = !all.some((p) => p.parent);
            for (const p of all) {
              const c = told(p.raw), odd = own.has(p) || alone ? "" : FROM_TMP.test(p.raw) ? "Runs from a folder anyone can write to" : FROM_HIDDEN.test(p.raw) ? "Runs from a hidden folder" : HIDDEN_SCRIPT.test(p.raw) ? "Runs a script with a hidden name" : "", tells = c.sign === "tmp-run" ? (own.has(p) || alone ? "" : odd || c.note) : TELLS_HERE.test(c.sign) ? c.note : "";
              const poses = !p.gone && p.parent && KERNEL.test(p.raw) && p.pid !== "2" && p.parent !== "2" && p.parent !== "0" ? "Has the name of a part of the kernel, and was not started by the kernel" : "";
              Object.assign(p, { command: c.command, decoded: c.decoded, path: programOf(c.command, ""), text: `${p.pid}  ${p.who}  ${c.command}`, note: [poses, tells, odd && !/anyone can write to/.test(tells) ? odd : ""].filter(Boolean).join("; "), said: `Process ${p.pid}${p.parent ? ", started by " + p.parent : ""}` });
            }
          }
          for (const p of all) if (p.note && p.t) events.add({ t: p.t, kind: "process", what: way === "ps" ? "Started, and still running when it was collected" : RUNNING, who: tidy(p.who, 64), path: p.path, command: p.command || "", decoded: p.decoded || "", sign: "live", detail: `${p.note}. ${p.said}`, from: `${where.name}, line ${p.n}`, ...(way === "ps" ? { local: true } : {}) });
          // A rootkit often knows its own programs by a group with a number of its own, so that number is said.
          const cwd = new Map(), missing = all.filter((p) => p.hidden);
          if (missing.length) for (const m of text(where, "ls_-l_proc_pid_cwd.txt").matchAll(/\/proc\/(\d{1,10})\/cwd -> (\/[^\n]{0,300})/g)) cwd.set(m[1], tidy(m[2], 200));
          for (const p of missing) {
            const { pid, group, none } = p.hidden, folder = cwd.get(pid);
            p.note = ["Hidden from the list of programs (ps)", p.note].filter(Boolean).join("; ");
            if (p.t) events.add({ t: p.t, kind: "process", what: "Running, but left out of the list of programs (ps)", who: tidy(p.who, 64), path: p.path, command: "", decoded: "", sign: "hidden",
              detail: `Process ${pid} was in /proc before and after ps was asked, and ps did not show it${none ? ". Its program was only in memory" : ""}${folder ? `. It worked in ${folder}` : ""}${group ? `. Its group is number ${group}, which has no name here` : ""}. The time is when it was collected`, from: `${where.name}, line ${p.n}` });
          }
          const out = finish({ what: way === "ps" ? "Running programs (ps)" : "Running programs (/proc)", records: all.length, notes: [] }, events.done(() => true)), rows = [...all.filter((p) => p.note), ...all.filter((p) => !p.note)].slice(0, MOST.rows);
          if (rows.length < all.length) out.notes.push(`The list has ${count(rows.length)} of ${count(all.length)} programs, those worth a look first.`);
          if (way === "exe" ? !t0 && all.some((p) => p.note) : undated) out.notes.push("When these were running is not known, so not all of it is on the time line.");
          if (way === "ps" && out.events) out.notes.push(LOCAL);
          out.lists = [{ title: RUNNING, who: "", from: source(where), t: t0, rows: rows.map((p) => ({ text: cut(p.text, 499), note: p.note })) }];
          return out;
        },
      };
    }

    // ---- the network when UAC collected: every open TCP port and connection, and the program behind each (ss, or netstat where there is no ss)
    // Everything is listed. An event is one that no program is named for although the others have a name, or one that belongs to a shell,
    // to netcat, to a program from where none belongs, or to the SSH server itself.
    const NET_NOW = "Open ports and connections when it was collected";
    const SHELL = /^(?:(?:ba|da|z|k|tc|c|a|fi)?sh|busybox)$/, CAT = /^(?:nc|ncat|netcat|nc\.(?:openbsd|traditional)|gs-netcat)$/, SSHD = /^(?:sshd|dropbear)$/;
    // The kernel holds these connections itself, so nothing is named for them: network drives (NFS, SMB, iSCSI, Ceph, NVMe, Lustre), DRBD and clusters.
    const KERNEL_PORT = /^(?:139|445|988|2049|3260|3300|4420|6789|680\d|7777|77[89]\d|20049|21064)$/;
    const HERE_ONLY = /^\[?(?:127\.|::1\]?(?:%\w+)?$|::ffff:127\.)/;
    function socketAt(line) {
      let m = /^(?:tcp\s+)?(LISTEN|ESTAB)\s+\d+\s+\d+\s+(\S+):(\d{1,5}|\*)\s+(\S+):(\d{1,5}|\*)\s*(?:users:\(\((.*)\)\))?\s*$/.exec(line), by = [];
      if (m) by = [...(m[6] || "").matchAll(/"([^"]{1,64})",pid=(\d{1,10})/g)].map((g) => ({ name: g[1], pid: g[2] }));
      else if ((m = /^tcp6?\s+\d+\s+\d+\s+(\S+):(\d{1,5}|\*)\s+(\S+):(\d{1,5}|\*)\s+(LISTEN|ESTABLISHED)\s+(?:\S+\s+\d+\s+)?(?:-|(\d{1,10})\/(.{0,100}?))\s*$/.exec(line))) {
        if (m[6]) by = [{ name: m[7].replace(/^-/, "").split(/[:\s]/)[0], pid: m[6] }];
        m = [m[0], m[5] === "LISTEN" ? "LISTEN" : "ESTAB", m[1], m[2], m[3], m[4]];
      }
      return m && { open: m[1] === "LISTEN", here: m[2], port: m[3], there: m[4], to: m[5], by };
    }
    function sockets(where, way) {
      const events = keeper(), all = [], t = sane(where.modified) ? where.modified : 0, bare = (host) => host.replace(/^\[|\]$/g, "").replace(/%.*$/, "").replace(/^::ffff:/i, "");
      let n = 0;
      return {
        line(line) { n++; const x = socketAt(line); if (x && all.length < 200000) all.push({ ...x, n }); },
        end() {
          if (!all.length) return n > 1 ? { what: NETWORK, records: 0, notes: ["It has no open port and no connection."] } : null;
          const out = { what: NETWORK, records: all.length, notes: [] };
          if (way === "netstat" && text(where, "ss_-tanp.txt")) { out.notes.push("ss was asked the same, and Trawl goes by that list."); return out; }
          const programs = new Map(), id = (x) => [x.open, x.here, x.port, x.there, x.to].join(" "), exe = text(where, "running_processes_full_paths.txt");
          for (const line of exe.split("\n")) { const m = EXE.exec(line); if (m) programs.set(m[1], { path: tidy(m[2], 500), gone: !!m[3], who: (/^l\S{9,11}\s+\d{1,6}\s+(\S{1,64})\s/.exec(line) || [])[1] || "" }); }
          // Only root is told whose every connection is, and only root can see what process 1 is.
          const root = programs.has("1"), second = new Map();
          for (const line of text(where, way === "ss" ? "ss_-anp.txt" : "netstat_-lpeanut.txt").split("\n")) { const x = socketAt(line); if (x) second.set(id(x), x); }
          // A connection can begin or end while ss looks, so what is said of one has to be in the list UAC made just before as well.
          const twice = (x, ok) => { const y = second.get(id(x)); return y ? ok(y) : x.open && !second.size; };
          const nfs = all.some((x) => x.port === "2049" || x.to === "2049"), named = new Map();
          for (const x of all) if (x.open && x.by.length) named.set(x.port, new Set([...(named.get(x.port) || []), ...x.by.map((b) => b.pid)]));
          const inside = (x) => !x.open && HERE_ONLY.test(x.here) && HERE_ONLY.test(x.there), only = (x, rx) => x.by.length > 0 && x.by.every((b) => rx.test(b.name));
          // A connection that waits to be taken by a program that is slow has no name yet either, and nor does what helps NFS.
          const nobody = (x) => root && !x.by.length && !KERNEL_PORT.test(x.port) && !KERNEL_PORT.test(x.to) && !(x.open && nfs && !HERE_ONLY.test(x.here)) && !(!x.open && named.has(x.port)) && twice(x, (y) => !y.by.length);
          const told = new Set();
          for (const x of all) {
            const side = x.open ? `Port ${x.port}${HERE_ONLY.test(x.here) ? ", which only this machine itself can reach" : ""}` : named.has(x.port) ? `From ${bare(x.there)}, port ${x.to}, to port ${x.port} here` : `From port ${x.port} here to ${bare(x.there)}, port ${x.to}`;
            const p = x.by.map((b) => programs.get(b.pid)).find((q) => q && place(q.path)) || null, first = x.by.length ? programs.get(x.by[0].pid) : null, by = x.by.length ? `${x.by[0].name} (process ${x.by[0].pid})` : "";
            let what = "", why = "", note = "";
            if (nobody(x)) { what = x.open ? "A port was open, and no program was named for it" : "A connection that no program was named for"; why = "The list names the program behind the others, so this one may be hidden"; note = "No program is named for it"; }
            else if (x.by.length && twice(x, (y) => y.by.length > 0) && !inside(x)) {
              if (only(x, SHELL)) { what = x.open ? "A shell was waiting on a port" : "A shell held a connection"; why = `By ${by}`; note = "Held by a shell"; }
              else if (only(x, CAT)) { what = x.open ? "Netcat was waiting on a port" : "Netcat held a connection"; why = `By ${by}`; note = "Held by netcat"; }
              else if (p) { what = x.open ? "A program that does not look right was waiting on a port" : "A program that does not look right was connected"; why = `${place(p.path)}${p.gone ? ", and that file was deleted" : ""}. By ${by}`; note = place(p.path); }
              else if (!x.open && only(x, SSHD) && x.by.every((b) => named.has(x.port) && named.get(x.port).has(b.pid)) && twice(x, (y) => y.by.every((b) => named.get(x.port).has(b.pid)))) { what = "The SSH server itself held a connection, and no sign-in did"; why = `By ${by}. The server gives each visitor to a process of its own, so one it keeps never went through a sign-in`; note = "Held by the SSH server itself"; }
            }
            x.note = note && inside(x) ? "" : note;
            x.text = `${x.open ? `Waiting on ${x.here}:${x.port}` : `${x.here}:${x.port}  and  ${x.there}:${x.to}`}${by ? "  " + by : ""}`;
            const ref = x.open ? "open " + x.port : named.has(x.port) ? "in " + x.port + " " + bare(x.there) : "out " + bare(x.there) + " " + x.to;
            if (!x.note || !t || told.has(what + ref)) continue; // the same port is there once for IPv4 and once for IPv6
            told.add(what + ref);
            const q = p || first;
            events.add({ t, kind: "connection", what, who: q ? tidy(q.who, 64) : "", host: x.open ? "" : address(bare(x.there)) || tidy(bare(x.there), 60), path: q ? q.path : "", command: "", decoded: "", sign: "net", ref, detail: `${side}. ${why}. The time is when it was collected`, from: `${where.name}, line ${x.n}` });
          }
          finish(out, events.done(() => true));
          const rows = [...all.filter((x) => x.note), ...all.filter((x) => !x.note)].slice(0, MOST.rows);
          if (rows.length < all.length) out.notes.push(`The list has ${count(rows.length)} of ${count(all.length)}, those worth a look first.`);
          if (!root) out.notes.push("Trawl cannot see that UAC ran as root, so a port or connection with no program named says nothing here.");
          out.lists = [{ title: NET_NOW, who: "", from: source(where), t, rows: rows.map((x) => ({ text: cut(x.text, 499), note: x.note })) }];
          return out;
        },
      };
    }

    // ---- what a web request started, from UAC's copy of each program's environment (live_response/process/proc/<number>/environ.txt)
    // A web server puts the request into the environment of a program it starts, and everything that program starts has
    // it too, days later. An environment can hold passwords, so nothing is taken from it but these names. The worker
    // gives them all together: where.programs, with the command (cmdline.txt, comm.txt) of those that have a request.
    const WEB_STARTED = "What web requests started (/proc)", SHELL_ITSELF = /\/(?:ba|da|z|k|a)?sh$/;
    // "%%32%65" is a dot written as code twice over.
    const unwritten = (s) => { for (let i = 0; i < 3 && s.includes("%"); i++) s = s.replace(/%([0-9a-f]{2})/gi, (_, x) => String.fromCharCode(parseInt(x, 16))); return s; };
    function webStarted(where) {
      return {
        line() {},
        end() {
          const events = keeper(), rows = [], t0 = sane(where.modified) ? where.modified : 0, starts = new Map(), all = where.programs || [];
          for (const line of String(where.started || "").split("\n")) { const p = psLine(line); if (p) starts.set(p.pid, p); }
          let bare = 0;
          for (const p of all) {
            const of = (name) => tidy((new RegExp("(?:^|[\\n\\0])" + name + "=([^\\n\\0]{1,2000})").exec(p.env) || [])[1] || "", 2000);
            const uri = of("REQUEST_URI"), script = of("SCRIPT_FILENAME");
            if (!uri && !of("GATEWAY_INTERFACE")) continue;
            const ps = starts.get(p.pid), host = address(of("REMOTE_ADDR")), page = tidy(unwritten(uri.split("?")[0]), 200), folder = tidy(of("PWD"), 120), c = told(ps ? ps.raw : String(p.cmd || "").trim().split(/[\n\0]+/).join(" ") || String(p.comm || "").trim());
            const note = SHELL_ITSELF.test(script) ? "The request asked for a shell and not for a page" : /(?:\.\.\/){2,}/.test(page) ? "The request climbed out of the web site's folder" : "";
            const asked = `${tidy(of("REQUEST_METHOD"), 10) || "A request"} ${cut(page, 120)}${host ? " from " + host : ""}`;
            rows.push({ text: cut(`${p.pid}  ${c.command}  ${asked}`, 499), note });
            if (!note) continue;
            const t = ps && ps.t ? ps.t : t0;
            if (!t) { bare++; continue; }
            events.add({ t, kind: "process", what: ps && ps.t ? "Started by a web request, and still running when it was collected" : "Running when it was collected, started by a web request", who: ps ? tidy(ps.who, 64) : "", host, path: "", command: c.command, decoded: c.decoded, sign: "web-run",
              detail: `${note}: ${asked}. Process ${p.pid}${folder ? ", working in " + folder : ""}${ps && ps.t ? "" : ". The time is when it was collected"}`, from: `${where.name} of process ${p.pid}, in live_response\\process`, ...(ps && ps.t ? { local: true } : {}) });
          }
          if (!all.length) return null;
          const out = finish({ what: WEB_STARTED, records: all.length, notes: [] }, events.done(() => true));
          if (!rows.length) out.notes.push("None of these programs was started by a web request.");
          if (bare) out.notes.push("When these were running is not known, so not all of it is on the time line.");
          if (out.events && out.events.some((e) => e.local)) out.notes.push(LOCAL);
          if (rows.length) out.lists = [{ title: "Started by a web request, and still running", who: "", from: "live_response\\process\\proc", t: t0, rows: [...rows.filter((r) => r.note), ...rows.filter((r) => !r.note)].slice(0, MOST.rows) }];
          return out;
        },
      };
    }
    const NETWORK = "Network connections (UAC)";

    // ---- syslog lines: auth.log, secure, and ESXi's auth.log, shell.log, hostd.log, vobd.log and syslog.log
    const LOCAL = "These times are the machine's own local time, so they can be hours away from UTC.";
    const RIGHTS = /^(?:root|sudo|wheel|admin|adm|docker|lxd|shadow|disk)$/;
    const how = (s) => (s === "publickey" ? "a key" : /^keyboard/.test(s) ? "a typed answer" : s === "password" ? "a password" : tidy(s, 40));
    const OPENS = { login: "at the machine's screen", gdm: "at the desktop", "gdm-password": "at the desktop", lightdm: "at the desktop", sddm: "at the desktop", cockpit: "by the Cockpit web page", "xrdp-sesman": "by Remote Desktop (xrdp)", vsftpd: "by FTP", proftpd: "by FTP", dovecot: "to the mail server" };
    const NO_SIGN_INS = "The log has no sign-in, command or change to an account that Trawl can read.";
    // ``one`` says that the lines are one machine's out of a log of many: { machine }. Each line then comes with its own number.
    function syslog(where, label, one) {
      const events = keeper(), hosts = new Map(), failed = new Set(), switched = new Set(), said = new Map(), byPam = new Map(), pasted = pastes();
      const years = noYear();
      let n = 0, records = 0, bareNow = null, yearless = 0, zoned = 0, local = 0;
      // A log server writes what other machines send it into its own auth.log. Then the lines go from one name to another and
      // back, which a machine that was given a new name does not do.
      let on = "", turns = 0;
      const met = new Set(), bareName = (host) => (/^[\d.]+$/.test(host) ? host : host.replace(/\..*$/, "").toLowerCase());
      const turn = (host) => { const from = on && bareName(on), to = bareName(host); on = host; if (from === to) return; if (met.has(to)) turns++; else if (met.size < MOST.machines) met.add(to); };
      const put = (s, e) => {
        const at = { ...e, from: `${where.name}, line ${n}` };
        if (on) at.computer = on;
        if (s.t) at.t = s.t; else { at.t = 1; at.bare = bareNow; }
        if (!s.zoned) at.local = true;
        if (one && one.machine) { at.machine = one.machine; if (at.ref) at.ref = one.machine + " " + at.ref; }
        events.add(at);
        return at;
      };
      // The same thing written twice, as vobd does, is one event.
      const twice = (s, key) => { const t = s.t || s.mo * 2678400 + s.d * 86400 + s.h * 3600 + s.mi * 60 + s.s, old = said.get(key); said.set(key, t); if (said.size > 5000) said.clear(); return old !== undefined && Math.abs(t - old) <= 5; };
      const remember = (set, key) => { if (set.size > 50000) set.clear(); set.add(key); };
      // Somebody can only be root because of something, and this log has it: sudo, su, pkexec or a sign-in as root. When
      // sudo is used by root, in a person's session, and nothing since the machine started says how, a hole was used.
      // ``rise`` is what is known since the start. Only a start in this very file counts: systemd-logind and sshd both
      // begin, a few lines apart. Their times do not help, for the first lines of a start can be hours out.
      let rise = null, seat = 0, listens = 0;
      function rising(s, prog, msg) {
        if (prog === "systemd-logind" && /^New seat seat0\b/.test(msg)) seat = n; else if (prog === "sshd" && /^Server listening on /.test(msg)) listens = n; else if (!rise) return;
        else {
          let g;
          if (prog === "sudo" && (g = /^\s*root : (?=.{0,600}\bTTY=(?:pts\/|tty)\d)(?:.{0,600}\bPWD=([^;]{1,300}?) ;)?(?=.{0,600}\bUSER=root ;).{0,900}?\bCOMMAND=(.*)$/.exec(msg))) { rise.as = { in: tidy(g[1], 200), c: told(g[2], true) }; return; }
          if (prog === "sudo" && rise.as && (g = /^pam_unix\(sudo(?:-i)?:session\): session opened for user root(?:\(uid=0\))? by ([^\s()]{1,100})\(uid=0\)/.exec(msg))) {
            if (g[1] !== "root" && g[1] !== "LOGIN") {
              put(s, { kind: "root-nowhere", what: "Was root, and nothing says how", who: tidy(g[1], 100), path: programOf(rise.as.c.command, ""), command: rise.as.c.command, decoded: "", sign: "", detail: `Already root when it used sudo${rise.as.in ? " in " + rise.as.in : ""}. Since the machine started, this log has no sudo, su or sign-in that made anybody root` });
              rise = null;
            } else rise.as = null;
            return;
          }
          if (prog === "sudo" && /^\s*root : /.test(msg)) return; // a job of root's own
          if ((prog === "sudo" && /\bCOMMAND=/.test(msg)) || /^(?:su|doas|pkexec|runuser|polkit\S{0,30})$/.test(prog) || (!/^(?:cron|crond|atd|anacron|sudo|sshd)$/i.test(prog) && /\broot\b/i.test(msg)) || (/^sshd/.test(prog) && /^Accepted .{0,60} for root |session opened for user root\b/.test(msg))) rise = null;
          return;
        }
        if (seat && listens && Math.abs(seat - listens) <= 40) { rise = { as: null }; seat = listens = 0; }
      }
      function ssh(s, pid, msg) {
        let g, times = 1;
        if ((g = /^message repeated (\d{1,6}) times: \[ ?(.*)\]\s*$/.exec(msg))) { times = Math.min(200, +g[1]); msg = g[2]; }
        if ((g = /^(Accepted|Failed) ([\w\/-]{1,40}) for (invalid user |illegal user )?(.{0,300}) from (\S{2,60}) port \d{1,5}(?: ssh2)?(?::\s(.{0,120}))?/.exec(msg))) {
          const host = address(g[5]) || tidy(g[5], 60), who = tidy(g[4], 100);
          if (g[1] === "Accepted") put(s, { kind: "logon", what: "Signed in over SSH", who, host, detail: `From ${host}, with ${how(g[2])}${g[6] ? " (" + tidy(g[6], 100) + ")" : ""}` });
          // One wrong answer can be written twice: by PAM, and then by sshd itself.
          else if (/^keyboard/.test(g[2]) && byPam.get(pid) > 0) byPam.set(pid, byPam.get(pid) - times);
          else if (g[2] !== "none") { remember(failed, pid); for (let i = 0; i < times; i++) put(s, { kind: "logon-failed", what: "SSH sign-in failed", who, host, detail: `From ${host}, wrong ${g[2] === "publickey" ? "key" : "password"}${g[3] ? " and no such account" : ""}` }); }
        } else if ((g = /^error: PAM: .{0,80}? for (illegal user |invalid user )?(.{0,100}?) from (\S{2,60})\s*$/.exec(msg))) {
          const host = address(g[3]) || tidy(g[3], 60);
          remember(failed, pid);
          if (byPam.size > 50000) byPam.clear();
          byPam.set(pid, Math.max(0, byPam.get(pid) || 0) + times);
          for (let i = 0; i < times; i++) put(s, { kind: "logon-failed", what: "SSH sign-in failed", who: tidy(g[2], 100), host, detail: `From ${host}, wrong password${g[1] ? " and no such account" : ""}` });
        } else if ((g = /^(?:Connection (?:closed|reset) by|Disconnected from) (authenticating|invalid) user (.{0,300}) (\S{2,60}) port \d{1,5}/.exec(msg))) {
          // It is the last line of this visit. The number can be another's later.
          byPam.delete(pid);
          if (failed.delete(pid)) return;
          const host = address(g[3]) || tidy(g[3], 60);
          put(s, { kind: "logon-failed", what: "SSH sign-in given up", who: tidy(g[2], 100), host, detail: `From ${host}, before any password or key was accepted${g[1] === "invalid" ? ", and no such account" : ""}` });
        } else if ((g = /^pam_unix\(sshd:session\): session closed for user (\S{1,100})/.exec(msg))) put(s, { kind: "logoff", what: "SSH session ended", who: tidy(g[1], 100), host: "", detail: "" });
      }
      function sudo(s, msg) {
        const g = /^\s*(\S{1,100}) : (.*)$/.exec(msg), at = g ? g[2].indexOf("COMMAND=") : -1;
        if (at < 0) return;
        const before = g[2].slice(0, at), raw = g[2].slice(at + 8), of = (name) => tidy((new RegExp("(?:^|; )" + name + "=([^;]{1,300}?) ;").exec(before) || [])[1], 200), c = told(raw, true), as = of("USER") || "root";
        const bad = /^(?:command not allowed|user NOT in sudoers|(?:\d{1,3} )?incorrect password attempts?|a password is required|user NOT authorized)/i.exec(before);
        if (bad) put(s, { kind: "logon-failed", what: "Refused to run a command as " + as, who: tidy(g[1], 100), host: "", detail: `${bad[0][0].toUpperCase()}${bad[0].slice(1)}: ${cut(c.command, 200)}` });
        else if (/^list\s*$/.test(raw)) put(s, { kind: "process", what: "Asked what it may run with sudo", who: tidy(g[1], 100), path: "", command: "sudo -l", decoded: "", sign: "", detail: of("PWD") && "In " + of("PWD") });
        else put(s, { kind: "process", what: `Ran a command as ${as} (sudo)`, who: tidy(g[1], 100), path: programOf(c.command, ""), command: c.command, decoded: c.decoded, sign: c.sign, detail: [c.note, of("PWD") && "in " + of("PWD")].filter(Boolean).join("; ") });
      }
      function accounts(s, prog, pid, msg) {
        let g;
        const ref = `${prog} ${pid}`; // every line one command wrote
        if ((g = /^new user: name=([^,]{1,100}), UID=(\d{1,10}), GID=(\d{1,10}), home=([^,]{0,200}), shell=([^,]{0,100})/.exec(msg))) {
          // Packages make accounts nobody can sign in to. They are said, and are no finding.
          const service = +g[2] > 0 && +g[2] < 1000 && /(?:nologin|false)$/.test(g[5]), strong = g[2] === "0" || g[3] === "0";
          put(s, { ref, kind: service ? "service-account" : "account", what: service ? "Account made for a service" : g[2] === "0" ? "Account made with the rights of root" : "Account made", who: tidy(g[1], 100), detail: `Number ${g[2]}${g[2] === "0" ? ", which is root" : ""}${strong && g[2] !== "0" ? ", in the group of root" : ""}, home ${tidy(g[4], 100)}, shell ${tidy(g[5], 60)}` });
        } else if ((g = /^add '([^']{1,100})' to group '([^']{1,100})'/.exec(msg))) put(s, { ref, kind: "group", what: RIGHTS.test(g[2]) ? `Put in ${g[2]}, a group with extra rights` : `Put in the group ${tidy(g[2], 60)}`, who: tidy(g[1], 100), detail: `By ${prog}` });
        else if ((g = /^user (\S{1,100}) added by (\S{1,100}) to group (\S{1,100})/.exec(msg))) put(s, { ref, kind: "group", what: RIGHTS.test(g[3]) ? `Put in ${g[3]}, a group with extra rights` : `Put in the group ${tidy(g[3], 60)}`, who: tidy(g[1], 100), detail: `By ${tidy(g[2], 100)}, with ${prog}` });
        else if ((g = /^change user '([^']{1,100})' UID from '(\d{1,10})' to '(\d{1,10})'/.exec(msg))) put(s, { ref, kind: "account", what: g[3] === "0" ? "Account given the number of root" : "Account given another number", who: tidy(g[1], 100), detail: `From ${g[2]} to ${g[3]}` });
        else if ((g = /^change user '([^']{1,100})' shell from '([^']{0,100})' to '([^']{1,100})'/.exec(msg)) && /(?:nologin|false)$/.test(g[2]) && !/(?:nologin|false|sync)$/.test(g[3])) put(s, { ref, kind: "account", what: "A service's account can now be signed in to", who: tidy(g[1], 100), detail: `Its shell was ${tidy(g[2], 60)}, which lets nobody in, and is now ${tidy(g[3], 60)}` });
        else if ((g = /^delete user '([^']{1,100})'/.exec(msg))) put(s, { ref, kind: "account", what: "Account deleted", who: tidy(g[1], 100), detail: "" });
        else if ((g = /^pam_unix\((?:passwd|chpasswd|usermod):chauthtok\): password changed for (\S{1,100})/.exec(msg)) || (g = /^change user '([^']{1,100})' password/.exec(msg))) { if (!twice(s, "password " + g[1])) put(s, { ref, kind: "account", what: "Password changed", who: tidy(g[1], 100), detail: `By ${prog}` }); }
      }
      function su(s, pid, msg) {
        let g;
        if ((g = /^(FAILED SU )?\(to (\S{1,100})\) (\S{1,100}) on (\S{1,40})/.exec(msg))) {
          remember(switched, pid);
          put(s, { kind: g[1] ? "logon-failed" : "explicit-logon", what: g[1] ? "Switching account failed (su)" : `Switched to ${tidy(g[2], 60)} (su)`, who: tidy(g[3], 100), host: "", detail: `${g[1] ? "To " + tidy(g[2], 60) + ", on" : "On"} ${tidy(g[4], 40)}` });
        } else if ((g = /^(Successful|FAILED) su for (\S{1,100}) by (\S{1,100})\s*$/.exec(msg))) {
          // What Debian wrote before 2018. root changing into somebody else is every other service that starts.
          remember(switched, pid);
          if (g[3] !== "root") put(s, { kind: g[1] === "FAILED" ? "logon-failed" : "explicit-logon", what: g[1] === "FAILED" ? "Switching account failed (su)" : `Switched to ${tidy(g[2], 60)} (su)`, who: tidy(g[3], 100), host: "", detail: g[1] === "FAILED" ? "To " + tidy(g[2], 60) : "" });
        } else if ((g = /^pam_unix\(su(?:-l)?:session\): session opened for user (\S{1,100}?)(?:\(uid=\d{1,10}\))? by (\S{0,100}?)\(uid=(\d{1,10})\)/.exec(msg)) && !switched.has(pid) && g[3] !== "0")
          put(s, { kind: "explicit-logon", what: `Switched to ${tidy(g[1], 60)} (su)`, who: tidy(g[2], 100), host: "", detail: "" });
      }
      function esxi(s, prog, msg) {
        let g;
        if (/^shell$/i.test(prog) && (g = /^\[([^\]]{1,100})\]:\s?(.*)$/.exec(msg))) {
          if (!g[2].trim()) return;
          const what = pasted(g[2]);
          if (what === 1) return;
          const c = told(what ? HID : g[2]);
          put(s, { kind: "process", what: "Typed into the ESXi shell", who: tidy(g[1], 100), path: programOf(c.command, ""), command: c.command, decoded: c.decoded, sign: c.sign, detail: c.note });
        } else if ((g = /\bUser (?:\S{1,60}\\)?(\S{1,100})@([^\s@]{2,60}) logged in as (.{0,200})/.exec(msg))) {
          const host = address(g[2]) || tidy(g[2], 60);
          // vCenter's own account and the host's screen sign in from morning to night.
          if (/^(?:vpxuser|dcui)$/i.test(g[1]) || /^(?:127\.|::1$|localhost$)/.test(host)) return;
          put(s, { kind: "logon", what: "Signed in to the ESXi host", who: tidy(g[1], 100), host, detail: `From ${host}, with ${tidy(g[3].replace(/["\]]+$/, ""), 100)}` });
        } else if ((g = /\bCannot login (?:\S{1,60}\\)?(\S{0,100})@([^\s@]{2,60})/.exec(msg))) {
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
      // iodine carries a whole connection inside questions to a name server. Its server says for which name, and who came through.
      const visitors = new Map();
      let under = "";
      function iodine(s, msg) {
        let g;
        const all = { kind: "dns-tunnel", ref: "iodine", who: "", command: "", sign: "dns-tunnel" };
        if ((g = /^Listening to dns for domain (\S{1,200})/.exec(msg))) under = tidy(g[1], 200);
        else if ((g = /^started, listening on port (\d{1,5})/.exec(msg))) { put(s, { ...all, what: "A tunnel through DNS was started (iodine)", host: "", page: under, detail: `${under ? `For names under ${under}, on` : "On"} port ${g[1]}` }); under = ""; }
        else if ((g = /^accepted version for user #(\d{1,4}) from (\S{2,60})/.exec(msg))) visitors.set(g[1], address(g[2]) || tidy(g[2], 60));
        else if ((g = /^accepted password from user #(\d{1,4}), given IP (\S{2,60})/.exec(msg))) {
          const host = visitors.get(g[1]) || "";
          put(s, { ...all, what: "Somebody came in through a tunnel in DNS (iodine)", host, detail: `${host ? "From " + host + ", given" : "Given"} the address ${tidy(g[2], 60)} inside the tunnel` });
        }
      }
      // A library in /etc/ld.so.preload that a program could not load: the line is there even where a rootkit hides the file itself.
      const forced = new Set();
      function preload(s, line) {
        const g = /\bld\.so: object '([^']{1,300})' from \/etc\/ld\.so\.preload cannot be preloaded(?: \(([^)]{1,100})\))?/.exec(line);
        if (!g || forced.has(g[1]) || forced.size > 50 || PI_LIBRARY.test(g[1])) return;
        forced.add(g[1]);
        put(s, { ref: "ld.so", kind: "setting", what: "A library every program has to load", who: "", path: g[1], command: "", decoded: "", sign: "set", detail: `Every program on this machine was told to load this library (/etc/ld.so.preload), and one could not${g[2] ? ": " + tidy(g[2], 100) : ""}. The time is when this log first says so` });
      }
      // Telnet, FTP and the r-commands. Everything goes over the wire as it is typed, the password too. Newer machines have no such
      // services, so whoever finds one in use wants to know. The line about the connection has the address, and the one about the sign-in the account.
      let atLogin = null;
      const callers = new Map(), SERVICE = { telnet: "Telnet", telnetd: "Telnet", ftp: "FTP", ftpd: "FTP", rsh: "rsh", rshd: "rsh", shell: "rsh", rlogin: "rlogin", rlogind: "rlogin", login: "rlogin", rexecd: "rexec", exec: "rexec" };
      function older(s, prog, pid, msg) {
        let g;
        const name = prog.toLowerCase().replace(/^in\./, "");
        if ((g = /^connect from (\S{2,100})/.exec(msg)) || (name === "xinetd" && (g = /^START: ([\w-]{1,20}) (?=.{0,80}\bfrom=(\S{2,100}))/.exec(msg)))) {
          const how = SERVICE[(g[2] ? g[1] : name).toLowerCase()], host = address(g[2] || g[1]) || tidy((g[2] || g[1]).replace(/^.{0,40}@/, ""), 60);
          if (!how) return false;
          callers.set(how, { host, day: s.t ? s.t / 86400 : s.day });
          if (!twice(s, `${how} ${host}`)) put(s, { kind: "reached", what: `Reached over ${how}`, who: "", host, detail: `From ${host}. ${how} sends everything as it is typed, passwords too`, sign: "plain" });
          return true;
        }
        // login names the machine it was called from by its name, and often cuts that short. The address is in the line before.
        if (name === "login" && (g = /^(?:ROOT )?LOGIN ON (\S{1,20})(?: BY (\S{1,60}))?(?: FROM (\S{1,100}))?\s*$/.exec(msg))) {
          const last = callers.get("Telnet"), near = g[3] && last && Math.abs((s.t ? s.t / 86400 : s.day) - last.day) < 1 / 288, host = g[3] ? address(g[3]) || (near ? last.host : tidy(g[3], 60)) : "";
          // PAM wrote this sign-in a moment ago, without where it was from.
          if (atLogin && atLogin.pid === pid) { if (host) Object.assign(atLogin.e, { what: "Signed in over Telnet", host, detail: `From ${host}, on ${tidy(g[1], 20)}` }); atLogin = null; return true; }
          put(s, { kind: "logon", what: host ? "Signed in over Telnet" : "Signed in at the machine's screen", who: tidy(g[2] || "root", 100), host, detail: host ? `From ${host}, on ${tidy(g[1], 20)}` : "" });
          return true;
        }
        if (name === "login" && (g = /^FAILED LOGIN \S{1,5} FROM (\S{1,100}) FOR (\S{0,60}?),/.exec(msg))) {
          const host = address(g[1]) || (g[1] === "(null)" ? "" : tidy(g[1], 60));
          put(s, { kind: "logon-failed", what: host ? "Telnet sign-in failed" : "Sign-in at the screen failed", who: tidy(g[2], 100), host, detail: host ? `From ${host}, wrong password` : "" });
          return true;
        }
        const ftp = (failed, who, host, more) => { host = address(host) || tidy(host, 60); put(s, { kind: failed ? "logon-failed" : "logon", what: failed ? "FTP sign-in failed" : "Signed in by FTP", who: tidy(who, 100), host, detail: `From ${host}${more || ""}` }); return true; };
        if (/ftpd$/.test(name)) {
          // What an anonymous visitor gave as a password is in the line, so nothing after the address is taken.
          if ((g = /^(ANONYMOUS )?FTP LOGIN FROM \S{1,200} \[([^\]\s]{2,60})\](?:, (\S{1,60}))?/.exec(msg))) return ftp(false, g[1] ? "anonymous" : g[3], g[2]);
          if ((g = /^(?:FTP LOGIN REFUSED|failed login) .{0,40}?from \S{1,200} \[([^\]\s]{2,60})\](?:, (\S{1,60}))?/i.exec(msg))) return ftp(true, g[2], g[1]);
          if (name === "proftpd" && (g = /\(\S{0,200}\[([^\]\s]{2,60})\]\)(?: -|:) (?:USER|ANON) (\S{1,60}?)(?:: | \()?(Login successful|Login failed|no such user)/.exec(msg))) return ftp(g[3] !== "Login successful", g[2], g[1], g[3] === "no such user" ? ", and no such account" : "");
          if (name === "vsftpd" && (g = /^\[([^\]]{1,60})\] (OK|FAIL) LOGIN: Client "([^"]{2,60})"/.exec(msg))) return ftp(g[2] === "FAIL", g[1], g[3]);
          if (name === "pure-ftpd" && (g = /^\(\S{0,60}@([^)\s]{2,60})\) \[(?:INFO|NOTICE)\] (?:(\S{1,60}) is now logged in|Authentication failed for user \[([^\]]{0,60})\])/.exec(msg))) return ftp(!g[2], g[2] || g[3], g[1]);
          return false;
        }
        // How PAM wrote it until 2005: the service is in front of the words, or in the name of the program.
        if (name === "pam_unix" && (g = /^\((\w{1,20})\) session opened for user (\S{1,100}?) by (\S{0,60}?)\(uid=(\d{1,10})\)/.exec(msg))) {
          if (g[1] === "su" && g[4] !== "0") put(s, { kind: "explicit-logon", what: `Switched to ${tidy(g[2], 60)} (su)`, who: tidy(g[3], 100), host: "", detail: "" });
          return true; // login and sshd write their own line, with where it was from
        }
        return false;
      }
      const NEW_TUNNEL = /^(?:Installed|Upgraded): (?:\d{1,3}:)?((?:iodine|dns2tcp|dnscat2?)\b\S{0,80})/;
      return {
        line(line, number) {
          n = number || n + 1;
          const s = stamp(line);
          if (!s) return;
          records++;
          if (!s.t) { bareNow = years.of(s); yearless++; }
          if (s.zoned) zoned++; else local++;
          const rest = line.slice(s.end), m = /^(?:\w{1,8}\(\d{1,4}\)\s)?(?:([\w.:-]{1,100})\s{1,3})?([\w.\/-]{1,60}?)(?:\([\w:-]{1,40}\))?(?:\[(\d{1,10})\])?:\s?(.*)$/.exec(rest);
          if (rest.includes("/etc/ld.so.preload")) preload(s, rest);
          if (!m) { if (label !== JOURNAL && label !== SYSTEM) esxi(s, "", rest); return; }
          const [, host, whole, pid = "", msg] = m, prog = whole.slice(whole.lastIndexOf("/") + 1);
          if (host && !/^(?:info|warning|error|verbose|panic|trivia|No|Db|In|Wa|Er)$/.test(host)) { if (host !== on && host !== "localhost") turn(host); if (hosts.has(host) || hosts.size < 200) hosts.set(host, (hosts.get(host) || 0) + 1); }
          let g;
          if (label !== SYSTEM && !one) rising(s, prog, msg); // it needs every line that can make somebody root, and those are in auth.log
          if (/^sshd(?:-session|-auth)?$/i.test(prog)) ssh(s, pid, msg);
          else if (prog === "sudo") sudo(s, msg);
          else if (prog === "su") su(s, pid, msg);
          else if (/^(?:useradd|usermod|userdel|adduser|groupadd|gpasswd|passwd|chpasswd|chage)$/.test(prog)) accounts(s, prog, pid, msg);
          else if (prog === "dropbear" && (g = /^(?:(?:Password|Pubkey|PAM password) auth succeeded|(Bad (?:PAM )?password attempt|Login attempt for nonexistent user)) (?:for )?'?([^']{0,100}?)'? ?(?:with .{0,120} )?from ([^\s]{2,60}):\d{1,5}\s*$/.exec(msg))) {
            const host = address(g[3]) || tidy(g[3], 60);
            put(s, { kind: g[1] ? "logon-failed" : "logon", what: g[1] ? "SSH sign-in failed" : "Signed in over SSH", who: tidy(g[2], 100), host, detail: `From ${host}${g[1] ? "" : ", with " + (/^Pubkey/.test(msg) ? "a key" : "a password")}` });
          } else if (/^(?:in\.)?(?:telnetd|ftpd|rshd|rlogind|rexecd)$|^(?:login|wu-ftpd|proftpd|vsftpd|pure-ftpd|xinetd|PAM_unix|sshd\(pam_unix\))$/i.test(prog) && older(s, prog, pid, msg)) return;
          else if ((g = /^pam_unix\(([\w-]{1,40}):session\): session opened for user (\S{1,100}?)(?:\(uid=\d{1,10}\))? by /.exec(msg))) { if (OPENS[g[1]]) { const e = put(s, { kind: "logon", what: "Signed in " + OPENS[g[1]], who: tidy(g[2], 100), host: "", detail: "" }); if (g[1] === "login") atLogin = { pid, e }; } }
          else if (prog === "iodined") iodine(s, msg);
          else if (/^(?:yum|dnf)$/.test(prog) && (g = NEW_TUNNEL.exec(msg))) put(s, { kind: "dns-tunnel", ref: "iodine", what: "A program for tunnels through DNS was installed", who: "", host: "", command: "", sign: "dns-tunnel", detail: tidy(g[1], 100) });
          else if (label !== JOURNAL && label !== SYSTEM) esxi(s, prog, msg);
        },
        end() {
          if (!records) return null;
          // ESXi writes no name of the machine, and always says its times are UTC.
          const out = { what: !hosts.size && !local && /^Sign-in/.test(label) ? "ESXi sign-in log (auth.log)" : label, records, notes: [] }, now = sane(where.modified) ? where.modified : 0;
          const done = events.done(() => true);
          const bare = done.events.filter((e) => e.bare);
          if (bare.length && now) { const when = years.from(now); for (const e of bare) e.t = when(e.bare); }
          // With no dates there is a list, newest first. When it is too long, the ordinary ones make room here as well.
          const inOrder = (a, b) => { for (let i = 0; i < 6; i++) if (a.bare[i] !== b.bare[i]) return a.bare[i] - b.bare[i]; return 0; };
          const listed = () => {
            const first = bare.filter((e) => !ORDINARY(e)).sort(inOrder).slice(-MOST.rows), room = MOST.rows - first.length;
            return [...first, ...(room ? bare.filter(ORDINARY).sort(inOrder).slice(-room) : [])].sort(inOrder).reverse();
          };
          const shown = bare.length && !now ? listed().map((e) => ({ text: cut(`${Object.keys(MONTHS)[e.bare[1] - 1].replace(/^./, (c) => c.toUpperCase())} ${e.bare[2]} ${e.bare.slice(3).map((v) => String(v).padStart(2, "0")).join(":")}  ${e.what}${e.who ? ", " + e.who : ""}${e.command ? ": " + e.command : e.detail ? ": " + e.detail : ""}`, 499), note: e.sign ? cut(e.detail, 120) : "" })) : [];
          const events2 = done.events.filter((e) => !(e.bare && (!now || !e.t)));
          const several = !one && turns > 2;
          for (const e of events2) { delete e.bare; if (!several) delete e.computer; }
          if (several) { out.computers = [...new Set(events2.map((e) => e.computer).filter(Boolean))].slice(0, MOST.machines); out.notes.push(`It has the lines of ${met.size} machines, as a log server's own log does. Findings are made from all of them together.`); }
          events2.sort((a, b) => a.t - b.t);
          finish(out, { events: events2, left: done.left });
          if (shown.length) { out.lists = [{ title: "Log lines with no year", who: "", from: source(where), t: 0, rows: shown }]; out.notes.push("Its lines leave the year out, and it is not known when the file was last changed, so they have no dates. They are in a list instead."); }
          if (yearless && now) out.notes.push("Its lines leave the year out. It was worked out from the day the file was last changed.");
          if (local && events2.length) out.notes.push(LOCAL);
          if (!done.events.length) out.notes.push(label === SYSTEM ? NOTHING_IN_IT : NO_SIGN_INS);
          const name = [...hosts].sort((a, b) => b[1] - a[1])[0];
          if (name && name[1] > records / 2 && !/^localhost$/i.test(name[0])) out.machine = [{ label: "Computer name", value: name[0], from: source(where) }];
          return out;
        },
      };
    }

    // ---- the audit log
    // type=EXECVE msg=audit(1710367921.123:456): argc=2 a0="cat" a1=2F6574632F736861646F77
    // Everything with one number is one thing that happened. A value with a space in it is written as hex.
    const unhex = (v, between = " ") => {
      if (!/^(?:[0-9A-F]{2}){1,8000}$/i.test(v) && !/^(?:[0-9A-F]{2}){8,8000}[0-9A-F]$/.test(v)) return v; // or cut short
      const b = new Uint8Array(v.length >> 1);
      for (let i = 0; i < b.length; i++) b[i] = parseInt(v.substr(i * 2, 2), 16);
      return new TextDecoder().decode(b).replace(/\0+$/, "").replace(/\0/g, between);
    };
    const PAIR = /([\w\[\]-]{1,40})=(?:"([^"]{0,8000})"|'([^']{0,8000})'|([^\s\x1d]{0,16000}))/g;
    function pairs(text) {
      const out = new Map();
      for (const m of text.matchAll(PAIR)) { if (out.size > 2000) break; if (!out.has(m[1])) out.set(m[1], m[2] !== undefined ? [m[2], true] : m[3] !== undefined ? [m[3], true] : [m[4], false]); }
      return out;
    }
    // The words a program was started with, by their number. A long one comes in pieces: a1[0]=, a1[1]=
    function wordsInto(args, p) {
      for (const [name, v] of p) {
        const g = /^a(\d{1,4})(?:\[(\d{1,4})\])?$/.exec(name);
        if (!g) continue;
        const text = v[1] ? v[0] : unhex(v[0]);
        args.set(+g[1], g[2] && args.has(+g[1]) ? (args.get(+g[1]) + text).slice(0, MOST.line) : text);
      }
      return args;
    }
    // Those words as somebody would have typed them, so that a password with a space in it is still one word.
    // sh -c "..." is read as what is inside it as well: quoting it would hide it from the signs.
    function quoted(a) {
      if (/^[\w@%+=:,.\/-]+$/.test(a)) return a;
      const m = /^(-{0,2}([a-z_][\w.-]{0,40})=|-(?:hp|[a-z])(?=[^\s=-]))([^]+)$/i.exec(a);
      return m && (a[0] === "-" || isSecret(m[2]) || !/[&=]/.test(m[3])) ? m[1] + quoted(m[3]) : a.includes("'") ? '"' + a.replace(/"/g, '\\"') + '"' : "'" + a + "'";
    }
    const asLine = (words) => words.map((a, i) => (i && !/^-/.test(a) && /^-\w*c$/.test(words[i - 1]) ? "'" + a + "'" : quoted(a))).join(" ");
    const NOBODY = /^(?:unset|4294967295|-1|\?|)$/;
    function audit(where) {
      const events = keeper(), open = new Map(), stops = [], stopped = new Map(), label = "Linux audit log";
      let n = 0, records = 0;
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
        const raw = asLine(words);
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
          const [, type, when, number] = head, t = +when, id = when + ":" + number; // the numbers begin again when the machine does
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
              wordsInto(x.args, p);
            }
            return;
          }
          if (!/^(?:USER_|ADD_|DEL_|ACCT_|GRP_|CRED_|MAC_|CONFIG_|DAEMON_|SERVICE_|SYSTEM_)/.test(type)) return;
          const outer = pairs(body.replace(/\smsg='[^']{0,8000}'/, " ")), inner = /\smsg='(.{0,8000}?)'(?:\x1d|$|\s)/.exec(" " + body), p = inner ? pairs(inner[1]) : outer;
          const op = said(p, "op"), res = said(p, "res") || said(outer, "res"), exe = said(p, "exe"), sshd = /\/sshd(?:-session|-auth)?$/.test(exe), host = address(said(p, "addr")) || address(said(p, "hostname"));
          const acct = said(p, "acct") || said(outer, "ID") || (said(p, "id") && !NOBODY.test(said(p, "id")) ? (said(p, "id") === "0" ? "root" : "account number " + tidy(said(p, "id"), 12)) : ""), who = tidy(acct.replace(/^\((?:unknown user|invalid user|unknown)\)$/, "a name that is not here"), 100), by = person(outer);
          const good = /^(?:success|yes|1)$/.test(res); const ref = "audit " + tidy(said(outer, "pid"), 12); // every line one command wrote
          if (type === "USER_LOGIN" && good) events.add({ t, kind: "logon", what: sshd ? "Signed in over SSH" : "Signed in at the machine", who, host, detail: host ? `From ${host}` : `On ${tidy(said(p, "terminal"), 40)}`, from: from() });
          else if (type === "USER_AUTH" && !good && /^PAM:/.test(op)) events.add({ t, kind: "logon-failed", what: sshd ? "SSH sign-in failed" : "Wrong password", who, host, detail: host ? `From ${host}` : `For ${tidy(exe, 100)}`, from: from() });
          else if (type === "USER_CMD") {
            const raw = said(p, "cmd");
            if (!raw || !good) return;
            const c = told(raw, true);
            events.add({ t, kind: "process", what: "Ran a command as root (sudo)", who: by, path: programOf(c.command, ""), command: c.command, decoded: c.decoded, sign: c.sign, detail: [c.note, said(p, "cwd") && "in " + tidy(said(p, "cwd"), 150)].filter(Boolean).join("; "), from: from() });
          } else if (type === "ADD_USER" && good && /^add(?:ing)?[- ]user$/.test(op)) events.add({ t, ref, kind: "account", what: "Account made", who, detail: by ? `By ${by}, with ${tidy(exe, 60)}` : `With ${tidy(exe, 60)}`, from: from() });
          else if (type === "DEL_USER" && good && /^delet(?:e|ing)[- ]user(?: entries)?$/.test(op)) events.add({ t, ref, kind: "account", what: "Account deleted", who, detail: by ? "By " + by : "", from: from() });
          else if (type === "USER_MGMT" && good && /^add(?:ing)?[- ](?:user[- ]to[- ](?!shadow)|to[- ])group/.test(op)) { const group = tidy(said(p, "grp"), 60); events.add({ t, ref, kind: "group", what: RIGHTS.test(group) ? `Put in ${group}, a group with extra rights` : `Put in the group ${group}`, who, detail: by ? "By " + by : "", from: from() }); }
          else if (type === "USER_CHAUTHTOK" && good && /chauthtok|password/i.test(op)) events.add({ t, ref, kind: "account", what: "Password changed", who, detail: by ? `By ${by}, with ${tidy(exe, 60)}` : "", from: from() });
          else if (type === "MAC_STATUS" && said(p, "enforcing") === "0" && said(p, "old_enforcing") === "1") events.add({ t, kind: "setting", what: "SELinux was told to stop blocking", who: by, detail: "It still writes down what it would have blocked", sign: "guard", from: from() });
          else if (type === "CONFIG_CHANGE" && said(p, "audit_enabled") === "0" && said(p, "old") !== "0") events.add({ t, kind: "setting", what: "The audit log was switched off", who: by, detail: "", sign: "guard", from: from() });
          else if (type === "DAEMON_END" && !NOBODY.test(said(p, "auid")) && by) events.add({ t, kind: "setting", what: "The audit log's program was stopped by an account", who: by, detail: "", sign: "guard", from: from() });
          else if (type === "SERVICE_STOP") { const unit = tidy(said(p, "unit"), 60), one = { t, unit, at: from() }; stops.push(one); if (GUARD_UNIT.test(unit)) stopped.set(unit, one); }
          else if (type === "SERVICE_START") { const one = stopped.get(tidy(said(p, "unit"), 60)); if (one && t - one.t <= 10) one.back = true; } // only started again, as an update does
        },
        end() {
          if (!records) return null;
          for (const x of open.values()) close(x);
          // At a shutdown every service stops. One that stops while the others go on was stopped by somebody.
          for (let i = 0, a = 0, b = 0; i < stops.length; i++) {
            while (stops[a].t < stops[i].t - 60) a++;
            while (b < stops.length && stops[b].t <= stops[i].t + 60) b++;
            if (b - a < 8 && !stops[i].back && GUARD_UNIT.test(stops[i].unit)) events.add({ t: stops[i].t, kind: "setting", what: "A service that protects or keeps a log was stopped", who: "", detail: stops[i].unit, sign: "guard", from: stops[i].at });
          }
          const out = finish({ what: label, records, notes: [] }, events.done(() => true));
          if (!out.events) out.notes.push("The log has no program, sign-in or change to an account that Trawl can read. Which programs are written down depends on the rules in /etc/audit.");
          return out;
        },
      };
    }
    const GUARD_UNIT = new RegExp("^" + GUARDS + "$", "i");

    // ---- wtmp and btmp: who signed in, and who failed to, as records of one size each (struct utmp in utmp(5))
    // Most processors use 384 bytes for one. Where the C library keeps the time in 64 bits, as on ARM, it is 400.
    const FORMS = [{ size: 384, sec: 340, addr: 348, wide: false }, { size: 400, sec: 344, addr: 360, wide: true }];
    const letters = (b, at, most) => { let end = at; while (end < at + most && b[end]) end++; return tidy(new TextDecoder().decode(b.subarray(at, end)), most); };
    const empty = (b, at, size) => { for (let i = at; i < at + size; i++) if (b[i]) return false; return true; };
    function timeAt(v, at, f) { const t = v.getInt32(at + f.sec, true); return f.wide && v.getInt32(at + f.sec + 4, true) ? 0 : t; }
    // Which of the two it is: the one in which nearly every record that is not empty is of a kind there is and has a time that can be.
    // A machine with no clock of its own starts in 1970, so the kinds about starts and clocks may have any time.
    function formOf(b) {
      const v = new DataView(b.buffer, b.byteOffset, b.byteLength);
      for (const f of FORMS) {
        let n = 0, good = 0, dated = 0;
        for (let at = 0; at + f.size <= b.length && n < 200; at += f.size, n++) {
          if (empty(b, at, f.size)) { n--; continue; }
          const kind = v.getInt16(at, true), known = kind >= 0 && kind <= 9 && !b[at + 2] && !b[at + 3], right = known && sane(timeAt(v, at, f));
          if (right || (known && kind >= 1 && kind <= 4 && b[at + 8] === 126)) good++; // "~" is its terminal
          if (right) dated++;
        }
        if (dated && good >= n * 0.9) return f;
      }
      return null;
    }
    function recordAt(b, at, f) {
      const v = new DataView(b.buffer, b.byteOffset, b.byteLength), addr = b.subarray(at + f.addr, at + f.addr + 16), kind = v.getInt16(at, true);
      let host = letters(b, at + 76, 256).replace(/ via mosh\b.*$/, ""), name = "";
      // The address, where there is one: the other logs have that, and a computer's name is only what it said or was looked up.
      if ((kind === 6 || kind === 7) && (!host || elsewhere(host)) && !empty(b, at + f.addr, 4)) { name = host; host = empty(b, at + f.addr + 4, 12) ? addr.slice(0, 4).join(".") : [0, 2, 4, 6, 8, 10, 12, 14].map((i) => ((addr[i] << 8) | addr[i + 1]).toString(16)).join(":").replace(/(?:(?:^|:)0){2,}(?::|$)/, "::"); }
      return { kind, t: timeAt(v, at, f), line: letters(b, at + 8, 32), who: letters(b, at + 44, 32), host, name: name === host ? "" : name };
    }
    // Another window or screen of somebody who is already signed in is no sign-in: ":0", "tmux(712).%1", ":pts/0:S.0", "10.0.0.5:S.0",
    // "localhost:10.0". A desktop writes "tty2" or "login screen" where the address would be.
    const elsewhere = (host) => !!host && !/^(?::(?!:)|tmux\(|mosh\b|localhost\b|login\b|tty\w|seat\d|127\.|::1$)|:S\.\d{1,4}$/i.test(host);
    function signIns(where, failed) {
      const events = keeper(), out = { what: failed ? "Failed sign-ins (btmp)" : "Sign-in records (wtmp)", records: 0, notes: [] };
      let rest = new Uint8Array(0), f = null, n = 0, blank = 0, before = 0, bad = false, zeros = 0, crashed = 0;
      const one = (b, at) => {
        n++;
        if (empty(b, at, f.size)) { blank++; return; }
        const r = recordAt(b, at, f), from = `${where.name}, record ${n}`, gap = r.kind === 2 ? 0 : blank;
        if (r.kind === 2 && blank && before) crashed++; // a machine that lost its power leaves this, and then it starts
        blank = 0;
        if (!sane(r.t)) return;
        out.records++;
        // A few whole records of nothing between two real ones: a crash leaves longer gaps, that do not begin and end with a record.
        if (!failed && gap && gap <= 3 && before) events.add({ t: before, kind: "log-changed", what: "Records were blanked out of wtmp", who: "", host: "", sign: "blanked", command: "", detail: `${gap === 1 ? "One record" : count(gap) + " records"} between this time and ${new Date(r.t * 1000).toISOString().slice(0, 19).replace("T", " ")} UTC ${gap === 1 ? "holds" : "hold"} nothing at all`, from: `${where.name}, record ${n - gap}` });
        before = r.t;
        if (failed) { if (r.who || r.host) events.add({ t: r.t, kind: "logon-failed", what: /^ssh/.test(r.line) || r.host ? "SSH sign-in failed" : "Sign-in at the machine failed", who: r.who, host: elsewhere(r.host) ? r.host : "", detail: elsewhere(r.host) ? `From ${r.host}` : `On ${r.line}`, from }); return; }
        if (r.kind !== 7 || !r.who) return;
        if (elsewhere(r.host)) events.add({ t: r.t, kind: "logon", what: "Signed in over the network", who: r.who, host: r.host, detail: `From ${r.host}${r.name ? " (" + r.name + ")" : ""}, on ${r.line}`, from });
        else if (/^(?:tty\w|:\d|seat\d|[hx]vc\d|console$)/.test(r.line)) events.add({ t: r.t, kind: "logon", what: "Signed in at the machine", who: r.who, host: "", detail: `On ${r.line}`, from });
      };
      return {
        bytes(more) {
          if (bad) return;
          let b = more;
          if (rest.length) { b = new Uint8Array(rest.length + more.length); b.set(rest); b.set(more, rest.length); }
          if (!f) {
            // A file can begin with nothing. 9,600 is a whole number of records in both forms.
            let first = 0;
            while (first < b.length && !b[first]) first++;
            const none = Math.floor(first / 9600) * 9600;
            if (none) { zeros += none; b = b.subarray(none); first -= none; }
            if (b.length < first + FORMS[1].size * 8) { rest = b.slice(); return; } // enough to tell which of the two it is
            f = formOf(b);
            if (!f) { bad = true; return; }
            n = zeros / f.size;
          }
          let at = 0;
          for (; at + f.size <= b.length; at += f.size) one(b, at);
          rest = b.slice(at);
        },
        end() {
          if (!f && !bad && rest.length) { const b = rest; f = formOf(b); if (f) n = zeros / f.size; if (f) for (let at = 0; at + f.size <= b.length; at += f.size) one(b, at); }
          if (crashed) out.notes.push(`${crashed === 1 ? "Once" : count(crashed) + " times"} there are empty records just before the machine started again. Losing its power leaves those, and so can somebody who empties records.`);
          return f ? finish(out, events.done(() => true)) : null;
        },
      };
    }

    // ---- systemd's journal: the lines of auth.log and of every other program, in a file only a program can read
    // systemd.io/JOURNAL_FILE_FORMAT. Each field of a line is an object of its own, written before the line that points to it,
    // so one way through the file is enough and it can come in pieces of any size.
    const JOURNAL = "Systemd journal", WANTED = ["MESSAGE", "SYSLOG_IDENTIFIER", "SYSLOG_PID", "_COMM", "_PID", "_HOSTNAME"].map((name) => [name, new TextEncoder().encode(name + "=")]);
    const SPEAKS = /^(?:sshd(?:-session|-auth)?|sudo|su|useradd|usermod|userdel|adduser|groupadd|gpasswd|passwd|chpasswd|chage|dropbear)$/i;
    function journalLines(give) {
      const LONGEST = 1 << 20, fields = new Map(), packed = new Set(), out = { ok: false, long: 0, damaged: false };
      let rest = new Uint8Array(0), at = 0, skip = 0, compact = false, tail = 0, over = false;
      const big = (v, i) => v.getUint32(i, true) + v.getUint32(i + 4, true) * 4294967296;
      const plain = (text, not) => String(text || "").replace(not, "_").slice(0, 60);
      function field(b, from, end) {
        for (const [name, start] of WANTED) {
          if (end - from < start.length || start.some((c, i) => b[from + i] !== c)) continue;
          return [name, new TextDecoder().decode(b.subarray(from + start.length, Math.min(end, from + start.length + MOST.line)))];
        }
        return null;
      }
      function entry(b, v, size) {
        const t = big(v, 24) / 1e6, got = {}, step = compact ? 4 : 16;
        let shut = false;
        if (!sane(t)) return;
        for (let i = 64; i + step <= size; i += step) {
          const to = compact ? v.getUint32(i, true) : big(v, i), f = fields.get(to);
          if (f) got[f[0]] = f[1]; else if (packed.has(to)) shut = true;
        }
        const prog = plain(got.SYSLOG_IDENTIFIER || got._COMM, /[^\w.\/-]/g);
        if (!prog) return;
        if (got.MESSAGE === undefined) { if (!shut) return; if (SPEAKS.test(prog)) out.long++; got.MESSAGE = "(a long line, packed in a way that is not opened here)"; }
        const pid = got.SYSLOG_PID || got._PID;
        give(`${new Date(Math.floor(t) * 1000).toISOString().replace(".000Z", "Z")} ${plain(got._HOSTNAME, /[^\w.:-]/g) || "localhost"} ${prog}${/^\d{1,10}$/.test(pid) ? `[${pid}]` : ""}: ${got.MESSAGE.replace(/[\r\n]+/g, " ")}`);
      }
      return Object.assign(out, {
        push(more) {
          if (over) return;
          if (skip >= more.length) { skip -= more.length; at += more.length; return; }
          let b = more.subarray(skip), here = 0;
          at += skip;
          skip = 0;
          if (rest.length) { const both = new Uint8Array(rest.length + b.length); both.set(rest); both.set(b, rest.length); b = both; }
          const v = new DataView(b.buffer, b.byteOffset, b.byteLength), start = at - rest.length;
          at = start + b.length;
          rest = new Uint8Array(0);
          if (!out.ok) {
            if (b.length < 144) { rest = b.slice(); return; }
            const head = big(v, 88);
            if (new TextDecoder().decode(b.subarray(0, 8)) !== "LPKSHHRH" || head < 144 || head > 65536 || head % 8) { over = true; return; }
            out.ok = true;
            compact = !!(v.getUint32(12, true) & 16);
            tail = big(v, 136);
            here = head;
          }
          while (here + 16 <= b.length) {
            const kind = b[here], size = big(v, here + 8), whole = Math.ceil(size / 8) * 8, pos = start + here;
            // After the last object there is only room kept for more.
            if (!kind || kind > 7 || size < 16) { over = true; out.damaged = pos <= tail; return; }
            if ((kind === 1 || kind === 3) && size <= LONGEST) {
              if (here + size > b.length) break;
              if (kind === 3) { if (size >= 64) entry(b.subarray(here, here + size), new DataView(b.buffer, b.byteOffset + here, size), size); }
              else if (b[here + 1] & 7) packed.add(pos);
              else { const f = field(b, here + (compact ? 72 : 64), here + size); if (f) fields.set(pos, f); }
            }
            here += whole;
          }
          if (here > b.length) skip = here - b.length; else rest = b.slice(here);
        },
      });
    }
    function journal(where) {
      const lines = syslog(where, JOURNAL), into = journalLines((line) => lines.line(line));
      return {
        bytes(more) { into.push(more); },
        end() {
          const out = into.ok ? lines.end() : null;
          if (!out) return null;
          if (into.long) out.notes.push(`${into.long === 1 ? "One long line" : count(into.long) + " long lines"} of sudo or of a sign-in ${into.long === 1 ? "is" : "are"} packed in a way that is not opened here. journalctl --file shows ${into.long === 1 ? "it" : "them"}.`);
          if (into.damaged) out.notes.push("A part of this file is damaged, and what comes after it was not read.");
          return out;
        },
      };
    }

    // ---- which file is which
    // ---- which time zone the machine's clock is in
    // /etc/localtime is what programs go by: most often a link to a file named after the zone, sometimes a copy of that file.
    // /etc/timezone (Debian), /etc/sysconfig/clock (old Red Hat) and what timedatectl said when UAC ran give the name.
    // ``rank``: which of them counts when they differ, the lowest first.
    const ZONE = /^[A-Za-z][A-Za-z0-9_+-]{1,30}(?:\/[A-Za-z0-9_+-]{1,30}){0,2}$/;
    const CLOCK = "The machine's time zone";
    function clock(where, way) {
      let name = "", held = [], size = 0;
      const said = (zone, from) => ({ what: CLOCK, records: 1, notes: ["Older logs are written in this time zone. Trawl turns their times into UTC with it."], zone,
        ...(zone.name ? { machine: [{ label: "Time zone", value: zone.name, from }] } : {}) });
      return {
        line(line) {
          const m = way === "ctl" ? /^\s*Time ?zone:\s+(\S+)/.exec(line) : way === "conf" ? /^\s*(?:ZONE|TIMEZONE)\s*=\s*["']?([^"'\s#]+)/.exec(line) : /^\s*([^\s#]+)\s*$/.exec(line);
          if (m && !name && ZONE.test(m[1])) name = m[1];
        },
        bytes(b) { if (size < 65536) { held.push(b.slice()); size += b.length; } },
        end() {
          if (way !== "file") return name ? said({ name, rank: way === "ctl" ? 1 : way === "conf" ? 3 : 2 }, source(where)) : null;
          const b = new Uint8Array(size);
          let at = 0;
          for (const part of held) { b.set(part, at); at += part.length; }
          const link = size < 300 && /(?:^|\/)zoneinfo\/(?:posix\/|right\/)?([^\0\s]+)/.exec(new TextDecoder().decode(b));
          if (link) return ZONE.test(link[1]) ? said({ name: link[1], rank: 0 }, source(where)) : null;
          const steps = zoneFile(b);
          return steps ? said({ name: "", steps, rank: 0 }, source(where)) : null;
        },
      };
    }
    // "2:00:00" in seconds, with a sign.
    const inSeconds = (s) => { const g = /^([+-]?)(\d{1,3})(?::(\d\d))?(?::(\d\d))?$/.exec(s); return g ? (g[1] === "-" ? -1 : 1) * (+g[2] * 3600 + (+g[3] || 0) * 60 + (+g[4] || 0)) : NaN; };
    // A zone file (RFC 9636): when the clocks changed, and to how many seconds ahead of UTC. Newer files stop at the last
    // change of the law and end with a line for the years after it, "CET-1CEST,M3.5.0,M10.5.0/3".
    function zoneFile(b) {
      const v = new DataView(b.buffer), tzif = (at) => at + 44 <= b.length && b[at] === 0x54 && b[at + 1] === 0x5a && b[at + 2] === 0x69 && b[at + 3] === 0x66;
      const head = (at) => { const [utc, std, leap, times, types, chars] = [0, 1, 2, 3, 4, 5].map((i) => v.getUint32(at + 20 + i * 4)); return { utc, std, leap, times, types, chars, at: at + 44 }; };
      if (!tzif(0)) return null;
      let h = head(0), wide = 4;
      const long = (x, w) => x.times * w + x.times + x.types * 6 + x.chars + x.leap * (w + 4) + x.std + x.utc;
      if (b[4] >= 0x32) { const next = h.at + long(h, 4); if (!tzif(next)) return null; h = head(next); wide = 8; } // cut short otherwise
      const end = h.at + long(h, wide), types = h.at + h.times * wide + h.times;
      if (!h.types || h.types > 256 || h.times > 5000 || end > b.length) return null;
      const ahead = (i) => (i < h.types ? v.getInt32(types + i * 6) : 0), steps = [[-1e11, ahead(0)]];
      for (let i = 0; i < h.times; i++) steps.push([wide === 8 ? Number(v.getBigInt64(h.at + i * 8)) : v.getInt32(h.at + i * 4), ahead(b[h.at + h.times * wide + i])]);
      const NAME = "(?:[A-Za-z]{3,10}|<[\\w+-]{3,10}>)", OFF = "[+-]?\\d{1,3}(?::\\d\\d){0,2}", DAY = "M(\\d{1,2})\\.(\\d)\\.(\\d)(?:\\/(" + OFF + "))?";
      const g = wide === 8 && new RegExp("^\\n" + NAME + "(" + OFF + ")(?:" + NAME + "(" + OFF + ")?," + DAY + "," + DAY + ")?\\n").exec(new TextDecoder().decode(b.subarray(end, end + 200)));
      if (g) {
        const std = -inSeconds(g[1]), dst = g[2] ? -inSeconds(g[2]) : std + 3600, last = steps[steps.length - 1][0];
        // The n-th such weekday of the month, the fifth being the last. ``now``: what the clocks show until then.
        const day = (y, mo, week, weekday, at, now) => {
          const first = Date.UTC(y, mo - 1, 1), d = 1 + ((+weekday - new Date(first).getUTCDay() + 7) % 7) + (week - 1) * 7, most = new Date(Date.UTC(y, mo, 0)).getUTCDate();
          return first / 1000 + ((d > most ? d - 7 : d) - 1) * 86400 + (at ? inSeconds(at) : 7200) - now;
        };
        if (g[3]) for (let y = Math.max(1980, last > 0 ? new Date(last * 1000).getUTCFullYear() : 1980); y < 2100; y++) {
          for (const step of [[day(y, g[3], g[4], g[5], g[6], std), dst], [day(y, g[7], g[8], g[9], g[10], dst), std]].sort((x, z) => x[0] - z[0])) if (step[0] > last) steps.push(step);
        } else if (steps.length > 1) steps[steps.length - 1][1] = std; else steps[0][1] = std;
      }
      return steps.every(([, off]) => Math.abs(off) <= 93600) ? steps : null;
    }

    // ---- what vim remembers: ~/.viminfo has the files it opened last, and what was typed after ":"
    // Since version 8 most of it has a time. An intruder who empties the shell's history often leaves this file.
    const VIM_LIST = "Opened or typed in vim", SIGN_INS = /^\/(?:var\/(?:run\/)?log\/(?:lastlog|wtmp|btmp|faillog)|(?:var\/)?run\/utmp)$/, KEPT = /\/(?:\.\w{0,4}sh_history|fish_history)$/;
    function vim(where) {
      const files = new Map(), typed = new Map(), home = where.user === "root" ? "/root" : where.user ? "/home/" + where.user : "";
      let n = 0, part = "", marked = "", is = false;
      const file = (raw, t) => {
        const path = raw.startsWith("~/") && home ? home + raw.slice(1) : raw, old = files.get(path);
        if (!path || (!old && files.size >= 5000)) return;
        if (!old) files.set(path, { path, t, n }); else if (t > old.t) { old.t = t; old.n = n; }
      };
      const colon = (raw, t) => { if (typed.size < 5000 || typed.has(raw)) { const old = typed.get(raw); if (!old || t > old.t) typed.set(raw, { raw, t, n: old ? old.n : n }); } };
      const words = (raw) => { try { return JSON.parse(raw); } catch (e) { return raw.slice(1, -1); } }; // vim's own quoting is close to JSON's
      const whyFile = (path) => (SIGN_INS.test(path) ? "Linux's own record of sign-ins. It is no text, so nobody reads it in vim" : KEPT.test(path) ? "The shell's own history, where lines can be taken out by hand" : /^\/etc\/(?:passwd|shadow|gshadow|group|sudoers(?:\.d\/.{1,80})?)$/.test(path) ? "The list of accounts, or of who may act as root" : "");
      const whyTyped = (raw) => (/^:.{0,60}\/[^\/]{0,60}\b(?:\d{1,3}\\?\.){3}\d{1,3}\b/.test(raw) && /^:\s{0,3}(?:%|\d|[.$,]|g|v)/.test(raw) ? "Changes or deletes the lines with an address in them" : /^:\s{0,3}(?:set\s{1,3}shell=.{0,40}sh\b|!\s{0,3}(?:\/\S{0,30}\/)?(?:ba|z|da|k)?sh\s*$|(?:py3?|lua|perl|ruby)\s.{0,80}(?:os\.(?:system|exec)|pty))/.test(raw) ? "Opens a shell from inside vim" : "");
      return {
        line(line) {
          n++;
          let m;
          if (n < 4 && /^# This viminfo file was generated by Vim/.test(line)) is = true;
          if (/^# /.test(line)) { part = line; return; }
          if ((m = /^'[0-9]\s+\d+\s+\d+\s+(.+)$/.exec(line))) file(m[1], 0);
          else if ((m = /^\|4,(?:39|4[89]|5[0-7]),\d+,\d+,(\d{9,11}),(".*")$/.exec(line))) file(words(m[2]), sane(+m[1]) ? +m[1] : 0);
          else if ((m = /^> (.+)$/.exec(line))) file((marked = m[1]), 0);
          else if ((m = /^\t\*\t(\d{9,11})\b/.exec(line)) && marked) file(marked, sane(+m[1]) ? +m[1] : 0);
          else if (/^# Command Line/.test(part) && /^:./.test(line)) colon(line, 0);
          else if ((m = /^\|2,0,(\d{9,11}),\d*,(".*")$/.exec(line))) colon(":" + words(m[2]), sane(+m[1]) ? +m[1] : 0);
        },
        end() {
          if (!is && !files.size) return null;
          const events = keeper(), out = { what: "What vim remembers (.viminfo)", records: files.size + typed.size, notes: [] }, rows = [];
          for (const f of files.values()) {
            const note = whyFile(f.path);
            rows.push({ text: cut(f.path, 499), note });
            if (f.t) events.add({ t: f.t, kind: "opened", what: "Opened in vim", who: where.user, path: f.path, command: "", decoded: "", sign: SIGN_INS.test(f.path) ? "logs" : KEPT.test(f.path) ? "history" : "", detail: note, from: `${where.name}, line ${f.n}` });
          }
          for (const c of typed.values()) if (!/^:(?:w?q?!?|x|wqa?!?|qa!?|e!?|n|noh|\d+|\$|set?(?: \S+)?)$/.test(c.raw)) {
            const note = whyTyped(c.raw), text = clean(c.raw);
            rows.push({ text: cut(text, 499), note });
            if (c.t && note) events.add({ t: c.t, kind: "process", what: "Typed in vim", who: where.user, path: "", command: text, decoded: "", sign: /address/.test(note) ? "logs" : "spawn", detail: note, from: `${where.name}, line ${c.n}` });
          }
          finish(out, events.done(() => true));
          if (rows.length) out.lists = [{ title: VIM_LIST, who: where.user, from: source(where), t: sane(where.modified) ? where.modified : 0, rows: [...rows.filter((r) => r.note), ...rows.filter((r) => !r.note)].slice(0, MOST.rows) }];
          if (!out.events) out.notes.push("This version of vim keeps no times. Only when the file last changed is known.");
          return out;
        },
      };
    }

    // ---- who signed in to a VPN: the log of an OpenVPN server
    const CTIME = /^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) ([A-Z][a-z]{2}) {1,2}(\d{1,2}) (\d\d):(\d\d):(\d\d) (\d{4}) /;
    function vpn(where) {
      const events = keeper(), first = new Map(), said = "OpenVPN server log";
      let n = 0, records = 0, local = 0, failed = 0;
      return {
        line(line) {
          n++;
          let m = CTIME.exec(line), s = null;
          if (m) { const mo = MONTHS[m[1].toLowerCase()], t = mo ? time(m[6], mo, m[2], m[3], m[4], m[5]) : 0; s = t ? { t, zoned: false, end: m[0].length } : null; } else if ((s = stamp(line)) && !s.t) s = null;
          if (!s) return;
          records++;
          if (!s.zoned) local++;
          // Only a server has the visitor's address in front of every line. "sam/203.0.113.7:50211" once it knows who that is.
          const g = /^(?:[^\s\/]{1,100}\/)?\[?([0-9a-fA-F.:]{3,60}?)\]?:\d{1,5} (?:\[([^\]]{1,100})\] Peer Connection Initiated with |(TLS Auth Error: Auth Username\/Password verification failed))/.exec(line.slice(s.end));
          const host = g && address(g[1]);
          if (!host) return;
          const all = { t: s.t, host, from: `${where.name}, line ${n}`, ...(s.zoned ? {} : { local: true }) };
          if (g[3]) { failed++; events.add({ ...all, kind: "vpn-failed", what: "VPN sign-in failed (OpenVPN)", who: "", detail: `From ${host}, wrong name or password` }); return; }
          const who = tidy(g[2], 100), pair = who + "|" + host;
          if (!first.has(pair) && first.size < 100000) first.set(pair, s.t);
          events.add({ ...all, kind: "vpn-in", what: "Signed in to the VPN (OpenVPN)", who, first: first.get(pair) || 0, detail: `From ${host}` });
        },
        end() {
          if (!records) return null;
          const out = finish({ what: said, records, notes: [] }, events.done(() => true));
          if (out.events && local) out.notes.push(LOCAL);
          if (!out.events) out.notes.push("Nobody signed in, in the lines of this log.");
          return out;
        },
      };
    }

    // ---- the questions a name server was asked: dnsmasq (also inside Pi-hole) and BIND
    // A file can be sent out in questions: each asks for a name whose beginning is a piece of the file, and whoever owns the
    // end of the name is sent every one of them. What gives that away is hundreds of long names, all different, under one
    // name. Ordinary lookups are not kept: a small office asks for a hundred thousand a day.
    const DNS = { long: 50, names: 200, share: 0.6, ends: 100000, kept: 500000 };
    // These look something up by its hash or its address in the same way. Their names belong to them, so nobody else is sent the questions.
    const ASKS_LIKE_IT = /^(?:sophosxl\.net|sophosxl\.com|mcafee\.com|e5\.sk|trendmicro\.com|barracudabrts\.com|barracudacentral\.org|mailshell\.net|senderbase\.org|spamhaus\.(?:org|net))$/;
    const NAMED_DATE = /^(\d{1,2})-([A-Z][a-z]{2})-(\d{4}) (\d\d):(\d\d):(\d\d)(?:\.\d{1,6})? /;
    // How tunnels give themselves away. iodine says hello with "v", its version and a number of its own, and asks for the types NULL or 65399,
    // which nothing else does. dnscat2, when it is given no name to ask under, puts "dnscat." in front.
    const HELLO = /^vaaaa[a-p][a-z0-5]{5}\.(.+)$/, CAT2 = /^dnscat\.[0-9a-f]{14,}(?:\.[0-9a-f]{2,})*(?:\.(.+))?$/, ONLY_TUNNELS = /^(?:NULL|PRIVATE|TYPE65399)$/;
    // One name asked for by the ten thousand, by the type that brings the longest answer, is a name server used to flood somebody else.
    const FLOOD = 10000, STAND_OUT = "Questions to the name server that stand out", ASKED = "Name server log (questions asked)";
    function questions(where) {
      const ends = new Map(), years = noYear(), tunnels = new Map(), floods = new Map();
      let n = 0, asked = 0, records = 0, bare = false, local = false, kept = 0;
      const timeOf = (line) => {
        let s = null;
        const d = NAMED_DATE.exec(line);
        if (d) { const mo = MONTHS[d[2].toLowerCase()], t = mo ? time(d[3], mo, d[1], d[4], d[5], d[6]) : 0; if (t) s = { t, zoned: false }; } else s = stamp(line);
        if (s && !s.t) bare = true;
        if (s && !s.zoned) local = true;
        return !s ? 0 : s.t || years.of(s);
      };
      const seen = (map, key, by, line) => {
        let x = map.get(key);
        if (!x) map.set(key, x = { n: 0, sure: 0, by: new Map(), first: null, last: null, line: 0, sample: "" });
        x.n++;
        if (by && (x.by.has(by) || x.by.size < 1000)) x.by.set(by, (x.by.get(by) || 0) + 1);
        const when = timeOf(line);
        if (when) { if (!x.first) x.first = when; x.last = when; }
        x.line = n;
        return x;
      };
      const hash = (text) => { let a = 0x811c9dc5, b = 0x1b873593; for (let i = 0; i < text.length; i++) { const c = text.charCodeAt(i); a = Math.imul(a ^ c, 0x01000193); b = Math.imul(b ^ c, 0x5bd1e995) ^ (b >>> 13); } return (a >>> 0) * 0x200000 + ((b >>> 0) & 0x1fffff); };
      return {
        line(line) {
          n++;
          if (!line.trim()) return;
          records++;
          const at = line.indexOf("query");
          if (at < 0) return;
          const part = line.slice(at, at + 1100);
          let m = /^query\[([\w=]{1,20})\] (\S{1,1000}) from (\S{2,60})/.exec(part), type = "";
          if (m) { type = m[1]; m = [m[0], m[2], m[3]]; } else if ((m = /^query: (\S{1,1000}) IN (\w{1,20})/.exec(part))) { type = m[2]; m = [m[0], m[1]]; } else return;
          const by = m[2] || (/\bclient (?:@\S{1,20} )?([0-9a-fA-F.:]{3,60})#\d/.exec(line.slice(0, at)) || [])[1] || "";
          asked++;
          const name = m[1].toLowerCase().replace(/\.$/, "");
          type = type.toUpperCase();
          if (type === "ANY") { if (floods.has(name) || floods.size < 20000) seen(floods, name, by, line); }
          else if (ONLY_TUNNELS.test(type) || name.startsWith("vaaaa") || name.startsWith("dnscat.")) {
            const hello = HELLO.exec(name), cat = !hello && CAT2.exec(name), end = hello ? hello[1] : cat ? cat[1] || "" : ONLY_TUNNELS.test(type) ? name.split(".").slice(-2).join(".") : null, tool = cat ? "dnscat2" : "iodine";
            if (end !== null && tunnels.size < 5000) { const x = seen(tunnels, tool + "|" + end, by, line); x.tool = tool; x.end = end; if (hello || cat) { x.sure++; if (!x.sample) x.sample = m[1]; } }
          }
          const parts = name.split("."), two = parts.length > 2 && /^[a-z]{2}$/.test(parts[parts.length - 1]) && /^(?:com?|net|org|gov|edu|ac|ne|or|go)$/.test(parts[parts.length - 2]) ? 3 : 2;
          if (parts.length <= two || parts[parts.length - 1] === "arpa") return;
          const end = parts.slice(-two).join("."), start = name.length - end.length - 1;
          let one = ends.get(end);
          if (!one) { if (ends.size >= DNS.ends) return; ends.set(end, one = { end, n: 0, long: 0, chars: 0, names: null, by: new Map(), first: null, last: null, line: 0, sample: "" }); }
          one.n++;
          if (start < DNS.long) return;
          const when = timeOf(line);
          one.long++;
          if (!one.names) one.names = new Set();
          const id = hash(name);
          if (!one.names.has(id) && kept < DNS.kept) { one.names.add(id); kept++; one.chars += start - (parts.length - two - 1); }
          if (by && (one.by.has(by) || one.by.size < 50)) one.by.set(by, (one.by.get(by) || 0) + 1);
          if (when) { if (!one.first) one.first = when; one.last = when; }
          one.line = n;
          if (!one.sample) one.sample = m[1];
        },
        end() {
          if (!asked) return records ? { what: "Name server log", records, notes: ["It has no questions in it: the name server was not told to write them down."] } : null;
          const now = sane(where.modified) ? where.modified : 0, turned = bare && now ? years.from(now) : () => 0, at = (v) => (Array.isArray(v) ? turned(v) : v || 0), events = keeper(), rows = [];
          for (const one of [...ends.values()].filter((x) => x.names && x.names.size >= DNS.names && x.long >= x.n * DNS.share).sort((a, b) => b.chars - a.chars).slice(0, 50)) {
            const own = ASKS_LIKE_IT.test(one.end), who = [...one.by].sort((a, b) => b[1] - a[1]).map(([host]) => host), t = at(one.last), size = Math.round(one.chars * 0.75);
            const words = `${count(one.names.size)} different long names under ${one.end}${who.length ? `, asked for by ${who.slice(0, 3).join(", ")}${who.length > 3 ? ` and ${who.length - 3} more` : ""}` : ""}`;
            rows.push({ text: cut(words + ". For example " + one.sample, 499), note: own ? "" : "Data was sent out in the names" });
            if (own || !t) continue;
            events.add({ t, first: at(one.first), kind: "dns-out", what: "Data was sent out in the names that were asked for (DNS)", who: "", host: who[0] || "", page: one.end, sent: size, sign: "dns", command: "",
              detail: `${words}. They can hold about ${size >= 1e6 ? (size / 1e6).toFixed(1) + " MB" : size >= 1000 ? Math.round(size / 1000) + " KB" : size + " bytes"}. For example ${cut(one.sample, 150)}`, from: `${where.name}, line ${one.line}`, ...(local ? { local: true } : {}) });
          }
          const odd = [], clock = local ? { local: true } : {};
          const callers = (x) => { const who = [...x.by].sort((a, b) => b[1] - a[1]).map(([host]) => host); return [who[0] || "", who.slice(0, 3).join(", ") + (who.length > 3 ? ` and ${who.length >= 1000 ? "a thousand or" : who.length - 3} more` : "")]; };
          // One hello is enough. A type that nothing else asks has to come more than a few times: somebody can be trying it out.
          for (const x of [...tunnels.values()].filter((x) => x.sure || x.n >= 10).sort((a, b) => b.n - a.n).slice(0, 20)) {
            const [host, who] = callers(x), t = at(x.last), words = `${count(x.n)} ${x.n === 1 ? "question" : "questions"} of a kind that only a tunnel through DNS asks (${x.tool})${x.end ? `, for names under ${x.end}` : ""}${who ? `, by ${who}` : ""}${x.sample ? `. For example ${cut(x.sample, 100)}` : ""}`;
            odd.push({ text: cut(words, 499), note: "A tunnel through DNS" });
            if (t) events.add({ t, first: at(x.first), kind: "dns-tunnel", ref: x.tool, what: `Questions of a tunnel through DNS (${x.tool})`, who: "", host, page: x.end, sign: "dns-tunnel", command: "", detail: words, from: `${where.name}, line ${x.line}`, ...clock });
          }
          for (const [name, x] of [...floods].filter(([, x]) => x.n >= FLOOD).sort((a, b) => b[1].n - a[1].n).slice(0, 20)) {
            const [host, who] = callers(x), t = at(x.last), words = `${count(x.n)} of the ${count(asked)} questions in this log were for everything about ${tidy(name, 100) || "the very top of DNS (\".\")"} (type ANY)${who ? `, in the name of ${who}` : ""}`;
            odd.push({ text: cut(words, 499), note: "A name server used to flood somebody else" });
            if (t) events.add({ t, first: at(x.first), kind: "dns-flood", what: "One name was asked for over and over (DNS amplification)", who: "", host, page: tidy(name, 200) || ".", sign: "dns-flood", command: "", detail: words, from: `${where.name}, line ${x.line}`, ...clock });
          }
          const out = finish({ what: ASKED, records: asked, notes: [] }, events.done(() => true));
          if (odd.length || rows.length) out.lists = [];
          if (odd.length) out.lists.push({ title: STAND_OUT, who: "", from: source(where), t: now, rows: odd });
          if (rows.length) out.lists.push({ title: "Long names asked for by the hundred", who: "", from: source(where), t: now, rows });
          else out.notes.push(`${count(asked)} questions for names under ${count(ends.size)} others. ${odd.length ? "Those that stand out are listed." : "None of them looks like data being sent out in the names."} Ordinary questions are not listed.`);
          if (out.events && local) out.notes.push(LOCAL);
          return out;
        },
      };
    }

    // ---- the log that every other program writes in: syslog (Debian), messages (Red Hat) and daemon.log
    // Sign-ins are in auth.log, so most of this is services that come and go. It is read for what has no other place: a tunnel through DNS, a
    // library forced into every program, sign-ins on a system that writes them here, and what a name server without a log of its own was asked.
    const SYSTEM = "System log", NOTHING_IN_IT = "Nothing in it is about a sign-in, an account, a tunnel through DNS or a library forced into every program. The rest of a system log is not listed.";
    // ---- a log that many machines wrote to
    // A log server puts the lines of every machine in one file, or a file for each program in a folder for each machine. What the
    // words mean is the same, but only one machine's lines belong together, so each has its own reader here. Which machine it
    // was goes with every event. How somebody became root is not judged: a log server may miss a line.
    const CENTRAL = "System log from a log server";
    const TELLS = /\b(?:sshd|sudo|su|login|dropbear|telnetd|r?ftpd|vsftpd|proftpd|wu-ftpd|pure-ftpd|xinetd|rshd|rlogind|useradd|usermod|userdel|adduser|gpasswd|passwd|chpasswd|iodined|vobd|hostd|pam_unix|ld\.so)\b|esx\.audit|\bshell(?:\[|:)|\bshell\.log\b/i;
    // <34>1 2026-03-11T01:09:12Z web1 sshd 950 - - Accepted password for ...: the newer way to write such a line (RFC 5424).
    const NEWER = /^(<\d{1,3}>)?1 (\d{4}-\d\d-\d\dT\S{8,30}) (\S{1,255}) (\S{1,48}) (\S{1,128}) \S{1,32} (?:-|(?:\[(?:[^\]\\"]|\\.|"(?:[^"\\]|\\.)*")*\])+)(?: \ufeff?(.*))?$/;
    const plainly = (line) => { const m = NEWER.exec(line); return m ? `${m[2]} ${m[3]} ${m[4]}${m[5] === "-" ? "" : "[" + m[5].replace(/\D/g, "") + "]"}: ${m[6] || ""}`.replace("[]", "") : line; };
    const HOST = /^(?:\w{1,8}\(\d{1,4}\)\s)?([\w.:-]{1,100})\s{1,3}(?=[\w.\/-]{1,60}(?:\([\w:-]{1,40}\))?(?:\[\d{1,10}\])?:(?:\s|$))/;
    function central(where) {
      const by = new Map(), asked = questions(where);
      let n = 0, records = 0, from = 0, to = 0, over = false;
      return {
        line(line) {
          n++;
          if (!line) return;
          records++;
          if (/\b(?:named|dnsmasq|unbound|pihole)\b/.test(line)) asked.line(line);
          if (!TELLS.test(line)) return;
          line = plainly(line);
          const s = stamp(line), m = s && HOST.exec(line.slice(s.end));
          if (!s) return;
          const machine = m && !/^(?:info|warning|error|verbose|panic|trivia|last|message)$/i.test(m[1]) ? tidy(m[1], 100) : "", key = machine.toLowerCase();
          let one = by.get(key);
          if (!one) { if (by.size >= MOST.machines) { over = true; return; } by.set(key, one = syslog(where, CENTRAL, { machine })); }
          one.line(line, n);
        },
        end() {
          const out = { what: CENTRAL, records, notes: [], computers: [] }, lists = [], events = [], left = [];
          for (const [, one] of by) {
            const got = one.end();
            if (!got) continue;
            for (const e of got.events || []) events.push(e);
            for (const l of got.lists || []) if (lists.length < 20) lists.push(l);
            for (const c of got.machine || []) out.computers.push(c.value);
            for (const note of got.notes || []) if (note !== NO_SIGN_INS && !out.notes.includes(note)) out.notes.push(note);
          }
          const dns = asked.end();
          if (dns && dns.what === ASKED) { for (const e of dns.events || []) events.push(e); for (const l of dns.lists || []) lists.push(l); for (const note of dns.notes || []) if (!out.notes.includes(note)) out.notes.push(note); }
          if (!records) return null;
          events.sort((a, b) => a.t - b.t);
          for (const e of events) if (e.machine && !out.computers.includes(e.machine) && out.computers.length < MOST.machines) out.computers.push(e.machine);
          if (events.length) Object.assign(out, { events, from: events[0].t, to: events[events.length - 1].t });
          if (lists.length) out.lists = lists;
          if (out.computers.length > 1) out.notes.unshift(`It has the lines of ${out.computers.length} machines. Each finding says which one it is about.`);
          if (over) out.notes.push(`It has more than ${MOST.machines} machines. The rest were left out.`);
          if (!events.length) out.notes.push(NO_SIGN_INS);
          return out;
        },
      };
    }
    // Whether the first part of a file is such a log: nearly all lines begin with a time, and one at least is by a program that
    // says who signed in or what was run. The name of the file does not count.
    function mine(head) {
      if (!head || !head.length || notText(head)) return "";
      const lines = new TextDecoder().decode(head.subarray(0, 65536)).split("\n").slice(0, 400), whole = head.length < 65536 ? lines : lines.slice(0, -1);
      // The audit log writes a line of its own kind, whatever the file is called.
      const said = whole.filter((l) => l.trim());
      if (said.length && said.filter((l) => /^(?:node=\S{1,200} )?type=\w{1,40} msg=audit\(\d{9,11}\.\d{1,6}:\d+\)/.test(l)).length >= said.length * 0.7) return "audit";
      let all = 0, timed = 0, tells = 0;
      for (const raw of whole) {
        const line = plainly(raw.replace(/\r$/, ""));
        if (!line.trim()) continue;
        all++;
        const s = stamp(line), m = s && HOST.exec(line.slice(s.end));
        if (!m) continue;
        timed++;
        if (/^(?:sshd(?:-session|-auth)?|sudo|su|login|dropbear|(?:in\.)?(?:telnetd|r?ftpd|rshd|rlogind)|vsftpd|proftpd|wu-ftpd|pure-ftpd|useradd|usermod|userdel|gpasswd|passwd|chpasswd|iodined|vobd|Hostd|PAM_unix)(?=[([:])/i.test(line.slice(s.end + m[0].length))) tells++;
      }
      return tells && timed >= all * 0.7 ? "syslog" : "";
    }

    function onLinux(where) {
      const lines = syslog(where, SYSTEM), asked = questions(where);
      return {
        line(line) { lines.line(line); asked.line(line); },
        end() {
          const out = lines.end(), dns = asked.end();
          if (!out || !dns || dns.what !== ASKED) return out;
          const events = [...(out.events || []), ...(dns.events || [])].sort((a, b) => a.t - b.t);
          out.what = "System log, with what a name server was asked";
          if (events.length) Object.assign(out, { events, from: events[0].t, to: events[events.length - 1].t });
          if (dns.lists) out.lists = [...(out.lists || []), ...dns.lists];
          out.notes = [...new Set([...out.notes.filter((note) => note !== NOTHING_IN_IT || !events.length), ...(dns.notes || [])])];
          return out;
        },
      };
    }

    // ESXi has a log of this name as well, and a packed one is called the same on both (syslog.5.gz). It writes sign-ins over SSH there.
    // Its lines say the time in UTC and never name the machine, and that is how it is told from Linux.
    const ON_HOST = /^\d{4}-\d\d-\d\dT[\d:.]{8,15}Z\s(?:(?:Em|Al|Cr|Er|Wa|No|In|Db)\(\d{1,3}\)\s)?[\w.\/-]{1,60}(?:\[\d{1,10}\])?:\s/;
    function system(where) {
      const held = [];
      let into = null;
      const as = (reader) => { into = reader; for (const line of held) into.line(line); held.length = 0; };
      return {
        line(line) {
          if (into) { into.line(line); return; }
          held.push(line);
          if (ON_HOST.test(line)) as(syslog(where, "ESXi system log (syslog)")); else if (held.length >= 50) as(onLinux(where));
        },
        end() { if (!into) as(onLinux(where)); return into.end(); },
      };
    }

    // Some files that UAC writes only say something beside another of them. The worker reads those as well and hands them over as
    // ``where.beside``, by name. A name can begin with "..\\", for the folder next to it.
    const BESIDE = [
      [/(?:^|\\)running_processes_full_paths\.txt$/, ["hidden_pids_for_ps_command.txt", "..\\modifiers\\hidden_pids_for_ps_command.txt", "ps_auxwww.txt", "ps_-ef.txt", "ls_-l_proc_pid_cwd.txt"]],
      [/(?:^|\\)ss_-tanp\.txt$/, ["ss_-anp.txt", "..\\process\\running_processes_full_paths.txt"]],
      [/(?:^|\\)netstat_-anp\.txt$/, ["ss_-tanp.txt", "netstat_-lpeanut.txt", "..\\process\\running_processes_full_paths.txt"]],
      [/(?:^|\\)etc_ld_so_preload\.txt$/, ["stat_etc_ld_so_preload.txt"]],
      [/(?:^|\\)ps_-eo_pid_user_lstart_args\.txt$/, ["ps_-ef.txt"]], // the older of the two lists with start times has no parents
    ];
    const beside = (at) => (BESIDE.find(([rx]) => rx.test(String(at).toLowerCase())) || [null, []])[1];

    // The folder is written with backslashes and no drive. A file by itself is known by its name.
    const OLDER = "(?:[.-]\\d{1,8})?(?:\\.gz)?", IN_LOG = "(?:^|\\\\)(?:var\\\\(?:run\\\\)?log|scratch\\\\log|vmfs\\\\volumes\\\\[^\\\\]+\\\\log|var\\\\log\\\\audit)\\\\|^";
    // Not the ones inside a Windows drive: Cygwin and WSL keep a whole Linux in a folder of theirs.
    const NIX = "^(?!.*(?:program files|programdata|cygwin|msys|\\\\rootfs\\\\|^users\\\\|\\\\users\\\\)).*?(?:^|\\\\)";
    const ROUTES = [
      [new RegExp(NIX + "(?:etc\\\\crontab|etc\\\\cron\\.d\\\\[^\\\\.][^\\\\]*|etc\\\\crontabs\\\\[^\\\\.][^\\\\]*|var\\\\spool\\\\cron\\\\(?:crontabs\\\\|tabs\\\\)?[^\\\\.][^\\\\]*)$"), (w) => starts(w, "cron"), "Scheduled jobs (cron)"],
      [new RegExp(NIX + "(?:etc\\\\systemd\\\\system\\\\(?:[^\\\\]+\\.service\\.d\\\\[^\\\\]+\\.conf|[^\\\\]+\\.service)|(?:home\\\\[^\\\\]+|root)\\\\\\.config\\\\systemd\\\\user\\\\[^\\\\]+\\.service)$"), (w) => starts(w, "unit"), "systemd service"],
      [new RegExp(NIX + "etc\\\\(?:rc\\.d\\\\)?rc\\.local$|" + NIX + "etc\\\\rc\\.local\\.d\\\\local\\.sh$"), (w) => starts(w, "rc"), "Start-up script"],
      [new RegExp(NIX + "etc\\\\ld\\.so\\.preload$"), (w) => starts(w, "preload"), "Libraries every program loads"],
      [new RegExp(NIX + "etc\\\\localtime$"), (w) => clock(w, "file"), CLOCK, "bytes"],
      [new RegExp(NIX + "etc\\\\timezone$"), (w) => clock(w, "name"), CLOCK],
      [new RegExp(NIX + "etc\\\\sysconfig\\\\clock$"), (w) => clock(w, "conf"), CLOCK],
      [/(?:^|\\)timedatectl(?:_status)?\.txt$/, (w) => clock(w, "ctl"), CLOCK],
      [/(?:^|\\)\.viminfo$/, (w) => vim(w), "What vim remembers (.viminfo)"],
      [new RegExp("(?:" + IN_LOG + ")(?:openvpn\\\\(?!.*status)[^\\\\]*\\.log|(?:openvpn|ovpn)(?!.*status)[\\w-]{0,40}\\.log)" + OLDER + "$"), (w) => vpn(w), "OpenVPN server log"],
      [new RegExp("(?:" + IN_LOG + ")(?:syslog|messages|daemon)(?:\\.log)?" + OLDER + "$"), (w) => system(w), SYSTEM],
      [/(?:^|\\)(?:var\\)?named\\(?:[^\\]{1,60}\\){0,3}(?:[^\\]*quer[^\\]*|named\.run[^\\]*)$/, (w) => questions(w), "Name server log"],
      [new RegExp("(?:" + IN_LOG + ")(?:pihole\\\\)?(?:dnsmasq|pihole)(?:\\.log)?" + OLDER + "$|(?:" + IN_LOG + ")(?:named|bind9?)\\\\[^\\\\]*quer[^\\\\]*$|(?:" + IN_LOG + ")(?:query|queries|querylog|named-quer\\w{1,3})(?:\\.log)?" + OLDER + "$"), (w) => questions(w), "Name server log"],
      [/(?:^|\\live_response\\network\\|^live_response\\network\\)ss_-tanp\.txt$/, (w) => sockets(w, "ss"), NETWORK],
      [/(?:^|\\live_response\\network\\|^live_response\\network\\)netstat_-anp\.txt$/, (w) => sockets(w, "netstat"), NETWORK],
      [/(?:^|\\)chkrootkit\\etc_ld_so_preload\.txt$|^etc_ld_so_preload\.txt$/, (w) => beneath(w), "Libraries every program loads"],
      [/(?:^|\\live_response\\process\\|^live_response\\process\\)running_processes_full_paths\.txt$/, (w) => running(w, "exe"), "Running programs (/proc)"],
      [/(?:^|\\live_response\\process\\|^live_response\\process\\)ps_-eo_(?:user_pid_ppid_pcpu_pmem_tty_stat_lstart_args|pid_user_lstart_args)\.txt$/, (w) => running(w, "ps"), "Running programs (ps)"],
      [/(?:^|\\)live_response\\process\\proc\\\d{1,10}\\environ\.txt$/, (w) => webStarted(w), WEB_STARTED],
      [new RegExp("(?:^|\\\\)\\.?(bash|zsh|ash|ksh|sh|fish)_history$"), (w, m) => history(w, m[1]), "Shell history"],
      [new RegExp("(?:" + IN_LOG + ")auth(?:\\.log|\\.\\d{1,3})" + OLDER + "$"), (w) => syslog(w, "Sign-in log (auth.log)"), "Sign-in log (auth.log)"],
      [new RegExp("(?:" + IN_LOG + ")secure" + OLDER + "$"), (w) => syslog(w, "Sign-in log (secure)"), "Sign-in log (secure)"],
      [/(?:^|\\)(?:var|run)\\log\\journal\\(?:[^\\]{1,80}\\)?(?:system|user-\d{1,10})(?:@[^\\]{1,120})?\.journal~?$|^(?:system|user-\d{1,10})(?:@[^\\]{1,120})?\.journal~?$/, (w) => journal(w), JOURNAL, "bytes"],
      [new RegExp("(?:" + IN_LOG + ")(w|b)tmp" + OLDER + "$"), (w, m) => signIns(w, m[1] === "b"), "Sign-in records", "bytes"],
      [new RegExp("(?:" + IN_LOG + ")audit\\.log" + OLDER + "$"), (w) => audit(w), "Linux audit log"],
      [new RegExp("(?:" + IN_LOG + ")shell(?:\\.log|\\.\\d{1,3})" + OLDER + "$"), (w) => syslog(w, "ESXi shell log"), "ESXi shell log"],
      [new RegExp("(?:" + IN_LOG + ")hostd(?:\\.log|\\.\\d{1,3})" + OLDER + "$"), (w) => syslog(w, "ESXi host log (hostd)"), "ESXi host log (hostd)"],
      [new RegExp("(?:" + IN_LOG + ")vobd(?:\\.log|\\.\\d{1,3})" + OLDER + "$"), (w) => syslog(w, "ESXi events log (vobd)"), "ESXi events log (vobd)"],
    ];
    function placed(given) {
      const g = given || {};
      if (g.central) { const at = { name: String(g.name || ""), folder: String(g.folder || "").replace(/\//g, "\\"), user: "", modified: Math.floor(+g.modified) || 0, beside: {}, programs: null, started: "" }; return { where: at, title: CENTRAL, bytes: false, start: () => central(at) }; }
      const where = { name: String(g.name || ""), folder: String(g.folder || "").replace(/\//g, "\\").replace(/\\+$/, ""), user: String(g.user || ""), modified: Math.floor(+g.modified) || 0, beside: g.beside || {},
        programs: Array.isArray(g.programs) ? g.programs : null, started: String(g.started || "") };
      // ``as``: what a file from a folder that lost its place would be called on the machine, when the worker knows.
      const at = (g.as || (where.folder ? where.folder + "\\" : "") + where.name).toLowerCase();
      for (const [rx, make, title, how] of ROUTES) { const m = rx.exec(at); if (m) return { where, title, bytes: how === "bytes", start: () => make(where, m) }; }
      return null;
    }
    // One look for all of them, because a drive has a million names and nearly none of them is one of these. NIX is looked at once
    // for all that start with it, so a route may only have a "|" outside brackets when NIX follows it.
    const own = [], others = [];
    for (const [{ source }] of ROUTES) if (source.startsWith(NIX)) own.push(...source.slice(NIX.length).split("|" + NIX)); else others.push("(?:" + source + ")");
    const ANY = new RegExp(NIX + "(?:" + own.join("|") + ")|" + others.join("|"));
    const knows = (at) => ANY.test(String(at).toLowerCase());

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
          let line = (rest + text.slice(from, Math.min(end, from + MOST.line))).slice(0, MOST.line);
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
          if (way.bytes) { first = false; one.bytes(bytes); return; }
          if (first && notText(bytes)) { bad = true; return; }
          first = false;
          for (let at = 0; at < bytes.length; at += 1 << 20) feed(decoder.decode(bytes.subarray(at, at + (1 << 20)), { stream: true }));
        },
        end() {
          if (bad || first) return null;
          const last = (rest + decoder.decode()).replace(/\0+/g, "");
          if (last && !skip && !way.bytes) one.line(last);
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
    const RECORD_KINDS = ["Nothing", "Run level", "Machine started", "Clock set to", "Clock set from", "Started by init", "Waiting for a sign-in", "Signed in", "Signed out", "Accounting"];
    function lookAtRecords(way, given) {
      const f = formOf(given);
      if (!f) return null;
      const all = Math.floor(given.length / f.size), n = Math.min(all, MOST.shown), btmp = /^btmp/i.test(way.where.name), COLUMNS = [{ id: "n", label: "Record", type: "number" }, { id: "t", label: "When", type: "time" }, { id: "what", label: "What", type: "text" }, { id: "who", label: "Account", type: "text" }, { id: "host", label: "From", type: "text" }, { id: "line", label: "Terminal", type: "text" }];
      const rows = Array.from({ length: n }, (_, i) => { const r = recordAt(given, (all - n + i) * f.size, f); return { n: all - n + i + 1, t: sane(r.t) ? r.t : 0, what: btmp ? "Failed" : RECORD_KINDS[r.kind] || "Unknown", who: r.who, host: r.host, line: r.line }; });
      const notes = ["The times are UTC. When somebody signs out, only the terminal is written, not the account."];
      if (all > n) notes.push(`Only the last ${count(n)} records are shown.`);
      return {
        view(ask) {
          const a = ask || {}, q = String(a.q || "").trim().toLowerCase(), offset = Math.max(0, Math.floor(+a.offset) || 0), limit = a.limit >= 0 ? Math.min(1000, Math.floor(+a.limit)) : 200;
          const hits = q ? rows.filter((r) => `${r.what} ${r.who} ${r.host} ${r.line}`.toLowerCase().includes(q)) : rows.slice(), by = COLUMNS.some((c) => c.id === a.sort) ? a.sort : "n", down = a.sort ? a.desc !== false : true;
          hits.sort((x, y) => (x[by] < y[by] ? -1 : x[by] > y[by] ? 1 : x.n - y.n) * (down ? -1 : 1));
          return { title: way.title, at: "", unit: "records", sort: by, desc: down, columns: COLUMNS, total: hits.length, notes, rows: hits.slice(offset, offset + limit).map((r) => ({ cells: COLUMNS.map((c) => r[c.id]), more: [] })), filters: [] };
        },
      };
    }
    function look(bytes, given) {
      const way = placed(given);
      if (!way || !bytes || !bytes.length) return null;
      let gone = 0; // lines of a long journal that made room for the newest
      if (way.title === JOURNAL) {
        const all = [], into = journalLines((line) => { all.push(line); if (all.length >= MOST.shown * 2) { all.splice(0, MOST.shown); gone += MOST.shown; } });
        into.push(bytes);
        if (!all.length) return null;
        way.bytes = false;
        bytes = new TextEncoder().encode(all.join("\n"));
      }
      if ((way.title === CLOCK && way.bytes) || way.title === WEB_STARTED) return null;
      if (way.bytes) return lookAtRecords(way, bytes);
      if (notText(bytes)) return null;
      const over = bytes.length > MOST.whole, text = new TextDecoder().decode(over ? bytes.subarray(bytes.length - MOST.whole) : bytes), history = /history/i.test(way.title), next = typed(), pasted = pastes(), rows = [], notes = [];
      let at = 0, n = gone, left = gone;
      while (at < text.length) {
        let end = text.indexOf("\n", at);
        if (end < 0) end = text.length;
        const line = text.slice(at, Math.min(end, at + MOST.line)).replace(/[\r\0]+/g, "");
        at = end + 1;
        n++;
        if (!line.trim()) continue;
        if (history) {
          const got = next(line);
          if (got) rows.push({ n, t: got.t, raw: got.raw });
        } else {
          // What is typed into ESXi's shell can be a key or a password too, one line after another.
          const m = /^(.{0,200}?\bshell\[\d{1,10}\]:\s\[[^\]]{1,100}\]:\s?)(.*)$/i.exec(line);
          rows.push({ n, t: -1, raw: m && pasted(m[2]) ? m[1] + HID : line });
        }
        if (rows.length >= MOST.shown * 2) { left += MOST.shown; rows.splice(0, MOST.shown); }
      }
      if (rows.length > MOST.shown) left += rows.splice(0, rows.length - MOST.shown).length;
      if (over || left) notes.push(`Only the last ${count(rows.length)} lines are shown.`);
      if (history && !rows.some((r) => r.t)) notes.push(NO_TIMES);
      if (!history) notes.push("Each line is shown as it was written, with its own time. Passwords and keys that Trawl knows by their place are hidden.");
      // A line of a log in three: the command in it, and what is before and after it. Then whether sudo wrote it.
      const parts = (raw) => {
        const m = /^((?:node=\S{1,200}\s)?type=(EXECVE|USER_CMD|PROCTITLE)\s.{0,200}?\):\s?)(.*)$/.exec(raw), typed = !m && /^(.{0,2000}?(?:\bCOMMAND=|\]:\s\[[^\]]{1,100}\]:\s?))(.*)$/.exec(raw);
        if (typed) return [typed[1], typed[2], "", typed[1].endsWith("COMMAND=")];
        if (m && m[2] === "EXECVE") return [m[1] + (/^argc=\d+\s/.exec(m[3]) || [""])[0], asLine([...wordsInto(new Map(), pairs(m[3])).values()]), "", false];
        const g = m && /^(.*?\b(?:cmd|proctitle)=)(?:"([^"]*)"|([0-9A-Fa-f]+)(?=\s|$))(.*)$/.exec(m[3]);
        return !g ? ["", raw, "", false] : [m[1] + g[1], !g[3] ? g[2] : m[2] === "PROCTITLE" ? asLine(unhex(g[3], "\0").split("\0")) : unhex(g[3]), g[4], m[2] === "USER_CMD"];
      };
      // A line is made ready when it is first needed: a log can have hundreds of thousands.
      const ready = (r) => {
        if (r.said !== undefined) return r;
        const [start, command, after, bySudo] = history ? ["", r.raw, "", false] : parts(r.raw);
        r.note = judge(cut(command, MOST.command)).note;
        r.said = safe(start) + clean(command, bySudo) + safe(after);
        r.raw = null;
        return r;
      };
      const COLUMNS = history ? [{ id: "n", label: "Line", type: "number" }, { id: "t", label: "When", type: "time" }, { id: "said", label: "Command", type: "code" }, { id: "note", label: "Worth a look", type: "text" }] : [{ id: "n", label: "Line", type: "number" }, { id: "said", label: "Line as written", type: "code" }, { id: "note", label: "Worth a look", type: "text" }];
      return {
        view(ask) {
          const a = ask || {}, q = String(a.q || "").trim().toLowerCase(), offset = Math.max(0, Math.floor(+a.offset) || 0), limit = a.limit >= 0 ? Math.min(1000, Math.floor(+a.limit)) : 200, want = a.filters && Array.isArray(a.filters.worth) && a.filters.worth.length ? new Set(a.filters.worth) : null;
          const kind = (r) => (ready(r).note ? "Worth a look" : "Ordinary"), hits = q ? rows.filter((r) => ready(r).said.toLowerCase().includes(q)) : rows, n = { "Worth a look": 0, Ordinary: 0 };
          for (const r of hits) n[kind(r)]++;
          const list = want ? hits.filter((r) => want.has(kind(r))) : hits.slice(), by = COLUMNS.some((c) => c.id === a.sort) ? a.sort : "n", down = a.sort ? a.desc !== false : true;
          list.sort((x, y) => { const p = by === "n" ? x.n : ready(x)[by], w = by === "n" ? y.n : ready(y)[by]; return (p < w ? -1 : p > w ? 1 : x.n - y.n) * (down ? -1 : 1); });
          return { title: way.title, at: "", unit: history ? "commands" : "lines", sort: by, desc: down, columns: COLUMNS, total: list.length, notes,
            rows: list.slice(offset, offset + limit).map((r) => { ready(r); return { cells: COLUMNS.map((c) => (c.id === "t" ? Math.max(0, r.t) : typeof r[c.id] === "string" ? cut(r[c.id], 299) : r[c.id])), more: r.said.length > 299 ? [{ label: "In full", value: r.said }] : [] }; }),
            filters: n["Worth a look"] ? [{ id: "worth", label: "Worth a look", options: Object.keys(n).map((v) => ({ value: v, label: v, n: n[v] })) }] : [] };
        },
      };
    }

    return { read, open, look, knows, mine, beside, judge, safe };
  }
  (root.TRAWL_READERS || (root.TRAWL_READERS = {})).linux = reader;
})(typeof window !== "undefined" ? window : globalThis);
