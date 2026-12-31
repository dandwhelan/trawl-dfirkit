// Indicators: the addresses, sites, web addresses, hashes and emails a case turns on.
//
// This part finds them in text, knows which of them say nothing by themselves, writes them in the forms other tools
// read, reads lists of them that somebody else made, and knows which sites say more about one. It asks no site anything:
// a link is only followed by a person. The page uses it, and docs/app.js puts this one function's text into the worker,
// so everything it needs is inside it: no DOM, no network, no eval.
//
//   const I = TRAWL_INTEL();
//   I.pull(text)                 [{ kind, value }] found in a line of a record. { list: true } is for somebody's list,
//                                { sure: true } for a field that only holds a machine, { bare: false } leaves out what stands by itself
//   I.quiet(kind, value)         why it says nothing by itself ("ordinary", "maker", "shared", "resolver"), or ""
//   I.sites(kind, value, day)    [{ name, what, href }]: who says more about it
//   I.held(name, give)           { push(bytes), end() }: reads a list a piece at a time
//   I.write(format, rows, about) the indicators as csv, stix, misp, kql or text
//
// A list and a log are both text that anybody can write. Nothing in one is ever run, and no expression here goes back
// over what it has read.
(function (root) {
  "use strict";
  function intel() {
    const KINDS = [["sha256", "SHA-256"], ["sha1", "SHA-1"], ["md5", "MD5"], ["ip", "Address"], ["domain", "Site"], ["url", "Web address"], ["email", "Email address"], ["file", "File name"]];
    const words = (text) => new Set(text.split(" "));

    // ---- what says nothing by itself

    // Addresses inside a network, those that are for examples of nothing (multicast, "this machine"), and Tailscale's.
    const INSIDE = /^(?:0\.|10\.|127\.|169\.254\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|22[4-9]\.|2[3-5]\d\.|::1?$|fe[89ab][0-9a-f]:|f[cd][0-9a-f]{2}:|ff[0-9a-f]{2}:)/i;
    // Public name servers. Every second machine asks them, so they are on no list for a good reason.
    const RESOLVERS = words("8.8.8.8 8.8.4.4 1.1.1.1 1.0.0.1 9.9.9.9 149.112.112.112 208.67.222.222 208.67.220.220 2001:4860:4860::8888 2001:4860:4860::8844 2606:4700:4700::1111 2606:4700:4700::1001 2620:fe::fe");
    // Sites of Windows, of browsers and of programs everybody has, those that sign certificates, and those that write about threats.
    const ORDINARY = words("microsoft.com windows.com windows.net windowsupdate.com microsoftonline.com office.com office.net office365.com live.com live.net msn.com bing.com skype.com msftncsi.com msftconnecttest.com msedge.net msocsp.com aka.ms visualstudio.com nuget.org google.com gstatic.com google-analytics.com googletagmanager.com googlesyndication.com googleadservices.com doubleclick.net 2mdn.net adnxs.com adsafeprotected.com adsrvr.org adform.net addthis.com amazon-adsystem.com betrad.com bluekai.com casalemedia.com chartbeat.com criteo.com criteo.net demdex.net everesttech.net hotjar.com krxd.net mathtag.com moatads.com nr-data.net omtrdc.net openx.net optimizely.com outbrain.com pubmatic.com quantserve.com rlcdn.com rubiconproject.com scorecardresearch.com serving-sys.com smartadserver.com taboola.com turn.com youtube.com ytimg.com ggpht.com gvt1.com gvt2.com chrome.com chromium.org apple.com icloud.com mozilla.org mozilla.com mozilla.net firefox.com adobe.com adobe.io digicert.com verisign.com symantec.com globalsign.com globalsign.net letsencrypt.org lencr.org sectigo.com comodoca.com usertrust.com entrust.net godaddy.com starfieldtech.com amazontrust.com identrust.com thawte.com geotrust.com facebook.com fbcdn.net twitter.com x.com twimg.com linkedin.com licdn.com wikipedia.org yahoo.com amazon.com amazon.co.uk ebay.com cloudflare.com akamai.net akamaiedge.net akamaihd.net edgekey.net edgesuite.net jquery.com jsdelivr.net ubuntu.com canonical.com debian.org redhat.com centos.org fedoraproject.org rockylinux.org almalinux.org suse.com opensuse.org archlinux.org alpinelinux.org kernel.org gnu.org python.org pythonhosted.org pypi.org npmjs.org npmjs.com nodejs.org rubygems.org docker.com docker.io w3.org xmlsoap.org openxmlformats.org java.com oracle.com intel.com nvidia.com amd.com hp.com dell.com lenovo.com vmware.com broadcom.com openssl.org apache.org nginx.org php.net mysql.com iana.org ietf.org schema.org "
      + "virustotal.com abuse.ch any.run hybrid-analysis.com joesandbox.com urlscan.io alienvault.com otx.alienvault.com misp-project.org circl.lu spamhaus.org spamhaus.com abuseipdb.com greynoise.io shodan.io censys.io mitre.org nist.gov cisa.gov ncsc.gov.uk cert.org sans.org talosintelligence.com securelist.com kaspersky.com welivesecurity.com eset.com sophos.com trendmicro.com mandiant.com fireeye.com crowdstrike.com sentinelone.com proofpoint.com unit42.paloaltonetworks.com paloaltonetworks.com fortinet.com bleepingcomputer.com thedfirreport.com malpedia.caad.fkie.fraunhofer.de blog.google");
    // The makers of programs that intruders use too. Whoever fetched one from there got the real one, and on a list of bad sites
    // the maker's own would only do harm. ScreenConnect's is not here: its names say whose copy a machine answered to.
    const MAKERS = words("anydesk.com teamviewer.com splashtop.com splashtop.eu rustdesk.com logmein.com logmeininc.com logmeinrescue.com gotomypc.com goto.com connectwise.com realvnc.com tightvnc.com uvnc.com tigervnc.org ngrok.com tailscale.com zerotier.com rclone.org winscp.net filezilla-project.org cyberduck.io 7-zip.org rarlab.com win-rar.com peazip.github.io nirsoft.net advanced-ip-scanner.com advanced-port-scanner.com famatech.com radmin.com softperfect.com angryip.org nmap.org wireshark.org putty.org chiark.greenend.org.uk atera.com dwservice.net supremocontrol.com ammyy.com action1.com kaseya.com ninjarmm.com ninjaone.com pulseway.com meshcentral.com hoptodesk.com getscreen.me remotepc.com parsec.app simple-help.com bomgar.com beyondtrust.com dameware.com solarwinds.com syncromsp.com python.org nodejs.org notepad-plus-plus.org processhacker.sourceforge.io systeminformer.sourceforge.io");
    // Sites anybody can put something on. The site is no sign of anything, and a whole web address on it can be.
    const SHARED = words("github.com githubusercontent.com gitlab.com bitbucket.org sourceforge.net pastebin.com paste.ee rentry.co hastebin.com transfer.sh file.io gofile.io anonfiles.com bashupload.com temp.sh catbox.moe mega.nz mega.io mega.co.nz mediafire.com dropbox.com dropboxusercontent.com drive.google.com docs.google.com googleusercontent.com googleapis.com onedrive.live.com 1drv.ms wetransfer.com box.com sendspace.com discord.com discordapp.com discordapp.net t.me telegram.org api.telegram.org slack.com notion.so trello.com archive.org reddit.com redd.it tiktok.com instagram.com pinterest.com tumblr.com medium.com vk.com vimeo.com twitch.tv quora.com stackoverflow.com steamcommunity.com imgur.com ibb.co tmpfiles.org pixeldrain.com dropmefiles.com filebin.net 0x0.st oshi.at termbin.com ghostbin.com dpaste.com controlc.com iplogger.org ipinfo.io ip-api.com ipify.org ifconfig.me icanhazip.com checkip.amazonaws.com wtfismyip.com myip.com bit.ly tinyurl.com s3.amazonaws.com");
    // Sites that rent out names under their own: somebody.duckdns.org is somebody's, and duckdns.org is nobody's.
    const HOSTED = words("github.io gitlab.io duckdns.org ddns.net dyndns.org no-ip.org no-ip.com no-ip.biz hopto.org zapto.org sytes.net myftp.org servebeer.com serveo.net trycloudflare.com ngrok.io ngrok.app ngrok-free.app ngrok.dev workers.dev pages.dev r2.dev herokuapp.com azurewebsites.net azureedge.net azurefd.net cloudapp.net cloudapp.azure.com trafficmanager.net core.windows.net sharepoint.com amazonaws.com cloudfront.net firebaseapp.com web.app netlify.app vercel.app glitch.me onrender.com blogspot.com wordpress.com weebly.com wixsite.com loca.lt portmap.io lhr.life ipfs.io backblazeb2.com digitaloceanspaces.com wasabisys.com");
    const EMPTY = words("d41d8cd98f00b204e9800998ecf8427e da39a3ee5e6b4b0d3255bfef95601890afd80709 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    // Mail services anybody has an address at: one account there makes the rest nobody's.
    const PUBLIC_MAIL = words("gmail.com googlemail.com msn.com ymail.com rocketmail.com aol.com icloud.com me.com mac.com mail.com email.com usa.com proton.me protonmail.com pm.me tutanota.com tutanota.de tutamail.com tuta.com tuta.io zoho.com zohomail.com zohomail.eu fastmail.com fastmail.fm hey.com hushmail.com mailbox.org posteo.de posteo.net qq.com 163.com 126.com sina.com sina.cn naver.com daum.net hanmail.net rediffmail.com btinternet.com btopenworld.com sky.com virginmedia.com virgin.net blueyonder.co.uk ntlworld.com talktalk.net tiscali.co.uk comcast.net verizon.net att.net sbcglobal.net bellsouth.net cox.net charter.net earthlink.net bigpond.com optusnet.com.au orange.fr wanadoo.fr free.fr laposte.net sfr.fr t-online.de web.de freenet.de arcor.de libero.it virgilio.it tiscali.it alice.it seznam.cz centrum.cz wp.pl o2.pl onet.pl interia.pl mail.ru bk.ru list.ru inbox.ru internet.ru rambler.ru abv.bg ukr.net i.ua cock.li mailinator.com guerrillamail.com");
    const publicMail = (site) => PUBLIC_MAIL.has(site) || /^(?:outlook|hotmail|live|yahoo|gmx|yandex)\.[a-z.]{2,6}$/.test(site);
    // The longest end of a name that is in a set: "a.b.example.com" for "example.com".
    const endIn = (name, set) => { for (let at = 0; ; at = name.indexOf(".", at) + 1) { const end = name.slice(at); if (!end.includes(".")) return ""; if (set.has(end)) return end; if (name.indexOf(".", at) < 0) return ""; } };
    function quiet(kind, value) {
      if (kind === "ip") return RESOLVERS.has(value) ? "resolver" : "";
      if (kind === "domain") {
        if (HOSTED.has(value) || endIn(value, SHARED)) return "shared";
        return endIn(value, MAKERS) ? "maker" : !endIn(value, HOSTED) && endIn(value, ORDINARY) ? "ordinary" : "";
      }
      if (kind === "url") {
        const host = hostOf(value);
        // The front page of such a site is no more than the site.
        if (host && endIn(host, SHARED)) return /^\w+:\/\/[^/]+\/?$/.test(value) ? "shared" : "";
        return host && endIn(host, MAKERS) ? "maker" : host && !endIn(host, HOSTED) && endIn(host, ORDINARY) ? "ordinary" : "";
      }
      if (kind === "email") return "";
      return EMPTY.has(value) ? "ordinary" : "";
    }

    // ---- finding them in text

    const V4 = /(?<![\w.-])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\/(\d{1,2}))?(?![\w-]|\.\d)/g;
    const V6 = /(?<![\w:.])(?=[0-9a-f:]{0,40}:[0-9a-f]{0,4}:)[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}(?![\w:])/gi;
    const URLS = /(?<![a-z0-9])(?:https?|ftps?|sftp|wss?|ldaps?|rmi):\/\/[^\s"'<>|\\^`{}\u201c\u201d]{3,2000}/gi;
    const MAIL = /(?<![\w.+%-])[a-z0-9][\w.+%-]{0,63}@(?:[a-z0-9-]{1,63}\.){1,8}[a-z]{2,24}(?![\w-]|\.[a-z])/gi;
    const NAMES = /(?<![\w@.\\/$%~-])(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.){1,12}[a-z]{2,24}(?![\w\\-]|\.[a-z0-9]|\s?\()/gi;
    // A hash in a record is only taken with a word beside it that says so: other things are as long.
    const SAID = /(?<![a-z0-9])(?:sha-?256|sha-?1|md5|hash(?:es)?)["']?(?: of the (?:whole )?file)?[\s:=("']{1,4}([0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})(?![0-9a-z])/gi;
    const HEX = /(?<![0-9a-z])(?:[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})(?![0-9a-z])/gi;
    const ENDS = words("com net org info biz io co app dev me tv cc ws xyz top site online club shop store live pro icu vip work click link space fun website tech press buzz rest cloud digital world life today email support services network systems solutions group center zone agency company ltd gov edu mil int name mobi asia cat jobs travel tel page blog news wiki bid win loan date racing stream download party review trade science accountant men gdn cyou sbs quest monster lol mom hair skin beauty makeup bond cfd onion test example");
    // Ends of countries that are ends of files as well.
    const FILES = words("sh pl py rs so md ps mk in am ac cc cl do la tf st pm as vb sc ms hm bz gz ai");
    const COUNTRIES = words("ac ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi bj bm bn bo br bs bt bw by bz ca cc cd cf cg ch ci ck cl cm cn co cr cu cv cw cx cy cz de dj dk dm do dz ec ee eg er es et eu fi fj fk fm fo fr ga gd ge gf gg gh gi gl gm gn gp gq gr gs gt gu gw gy hk hm hn hr ht hu id ie il im in io iq ir is it je jm jo jp ke kg kh ki km kn kp kr kw ky kz la lb lc li lk lr ls lt lu lv ly ma mc md me mg mh mk ml mm mn mo mp mq mr ms mt mu mv mw mx my mz na nc ne nf ng ni nl no np nr nu nz om pa pe pf pg ph pk pl pm pn pr ps pt pw py qa re ro rs ru rw sa sb sc sd se sg sh si sk sl sm sn so sr ss st su sv sx sy sz tc td tf tg th tj tk tl tm tn to tr tt tv tw tz ua ug uk us uy uz va vc ve vg vi vn vu wf ws ye yt za zm zw");
    const DOS = /^(?:chcp|command|diskcomp|diskcopy|edit|format|graftabl|kb16|loadfix|mode|more|tree|win|help|start|cmd)\.com$/;
    const CODE = /^(?:system|microsoft|windows|mscorlib|java|javax|newtonsoft|interop|wscript|adodb|shell|scripting|msxml2?|read|about|index|this|self|window|document|console|math|object|array|string|response|request|process|module|exports?)\.(?:net|io|me|info|name|page|link|date|int|live|app|dev|test|download|start|site|space|work|email|group|name|email|services?|network|systems?|support|web|top|win|today|life|press|review|stream)$/;
    // A site's name, or nothing. ``sure`` is for one from a place that only holds names of machines.
    function siteOf(token, sure, list) {
      const name = token.toLowerCase().replace(/\.$/, "");
      if (name.length > 253 || !name.includes(".") || /^[\d.]+$/.test(name)) return "";
      const end = name.slice(name.lastIndexOf(".") + 1);
      if (/^(?:local|lan|internal|corp|home|localdomain|intra|intranet|arpa|localhost|invalid|private|domain|ad)$/.test(end)) return "";
      if (!name.split(".").every((x) => x.length > 0 && x.length < 64 && !/^-|-$/.test(x))) return "";
      if (sure) return /^[a-z]{2,24}$/.test(end) || end.startsWith("xn--") ? name : "";
      if (!(ENDS.has(end) || (COUNTRIES.has(end) && (list || !FILES.has(end))))) return "";
      return DOS.test(name) || CODE.test(name) ? "" : name;
    }
    const hostOf = (url) => { const m = /^[a-z]+:\/\/(?:[^/@?#]*@)?(\[[0-9a-f:.]+\]|[^/:?#]+)/i.exec(url); return m ? m[1].toLowerCase().replace(/^\[|\]$|\.$/g, "") : ""; };
    function sixOf(text) {
      const groups = text.split(":");
      // A clock ("12:30:45") and a network card's number ("00:11:22:33:44:55") are made of the same letters.
      if (!text.includes("::") && groups.length !== 8) return "";
      if (text.includes(":::") || (text.match(/::/g) || []).length > 1 || !/\d/.test(text) || groups.filter(Boolean).length < 2) return "";
      try { return new URL("http://[" + text + "]/").hostname.slice(1, -1); } catch { return ""; }
    }
    // A web address without a password in front, without what follows a "?", which can be a person's, and with its
    // full stop or bracket at the end taken off.
    function webOf(text) {
      let cut = text.replace(/[.,;:!?*]+$/, "");
      const count = (c) => cut.split(c).length;
      while (/[)\]]$/.test(cut) && count(cut.endsWith(")") ? ")" : "]") > count(cut.endsWith(")") ? "(" : "[")) cut = cut.slice(0, -1).replace(/[.,;:!?*]+$/, "");
      const m = /^([a-z]+):\/\/(?:[^/@?#]*@)?([^/?#]+)([^?#]*)/i.exec(cut);
      if (!m) return "";
      const host = m[2].toLowerCase().replace(/\.(?=$|:)/, "").replace(/^(.*):(?:80(?=$)|443(?=$))$/, (all, h) => ((m[1].toLowerCase() === "http" && all.endsWith(":80")) || (m[1].toLowerCase() === "https" && all.endsWith(":443")) ? h : all));
      return /^[\w.[\]:-]+$/.test(host) ? m[1].toLowerCase() + "://" + host + (m[3] || "/") : "";
    }
    // Lists write an address so that nobody follows it by accident: hxxp, [.], (dot), [at].
    const refang = (text) => (/hxx|h\*\*p|\[|\(|\{/i.test(text) ? text.replace(/(?<![a-z])h(?:xx|\*\*)p(s?)(?=[:[])/gi, "http$1").replace(/\[:\/\/\]|\[:\]\/\//g, "://").replace(/ ?[[({] ?(?:\.|dot) ?[\])}] ?/gi, ".").replace(/\[:\]/g, ":").replace(/ ?[[(] ?(?:@|at) ?[\])] ?/gi, "@") : text);
    const KIND_OF = { 32: "md5", 40: "sha1", 64: "sha256" };

    function pull(text, { list = false, sure = false, bare = true } = {}) {
      const out = [], seen = new Set();
      let rest = String(text === undefined || text === null ? "" : text);
      if (rest.length > 20000) rest = rest.slice(0, 20000);
      // "*.example.net" and ".example.net" stand for a site and everything under it, which is how a site is matched anyway.
      if (list) rest = refang(rest).replace(/(^|[\s"',;|(])\*?\.(?=[a-z0-9_-]+\.[a-z0-9])/gi, "$1");
      if (!/[.:@]|[0-9a-f]{32}/i.test(rest)) return out;
      const add = (kind, value, more) => { const key = kind + "|" + value; if (value && !seen.has(key)) { seen.add(key); out.push(more ? { kind, value, ...more } : { kind, value }); } };
      const host = (name, in_) => {
        if (/^[\d.]+$/.test(name)) { if (isFour(name) && !INSIDE.test(name)) add("ip", name, in_); }
        else if (name.includes(":")) { const six = sixOf(name); if (six && !INSIDE.test(six)) add("ip", six, in_); }
        else add("domain", siteOf(name, true), in_);
      };
      if (rest.includes("://")) rest = rest.replace(URLS, (m) => {
        const url = webOf(m);
        if (!url) return " ";
        const name = hostOf(url), inside = /^[\d.]+$|:/.test(name) ? INSIDE.test(name) : !siteOf(name, true);
        const query = m.indexOf("?");
        if (!inside) add("url", url, query > 0 ? { full: m.toLowerCase().replace(/[.,;:!?*]+$/, "") } : null);
        host(name, list ? { by: "url" } : null);
        return " ";
      });
      if (rest.includes("@")) rest = rest.replace(MAIL, (m) => { const at = m.lastIndexOf("@"); if (siteOf(m.slice(at + 1), false, true)) add("email", m.toLowerCase()); return " "; });
      if (/[0-9a-f]{32}/i.test(rest)) {
        if (list) rest = rest.replace(HEX, (m) => { const h = m.toLowerCase(); if (!/^(.)\1+$/.test(h)) add(KIND_OF[h.length], h); return " "; });
        else for (const m of rest.matchAll(SAID)) { const h = m[1].toLowerCase(); if (!/^(.)\1+$/.test(h)) add(KIND_OF[h.length], h); }
      }
      if (!bare) return out;
      if (rest.includes(".")) {
        rest = rest.replace(V4, (m, bits, at) => {
          const ip = bits === undefined ? m : m.slice(0, m.indexOf("/"));
          // "version 10.0.3.7" is no address, and nor is one with a nought in front.
          if (/(?:^|\.)0\d/.test(ip) || (!list && /(?:\bv|version|build|release)[\s:="']{0,3}$/i.test(rest.slice(Math.max(0, at - 14), at)))) return " ";
          if (list && bits !== undefined && +bits < 32) { if (+bits >= 8) add("range", ip + "/" + +bits); }
          // A machine's address does not end in a nought: "6.11.0.0" is a version.
          else if (!INSIDE.test(ip) && (list || !ip.endsWith(".0"))) add("ip", ip);
          return " ";
        });
        if (/[a-z]/i.test(rest)) for (const m of rest.matchAll(NAMES)) {
          const name = siteOf(m[0], sure, list), page = list && name ? /^\/[^\s"'<>|\\^`{}]+/.exec(rest.slice(m.index + m[0].length, m.index + m[0].length + 1000)) : null;
          // "example.net/a.exe" in a list is that page, and says less of the site.
          if (page) add("url", webOf("http://" + name + page[0]));
          add("domain", name, page ? { by: "url" } : null);
        }
      }
      if (rest.includes(":")) for (const m of rest.matchAll(V6)) { const six = sixOf(m[0]); if (six && !INSIDE.test(six)) add("ip", six); }
      return out;
    }
    const isFour = (ip) => /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/.test(ip);
    const numberOf = (ip) => ip.split(".").reduce((n, x) => n * 256 + +x, 0);

    // ---- who says more about one

    const enc = encodeURIComponent, DAY = /^\d{4}-\d\d-\d\d$/;
    // The part of a site's name that somebody registered: "example.co.uk" of "www.example.co.uk".
    function registered(name) {
      const own = endIn(name, HOSTED), parts = name.split(".");
      if (own) return own;
      return parts.slice(parts.length > 2 && parts[parts.length - 1].length === 2 && /^(?:co|com|org|net|gov|ac|edu|gob|govt|or|ne|go|ltd|plc|nhs|police|mod|sch|me)$/.test(parts[parts.length - 2]) ? -3 : -2).join(".");
    }
    const VT = "https://www.virustotal.com/gui/", SCANS = "what virus scanners and other people say of it";
    const hash = (sum) => (v) => [["VirusTotal", SCANS, VT + "search/" + v], ["Known files", "whether it is a file of Windows or of another product, by CIRCL. \"Non existing\" only means it is not on that list", `https://hashlookup.circl.lu/lookup/${sum}/${v}`],
      ["Hybrid Analysis", "what it did when somebody ran it in a sandbox", "https://www.hybrid-analysis.com/search?query=" + v], ["Triage", "another sandbox", "https://tria.ge/s?q=" + v]];
    const SITES = {
      sha256: hash("sha256"), sha1: hash("sha1"), md5: hash("md5"),
      ip: (v, day) => [["VirusTotal", SCANS, VT + "ip-address/" + v], ["AbuseIPDB", "what other people reported it for", "https://www.abuseipdb.com/check/" + enc(v)], ["GreyNoise", "whether it knocks on every door of the internet, so not on yours alone", "https://viz.greynoise.io/ip/" + enc(v)],
        ["Shodan", "what answers there", "https://www.shodan.io/host/" + enc(v)], ["Whose it is", "the network it belongs to, by Hurricane Electric", "https://bgp.he.net/ip/" + enc(v)],
        ...(DAY.test(day || "") ? [["Tor on that day", "whether it was part of the Tor network on " + day, `https://metrics.torproject.org/exonerator.html?ip=${enc(v)}&timestamp=${day}&lang=en`]] : [])],
      domain: (v) => [["VirusTotal", SCANS, VT + "domain/" + v], ["urlscan.io", "how its pages looked when others had them visited", "https://urlscan.io/domain/" + v], ["Registered when", "who sold the name, and since when it exists", "https://lookup.icann.org/en/lookup?name=" + registered(v)],
        ["Wayback Machine", "how it looked in earlier years", `https://web.archive.org/web/*/${v}`]],
      url: (v) => [["VirusTotal", SCANS, VT + "search/" + enc(enc(v))], ["urlscan.io", "how it looked when others had it visited", `https://urlscan.io/search/#${enc(`page.url:"${v.replace(/["\\]/g, "")}"`)}`], ["Wayback Machine", "how it looked before", `https://web.archive.org/web/*/${v}`]],
      email: () => [],
      cve: (v) => [["CISA", "whether it is known to be used, and since when", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=" + v], ["NVD", "what the hole is and which versions have it", "https://nvd.nist.gov/vuln/detail/" + v]],
      event: (v) => (AUDITED.has(+v) ? [["Microsoft", "what each field of event " + v + " means", `https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-${v}`]] : []),
      extension: (v) => [["Chrome Web Store", "whether it is still in the shop", "https://chromewebstore.google.com/detail/" + v], ["Chrome-Stats", "who made it, how many have it and whether it was taken out", "https://chrome-stats.com/d/" + v]],
      misused: (v) => [["LOLBAS", "how this program of Windows is misused", "https://lolbas-project.github.io/#" + v]],
      unix: (v) => [["GTFOBins", "how this program is misused", `https://gtfobins.org/gtfobins/${v}/`]],
      windows: (v) => [["Winbindex", "every version of this file that Microsoft has published, with its hashes", "https://winbindex.m417z.com/?file=" + enc(v)]],
      ransom: () => [["ID Ransomware", "which one it is, from the note or an encrypted file. It asks you to send one", "https://id-ransomware.malwarehunterteam.com/"], ["No More Ransom", "whether there is a free tool that undoes it", "https://www.nomoreransom.org/en/decryption-tools.html"], ["Ransomware.live", "who the group is, and whom it has named", "https://www.ransomware.live/"]],
      driver: () => [["LOLDrivers", "which drivers are misused, and how to block them", "https://www.loldrivers.io/"]],
      remote: (v) => [["LOLRMM", "what this remote access program leaves behind, and how it is misused", `https://lolrmm.io/tools/${v}/`]],
    };
    // The events of the Security log that Microsoft has a page on.
    const AUDITED = new Set("1100 1102 1104 1105 1108 4608 4610 4611 4612 4614 4615 4616 4618 4621 4622 4624 4625 4626 4627 4634 4647 4648 4649 4656 4657 4658 4660 4661 4662 4663 4664 4670 4671 4672 4673 4674 4675 4688 4689 4690 4691 4692 4693 4694 4695 4696 4697 4698 4699 4700 4701 4702 4703 4704 4705 4706 4707 4713 4714 4715 4716 4717 4718 4719 4720 4722 4723 4724 4725 4726 4731 4732 4733 4734 4735 4738 4739 4740 4741 4742 4743 4749 4750 4751 4752 4753 4764 4765 4766 4767 4768 4769 4770 4771 4772 4773 4774 4775 4776 4777 4778 4779 4780 4781 4782 4793 4794 4798 4799 4800 4801 4802 4803 4816 4817 4818 4819 4826 4864 4865 4866 4867 4902 4904 4905 4906 4907 4908 4911 4912 4913 4928 4929 4930 4931 4932 4933 4934 4935 4936 4937 4944 4945 4946 4947 4948 4949 4950 4951 4952 4953 4954 4956 4957 4958 4964 4985 5024 5025 5027 5028 5029 5030 5031 5032 5033 5034 5035 5037 5038 5039 5051 5056 5057 5058 5059 5060 5061 5062 5063 5064 5065 5066 5067 5068 5069 5070 5136 5137 5138 5139 5140 5141 5142 5143 5144 5145 5148 5149 5150 5151 5152 5153 5154 5155 5156 5157 5158 5159 5168 5376 5377 5378 5447 5632 5633 5712 5888 5889 5890 6144 6145 6281 6416 6419 6420 6421 6422 6423 6424".split(" ").map(Number));
    // Programs that come with the system and are misused, and remote access programs, that those sites have a page on. The
    // names were picked by hand and looked up in December 2026: a name that is not here gets no link.
    const MISUSED = words("bash bitsadmin cdb certreq certutil cmd cmdkey cmstp conhost control cscript csc desktopimgdownldr devtunnel diskshadow dnscmd esentutl eventvwr expand extrac32 forfiles ftp fsutil finger hh ieexec installutil jsc makecab mavinject mmc msbuild msdt mshta msiexec netsh ntdsutil odbcconf pcalua presentationhost procdump psr rdrleakdiag reg regasm regsvcs regsvr32 rundll32 sc schtasks sqldumper syncappvpublishingserver tar tttracer vbc vssadmin wbadmin winget wmic wscript wsl xwizard");
    const UNIX = words("at awk base64 bash busybox chmod chown cp cpio crontab curl dash dd docker env find ftp gcc gdb git kubectl ln lua mount nano nc nmap node nohup openssl perl php python rsync ruby scp screen sed socat ssh strace su sudo systemctl tar tcpdump tee telnet tmux vim wget xxd zip zsh");
    // What a command starts: its first word, the first after a sign that begins another, and anything written with .exe.
    function programsIn(text, nix) {
      const out = new Set(), known = nix ? UNIX : MISUSED;
      for (const m of String(text).slice(0, 8000).matchAll(nix ? /(?:^|[|;&(`\n]|\bsudo\s|-c\s+["'])\s*(?:[\w./-]*\/)?([a-z][\w-]{1,30}?)(?:[\d.]*)(?=\s|$|["';|&)])/gi : /(?:^|[|&(\n]|\s\/[ck]\s)\s*["']?(?:[a-z]:)?(?:[^\s"'|&]*\\)?([a-z][\w-]{1,40})(?:\.exe)?(?=["'\s]|$)|([a-z][\w-]{1,40})\.exe\b/gi)) { const name = (m[1] || m[2]).toLowerCase(); if (known.has(name)) out.add(name); }
      return [...out];
    }
    const REMOTE = [["anydesk", "AnyDesk"], ["teamviewer", "TeamViewer"], ["screenconnect", "ScreenConnect", "screen ?connect|connectwise control"], ["splashtop", "Splashtop"], ["atera", "Atera"], ["rustdesk", "RustDesk"], ["logmein", "LogMeIn"], ["gotoassist", "GoToAssist"], ["netsupport-manager", "NetSupport Manager", "netsupport|client32"], ["ammyy-admin", "Ammyy Admin", "ammyy"], ["ultravnc", "UltraVNC"], ["tightvnc", "TightVNC"], ["realvnc", "RealVNC"], ["tigervnc", "TigerVNC"],
      ["remote-utilities", "Remote Utilities", "remote ?utilities|rutserv"], ["supremo", "Supremo"], ["aeroadmin", "AeroAdmin"], ["action1", "Action1"], ["simplehelp", "SimpleHelp"], ["meshcentral", "MeshCentral", "mesh ?(?:central|agent)"], ["ngrok", "ngrok"], ["tailscale", "Tailscale"], ["zoho-assist", "Zoho Assist", "zoho ?assist"], ["pdq-connect", "PDQ Connect", "pdq ?connect"], ["fleetdeckio", "FleetDeck", "fleetdeck"], ["kaseya-vsa", "Kaseya VSA", "kaseya"], ["dameware", "DameWare"], ["ninjarmm", "NinjaOne", "ninja ?(?:rmm|one)"],
      ["syncro", "Syncro"], ["quick-assist", "Quick Assist", "quick ?assist"], ["radmin", "Radmin"], ["hoptodesk", "HopToDesk"], ["getscreen", "Getscreen"], ["pulseway", "Pulseway"], ["parsec", "Parsec"], ["putty", "PuTTY"], ["winscp", "WinSCP"], ["mobaxterm", "MobaXterm"], ["nomachine", "NoMachine"], ["isl-online", "ISL Online", "isl ?online"]].map(([slug, name, is]) => [slug, name, new RegExp("(?:^|[^a-z])(?:" + (is || slug) + ")(?![a-z])", "i")]);
    const remoteOf = (text) => { const x = REMOTE.find(([, , is]) => is.test(text)); return x ? [x[0], x[1]] : null; };
    const sites = (kind, value, day) => (Object.hasOwn(SITES, kind) ? SITES[kind](value, day) : []).map(([name, what, href]) => ({ name, what, href }));

    // ---- lists somebody made, held against a case

    // The fields of a list that say what an entry is about, in the order they are told.
    const TELLS = ["malware_printable", "malware", "threat_name", "threat", "signature", "family", "threat_type_desc", "threat_type", "name", "title", "info", "comment", "description", "tags", "labels", "confidence_level", "first_seen", "first_seen_utc", "firstseen", "valid_from", "dateadded", "date"];
    const SKIPS = /^(?:external_references|object_marking_refs|created_by_ref|granular_markings|tag|galaxy|galaxycluster|orgc?|relatedevent|relatedattribute|kill_chain_phases|uuid|id|link|permalink|references?|source|\w+_link|\w+_ref|\w+_refs|schema|\$schema)$/i;
    const MOST_JSON = 96 * 1024 ** 2, LONGEST = 16384;
    // In a STIX pattern only what is an address, a site or the hash of a file. A file called "a.js" is no site.
    const OTHER = /(?<![\w-])(?!(?:ipv[46]-addr|domain-name|url|email-addr|email-message|network-traffic|file:hashes)\b)[a-z][\w-]*:[\w.\[\]*'-]+\s*(?:!?=|LIKE|MATCHES|IN)\s*(?:'(?:[^'\\]|\\.)*'|\([^)]*\))/g;
    const plain = (v, most = 400) => { const s = String(v).replace(/[\p{Cc}\p{Cf}\u2028\u2029]+/gu, " ").replace(/\s{2,}/g, " ").trim(); return s.length > most ? s.slice(0, most) + "\u2026" : s; };
    function cellsOf(line, by) {
      const out = [];
      let at = 0;
      while (at <= line.length && out.length < 60) {
        while (line[at] === " ") at++;
        if (line[at] === '"') {
          let end = at + 1, cell = "";
          for (; end < line.length; end++) { if (line[end] !== '"') cell += line[end]; else if (line[end + 1] === '"') { cell += '"'; end++; } else break; }
          out.push(cell);
          at = line.indexOf(by, end);
          if (at < 0) return out;
          at++;
        } else {
          const end = line.indexOf(by, at);
          out.push(line.slice(at, end < 0 ? line.length : end).trim());
          if (end < 0) return out;
          at = end + 1;
        }
      }
      return out;
    }

    // Reads a list. ``give(indicator, says, line)`` is called for every one in it, where ``says()`` is what the list has to say
    // of it. Text, CSV, JSON (STIX, MISP and others) and XML are all taken: whatever looks like an indicator is one.
    function held(name, give) {
      const decoder = new TextDecoder(), counts = { entries: 0, lines: 0, left: 0, why: "" };
      let kind = /\.(?:json|stix2?|misp)$/i.test(name) ? "json" : "", text = "", size = 0, head = null, by = ",", parts = [];
      const one = (raw, says, at) => {
        for (const x of pull(raw, { list: true })) {
          // Not an address to look for: every machine has met these.
          if (x.kind !== "range" && quiet(x.kind, x.value)) { counts.left++; continue; }
          if (!x.by) counts.entries++; // a page and its site are one
          give(x, says, at);
        }
      };
      function line(raw) {
        counts.lines++;
        if (raw.length > LONGEST) raw = raw.slice(0, LONGEST);
        const s = raw.trim();
        if (!s) return;
        if (/^(?:#|\/\/|;|rem\s)/i.test(s)) {
          // abuse.ch puts the names of the columns in its last remark.
          const c = s.replace(/^[#/;\s]+/, "");
          if (/^"?[a-z_ ]+"?,/i.test(c)) head = cellsOf(c, ",");
          return;
        }
        if (counts.lines === 1 && /[,;\t]/.test(s) && !pull(s, { list: true }).length) { by = [",", ";", "\t"].sort((a, b) => s.split(b).length - s.split(a).length)[0]; head = cellsOf(s, by); return; }
        const at = counts.lines;
        one(s, () => {
          const cells = head && head.length > 1 ? cellsOf(s, by) : [];
          if (cells.length > 1 && Math.abs(cells.length - head.length) < 2) {
            const said = head.map((h, i) => [h.toLowerCase().trim(), cells[i]]).filter(([h, v]) => v && v !== "None" && TELLS.includes(h.replaceAll(" ", "_"))).map(([h, v]) => h.replaceAll("_", " ") + ": " + v).join("; ");
            if (said) return plain(said);
          }
          return plain(s);
        }, at);
      }
      const saysOf = (o, above) => {
        const said = TELLS.filter((k) => Object.hasOwn(o, k)).map((k) => { const v = o[k]; return Array.isArray(v) ? v.filter((x) => typeof x === "string").join(", ") : typeof v === "string" || typeof v === "number" ? String(v) : ""; }).filter((x) => x && x !== "None");
        return [...new Set([...said, above].filter(Boolean))].join("; ");
      };
      function walk(o, above, depth) {
        if (depth > 40) return;
        if (Array.isArray(o)) { for (const x of o) { if (typeof x === "string") { counts.lines++; one(x, () => plain(above || x), counts.lines); } else walk(x, above, depth + 1); } return; }
        if (!o || typeof o !== "object") return;
        // Taken back, or only there to explain the others.
        if (o.revoked === true || o.to_ids === false) { counts.left++; return; }
        if (o.type === "bundle" && Array.isArray(o.objects) && o.objects.some((x) => x && x.type === "indicator")) {
          for (const x of o.objects) if (x && x.type === "indicator" && x.revoked !== true && typeof x.pattern === "string") { counts.lines++; one(x.pattern.replace(OTHER, " ").replace(/\\\\/g, "\\"), () => plain(saysOf(x, above)), counts.lines); }
          return;
        }
        const said = saysOf(o, above);
        counts.lines++;
        for (const [k, v] of Object.entries(o)) {
          if (SKIPS.test(k)) continue;
          if (typeof v === "string") { if (!TELLS.includes(k) || k === "name") one(v, () => plain(said || v), counts.lines); }
          else if (v && typeof v === "object") walk(v, said, depth + 1);
        }
      }
      return {
        push(bytes) {
          size += bytes.length;
          let more = decoder.decode(bytes, { stream: true });
          if (!kind) { const first = (text + more).replace(/^\ufeff/, "").trimStart()[0]; if (first) kind = first === "{" || first === "[" ? "json" : "lines"; else { text += more; return; } }
          if (kind === "json") { if (size <= MOST_JSON) parts.push(more); else { parts = []; counts.why = "Not read: as JSON it is larger than 96 MB, which is more than can be held at once. Take it as CSV or text."; } return; }
          more = text + more;
          const lines = more.split(/\r?\n|\r(?!$)/);
          text = lines.pop();
          for (const l of lines) line(counts.lines ? l : l.replace(/^\ufeff/, ""));
          if (text.length > 4 * 1024 ** 2) text = text.slice(0, LONGEST); // no line of a list is as long as this
        },
        end() {
          const last = decoder.decode();
          if (kind === "json") {
            if (counts.why) return counts;
            const whole = parts.join("") + last;
            let got = null;
            try { got = JSON.parse(whole.replace(/^\ufeff/, "")); } catch { got = null; }
            if (got && typeof got === "object") walk(got, "", 0);
            else {
              // One object on each line, or no JSON at all.
              for (const l of whole.split(/\r?\n/)) { let o = null; if (/^\s*\{/.test(l)) try { o = JSON.parse(l); } catch { o = null; } if (o) walk(o, "", 0); else line(l); }
            }
          } else for (const l of (text + last).split(/\r?\n|\r/)) if (l) line(l);
          return counts;
        },
      };
    }

    // ---- writing them for others

    // So that no mail program or chat turns one into a link somebody presses.
    const defang = (kind, value) => (kind === "url" ? value.replace(/^http/i, "hxxp").replace(/^([a-z]+:\/\/)([^/]+)/i, (all, a, host) => a + host.replaceAll(".", "[.]")) : kind === "ip" || kind === "domain" ? value.replaceAll(".", "[.]") : kind === "email" ? value.replace("@", "[@]").replaceAll(".", "[.]") : value);
    const uuid = () => { const b = crypto.getRandomValues(new Uint8Array(16)); b[6] = (b[6] & 15) | 64; b[8] = (b[8] & 63) | 128; const h = [...b].map((x) => x.toString(16).padStart(2, "0")).join(""); return [h.slice(0, 8), h.slice(8, 12), h.slice(12, 16), h.slice(16, 20), h.slice(20)].join("-"); };
    const nameOf = (kind) => (KINDS.find(([k]) => k === kind) || ["", kind])[1];
    // Who may see it, by the Traffic Light Protocol 2.0, with the numbers STIX gives its colours.
    const TLP = { red: ["TLP:RED", "Only the people it is given to", "e828b379-4e03-4974-9ac4-e53a884c97c1"], "amber+strict": ["TLP:AMBER+STRICT", "Those in the organisation who need it", "939a9414-2ddd-4d32-a0cd-375ea402b003"], amber: ["TLP:AMBER", "Those in the organisation, and its clients, who need it", "55d920b0-5e8b-4f79-9ee9-91f868d9b421"],
      green: ["TLP:GREEN", "Others who defend networks, and not the public", "bab4a63c-aed9-4cf5-a766-dfca5abac2bb"], clear: ["TLP:CLEAR", "Anybody", "94868c89-83c2-464b-929b-a1a8aa3c8487"] };
    const isoOf = (stamp, made) => (/^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/.test(stamp || "") ? stamp.replace(" ", "T") : made.slice(0, 19));
    // A row: { kind, value, file, first, last, loose, n, why, seen, techniques, sure }. ``file`` is what a file with that hash was
    // called, and ``sure`` that a person marked its finding relevant. ``loose`` says that nobody knows the time zone of its times, so
    // they are never given as UTC: they are written out in words where a form only takes UTC.
    const whyOf = (r) => (r.file && !r.why.startsWith(r.file) ? r.file + ". " : "") + r.why + (r.loose && r.first ? `. Seen ${r.last && r.last !== r.first ? `from ${r.first} to ${r.last}` : r.first}, by a clock whose time zone is not known` : "");
    // STIX has to be told from when on a thing counts, in UTC. No clock on earth is more than 14 hours ahead of that.
    const since = (r, made) => (r.loose && r.first ? new Date(Date.parse(isoOf(r.first, made) + "Z") - 14 * 3600000).toISOString().slice(0, 19) : isoOf(r.first, made));
    const FORMATS = {
      text(rows, { made, mark }) {
        const out = [`# Indicators from Trawl DFIR Kit, ${made.slice(0, 10)}. ${mark[0]}. Written so that nothing here is a link: put the dots back before you search.`];
        for (const [kind, name] of KINDS) { const some = rows.filter((r) => r.kind === kind); if (some.length) out.push("", "## " + name, ...some.map((r) => defang(kind, r.value) + (r.file ? "  " + r.file : ""))); }
        return out.join("\n") + "\n";
      },
      csv(rows) {
        const cell = (v) => { let s = String(v); if (s && "=+-@\t\r".includes(s[0])) s = "'" + s; return /[",\r\n]/.test(s) ? '"' + s.replaceAll('"', '""') + '"' : s; };
        return "\ufeff" + [["type", "value", "file", "first seen", "last seen", "time zone", "records", "finding", "read in", "ATT&CK", "marked relevant"], ...rows.map((r) => [nameOf(r.kind), r.value, r.file || "", r.first, r.last, !r.first ? "" : r.loose ? "not known" : "UTC", r.n, r.why, r.seen, r.techniques.join("; "), r.sure ? "Yes" : ""])].map((r) => r.map(cell).join(",") + "\r\n").join("");
      },
      stix(rows, { made, mark }) {
        const at = made.slice(0, 19) + ".000Z", quote = (v) => v.replaceAll("\\", "\\\\").replaceAll("'", "\\'");
        const PATTERNS = { ip: (v) => `[${v.includes(":") ? "ipv6" : "ipv4"}-addr:value = '${v}']`, domain: (v) => `[domain-name:value = '${quote(v)}']`, url: (v) => `[url:value = '${quote(v)}']`, email: (v) => `[email-addr:value = '${quote(v)}']`,
          sha256: (v) => `[file:hashes.'SHA-256' = '${v}']`, sha1: (v) => `[file:hashes.'SHA-1' = '${v}']`, md5: (v) => `[file:hashes.MD5 = '${v}']`, file: (v) => `[file:name = '${quote(v)}']` };
        const marking = { type: "marking-definition", spec_version: "2.1", id: "marking-definition--" + mark[2], created: "2022-10-01T00:00:00.000Z", name: mark[0], extensions: { "extension-definition--60a3c5c5-0d10-413e-aab3-9e08dde9e88d": { extension_type: "property-extension", tlp_2_0: mark[0].slice(4).toLowerCase() } } };
        return JSON.stringify({ type: "bundle", id: "bundle--" + uuid(), objects: [marking, ...rows.map((r) => ({ type: "indicator", spec_version: "2.1", id: "indicator--" + uuid(), created: at, modified: at, name: `${nameOf(r.kind)} ${r.value}`, description: whyOf(r),
          indicator_types: [r.sure ? "malicious-activity" : "anomalous-activity"], pattern: PATTERNS[r.kind](r.value), pattern_type: "stix", valid_from: since(r, made) + ".000Z", object_marking_refs: [marking.id],
          ...(r.techniques.length ? { external_references: r.techniques.map((t) => ({ source_name: "mitre-attack", external_id: t, url: `https://attack.mitre.org/techniques/${t.replace(".", "/")}/` })) } : {}) }))] }, null, 1) + "\n";
      },
      misp(rows, { made, mark }) {
        const TYPES = { ip: ["ip-dst", "Network activity"], domain: ["domain", "Network activity"], url: ["url", "Network activity"], email: ["email", "Payload delivery"], sha256: ["sha256", "Payload delivery"], sha1: ["sha1", "Payload delivery"], md5: ["md5", "Payload delivery"], file: ["filename", "Payload delivery"] };
        const secs = String(Math.floor(Date.parse(made.slice(0, 19) + "Z") / 1000)), time = (s) => isoOf(s, made) + ".000000+00:00";
        return JSON.stringify({ Event: { uuid: uuid(), info: "Indicators from an incident, by Trawl DFIR Kit", date: made.slice(0, 10), threat_level_id: "4", analysis: "1", distribution: "0", published: false, timestamp: secs, Tag: [{ name: mark[0].toLowerCase() }],
          Attribute: rows.map((r) => ({ uuid: uuid(), type: TYPES[r.kind][0], category: TYPES[r.kind][1], value: r.value, to_ids: r.kind !== "file", distribution: "5", comment: whyOf(r), timestamp: secs, ...(r.first && !r.loose ? { first_seen: time(r.first), last_seen: time(r.last || r.first) } : {}) })) } }, null, 1) + "\n";
      },
      kql(rows, { made }) {
        const of = (...kinds) => rows.filter((r) => kinds.includes(r.kind)).map((r) => r.value), list = (name, all) => `let ${name} = dynamic([${all.map((v) => JSON.stringify(v)).join(", ")}]);`;
        const ips = of("ip"), names = [...new Set([...of("domain"), ...of("url").map((u) => u.replace(/^[a-z]+:\/\//, ""))])], s1 = of("sha1"), s2 = of("sha256"), m = of("md5"), files = of("file"), mails = of("email");
        const any = (...tests) => tests.filter(Boolean).join(" or "), hashed = any(s1.length && "SHA1 in~ (sha1s)", s2.length && "SHA256 in~ (sha256s)", m.length && "MD5 in~ (md5s)", files.length && "FileName in~ (files)"), met = any(ips.length && "RemoteIP in (addresses)", names.length && "RemoteUrl has_any (sites)");
        const parts = [met && `(DeviceNetworkEvents | where ${met} | project Timestamp, DeviceName, What = "Connected", File = InitiatingProcessFileName, Detail = strcat(RemoteIP, " ", RemoteUrl), Account = InitiatingProcessAccountName)`,
          ips.length && `(DeviceLogonEvents | where RemoteIP in (addresses) | project Timestamp, DeviceName, What = strcat("Sign-in, ", ActionType), File = "", Detail = RemoteIP, Account = AccountName)`,
          hashed && `(DeviceProcessEvents | where ${hashed} | project Timestamp, DeviceName, What = "Ran", File = FileName, Detail = ProcessCommandLine, Account = AccountName)`,
          hashed && `(DeviceFileEvents | where ${hashed} | project Timestamp, DeviceName, What = strcat("File, ", ActionType), File = FileName, Detail = FolderPath, Account = InitiatingProcessAccountName)`,
          mails.length && `(EmailEvents | where SenderFromAddress in~ (mails) or SenderMailFromAddress in~ (mails) or RecipientEmailAddress in~ (mails) | project Timestamp, DeviceName = "", What = strcat("Mail, ", DeliveryAction), File = "", Detail = strcat(SenderFromAddress, " to ", RecipientEmailAddress, ": ", Subject), Account = RecipientEmailAddress)`].filter(Boolean);
        return [`// Other machines that met the same things. By Trawl DFIR Kit, ${made.slice(0, 10)}.`, "// Paste it into Advanced hunting in Microsoft Defender. In Sentinel, write TimeGenerated for Timestamp. It looks back 30 days.",
          ...(ips.length ? [list("addresses", ips)] : []), ...(names.length ? [list("sites", names)] : []), ...(s1.length ? [list("sha1s", s1)] : []), ...(s2.length ? [list("sha256s", s2)] : []), ...(m.length ? [list("md5s", m)] : []), ...(files.length ? [list("files", files)] : []), ...(mails.length ? [list("mails", mails)] : []),
          "union isfuzzy=true", parts.map((p) => "  " + p).join(",\n"), "| where Timestamp > ago(30d)", "| sort by Timestamp desc", ""].join("\n");
      },
    };
    const write = (format, rows, about = {}) => FORMATS[format](rows, { made: about.made || new Date().toISOString(), mark: TLP[about.tlp] || TLP.amber });

    return { KINDS, TLP, pull, quiet, sites, held, write, defang, registered, numberOf, isFour, plain, nameOf, programsIn, remoteOf, publicMail };
  }
  root.TRAWL_INTEL = intel;
})(typeof window === "undefined" ? globalThis : window);
