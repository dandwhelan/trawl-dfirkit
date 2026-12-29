// Reads exports of cloud logs and points at what an investigator of a mail break-in looks for: the Microsoft 365
// unified audit log (Purview's CSV, Search-UnifiedAuditLog, JSON and JSON lines of the AuditData records), Entra
// sign-in and audit logs (portal CSV and JSON, Graph), lists of mailbox rules (Get-InboxRule), message traces,
// AWS CloudTrail and Google Workspace's login and admin logs. docs/evidence/README.md has the contract.
//
//   TRAWL_READERS.cloud().mine(head)             true for these exports only (the first 64 KB)
//   TRAWL_READERS.cloud().read(bytes, where)     the whole result
//   TRAWL_READERS.cloud().open(where)            { push(bytes), end() } for an export too large to hold whole
//   TRAWL_READERS.cloud().look(bytes, where)     { view(ask) }: one export as a table to search, filter and sort
//
// The result has `seen` as well: the internet addresses, [{ ip, n, first, last, note }], to hold against other records.
// An export has very many records, so they are counted and an event is one matter: `t` the last time, `first` the
// first, `who` the account, `host` the address, `count` how many records, `sign` which sign and `level` how much it
// matters ("low", "medium" or "high"). All times are UTC. Passwords, keys and tokens are never returned.
//
// An ordinary month must stay quiet. People travel, phones change their address and admins add accounts, so those are
// "low" unless the address they came from is behind a sign-in that is a warning of its own.
(function (root) {
  "use strict";
  function reader() {
    const MOST = { head: 65536, block: 1 << 20, record: 1 << 22, retries: 40, rows: 200, events: 5000, seen: 3000, accounts: 100000, ips: 300000, times: 20000, actions: 40000, cell: 300 };
    const HIDDEN = "(hidden)";
    const count = (n) => String(n).replace(/\B(?=(\d{3})+$)/g, ",");
    const plural = (n, one, many) => count(n) + " " + (n === 1 ? one : many || one + "s");
    const cut = (s, most) => (s.length > most ? s.slice(0, most) + "…" : s);
    const str = (v) => (v === undefined || v === null ? "" : typeof v === "object" ? JSON.stringify(v) : String(v));
    const tidy = (v, most) => cut(str(v).replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]+/g, " ").trim(), most || MOST.cell);
    const stamp = (t) => (t ? new Date(t * 1000).toISOString().slice(0, 19).replace("T", " ") : "");

    // ---- what is safe to show
    const SECRET = /pass(?:word|wd|phrase|code)|^pwd$|secret|token|cookie|authorization$|api[-_]?key|private[-_]?key|key[-_]?material|^credentials?$|^key(?:value)?$|client[-_]?info$|^code$|refresh|otp$|^sas|signature/i;
    const NOT_SECRET = /tokenissuer|incomingtoken|uniquetoken|tokenprotection|tokentype|passwordreset|passwordchange|passwordpolicy|passwordlastset|passwordprofile|credentialtype|credentialkeyid|credentialthumbprint|forcechangepassword|passwordresetrequired|errorcode|clientinfostring/i;
    const isSecret = (name) => { const n = String(name).replace(/[\s.]/g, ""); return SECRET.test(n) && !NOT_SECRET.test(n); };
    function maskText(s) {
      return s
        .replace(/(--(?:password|passwd|token|secret|client-secret|api-key|apikey)(?:=|%3D|&command=|\s+))(?!\(hidden)[^\s,"'&]+/gi, "$1" + HIDDEN)
        .replace(/\beyJ[\w-]{8,}(?:\.[\w-]*){0,4}/g, HIDDEN)
        .replace(/\b(bearer|basic)\s+[\w+/=.~-]{8,}/gi, "$1 " + HIDDEN)
        .replace(/\b((?:password|passwd|pwd|secret|secretaccesskey|sessiontoken|access_token|refresh_token|id_token|client_secret|apikey|api_key|sig|code)\s*(?:=|:|\sis\s)\s*)("[^"]*"|'[^']*'|[^\s&;,"'<>]+)/gi, "$1" + HIDDEN)
        .replace(/:\/\/[^\s/@?#]{1,200}@/g, "://" + HIDDEN + "@");
    }
    const show = (v, most) => tidy(maskText(tidy(v, (most || MOST.cell) + 200)), most);
    function blank(v, secret, depth) {
      if (!v || typeof v !== "object" || (depth || 0) > 6) return v;
      if (Array.isArray(v)) return v.slice(0, 100).map((x) => blank(x, secret, (depth || 0) + 1));
      const out = {};
      for (const k of Object.keys(v).slice(0, 300)) out[k] = (k === "data" || k === "stringData") && v[k] && typeof v[k] === "object" && (secret || depth) ? HIDDEN : blank(v[k], secret, (depth || 0) + 1);
      return out;
    }
    // A copy of a record with everything secret in it hidden, for showing.
    function masked(v, depth) {
      if (typeof v === "string") {
        const t = v.length > 1 && v.length < 200000 && (v[0] === "{" || v[0] === "[") ? json(v) : null;
        return t && typeof t === "object" && depth < 8 ? masked(t, depth + 1) : maskText(v);
      }
      if (!v || typeof v !== "object") return v;
      if (depth >= 8) return "…";
      if (Array.isArray(v)) return v.slice(0, 100).map((x, i) => (i && typeof v[i - 1] === "string" && /^--?(?:password|passwd|token|secret|client-secret|api-key|apikey)$/i.test(v[i - 1]) ? HIDDEN : masked(x, depth + 1)));
      const out = {}, name = v.Name || v.name || v.displayName || v.DisplayName || v.Key || v.key;
      const paired = typeof name === "string" && isSecret(name);
      // What a cluster's secret or Vault holds has no name that says so.
      const holds = v.kind === "Secret" || (v.objectRef && v.objectRef.resource === "secrets") || (v.request && v.request.operation);
      if (holds) v = blank(v, v.kind === "Secret" ? 1 : 0);
      for (const k of Object.keys(v).slice(0, 300)) {
        const hide = isSecret(k) || (paired && /^(?:value|newvalue|oldvalue)$/i.test(k));
        out[k] = v[k] === null || v[k] === "" || typeof v[k] === "boolean" ? v[k] : hide ? HIDDEN : /^accesskeyid$/i.test(k) ? "…" + String(v[k]).slice(-4) : masked(v[k], depth + 1);
      }
      return out;
    }

    // ---- small things
    function json(s) { try { return JSON.parse(s); } catch (e) { return null; } }
    // A million records have the same few hundred names in them, so each is only worked out once.
    const BARE = new Map();
    function bareKey(k) {
      let bare = BARE.get(k);
      if (bare === undefined) { bare = k.toLowerCase().replace(/[^a-z0-9]/g, ""); if (BARE.size < 20000 && k.length < 100) BARE.set(k, bare); }
      return bare;
    }
    // An object with nothing in it that nobody put there, as Object.create(null) makes, but one the browser keeps in its quick form.
    function Plain() {}
    Plain.prototype = Object.create(null);
    // The same record with every name in small letters and nothing but letters and numbers, so that "Date (UTC)",
    // createdDateTime and CreatedDateTime can each be asked for in one way.
    function lower(v, depth) {
      if (!v || typeof v !== "object" || depth > 7) return v;
      if (Array.isArray(v)) return v.slice(0, 500).map((x) => lower(x, depth + 1));
      const out = new Plain();
      for (const k of Object.keys(v)) { const x = v[k]; out[bareKey(k)] = x && typeof x === "object" ? lower(x, depth + 1) : x; }
      return out;
    }
    function pick(o, ...names) {
      for (const n of names) { const v = o[n]; if (v !== undefined && v !== null && v !== "") return v; }
      return "";
    }
    const text = (v) => (typeof v === "string" ? v : typeof v === "number" || typeof v === "boolean" ? String(v) : "");
    // Name and value pairs, as Exchange and Entra write them.
    function pairs(list, value) {
      const out = Object.create(null);
      if (Array.isArray(list)) for (const p of list) {
        if (!p || typeof p !== "object") continue;
        const name = text(pick(p, "name", "displayname", "key"));
        if (name) out[bareKey(name)] = str(pick(p, value || "value", "value", "newvalue"));
      }
      return out;
    }
    // Entra writes a value as JSON inside a string: "\"Global Administrator\"".
    function unquote(s) {
      const v = s && (s[0] === '"' || s[0] === "[") ? json(s) : null;
      if (typeof v === "string") return v;
      if (Array.isArray(v)) return v.map((x) => (typeof x === "string" ? x : JSON.stringify(x))).join(", ");
      return s;
    }

    // Times. Every one of these logs is in UTC, with or without saying so.
    const MONTHS = { jan: 0, feb: 1, mar: 2, apr: 3, may: 4, jun: 5, jul: 6, aug: 7, sep: 8, oct: 9, nov: 10, dec: 11 };
    // 03/04/2026 is April in Britain and March in America, and a program writes it the way its machine is set. The whole
    // file says which: a number over 12 settles it, and if there is none, the order in which the lines keep to one
    // direction of time, whether the oldest or the newest is first.
    function orderOf(text) {
      const rx = /(?:^|[\t,;">])(\d{1,2})\/(\d{1,2})\/(\d{4}),? \d{1,2}:\d\d/gm;
      let first = 0, second = 0, n = 0;
      const dm = { was: 0, up: 0, down: 0 }, md = { was: 0, up: 0, down: 0 };
      const step = (o, v) => { if (o.was && v > o.was) o.up++; else if (o.was && v < o.was) o.down++; o.was = v; };
      for (let m; n < 200000 && (m = rx.exec(text));) {
        const a = +m[1], b = +m[2], y = +m[3] * 10000;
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
    // Set for each file before its records are read.
    let dayFirst = false, slashed = false;
    function time(v) {
      const s = text(v).trim();
      if (!s) return 0;
      let m, t = 0;
      if (/^\d{9,10}(\.\d+)?$/.test(s)) t = +s;
      else if (/^\d{12,13}$/.test(s)) t = +s / 1000;
      else if ((m = /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(?:\.\d+)?$/.exec(s))) t = Date.UTC(+m[1], m[2] - 1, +m[3], +m[4], +m[5], +m[6]) / 1000;
      else if ((m = /^(?:[a-z]{3} )?([a-z]{3}) +(\d{1,2}) (?:(\d{4}) )?(\d\d):(\d\d):(\d\d)(?: (\d{4}))?/i.exec(s)) && m[1].toLowerCase() in MONTHS && (m[3] || m[7])) t = Date.UTC(+(m[3] || m[7]), MONTHS[m[1].toLowerCase()], +m[2], +m[4], +m[5], +m[6]) / 1000;
      else if ((m = /^(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d)(?::(\d\d))?(?:\.\d+)?\s*(Z|UTC|GMT|[+-]\d\d:?\d\d)?/i.exec(s))) {
        t = Date.UTC(+m[1], m[2] - 1, +m[3], +m[4], +m[5], +m[6] || 0) / 1000;
        const z = /^([+-])(\d\d):?(\d\d)/.exec(m[7] || "");
        if (z) t -= (z[1] === "-" ? -1 : 1) * (z[2] * 3600 + z[3] * 60);
      } else if ((m = /^(\d{1,2})\/(\d{1,2})\/(\d{4}),? (\d{1,2}):(\d\d)(?::(\d\d))?(?:\.\d+)?\s*([AP]M)?/i.exec(s))) {
        let mo = +m[1], d = +m[2], h = +m[4];
        if (mo > 12 || (d <= 12 && dayFirst)) { d = +m[1]; mo = +m[2]; }
        slashed = true;
        if (m[7]) h = (h % 12) + (/p/i.test(m[7]) ? 12 : 0);
        t = Date.UTC(+m[3], mo - 1, d, h, +m[5], +m[6] || 0) / 1000;
      } else if ((m = /^([a-z]{3})[a-z]* (\d{1,2}), (\d{4}),? (\d{1,2}):(\d\d):(\d\d)\s*([AP]M)?\s*(?:GMT|UTC)?([+-]\d{1,2}(?::\d\d)?)?/i.exec(s))) {
        let h = +m[4];
        if (m[7]) h = (h % 12) + (/p/i.test(m[7]) ? 12 : 0);
        t = Date.UTC(+m[3], MONTHS[m[1].toLowerCase()], +m[2], h, +m[5], +m[6]) / 1000;
        const z = /^([+-])(\d{1,2})(?::(\d\d))?/.exec(m[8] || "");
        if (z) t -= (z[1] === "-" ? -1 : 1) * (z[2] * 3600 + (+z[3] || 0) * 60);
      }
      return t > 0 && t < 4102444800 ? Math.floor(t) : 0;
    }

    // ---- addresses
    const INSIDE = /^(?:10\.|127\.|169\.254\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|0\.|255\.|::1$|::$|fe80:|f[cd][0-9a-f]{2}:)/i;
    function address(v) {
      let s = text(v).trim().replace(/#\d+$/, "");
      let m = /^\[([0-9a-f:.]+)(?:%\w+)?\](?::\d+)?$/i.exec(s) || /^(\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?$/.exec(s);
      if (m) s = m[1];
      s = s.toLowerCase().replace(/^(?:::)?ffff:(?=\d+\.)/, "");
      return /^\d{1,3}(?:\.\d{1,3}){3}$/.test(s) || (s.length < 46 && /^[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}$/.test(s)) ? s : "";
    }
    const account = (v) => { const s = tidy(v, 120); return s.indexOf("@") > 0 ? s.toLowerCase() : s; };
    const domainOf = (s) => { const m = /@([a-z0-9.-]+\.[a-z0-9-]+)$/i.exec(s); return m ? m[1].toLowerCase() : ""; };
    const mails = (s) => (str(s).match(/[a-z0-9._%+'-]{1,64}@[a-z0-9.-]{1,200}\.[a-z]{2,24}/gi) || []).map((x) => x.toLowerCase());

    // ---- user agents and applications
    const PROGRAM = /\b(axios|node-fetch|undici|python-requests|python-urllib|aiohttp|go-http-client|fasthttp|okhttp|curl|wget|libwww-perl|httpclient|node)\b|(BAV2ROPC)/i;
    function program(ua) { const m = PROGRAM.exec(ua); return m ? (m[2] ? "BAV2ROPC" : m[1].toLowerCase()) : ""; }
    const LEGACY = /imap|pop3?\b|smtp|other clients|exchange web services|\bmapi\b|autodiscover|outlook anywhere|offline address/i;
    const DENIED = /denied|unauthori[sz]ed|forbidden/i;
    // What is worth a word of its own in AWS. Everything else is only counted.
    const AWS_ACTS = /^(?:GetCallerIdentity|ConsoleLogin|StopLogging|DeleteTrail|UpdateTrail|PutEventSelectors|DeleteFlowLogs|PutBucketLifecycle(?:Configuration)?|(?:Delete|Update)Detector|(?:Stop|Delete)ConfigurationRecorder|DeletePublishingDestination|DisassociateFrom(?:Master|Administrator)Account|DisableSecurityHub|LeaveOrganization|CreateAccessKey|(?:Create|Update)LoginProfile|CreateUser|DeactivateMFADevice|Attach(?:User|Role|Group)Policy|Put(?:User|Role|Group)Policy|CreatePolicy(?:Version)?|CreateRole|UpdateAssumeRolePolicy|CreateTrustAnchor|Create(?:SAML|OpenIDConnect)Provider|ModifySnapshotAttribute|ModifyImageAttribute|ModifyDB(?:Cluster)?SnapshotAttribute|PutBucketPolicy|PutBucketAcl|Delete(?:Bucket)?PublicAccessBlock|AuthorizeSecurityGroupIngress|AddPermission\d*(?:v\d+)?|CreateFunctionUrlConfig|SendCommand|StartSession|SendSerialConsoleSSHPublicKey|ModifyInstanceAttribute)$/;
    // Ports meant for whoever runs a machine, and databases.
    const CLOSED = [22, 23, 135, 139, 445, 1433, 1521, 2375, 3306, 3389, 5432, 5900, 5985, 5986, 6379, 9200, 11211, 27017];
    // The ports of a rule that lets the whole internet in, from a request to AWS. "all" for every one.
    function openedPorts(req) {
      const rows = [req, ...(Array.isArray(req.ippermissions && req.ippermissions.items) ? req.ippermissions.items.slice(0, 100) : [])], out = new Set();
      for (const x of rows) {
        // A ping has no ports: what is written in their place is the kind of message.
        if (!x || typeof x !== "object" || /^(?:icmp|icmpv6|1|58)$/i.test(text(x.ipprotocol))) continue;
        const from = [text(x.cidrip), text(x.cidripv6), str(x.ipranges || ""), str(x.ipv6ranges || "")].join(" ");
        if (!/(?:^|[^\d.])0\.0\.0\.0\/0|(?:^|[\s"])::\/0/.test(from)) continue;
        const a = Number(x.fromport), b = Number(x.toport), every = text(x.ipprotocol) === "-1" || (a <= 0 && b >= 65535) || a === -1;
        if (every) { out.add("all"); continue; }
        for (const port of CLOSED) if (port >= a && port <= b) out.add(String(port));
      }
      return [...out];
    }
    const PROBE = /kali|trufflehog|pacu|parrot|scoutsuite|cloudfox|enumerate-iam/i;
    const APPS = { "d3590ed6-52b3-4102-aeff-aad2292ab01c": "Microsoft Office", "29d9ed98-a469-4536-ade2-f981bc1d605e": "Microsoft Authentication Broker", "00000002-0000-0ff1-ce00-000000000000": "Office 365 Exchange Online",
      "00000003-0000-0ff1-ce00-000000000000": "Office 365 SharePoint Online", "00000003-0000-0000-c000-000000000000": "Microsoft Graph", "04b07795-8ddb-461a-bbee-02f9e1bf7b46": "Azure CLI", "1950a258-227b-4e31-a9cf-717495945fc2": "Azure PowerShell",
      "1fec8e78-bce4-4aaf-ab1b-5451cc387264": "Microsoft Teams", "4765445b-32c6-49b0-83e6-1d93765276ca": "OfficeHome", "00000002-0000-0000-c000-000000000000": "Windows Azure Active Directory" };
    const appName = (id) => APPS[String(id).toLowerCase()] || tidy(id, 60);
    const WRONG = new Set([50126, 50053, 50034]), RIGHT = new Set([50072, 50074, 50076, 50079, 50097, 50158, 53000, 53001, 53003, 530032, 500121]);

    // =================================================================================================== one record
    // Each kind of export is turned into { t, op, who, ip, result, app, ua, details, … }.

    function signIn(o) {
      const status = o.status && typeof o.status === "object" ? o.status : {}, where = o.location && typeof o.location === "object" ? o.location : null, device = o.devicedetail && typeof o.devicedetail === "object" ? o.devicedetail : {};
      const t = time(pick(o, "createddatetime", "dateutc", "date"));
      if (!t) return null;
      let err = pick(status, "errorcode");
      if (err === "") err = pick(o, "signinerrorcode", "errorcode");
      const words = text(typeof o.status === "string" ? o.status : "");
      const code = err === "" ? (/^success/i.test(words) ? 0 : -1) : Number(err) || 0;
      const place = where ? "" : text(o.location);
      const geo = where && where.geocoordinates && typeof where.geocoordinates === "object" ? where.geocoordinates : {};
      const country = tidy(where ? pick(where, "countryorregion") : place.split(",").pop().trim(), 40);
      const who = account(pick(o, "userprincipalname", "username", "user", "signinidentifier"));
      const app = tidy(pick(o, "appdisplayname", "application"), 80) || appName(pick(o, "appid", "applicationid"));
      const ua = tidy(pick(o, "useragent"), 300), client = tidy(pick(o, "clientappused", "clientapp"), 60);
      const proto = (text(pick(o, "authenticationprotocol")) + " " + text(pick(o, "originaltransfermethod"))).toLowerCase();
      const risk = text(pick(o, "risklevelduringsignin", "signinrisklevelduringsignin", "risklevelaggregated", "risklevel")).toLowerCase();
      const state = text(pick(o, "riskstate")).toLowerCase().replace(/\s/g, "");
      const kinds = str(pick(o, "signineventtypes"));
      const interactive = !(o.isinteractive === false || /noninteractive/i.test(kinds) || /false/i.test(text(o.isinteractive)));
      const why = tidy(pick(status, "failurereason") || pick(o, "failurereason"), 160);
      const lat = Number(geo.latitude), lon = Number(geo.longitude);
      return { t, type: "signin", op: interactive ? "Sign-in" : "Sign-in with no person there", who, ip: address(pick(o, "ipaddress")), result: code === 0 ? "Success" : code > 0 ? "Error " + code : words || "Failure",
        app, ua, code, country, lat: isFinite(lat) && isFinite(lon) && (lat || lon) ? lat : null, lon, client, device: proto.indexOf("devicecode") >= 0, legacy: LEGACY.test(client), risk, state, interactive,
        details: [code > 0 && why && !/^other\.?$/i.test(why) ? why : "", client, country, tidy(pick(device, "browser") || pick(o, "browser"), 40), tidy(pick(device, "operatingsystem") || pick(o, "operatingsystem"), 40), ua].filter(Boolean).join(", ") };
    }

    // Changes to the directory, from Entra's own audit log and from the unified audit log.
    function change(t, op, actor, ip, targets, props, result, raw) {
      return { t, type: "change", op, who: actor, ip, result: result || "Success", app: "", ua: "", target: targets, props, raw,
        details: [targets.name ? "On " + targets.name : "", props.roledisplayname ? "Role " + unquote(props.roledisplayname) : "", raw || ""].filter(Boolean).join(", ") };
    }
    function entraAudit(o) {
      const t = time(pick(o, "activitydatetime", "dateutc", "date"));
      const op = tidy(pick(o, "activitydisplayname", "activity"), 120);
      if (!t || !op) return null;
      const by = o.initiatedby && typeof o.initiatedby === "object" ? o.initiatedby : {}, user = by.user && typeof by.user === "object" ? by.user : {}, app = by.app && typeof by.app === "object" ? by.app : {};
      const actor = account(pick(user, "userprincipalname", "displayname") || pick(app, "displayname") || pick(o, "actoruserprincipalname", "actordisplayname"));
      const list = Array.isArray(o.targetresources) ? o.targetresources : [];
      const props = Object.create(null);
      let target = "", upn = "";
      for (const r of list) {
        if (!r || typeof r !== "object") continue;
        upn = upn || account(pick(r, "userprincipalname"));
        target = target || tidy(pick(r, "displayname"), 120);
        if (Array.isArray(r.modifiedproperties)) for (const p of r.modifiedproperties) {
          if (!p || typeof p !== "object") continue;
          const n = bareKey(text(p.displayname));
          if (n) { props[n] = str(p.newvalue); props["old" + n] = str(p.oldvalue); }
        }
      }
      if (!list.length) {
        for (let i = 1; i <= 5; i++) {
          upn = upn || account(pick(o, `target${i}userprincipalname`));
          target = target || tidy(pick(o, `target${i}displayname`), 120);
          for (let j = 1; j <= 12; j++) {
            const n = bareKey(text(pick(o, `target${i}modifiedproperty${j}name`)));
            if (n) { props[n] = str(pick(o, `target${i}modifiedproperty${j}newvalue`)); props["old" + n] = str(pick(o, `target${i}modifiedproperty${j}oldvalue`)); }
          }
        }
      }
      const result = text(pick(o, "result"));
      return change(t, op, actor, address(pick(user, "ipaddress") || pick(o, "ipaddress")), { name: upn || target, upn, display: target }, props, /fail/i.test(result) ? "Failure" : "Success", tidy(pick(o, "resultreason"), 200));
    }

    function unified(o, outer) {
      const t = time(pick(o, "creationtime", "creationdate") || pick(outer, "creationdate", "creationtime"));
      const op = tidy(pick(o, "operation") || pick(outer, "operation", "operations"), 120);
      if (!t || !op) return null;
      const key = op.toLowerCase();
      // A data loss rule is run by the service. Who sent or saved the data is in the message or the file.
      const dlp = /^dlp/i.test(text(pick(o, "operation"))) ? obj(o.exchangemetadata || o.sharepointmetadata) : {};
      const user = account(text(dlp.from) || pick(o, "userid") || pick(outer, "userid", "userids"));
      const ip = address(pick(o, "clientipaddress")) || address(pick(o, "clientip")) || address(pick(o, "actoripaddress") || pick(outer, "clientip"));
      const status = text(pick(o, "resultstatus"));
      const result = /fail|false/i.test(status) ? "Failure" : "Success";
      const workload = tidy(pick(o, "workload"), 60);
      const extended = pairs(o.extendedproperties);

      if (key === "userloggedin" || key === "userloginfailed" || key === "mailboxlogin" && workload === "AzureActiveDirectory") {
        const code = key === "userloginfailed" ? Number(pick(o, "errornumber")) || -1 : 0;
        const device = pairs(o.deviceproperties), ua = tidy(extended.useragent || "", 300), client = program(ua) === "BAV2ROPC" ? "Other clients" : "";
        const request = extended.requesttype || "";
        return { t, type: "signin", op: "Sign-in", who: user, ip, result: code === 0 ? "Success" : "Error " + (code > 0 ? code : tidy(pick(o, "logonerror"), 60)), app: appName(pick(o, "applicationid")), ua, code, country: "", lat: null, client, device: /cmsi/i.test(request), legacy: !!client, risk: "", state: "", interactive: true,
          details: [tidy(pick(o, "logonerror"), 80), request, device.browsertype || "", device.os || "", ua].filter(Boolean).join(", ") };
      }

      const owner = account(pick(o, "mailboxownerupn") || "");
      const base = { t, op, who: user, ip, result, app: workload, ua: tidy(pick(o, "useragent", "clientinfostring") || extended.useragent || "", 300), owner };

      // Changes to the directory have their own shape inside the unified log.
      if (workload === "AzureActiveDirectory" || Number(pick(o, "recordtype")) === 8) {
        const props = Object.create(null);
        if (Array.isArray(o.modifiedproperties)) for (const p of o.modifiedproperties) { const n = bareKey(text(p && p.name)); if (n) { props[n] = str(p.newvalue); props["old" + n] = str(p.oldvalue); } }
        for (const k of Object.keys(extended)) if (!(k in props)) props[k] = extended[k];
        const upn = account(pick(o, "objectid")), display = tidy(pick(o, "objectid"), 120);
        return Object.assign(change(t, op, user, ip, { name: display, upn: upn.indexOf("@") > 0 ? upn : "", display }, props, result, tidy(extended.resultstatusdetail || "", 120)), { app: workload });
      }

      // Exchange's own administration: a command and its parameters.
      if (Array.isArray(o.parameters)) {
        const p = pairs(o.parameters);
        return Object.assign(base, { type: "command", params: p, object: tidy(pick(o, "objectid"), 200),
          details: o.parameters.slice(0, 20).map((x) => (x && x.name ? x.name + "=" + (isSecret(x.name) ? HIDDEN : show(x.value, 80)) : "")).filter(Boolean).join(", ") });
      }

      if (key === "updateinboxrules") {
        const p = pairs(o.operationproperties);
        return Object.assign(base, { type: "rule", who: owner || user, props: p, details: [p.ruleoperation, p.rulename, show(p.ruleactions, 200)].filter(Boolean).join(", ") });
      }

      if (key === "mailitemsaccessed") {
        const p = pairs(o.operationproperties);
        let items = Number(pick(o, "operationcount")) || 0;
        if (!items && Array.isArray(o.folders)) for (const f of o.folders) items += f && Array.isArray(f.folderitems) ? f.folderitems.length : 0;
        const appid = tidy(pick(o, "appid", "clientappid"), 60);
        return Object.assign(base, { type: "read", who: owner || user, appid, app: appName(appid), sync: /sync/i.test(p.mailaccesstype || ""), items: items || 1,
          details: [p.mailaccesstype || "", plural(items || 1, "item"), base.ua].filter(Boolean).join(", ") });
      }

      if (key === "alerttriggered") {
        const data = obj(json(text(o.data)) ? lower(json(text(o.data)), 0) : null), level = severity(o.severity || data.sev || data.severity);
        const title = tidy(o.name || data.an || pick(o, "alertid"), 160);
        return note(t, op, user, ip, "Success", workload, "", title, matter("alert", "microsoft-alert", level === "high" ? "high" : level, "Microsoft 365 raised an alert", [title, tidy(o.category, 60)].filter(Boolean).join(", "), title));
      }
      if (/^dlp(?:rulematch)$/.test(key)) {
        const rules = arr(o.policydetails).flatMap((q) => arr(obj(q).rules)).map(obj), high = rules.some((q) => /high/i.test(text(q.severity)));
        const detail = [tidy(rules.map((q) => text(q.rulename)).filter(Boolean)[0], 120), tidy(dlp.filename || dlp.subject, 160)].filter(Boolean).join(", ");
        return note(t, op, user, ip, "Success", workload, "", detail, matter("alert", "data-rule", high ? "medium" : "low", "A rule for sensitive data matched", detail, ""));
      }
      if (text(o.errortype) || /^fail/i.test(status)) { const n_ = note(t, op, user, ip, "Failure", workload, "", tidy(o.errormessage || pick(o, "objectid"), 200)); if (text(o.errortype)) return n_; }
      const file = tidy(pick(o, "sourcefilename"), 160);
      const subject = o.item && typeof o.item === "object" ? tidy(o.item.subject, 160) : "";
      return Object.assign(base, { type: "action", object: tidy(pick(o, "objectid"), 300), items: Array.isArray(o.affecteditems) ? o.affecteditems.length || 1 : 1,
        details: [file, file ? tidy(pick(o, "sourcerelativeurl"), 120) : tidy(pick(o, "objectid"), 160), subject].filter(Boolean).join(", ") });
    }

    function aws(o) {
      const t = time(pick(o, "eventtime"));
      const op = tidy(pick(o, "eventname"), 100);
      if (!t || !op) return null;
      const id = o.useridentity && typeof o.useridentity === "object" ? o.useridentity : {};
      const session = id.sessioncontext && typeof id.sessioncontext === "object" ? id.sessioncontext : {};
      const issuer = session.sessionissuer && typeof session.sessionissuer === "object" ? session.sessionissuer : {};
      const req = o.requestparameters && typeof o.requestparameters === "object" ? o.requestparameters : {};
      const res = o.responseelements && typeof o.responseelements === "object" ? o.responseelements : {};
      const extra = o.additionaleventdata && typeof o.additionaleventdata === "object" ? o.additionaleventdata : {};
      const kind = text(id.type);
      const who = tidy(kind === "Root" ? "root" : pick(id, "username") || pick(issuer, "username") || text(id.arn).split("/").pop() || pick(id, "principalid", "invokedby") || kind, 120);
      const error = tidy(pick(o, "errorcode"), 80);
      const failed = !!error || /fail/i.test(text(res.consolelogin));
      return { t, type: "aws", op, who, ip: address(pick(o, "sourceipaddress")), result: failed ? error || "Failure" : "Success", app: tidy(text(o.eventsource).replace(".amazonaws.com", ""), 40), ua: tidy(pick(o, "useragent"), 300), failed, identity: kind,
        service: text(pick(o, "eventtype")) === "AwsServiceEvent" || !!id.invokedby, req, extra, region: tidy(pick(o, "awsregion"), 30), account: text(pick(id, "accountid") || pick(o, "recipientaccountid")),
        details: [tidy(pick(o, "awsregion"), 30), req.username ? "User " + tidy(req.username, 60) : "", req.policyarn ? tidy(req.policyarn, 120) : "", req.name ? "Name " + tidy(req.name, 60) : "", req.bucketname ? "Bucket " + tidy(req.bucketname, 60) : "", tidy(pick(o, "useragent"), 120)].filter(Boolean).join(", ") };
    }

    // Google Workspace: the admin console's CSV, or the Reports API.
    const GOOGLE = [
      ["signin-ok", /^(?:successful login|login success|login_success)$/i], ["signin-bad", /^(?:failed login|login failure|login_failure)$/i], ["suspicious", /suspicious|leaked password|government.backed|account_disabled_password_leak|gov_attack/i],
      ["forward", /out.of.domain.*forward|forwarding.*out.of.domain|email_forwarding_out_of_domain/i], ["mfa-off", /(?:2.step|2sv).*(?:disable|unenroll)|(?:disable|turned off).*2.step/i], ["mfa", /(?:2.step|2sv|recovery (?:phone|email)|passkey|password.change|password_edit|recovery_\w+_edit|2sv_enroll)/i],
      ["role", /(?:grant|assign).*(?:admin|role)|assign_role|grant_admin_privilege/i], ["account", /create_user|user creation|created user/i], ["consent", /^(?:authorize|oauth.*grant)/i]];
    function google(o) {
      const id = o.id && typeof o.id === "object" ? o.id : {}, actor = o.actor && typeof o.actor === "object" ? o.actor : null;
      const events = Array.isArray(o.events) ? o.events : null;
      const t = time(pick(id, "time") || pick(o, "date"));
      const op = tidy(events ? events[0] && events[0].name : pick(o, "event", "eventname"), 120);
      if (!t || !op) return null;
      const who = account(actor ? pick(actor, "email") : pick(o, "actor", "user", "useremail"));
      const description = tidy(pick(o, "description", "eventdescription"), 300);
      const kind = (GOOGLE.find((g) => g[1].test(op)) || GOOGLE.find((g) => g[1].test(description)) || [""])[0];
      return { t, type: "google", op, who, ip: address(pick(o, "ipaddress")), result: kind === "signin-bad" ? "Failure" : "Success", app: tidy(pick(id, "applicationname"), 40) || "Google Workspace", ua: "", kind, details: description };
    }

    // A mailbox rule as Get-InboxRule lists it. It has no time of its own.
    function listed(o) {
      const name = tidy(pick(o, "name"), 120);
      const identity = tidy(pick(o, "identity", "ruleidentity"), 200);
      const owner = account(pick(o, "mailboxownerid", "mailboxowner", "userprincipalname", "mailbox", "user") || identity.split("\\")[0]);
      if (!name && !identity) return null;
      const p = Object.create(null);
      for (const k of Object.keys(o)) p[k] = Array.isArray(o[k]) ? o[k].map(str).join(", ") : str(o[k]);
      const on = !/^false$/i.test(p.enabled || "");
      return { t: 0, type: "listed", op: "Mailbox rule", who: owner, ip: "", result: on ? "On" : "Off", app: "Exchange", ua: "", name, params: p, on, details: [name, show(p.description, 250)].filter(Boolean).join(", ") };
    }

    function traced(o) {
      // Exchange Server writes several lines for one message. The one for taking it in counts.
      if (o.eventid !== undefined && !/^RECEIVE$/i.test(text(o.eventid))) return null;
      const t = time(pick(o, "received", "origintimestamputc", "origintimestamp", "datetimeutc", "datetime", "date"));
      const who = account(pick(o, "senderaddress", "sender"));
      const to = tidy(pick(o, "recipientaddress", "recipientstatus", "recipient"), 2000).toLowerCase();
      if (!t || !who) return null;
      const all = mails(to), subject = tidy(pick(o, "subject", "messagesubject"), 200);
      return { t, type: "mail", op: "Message", who, ip: address(pick(o, "fromip", "originalclientip", "originalclientip", "clientip")), result: tidy(pick(o, "status", "deliverystatus"), 60), app: "Mail flow", ua: "", to: all, id: tidy(pick(o, "messageid", "messagetraceid"), 200),
        details: [all.length ? "To " + cut(all.join(", "), 160) : to, subject].filter(Boolean).join(", ") };
    }

    // =================================================================================================== other services
    // A matter of its own that a record states outright.
    const matter = (kind, sign, level, what, detail, object) => ({ kind: "cloud-" + kind, sign, level, what, detail, object: object || "" });
    function note(t, op, who, ip, result, app, ua, details, it) {
      return t && op ? { t, type: "note", op, who: account(who), ip: address(ip), result: result || "Success", app: tidy(app, 80), ua: tidy(ua, 300), details: tidy(details, 400), matter: it || null } : null;
    }
    // A sign-in, in the terms Entra's own log uses: code 0 worked, 50126 wrong password, 500121 second check failed.
    function entry(t, op, who, ip, code, app, ua, more) {
      if (!t) return null;
      const m = more || {};
      return { t, type: "signin", op: tidy(op, 120), who: account(who), ip: address(ip), result: code === 0 ? "Success" : "Failure", app: tidy(app, 80), ua: tidy(ua, 300), code, country: tidy(m.country, 40),
        lat: isFinite(m.lat) && m.lat !== "" && m.lat !== null && m.lat !== undefined ? Number(m.lat) : null, lon: Number(m.lon) || 0, client: m.client || "", device: false, legacy: !!m.legacy, risk: "", state: "", interactive: true,
        details: [m.why, app, m.country, ua].filter(Boolean).map((v) => tidy(v, 160)).join(", ") };
    }
    const file = (t, op, who, ip, app, ua, details, gone) => (t ? { t, type: "action", op: gone ? "FileDeleted" : "FileDownloaded", who: account(who), ip: address(ip), result: "Success", app, ua: tidy(ua, 300), owner: "", items: 1, object: "", details: tidy([op, details].filter(Boolean).join(", "), 400) } : null);
    const obj = (v) => (v && typeof v === "object" && !Array.isArray(v) ? v : {});
    const arr = (v) => (Array.isArray(v) ? v : []);
    const ADMIN_ROLE = /super|global|owner|organi[sz]ation admin|org_admin|full admin/i;

    function okta(o) {
      const t = time(o.published || o.timestamp), type = text(o.eventtype);
      if (!t || !type) return null;
      const actor = obj(o.actor), client = obj(o.client), geo = obj(client.geographicalcontext), at = obj(geo.geolocation), outcome = obj(o.outcome);
      const ua = text(obj(client.useragent).rawuseragent || client.useragent), who = text(actor.alternateid || actor.displayname), ip = client.ipaddress;
      const result = text(outcome.result), why = text(outcome.reason), words = text(o.displaymessage);
      const failed = /FAILURE|DENY|UNANSWERED|ABANDONED/i.test(result), ok = !failed;
      const targets = arr(o.target).map((x) => text(obj(x).alternateid || obj(x).displayname)).filter((x) => x && x !== "unknown");
      const more = { country: geo.country, lat: at.lat, lon: at.lon, why };
      if (type === "user.session.start" || type === "user.authentication.verify" && !failed) return entry(t, words || type, who, ip, failed ? (/CREDENTIALS|PASSWORD/i.test(why) ? 50126 : -1) : 0, "Okta", ua, more);
      if (/^user\.mfa\.okta_verify\.deny_push|^user\.authentication\.auth_via_mfa$/.test(type) && (failed || /deny_push/.test(type))) return entry(t, words || type, who, ip, 500121, "Okta", ua, more);
      const detail = [words, targets.length ? "On " + targets.slice(0, 3).join(", ") : ""].filter(Boolean).join(". ");
      const say = (kind, sign, level, what) => (ok ? matter(kind, sign, level, what, detail, targets[0]) : null);
      let it = null;
      if (type === "user.account.report_suspicious_activity_by_enduser") it = matter("alert", "reported", "high", "A user reported that a sign-in or a change was not theirs", detail);
      else if (type === "security.threat.detected" || type === "security.breached_credential.detected") it = matter("alert", "okta-threat", "medium", "Okta flagged a threat", detail);
      else if (type === "user.mfa.factor.deactivate" || type === "user.mfa.factor.suspend") it = say("mfa", "mfa-removed", "low", "A way of passing the second check was removed");
      else if (type === "user.mfa.factor.reset_all") it = say("mfa", "mfa-off", "medium", "Every second check of an account was reset");
      else if (type === "user.mfa.factor.activate") it = say("mfa", "mfa-added", "low", "A way of passing the second check was added or changed");
      else if (type === "system.api_token.create") it = say("app", "app-credential", "medium", "An API token was made");
      else if (type === "user.account.privilege.grant" || type === "group.privilege.grant") {
        const role = obj(obj(o.debugcontext).debugdata).privilegegranted;
        it = say("role", ADMIN_ROLE.test(text(role)) ? "admin-role" : "role", ADMIN_ROLE.test(text(role)) ? "medium" : "low", "An account was given a role");
      } else if (/^system\.idp\.lifecycle\.(create|activate|update)/.test(type)) it = say("app", "identity-provider", "medium", "A second identity provider was added or changed");
      else if (/^(policy|zone)(\.rule)?(\.lifecycle)?\.(delete|deactivate)/.test(type)) it = say("policy", "policy-off", "medium", "A sign-in policy or network zone was switched off or removed");
      else if (/^(policy|zone)(\.rule)?(\.lifecycle)?\.(update|create|activate)/.test(type)) it = say("policy", "policy-changed", "low", "A sign-in policy was made or changed");
      else if (type === "user.lifecycle.create") it = say("account", "account-new", "low", "A new account was made");
      else if (type === "user.session.impersonation.initiate" || type === "user.session.impersonation.start") it = say("mailbox-access", "impersonation", "low", "Somebody acted as a user");
      return note(t, words || type, who, ip, failed ? result : "Success", targets[0] || "Okta", ua, detail, it);
    }

    function github(o) {
      const t = time(o.timestamp || o.createdat), action = text(o.action);
      if (!t || !action) return null;
      const who = text(o.actor), ip = o.actorip, ua = text(o.useragent), target = text(o.repo || o.user || o.team || o.org || o.business);
      if (/^(git\.clone|repo\.download_zip)$/.test(action)) return file(t, action, who, ip, "GitHub", ua, target);
      const detail = [action, target].filter(Boolean).join(" on ");
      const say = (kind, sign, level, what) => matter(kind, sign, level, what, detail, target);
      let it = null;
      if (action === "repo.access" && /public/i.test(text(o.visibility)) || action === "repo.access" && o.publicrepo === true) it = say("aws-exposed", "made-public", "medium", "A repository was made public");
      else if (/disable_two_factor|two_factor_requirement\.disable/.test(action)) it = say("mfa", "mfa-off", "high", "The second check is no longer required");
      else if (/^(audit_log_streaming\.destroy|audit_log_streaming\.update)/.test(action)) it = say("audit-off", "audit-off", "high", "The audit log stream was removed or changed");
      else if (/^(protected_branch\.destroy|repository_ruleset\.destroy|repository_secret_scanning\w*\.disable|secret_scanning\w*\.disable)/.test(action)) it = say("policy", "policy-off", "medium", "A protection on code was switched off or removed");
      else if (/^(repo|org|team)\.(add_member|invite_member)$/.test(action)) it = say("account", "guest", "low", "Somebody was added");
      else if (/^(org\.update_member|team\.update_permission|repo\.update_member)$/.test(action)) it = say("role", /admin|owner/i.test(text(o.permission)) ? "admin-role" : "role", /admin|owner/i.test(text(o.permission)) ? "medium" : "low", "Somebody's rights were changed");
      else if (/^(personal_access_token\.|public_key\.create|deploy_key\.|oauth_authorization\.create|org_credential_authorization\.grant)/.test(action)) it = say("app", "app-credential", "low", "A key or token was added");
      else if (/^(integration_installation\.create|oauth_application\.create)/.test(action)) it = say("consent", "consent", "low", "An application was let in");
      else if (/^hook\.(create|config_changed)/.test(action)) it = say("app", "webhook", "low", "A webhook that sends data out was made or changed");
      else if (/^(repo\.destroy|org\.delete)/.test(action)) return file(t, action, who, ip, "GitHub", ua, target, true);
      const n = note(t, action, who, ip, "Success", "GitHub", ua, detail, it);
      if (n) n.country = text(obj(o.actorlocation).countrycode);
      return n;
    }

    function duo(o) {
      const access = obj(o.accessdevice), where = obj(access.location);
      // An authentication.
      if (o.result !== undefined && (o.authdevice !== undefined || o.accessdevice !== undefined || o.factor !== undefined)) {
        const t = time(o.isotimestamp || o.timestamp);
        const user = obj(o.user), who = text(user.name || o.username || o.email), result = text(o.result), why = text(o.reason);
        const app = text(obj(o.application).name || o.integration), ip = access.ip || o.ip;
        if (/fraud/i.test(result) || /marked_fraud/i.test(why)) return note(t, "Reported as fraud", who, ip, "Failure", app, "", why, matter("alert", "reported", "high", "A second check was reported as fraud by the account's owner", `${who}, to ${app}. Somebody else had the password`));
        const code = /success/i.test(result) ? 0 : /no_response|user_cancel|user_mistake|timeout|denied_by_user|invalid_passcode|user_marked/i.test(why) ? 500121 : -1;
        return entry(t, "Second check: " + result, who, ip, code, app, "", { country: where.country, why: why.replace(/_/g, " "), client: text(o.factor) });
      }
      // Activity log.
      if (o.activityid !== undefined) {
        const t = time(o.ts || o.isotimestamp || o.timestamp), action = text(obj(o.action).name || o.action), actor = obj(o.actor);
        const ip = obj(access.ip).address || access.ip, target = text(obj(o.target).name);
        const it = /credential_create|phone_create|token_create|bypass/i.test(action) ? matter("mfa", /bypass/i.test(action) ? "mfa-off" : "mfa-added", /bypass/i.test(action) ? "medium" : "low", /bypass/i.test(action) ? "A way past the second check was made" : "A way of passing the second check was added or changed", [action, target].filter(Boolean).join(" on "), target) : null;
        return note(t, action, actor.name, ip, /fail|denied/i.test(text(obj(o.outcome).result)) ? "Failure" : "Success", text(obj(o.application).name) || "Duo", "", [action, target].filter(Boolean).join(" on "), it);
      }
      // Trust Monitor.
      if (o.sekey !== undefined) {
        const t = time(o.surfacedtimestamp || o.enabledfor && o.bypassstatusenabled);
        const who = text(obj(o.surfacedauth).user && o.surfacedauth.user.name || obj(o.enabledfor).name || obj(o.registeringuser).name || obj(o.triggeringuser).name);
        const why = arr(o.explanations).map((x) => text(obj(x).summary)).filter(Boolean).join(" ") || text(o.type).replace(/_/g, " ");
        const ip = obj(obj(o.surfacedauth).accessdevice).ip;
        return note(t, "Trust Monitor: " + (text(o.type) || "sign-in"), who, ip, "Success", "Duo", "", why, matter("alert", "duo-unusual", o.priorityevent === true ? "medium" : "low", "Duo flagged something unusual", why, text(o.sekey)));
      }
      // Administrator's log.
      const t = time(o.isotimestamp ? text(o.isotimestamp).replace(/:\s+/g, ":") : o.timestamp), action = text(o.action);
      if (!t || !action) return null;
      const who = text(o.username), object = text(o.object), described = obj(json(text(o.description)));
      const detail = [action.replace(/_/g, " "), object, text(o.description)].filter(Boolean).join(", ");
      if (/^admin_login(_error)?$/.test(action)) return entry(t, action, who, described.ipaddress || described.ip_address, /error/.test(action) ? 50126 : 0, "Duo administration", "", {});
      const say = (kind, sign, level, what) => matter(kind, sign, level, what, detail, object);
      let it = null;
      if (/^bypass_create/.test(action) || action === "user_update" && /bypass/i.test(text(o.description))) it = say("mfa", "mfa-off", "medium", "A way past the second check was made");
      else if (/^(phone|hardtoken|webauthncredential|u2ftoken)_delete/.test(action)) it = say("mfa", "mfa-removed", "low", "A way of passing the second check was removed");
      else if (/^(phone_create|hardtoken_create|webauthncredential_create|activation_)/.test(action)) it = say("mfa", "mfa-added", "low", "A way of passing the second check was added or changed");
      else if (/^admin_(create|update_role)|^admin_activate/.test(action)) it = say("role", "admin-role", "low", "An administrator was added or changed");
      else if (/^integration_(create|skey_bulk_view|skey_view)/.test(action)) it = say("app", "app-credential", "low", "An application was added or its secret was looked at");
      else if (/^policy_(delete)/.test(action)) it = say("policy", "policy-off", "medium", "A sign-in policy was removed");
      else if (/^policy_(create|update)/.test(action)) it = say("policy", "policy-changed", "low", "A sign-in policy was made or changed");
      else if (/^user_create/.test(action)) it = say("account", "account-new", "low", "A new account was made");
      return note(t, action, who, "", "Success", "Duo administration", "", detail, it);
    }

    function auth0(o) {
      const d = o.data && typeof o.data === "object" ? o.data : o;
      const t = time(d.date), type = text(d.type);
      if (!t || !type) return null;
      const where = obj(d.locationinfo), who = text(d.username || d.userid || obj(obj(d.details).body).email), ip = d.ip, ua = text(d.useragent), app = text(d.clientname) || "Auth0";
      const more = { country: where.countrycode || where.countryname, lat: where.latitude, lon: where.longitude, why: text(d.description) };
      if (type === "s") return entry(t, "Signed in", who, ip, 0, app, ua, more);
      if (type === "fp" || type === "fu") return entry(t, "Sign-in failed", who, ip, type === "fu" ? 50034 : 50126, app, ua, more);
      if (type === "f") return entry(t, "Sign-in failed", who, ip, -1, app, ua, more);
      if (type === "gd_auth_rejected" || type === "gd_auth_failed") return entry(t, "Second check refused", who, ip, 500121, app, ua, more);
      const detail = [text(d.description), app].filter(Boolean).join(", ");
      let it = null;
      if (/^(pwd_leak|breached|pwd_leak_reset)/.test(type) || type === "signup_pwd_leak") it = matter("alert", "leaked-password", "medium", "A sign-in with a password that has leaked was stopped or noticed", detail);
      else if (/^limit_|^api_limit/.test(type)) it = matter("alert", "blocked", type === "api_limit" ? "low" : "medium", "Auth0 blocked an address or an account for too many tries", detail);
      else if (type === "gd_unenroll") it = matter("mfa", "mfa-removed", "low", "A way of passing the second check was removed", detail);
      else if (type === "gd_enrollment_complete") it = matter("mfa", "mfa-added", "low", "A way of passing the second check was added or changed", detail);
      return note(t, text(d.description) || type, who, ip, /^f|^limit|fail|reject/.test(type) ? "Failure" : "Success", app, ua, detail + " (" + type + ")", it);
    }

    function jumpcloud(o) {
      const t = time(o.timestamp), type = text(o.eventtype);
      if (!t || !type) return null;
      const by = obj(o.initiatedby), geo = obj(o.geoip), res = obj(o.resource);
      const who = text(by.email || by.username || o.username || by.type), ip = o.clientip, ua = text(obj(o.useragent).name || o.useragent), app = text(obj(o.application).displaylabel || obj(o.application).name || o.service);
      const target = text(res.email || res.username || res.name || res.displayname);
      const more = { country: geo.countrycode, lat: geo.latitude, lon: geo.longitude, why: text(o.errormessage) };
      if (/_(login|auth|bind)(_attempt)?$|^sso_auth$|^login_attempt/.test(type) && o.success !== undefined) {
        const ok = !/false/i.test(text(o.success));
        return entry(t, type, type === "ldap_bind_attempt" ? text(o.username) || who : who, ip, ok ? 0 : 50126, app, ua, more);
      }
      const detail = [type.replace(/_/g, " "), target].filter(Boolean).join(", ");
      const say = (kind, sign, level, what) => matter(kind, sign, level, what, detail, target);
      let it = null;
      if (/(mfa|totp|webauthn|duo).*(delete|disable|reset|remove)|(delete|disable|reset).*(mfa|totp)/.test(type)) it = say("mfa", "mfa-off", "medium", "The second check was switched off or reset");
      else if (/(mfa|totp|webauthn).*(enroll|create|enable)/.test(type)) it = say("mfa", "mfa-added", "low", "A way of passing the second check was added or changed");
      else if (/^(admin_create|administrator_create)|admin_grant|_admin_enable/.test(type)) it = say("role", "admin-role", "medium", "An administrator was added");
      else if (/^user_create/.test(type)) it = say("account", "account-new", "low", "A new account was made");
      else if (/api_?key.*(create|generate)/.test(type)) it = say("app", "app-credential", "low", "An API key was made");
      else if (/(policy|authentication_policy).*delete/.test(type)) it = say("policy", "policy-off", "medium", "A sign-in policy was removed");
      else if (type === "device_command" && /erase|wipe/i.test(text(o.command))) it = say("command", "device-wiped", "medium", "A device was told to erase itself");
      else if (/(command_run|command_result)/.test(type)) it = say("command", "remote-command", "low", "A command was run on a device");
      return note(t, type, who, ip, /false/i.test(text(o.success)) ? "Failure" : "Success", app || "JumpCloud", ua, detail, it);
    }

    function box(o) {
      const t = time(o.createdat), type = text(o.eventtype);
      if (!t || !type) return null;
      const by = obj(o.createdby), source = obj(o.source), extra = obj(o.additionaldetails);
      const who = text(by.login || by.name), ip = o.ipaddress, target = text(source.name || source.itemname || source.login);
      if (/^(DOWNLOAD|ITEM_DOWNLOAD)$/.test(type)) return file(t, type, who, ip, "Box", "", target);
      if (/^(DELETE|ITEM_TRASH|DELETE_USER_CONTENT)$/.test(type)) return file(t, type, who, ip, "Box", "", target, true);
      if (type === "LOGIN" || type === "ADMIN_LOGIN" || type === "FAILED_LOGIN") return entry(t, type, who || text(source.login), ip, type === "FAILED_LOGIN" ? 50126 : 0, "Box", "", {});
      const detail = [type.replace(/_/g, " ").toLowerCase(), target].filter(Boolean).join(", ");
      const say = (kind, sign, level, what, more) => matter(kind, sign, level, what, more || detail, target);
      let it = null;
      if (type === "SHIELD_ALERT") {
        const alert = obj(extra.shieldalert), summary = obj(alert.alertsummary);
        it = say("alert", "box-shield", Number(alert.riskscore) >= 60 ? "medium" : "low", "Box Shield raised an alert", [text(alert.rulename || alert.rulecategory), text(summary.description)].filter(Boolean).join(". "));
      } else if (type === "FILE_MARKED_MALICIOUS") it = say("alert", "malicious-file", "medium", "A file was marked as harmful");
      else if (/^(CHANGE_ADMIN_ROLE|ADD_ADMIN)/.test(type)) it = say("role", "admin-role", "medium", "An account was given administrator rights");
      else if (/^(MULTI_FACTOR_AUTH_DISABLE|REMOVE_DEVICE_ASSOCIATION|DISABLE_TWO_FACTOR)/.test(type)) it = say("mfa", "mfa-removed", "low", "A way of passing the second check was removed");
      else if (/^(SHARE|ITEM_SHARED_CREATE|SHARE_CREATE|ENABLE_SHARED)/.test(type)) it = say("link", "link", "low", "A link to a file was made for sharing");
      else if (type === "NEW_USER") it = say("account", "account-new", "low", "A new account was made");
      return note(t, type, who, ip, "Success", "Box", "", detail, it);
    }

    function slack(o) {
      const t = time(o.datecreate), action = text(o.action);
      if (!t || !action) return null;
      const user = obj(obj(o.actor).user), context = obj(o.context), entity = obj(o.entity), details = obj(o.details);
      const who = text(user.email || user.name || user.id), ip = context.ipaddress, ua = text(context.ua);
      const thing = obj(entity[text(entity.type)]), target = text(thing.email || thing.name);
      if (action === "user_login" || action === "user_login_failed") return entry(t, action, who, ip, action === "user_login" ? 0 : 50126, "Slack", ua, {});
      if (action === "file_downloaded") return file(t, action, who, ip, "Slack", ua, target);
      const detail = [action.replace(/[_.]/g, " "), target].filter(Boolean).join(", ");
      const say = (kind, sign, level, what) => matter(kind, sign, level, what, detail, target);
      let it = null;
      if (action === "anomaly") it = matter("alert", "slack-anomaly", "medium", "Slack flagged something unusual", "Reason: " + arr(details.reason).map(text).concat(typeof details.reason === "string" ? [details.reason] : []).join(", ").replace(/_/g, " "));
      else if (/^(role_change_to_(admin|owner)|role_assigned|permissions_assigned)/.test(action)) it = say("role", "admin-role", "medium", "An account was given administrator rights");
      else if (/^pref\.(sso_setting|two_factor_auth|enterprise_mobile|session_duration|ip_allowlist|who_can_manage)/.test(action)) it = say("policy", "policy-changed", /sso|two_factor|allowlist/.test(action) ? "medium" : "low", "A sign-in setting was changed");
      else if (/export/.test(action) && /start|upload|download/.test(action)) it = say("search", "search-export", "medium", "Messages were exported");
      else if (/^(app_installed|app_approved|app_scopes_expanded)/.test(action)) it = say("consent", "consent", "low", "An application was let in");
      else if (action === "file_public_link_created") it = say("link", "link", "low", "A link to a file was made for sharing");
      else if (action === "user_created" || action === "guest_created") it = say("account", "account-new", "low", "A new account was made");
      return note(t, action, who, ip, "Success", "Slack", ua, detail, it);
    }

    // Alerts and incidents of Microsoft Defender, and what its streaming export sends.
    function defender(o) {
      const category = text(o.category);
      if (/^AdvancedHunting-/i.test(category)) {
        const p = obj(o.properties), t = time(p.timestamp || o.time);
        const who = p.accountupn || p.senderfromaddress || p.accountname || p.initiatingprocessaccountupn || p.recipientemailaddress;
        const action = text(p.actiontype);
        // A sign-in to a machine over the network. A wrong password counts like any other.
        if (/DeviceLogonEvents/i.test(category) && /^Logon(Failed|Success)$/i.test(action) && address(p.remoteip)) {
          return entry(t, action, p.accountupn || p.accountname, p.remoteip, /Failed/i.test(action) ? 50126 : 0, text(p.devicename), "", { why: text(p.logontype) });
        }
        const it = /AlertInfo/i.test(category) ? matter("alert", "defender", severity(p.severity), "Microsoft Defender raised an alert", [text(p.title), text(p.category), text(p.servicesource)].filter(Boolean).join(", "), text(p.alertid)) : null;
        return note(t, category.replace(/^AdvancedHunting-/i, "") + (p.actiontype ? ": " + text(p.actiontype) : ""), who, p.ipaddress || p.remoteip || p.senderipv4 || p.localip, /fail|block/i.test(action) ? "Failure" : "Success", text(p.application || p.devicename), "", [text(p.title || p.subject || p.filename || p.processcommandline), text(p.devicename || obj(p).computer)].filter(Boolean).join(", "), it);
      }
      const t = time(o.createddatetime || o.firstactivitydatetime || o.lastupdatedatetime);
      const title = text(o.title || o.displayname);
      if (!t || !title) return null;
      const evidence = arr(o.evidence).concat(...arr(o.alerts).map((a) => arr(obj(a).evidence)));
      let who = "", ip = "";
      for (const e of evidence.slice(0, 200)) {
        const x = obj(e), a = obj(x.useraccount);
        who = who || text(a.userprincipalname || a.accountname);
        const at = text(x.ipaddress);
        if (at && !/^(?:127\.|::1$|0\.0\.0\.0)/.test(at)) ip = ip || at;
      }
      const settled = /falsepositive|informationalexpected/i.test(text(o.classification));
      const detail = [title, text(o.category), text(o.servicesource), settled ? "Marked as a false alarm or as expected" : text(o.status)].filter(Boolean).join(", ");
      return note(t, title, who, ip, "Success", text(o.productname || o.servicesource) || "Microsoft Defender", "", detail,
        matter("alert", "defender", settled ? "low" : severity(o.severity), o.providerincidentid !== undefined || o.incidentweburl !== undefined ? "Microsoft Defender opened an incident" : "Microsoft Defender raised an alert", detail, text(o.id)));
    }
    const severity = (s) => (/high|critical/i.test(text(s)) ? "high" : /medium/i.test(text(s)) ? "medium" : "low");

    function guardduty(o) {
      const service = obj(o.service);
      const t = time(o.updatedat || service.eventlastseen || o.createdat), type = text(o.type);
      if (!t || !type) return null;
      const action = obj(service.action), resource = obj(o.resource), key = obj(resource.accesskeydetails);
      let ip = "";
      for (const k of Object.keys(action)) {
        const a = obj(action[k]);
        const remote = obj(a.remoteipdetails || obj(arr(a.portprobedetails)[0]).remoteipdetails);
        ip = ip || text(remote.ipaddressv4 || remote.ipaddressv6);
      }
      const level = service.archived === true ? "low" : Number(o.severity) >= 7 ? "high" : Number(o.severity) >= 4 ? "medium" : "low";
      const detail = [type, text(o.title), text(resource.resourcetype)].filter(Boolean).join(", ");
      return note(t, type, key.username || "", ip, "Success", "GuardDuty", "", detail, matter("alert", "guardduty", level, "AWS GuardDuty reported a finding", detail, type));
    }

    // Azure's own activity log: what was done to the resources of a subscription.
    function activity(o) {
      const value = (v) => (v && typeof v === "object" ? text(v.value || v.localizedvalue) : text(v));
      const t = time(o.time || o.eventtimestamp), op = value(o.operationname);
      if (!t || !op) return null;
      const identity = obj(o.identity), claims = obj(identity.claims), request = obj(o.httprequest);
      const who = text(o.caller) || text(claims.httpschemasxmlsoaporgws200505identityclaimsupn || claims.httpschemasxmlsoaporgws200505identityclaimsname || claims.upn || claims.name || claims.appid) || text(identity.authorization && obj(identity.authorization.evidence).principalid);
      const ip = o.calleripaddress || request.clientipaddress || claims.ipaddr;
      const status = value(o.resulttype || o.status) || value(o.resultsignature);
      const failed = /fail/i.test(status), started = /start|accept/i.test(status);
      const resource = text(o.resourceid), name = resource.split("/").pop();
      const detail = [op, tidy(resource, 160)].filter(Boolean).join(" on ");
      const say = (kind, sign, level, what) => matter(kind, sign, level, what, detail, resource);
      const k = op.toLowerCase();
      let it = null;
      if (failed || started) it = null;
      else if (/roleassignments\/write$/.test(k)) {
        const owner = /8e3af657-a8ff-443c-a75c-2fe8c4bcb635|18d7d88d-d35e-4fb5-a5c3-7773c20a72d9/i.test(JSON.stringify(o));
        it = say("role", owner ? "admin-role" : "role", owner ? "medium" : "low", owner ? "Somebody was made an owner of Azure resources" : "Somebody was given a role on Azure resources");
      } else if (/runcommand\/action$/.test(k) || /virtualmachines\/runcommands\/write$/.test(k)) it = say("command", "remote-command", "medium", "A command was run on a virtual machine from the cloud");
      else if (/virtualmachines\/extensions\/write$/.test(k)) it = say("command", "vm-extension", "low", "An extension was put on a virtual machine");
      else if (/(diagnosticsettings|logprofiles)\/delete$/.test(k)) it = say("audit-off", "azure-logging-off", "high", "Logging of an Azure resource was removed");
      else if (/(activitylogalerts|securitysolutions)\/delete$|pricings\/write$/.test(k)) it = say("audit-off", "azure-alerts-changed", "medium", "An alert or a protection was removed or changed");
      else if (/(listkeys|listcredentials|publishxml|listsecrets|listclusteradmincredential)\/action$/.test(k)) it = say("app", "keys-read", "low", "Keys or passwords of a resource were fetched");
      else if (/securityrules\/write$|firewallrules\/write$/.test(k) && /"(?:\*|0\.0\.0\.0(?:\/0)?|internet)"/i.test(JSON.stringify(o))) it = say("aws-exposed", "opened", "medium", "A firewall was opened to the whole internet");
      else if (/policyassignments\/delete$/.test(k)) it = say("policy", "policy-off", "medium", "An Azure policy was removed");
      else if (/snapshots\/begingetaccess\/action$|disks\/begingetaccess\/action$/.test(k)) it = say("aws-exposed", "disk-export", "medium", "A copy of a disk was made ready for download");
      if (!failed && !started && /(virtualmachines|resourcegroups|storageaccounts|vaults|databases)\/delete$/.test(k)) return file(t, op, who, ip, "Azure", "", name, true);
      return note(t, op, who, ip, failed ? "Failure" : "Success", "Azure", "", detail, it);
    }

    // Entra ID Protection: what Microsoft itself thinks is wrong about a sign-in or an account.
    function risk(o) {
      const t = time(o.activitydatetime || o.detecteddatetime || o.risklastupdateddatetime), type = text(o.riskeventtype || o.risktype) || (o.isprocessing !== undefined || o.riskstate !== undefined ? "risky user" : "");
      if (!t || !type) return null;
      const state = text(o.riskstate).toLowerCase(), settled = /dismissed|remediated|confirmedsafe|none/.test(state);
      const level = settled ? "low" : severity(o.risklevel);
      const who = o.userprincipalname || o.userdisplayname;
      const detail = [type, "risk " + (text(o.risklevel) || "not given"), state].filter(Boolean).join(", ");
      return note(t, "Risk: " + type, who, o.ipaddress, "Success", "Entra ID Protection", "", detail, matter("risky", "identity-protection", level, "Microsoft marked an account or a sign-in as risky", detail + ". The mark is Microsoft's own guess", type));
    }

    function azure(o) {
      const category = text(o.category && typeof o.category === "object" ? o.category.value : o.category);
      const p = obj(typeof o.properties === "string" ? lower(json(o.properties), 0) : o.properties);
      if (/^kube-audit/i.test(category)) { const inner = typeof p.log === "string" ? lower(json(p.log), 0) : p.log; return inner && typeof inner === "object" ? k8s(inner) : null; }
      if (/graphactivitylogs$/i.test(category)) {
        const t = time(p.timegenerated || o.time), uri = text(p.requesturi), method = text(p.requestmethod || p.httpmethod || o.operationname), ua = text(p.useragent);
        const who = text(p.userprincipalname || p.userid || p.serviceprincipalid || obj(o.identity).upn), app = text(p.appid), ip = p.ipaddress || o.calleripaddress || p.calleripaddress;
        const m = /\/(?:v1\.0|beta|myorganization|[0-9a-f-]{36})\/(users|groups|directoryroles|rolemanagement|applications|serviceprincipals|devices|administrativeunits|oauth2permissiongrants|organization|domains|policies|contacts)\b/i.exec(uri);
        const out = t ? note(t, method + " " + (m ? m[1] : "Graph"), who, ip, Number(p.responsestatuscode || p.httpstatuscode || o.resultsignature) >= 400 ? "Failure" : "Success", appName(app), ua, method + " " + tidy(uri.split("?")[0], 200), null) : null;
        if (out && /azurehound|roadrecon|graphrunner|aadinternals/i.test(ua)) out.matter = matter("search", "search", "medium", "The directory was read with an attacker's tool", tidy(ua, 160), app);
        return out && m && /^get$/i.test(method) ? [out, { t, companion: true, type: "graph", op: method, who: account(who), ip: address(ip), result: "Success", app: appName(app), ua: "", thing: m[1].toLowerCase(), appid: app }] : out;
      }
      if (/signinlogs$/i.test(category)) {
        const merged = Object.assign(Object.create(null), p);
        merged.createddatetime = p.createddatetime || o.time;
        merged.ipaddress = p.ipaddress || o.calleripaddress;
        merged.userprincipalname = p.userprincipalname || p.serviceprincipalname || p.appdisplayname;
        const r = signIn(merged);
        if (r && !p.userprincipalname && /serviceprincipal|managedidentity/i.test(category)) r.who = tidy(p.serviceprincipalname || p.appdisplayname || p.resourcedisplayname, 120);
        return r;
      }
      if (/^auditlogs$/i.test(category)) {
        const app_ = p.initiatedby && obj(p.initiatedby.app), by = p.initiatedby && obj(p.initiatedby.user);
        const r = entraAudit(Object.assign(Object.create(null), p, { activitydatetime: p.activitydatetime || o.time, activitydisplayname: p.activitydisplayname || o.operationname }));
        // Where the record itself has no address for who did it, the wrapper round it does.
        if (r && !r.ip && !(by && by.ipaddress) && !(app_ && app_.ipaddress)) r.ip = address(o.calleripaddress);
        return r;
      }
      if (/risk/i.test(category)) return risk(p);
      if (/^(administrative|action|write|delete|security|policy|servicehealth|alert|recommendation|autoscale|resourcehealth)$/i.test(category) || !category && o.eventtimestamp) return activity(o);
      const t = time(o.time);
      return t ? note(t, text(o.operationname) || category, p.userprincipalname || text(o.identity && o.identity.upn), o.calleripaddress || p.ipaddress, "Success", category, "", tidy(o.resourceid, 200)) : null;
    }

    function gcp(o) {
      const p = obj(o.protopayload || o.jsonpayload), t = time(o.timestamp || o.receivetimestamp);
      const method = text(p.methodname);
      if (!t || !method) return null;
      const meta = obj(p.requestmetadata), auth = obj(p.authenticationinfo), status = obj(p.status);
      const who = text(auth.principalemail || auth.principalsubject), ip = meta.calleripaddress || meta.callerip, ua = text(meta.callersupplieduseragent);
      const failed = !!status.code, resource = text(p.resourcename);
      const detail = [method, tidy(resource, 160)].filter(Boolean).join(" on ");
      const say = (kind, sign, level, what) => matter(kind, sign, level, what, detail, resource);
      let it = null;
      if (failed) it = null;
      else if (/setiampolicy|setiampermissions/i.test(method)) {
        const sent = JSON.stringify([p.servicedata, p.request, p.metadata]);
        const added = arr(obj(obj(p.servicedata).policydelta).bindingdeltas).filter((d) => /add/i.test(text(obj(d).action)));
        if (added.some((d) => /^all(users|authenticatedusers)$/i.test(text(d.member))) || !added.length && /"all(Authenticated)?Users"/i.test(sent)) it = say("aws-exposed", "made-public", "medium", "Something was opened to everybody");
        else if (added.some((d) => /roles\/(owner|editor|iam\.\w*admin)/i.test(text(d.role)))) it = say("role", "admin-role", "medium", "Somebody was given wide rights in Google Cloud");
        else it = say("role", "role", "low", "Rights in Google Cloud were changed");
      } else if (/CreateServiceAccountKey|UploadServiceAccountKey/i.test(method)) it = say("app", "app-credential", "medium", "A key for a service account was made");
      else if (/CreateServiceAccount$/i.test(method)) it = say("account", "account-new", "low", "A new service account was made");
      else if (/DeleteSink|DeleteLog$/i.test(method)) it = say("audit-off", "gcp-logging-off", "high", "Logging in Google Cloud was removed");
      else if (/UpdateSink|CreateExclusion/i.test(method)) it = say("audit-off", "gcp-logging-changed", "medium", "Logging in Google Cloud was changed");
      else if (/firewalls\.(insert|patch|update)$/i.test(method) && /0\.0\.0\.0\/0/.test(JSON.stringify(p.request || ""))) it = say("aws-exposed", "opened", "low", "A firewall rule is open to the whole internet");
      else if (/setMetadata|setCommonInstanceMetadata/i.test(method)) it = say("command", "vm-metadata", "low", "Start-up settings of machines were changed");
      const it_ = note(t, method, who, ip, failed ? "Failure" : "Success", text(p.servicename).replace(".googleapis.com", ""), ua, detail, it);
      // Google writes one record when a request comes in and one when it is done.
      if (it_ && /\binstances\.(?:insert|bulkinsert)$/i.test(method) && !(obj(o.operation).last === true && obj(o.operation).first !== true)) it_.start = { region: (/\/(?:zones|regions)\/([a-z]+-[a-z]+\d+)/i.exec(resource) || [])[1] || "", size: text(obj(p.request).machinetype).split("/").pop() };
      return it_;
    }

    // Google Workspace's Reports API. One activity can hold several events.
    function reports(o) {
      const id = obj(o.id), t = time(id.time), app = text(id.applicationname), actor = obj(o.actor);
      if (!t) return null;
      const who = text(actor.email || actor.key || actor.profileid), ip = o.ipaddress;
      return arr(o.events && !Array.isArray(o.events) ? [o.events] : o.events).slice(0, 50).map((ev) => {
        const e = obj(ev), name = text(e.name), params = Object.create(null);
        for (const x of arr(e.parameters).slice(0, 80)) { const q = obj(x); if (q.name) params[bareKey(text(q.name))] = text(q.value !== undefined ? q.value : q.boolvalue !== undefined ? q.boolvalue : q.intvalue !== undefined ? q.intvalue : arr(q.multivalue).join(", ")) || JSON.stringify(q.multivalue || q.multimessagevalue || ""); }
        if (!name) return null;
        const target = params.useremail || params.affectedemailaddress || params.doctitle || params.appname || params.rolename || params.groupemail || "";
        const low = name.toLowerCase();
        if (app === "login" && /^login_(success|failure)$/.test(low)) return entry(t, name, who || target, ip, low === "login_success" ? 0 : 50126, "Google Workspace", "", { client: params.logintype });
        if (app === "drive" && low === "download") return file(t, name, who, ip, "Google Drive", "", target);
        if (app === "drive" && /^(delete|trash)$/.test(low)) return file(t, name, who, ip, "Google Drive", "", target, true);
        const detail = [name, target].filter(Boolean).join(", ");
        const say = (kind, sign, level, what) => matter(kind, sign, level, what, detail, target);
        let it = null;
        if (/suspicious|gov_attack|account_disabled_password_leak|account_disabled_hijacked|account_disabled_spamming|leaked/.test(low)) it = say("risky", "google-suspicious", "medium", "Google marked something on an account as suspicious");
        else if (low === "email_forwarding_out_of_domain") it = say("forwarding", "mailbox-forwarding", "high", "Mail set to be sent outside the organisation");
        else if (low === "2sv_disable" || /^(allow|enforce)_strong_authentication$/.test(low) && /false/i.test(params.newvalue || "")) it = say("mfa", "mfa-off", "medium", "The second check at sign-in was switched off");
        else if (/^(2sv_enroll|password_edit|recovery_\w+_edit|change_password|reset_signin_cookies)$/.test(low)) it = say("mfa", "mfa-changed", "low", "A password, second check or way back into an account was changed");
        else if (/^(grant_admin_privilege|assign_role|grant_delegated_admin_privileges)$/.test(low)) it = say("role", /super|delegated/i.test(params.rolename || low) ? "admin-role" : "role", /super/i.test(params.rolename || "") || low === "grant_admin_privilege" ? "medium" : "low", "An account was given a role");
        else if (low === "create_user") it = say("account", "account-new", "low", "A new account was made");
        else if (app === "token" && low === "authorize") it = say("consent", "consent", /mail\.google\.com|gmail\.(modify|readonly|settings|send|insert|compose)|auth\/drive(?![.\w])/i.test(params.scope + params.scopedata) ? "medium" : "low", "An account let an application in");
        else if (/authorize_api_client_access|add_to_trusted_oauth2_apps/.test(low)) it = say("consent", "consent", "medium", "An application was trusted for the whole organisation");
        else if (app === "drive" && /change_(document_visibility|user_access|acl_editors)/.test(low) && /people_with_link|public_on_the_web/i.test(params.visibility || params.newvalue || "")) it = say("link", "link", "low", "A file was shared with anybody who has the link");
        else if (app === "admin" && /email_route|gmail_setting|routing|outbound_gateway/.test(low)) it = say("forwarding", "transport-rule", "low", "A mail routing setting was made or changed");
        return note(t, name, who, ip, /fail|denied/i.test(low) ? "Failure" : "Success", app || "Google Workspace", "", detail, it);
      }).filter(Boolean);
    }

    // Exchange Server's own IMAP and POP logs.
    function mailclient(o) {
      const t = time(o.datetime), command = text(o.command).toLowerCase();
      if (!t) return null;
      const context = text(o.context), ip = text(o.cip), user = text(o.user);
      if (user && /^(login|pass|authenticate|auth)$/.test(command)) {
        const ok = /R=(?:"")?OK|R=ok/.test(context + " " + text(o.parameters)) && !/LogonFail|AuthFail|failed/i.test(context);
        return entry(t, command.toUpperCase(), user, ip, ok ? 0 : 50126, "Mail by IMAP or POP", "", { legacy: true, client: "IMAP or POP" });
      }
      return note(t, command || "session", user, ip, "Success", "Mail by IMAP or POP", "", tidy(context, 200));
    }

    // ---- audit logs of clusters, password vaults, identity services and work services
    // What an administrator's action says, for services whose records are words. Not known gives nothing.
    function words(said, detail, object) {
      const s = String(said).toLowerCase().replace(/[_.]+/g, " ").slice(0, 300);
      const say = (kind, sign, level, what) => matter(kind, sign, level, what, detail, object);
      const off = /disabl|deactivat|turn(?:ed)? off|switch(?:ed)? off|remov|delet/;
      if (/two.?step|two.?factor|multi.?factor|\b[2t]fa\b|\bmfa\b|\b2sv\b/.test(s) && off.test(s)) return say("mfa", "mfa-off", "medium", "The second check was switched off or removed");
      if (/(?:audit(?:ing)? (?:log|logging|retention|stream|trail|device)|logpush|log stream|log forwarding|logging).{0,40}(?:disabl|deactivat|remov|delet|switched off|turned off|stopp)|(?:disabl|deactivat|remov|delet)[a-z]* .{0,30}(?:audit ?log|audit(?:ing)? (?:device|stream)|logpush|log stream|log forwarding|logging)/.test(s)) return say("audit-off", "audit-off", "high", "Audit logging was switched off or removed");
      if (/(?:api|access|auth) ?(?:token|key)|personal access token|client secret|ssh key/.test(s) && /creat|add|generat|regenerat|rotat/.test(s)) return say("app", "app-credential", "low", "A key or token was made");
      if (/\bexport/.test(s) && !/delet/.test(s)) return say("search", "search-export", "medium", "Data was exported");
      if (/(?:anonymous|public) (?:access|link|permission)|made public|visibility.{0,40}public/.test(s) && !off.test(s)) return say("aws-exposed", "made-public", "medium", "Something was opened to everybody");
      if (/admin|superuser|\bowner\b/.test(s) && /grant|assign|promot|add|made/.test(s) && !off.test(s)) return say("role", "admin-role", "medium", "An account was given administrator rights");
      if (/\b(?:role|permission)/.test(s) && /grant|assign|add|chang|updat|edit/.test(s)) return say("role", "role", "low", "Rights were changed");
      if (/(?:user|member|account).{0,20}(?:creat|add|invit)|invit.{0,20}(?:user|member)|(?:add|creat|invit)[a-z]* (?:a |new )?(?:user|member)\b/.test(s)) return say("account", "account-new", "low", "An account was added or invited");
      if (/(?:app|application|add.?on|integration).{0,30}install|install[a-z]* .{0,30}app/.test(s)) return say("consent", "consent", "low", "An application was let in");
      if (/(?:policy|allow ?list|ip restriction|sso|saml).{0,40}(?:delet|disabl|remov)|(?:delet|disabl|remov)[a-z]* .{0,40}(?:policy|sso|saml)/.test(s)) return say("policy", "policy-off", "medium", "A sign-in or protection policy was switched off or removed");
      return null;
    }
    const secretRead = (t, who, ip, app, object, details) => (t ? { t, type: "secret", op: "Secret read", who: account(who), ip: address(ip), result: "Success", app, ua: "", object: tidy(object, 200), details: tidy(details, 300) } : null);
    const YES = (v) => /^(?:true|success|succeeded|ok|allow|allowed)$/i.test(text(v));

    // Kubernetes API server's audit log (audit.k8s.io).
    function k8s(o) {
      const t = time(o.stagetimestamp || o.requestreceivedtimestamp || obj(o.metadata).creationtimestamp || o.timestamp), verb = text(o.verb).toLowerCase();
      if (!t || !verb) return null;
      const user = obj(o.user), who = text(user.username), ips = arr(o.sourceips), ip = address(ips[0]), ua = text(o.useragent);
      const ref = obj(o.objectref), res = text(ref.resource).toLowerCase(), sub = text(ref.subresource).toLowerCase(), space = text(ref.namespace), name = text(ref.name);
      const status = obj(o.responsestatus), code = Number(status.code) || 0, uri = text(o.requesturi);
      const notes = obj(o.annotations), decision = text(notes.authorizationk8siodecision);
      const denied = code === 401 || code === 403 || decision === "forbid";
      const anonymous = /^system:(?:anonymous|unauthenticated)$/.test(who);
      // The cluster's own parts: system: accounts and the service accounts of kube-system, from inside.
      const own = !anonymous && /^system:(?:(?!serviceaccount:)|serviceaccount:kube-)/.test(who) && (!ip || INSIDE.test(ip));
      const object = [res + (sub ? "/" + sub : ""), space ? "in " + space : "", name].filter(Boolean).join(" ");
      const detail = [verb + " " + (object || tidy(uri, 120)), "by " + (who || "nobody"), ua].filter(Boolean).join(", ");
      const out = note(t, verb + " " + (res || tidy(uri.split("?")[0], 60)), who, ip, denied ? "Failure" : "Success", "Kubernetes", ua, detail, null);
      if (!out || text(o.stage) === "RequestReceived") return out;
      const call = { t, companion: true, type: "api", op: "API call", who: account(who), ip, result: denied ? "Failure" : "Success", denied, app: "Kubernetes", ua: "", details: detail };
      const say = (kind, sign, level, what, more) => { out.matter = matter(kind, sign, level, what, more || detail, res + " " + space + " " + name); };
      if (own) return out;
      if (denied || code >= 400) return ip ? [out, call] : out;
      const spec = obj(obj(o.requestobject).spec), pod = obj(obj(spec.template).spec || obj(obj(obj(spec.jobtemplate).spec).template).spec || spec);
      const account_ = /^system:serviceaccount:/.test(who), change = /^(?:create|update|patch)$/.test(verb);
      if (res === "pods" && /^(?:exec|attach|portforward)$/.test(sub)) {
        const commands = (uri.match(/[?&]command=[^&]{0,200}/g) || []).map((x) => { const v = x.slice(9).replace(/\+/g, " "); try { return decodeURIComponent(v); } catch (e) { return v; } }).join(" ");
        const token = /serviceaccount\/token|\/var\/run\/secrets|\/etc\/shadow/.test(commands);
        say("command", "remote-command", anonymous || token || account_ ? "medium" : "low", sub === "portforward" ? "A port into a pod was forwarded" : "Somebody opened a command in a running pod", detail + (commands ? ". Command: " + show(commands, 160) : ""));
      } else if (res === "secrets" && /^(?:get|list|watch)$/.test(verb)) {
        if (!name && !space) say("search", "search", anonymous || !account_ ? "medium" : "low", "Every secret of the cluster was listed");
        else if (anonymous) say("search", "search", "high", "Secrets were read without signing in");
        else return [out, call, Object.assign(secretRead(t, who, ip, "Kubernetes", space + "/" + (name || "(all)"), detail), { companion: true })];
      } else if (/^(?:cluster)?rolebindings$/.test(res) && change) {
        const role = text(obj(obj(o.requestobject).roleref).name), to = arr(obj(o.requestobject).subjects).map((x) => text(obj(x).name)).filter(Boolean).slice(0, 5).join(", ");
        const everybody = /system:(?:anonymous|unauthenticated)/.test(to);
        const admin = role === "cluster-admin";
        say("role", admin || everybody ? "admin-role" : "role", everybody ? "high" : admin ? "medium" : "low", everybody ? "Rights were given to people who have not signed in" : admin ? "Somebody was made administrator of the whole cluster" : "Rights in the cluster were changed", detail + (role ? ". Role " + role : "") + (to ? " to " + to : ""));
      } else if (res === "serviceaccounts" && sub === "token" && verb === "create") say("app", "app-credential", space === "kube-system" || account_ || anonymous ? "medium" : "low", "A new token for a service account was made");
      else if (res === "secrets" && change && /service-account-token/.test(text(obj(o.requestobject).type))) say("app", "app-credential", "medium", "A lasting token for a service account was made");
      else if (/^(?:pods|daemonsets|deployments|statefulsets|replicasets|jobs|cronjobs)$/.test(res) && !sub && change) {
        const boxes = arr(pod.containers).concat(arr(pod.initcontainers), arr(pod.ephemeralcontainers)).map(obj);
        const why = [boxes.some((c) => obj(c.securitycontext).privileged === true) ? "privileged" : "", arr(pod.volumes).some((v) => obj(v).hostpath) ? "with a folder of the machine itself" : "", pod.hostpid === true || pod.hostnetwork === true ? "sharing the machine's processes or network" : ""].filter(Boolean);
        if (why.length) say("command", "remote-command", space === "kube-system" || account_ && verb !== "create" ? "low" : "medium", "A container was started that can reach the machine under it", detail + ". It is " + why.join(", ") + (boxes.length ? ". Image " + tidy(boxes[0].image, 80) : ""));
        else if (res === "daemonsets" && verb === "create") say("command", "remote-command", "low", "Something was set to run on every machine of the cluster");
      } else if (res === "pods" && sub === "ephemeralcontainers" && change) say("command", "remote-command", "low", "A debugging container was added to a running pod");
      else if ((res === "auditsinks" || res === "configmaps" && /audit/i.test(name)) && /^(?:delete|update|patch)$/.test(verb)) say("audit-off", "audit-off", verb === "delete" ? "high" : "medium", "The cluster's audit settings were removed or changed");
      else if (res === "events" && /^delete/.test(verb)) say("deletions", "delete-many", "medium", "Events of the cluster were deleted");
      else if (obj(o.impersonateduser).username) say("mailbox-access", "impersonation", /masters|admin/.test(text(obj(o.impersonateduser).username) + str(obj(o.impersonateduser).groups)) ? "medium" : "low", "Somebody acted as another user", detail + ". As " + tidy(obj(o.impersonateduser).username, 80));
      if (anonymous && !out.matter && space !== "kube-public" && !/^\/(?:healthz|livez|readyz|version|openid|\.well-known)|^\/(?:api|apis)\/?(?:\?|$)/.test(uri)) say("risky", "risky-sign-in", "medium", "A request was let through without anybody signing in");
      return ip ? [out, call] : out;
    }

    function onepassword(o) {
      const t = time(o.timestamp), client = obj(o.client), where = obj(o.location), session = obj(o.session);
      if (!t) return null;
      const user = obj(o.targetuser || o.user || o.actordetails), who = text(user.email || user.name || o.actoruuid), ip = client.ipaddress || session.ip;
      if (o.targetuser !== undefined) {
        const c = text(o.category);
        return entry(t, c, who, ip, c === "success" ? 0 : c === "credentials_failed" ? 50126 : c === "mfa_failed" ? 500121 : -1, "1Password", "", { country: where.country || o.country, lat: where.latitude, lon: where.longitude, why: text(o.type).replace(/_/g, " "), client: text(client.appname) });
      }
      const action = text(o.action) || (o.itemuuid !== undefined ? "used" : "");
      if (!action) return null;
      if (o.itemuuid !== undefined) {
        if (/export/.test(action)) return note(t, "Item " + action, who, ip, "Success", "1Password", "", "Item " + tidy(o.itemuuid, 40), matter("search", "search-export", "medium", "Items of a password vault were exported", "Vault " + tidy(o.vaultuuid, 40), text(o.vaultuuid)));
        if (/reveal|copy|fill/.test(action)) return secretRead(t, who, ip, "1Password", o.itemuuid, action + " in vault " + tidy(o.vaultuuid, 40));
        return note(t, "Item " + action, who, ip, "Success", "1Password", "", "Item " + tidy(o.itemuuid, 40), /share/.test(action) ? matter("link", "link", "low", "An item was shared by a link", "Item " + tidy(o.itemuuid, 40)) : null);
      }
      const type = text(o.objecttype), detail = [action, type, text(obj(o.auxdetails).email)].filter(Boolean).join(" ");
      const say = (kind, sign, level, what) => matter(kind, sign, level, what, detail, text(o.objectuuid));
      const it = /^dsbl(?:mfa|duo)$/.test(action) ? say("mfa", "mfa-off", "medium", "The second check was switched off") : /export/.test(action) ? say("search", "search-export", "medium", "A password vault was exported")
        : /^(?:create|grant)$/.test(action) && /^(?:user|invite)$/.test(type) ? say("account", "account-new", "low", "An account was added or invited") : /^(?:grant|role)$/.test(action) && /^(?:gm|uva|gva|vault|group)$/.test(type) ? say("role", "role", "low", "Access to a vault or a group was given") : null;
      return note(t, detail, who, ip, "Success", "1Password", "", detail, it);
    }

    // Bitwarden's event logs: what happened is a number.
    const BW = { 1000: "signed in", 1001: "changed the password", 1002: "changed the second check", 1003: "switched the second check off", 1005: "failed to sign in", 1006: "failed the second check", 1007: "exported a vault", 1100: "added an item", 1101: "edited an item", 1102: "deleted an item for good", 1107: "viewed an item", 1108: "showed a password", 1111: "copied a password", 1114: "filled in a password", 1115: "moved an item to the bin", 1500: "invited a member", 1501: "confirmed a member", 1502: "edited a member", 1503: "removed a member", 1508: "reset a member's password", 1601: "emptied the organisation's vault", 1602: "exported the organisation's vault", 1700: "changed a policy" };
    function bitwarden(o) {
      const t = time(o.date), type = Number(o.type);
      if (!t || !type) return null;
      const who = text(o.actinguseremail || o.actingusername || o.actinguserid || o.memberid), ip = o.ipaddress, said = BW[type] || "event " + type;
      if (type === 1000 || type === 1005 || type === 1006) return entry(t, said, who, ip, type === 1000 ? 0 : type === 1005 ? 50126 : 500121, "Bitwarden", "", {});
      if ([1107, 1108, 1111, 1114].includes(type)) return secretRead(t, who, ip, "Bitwarden", o.itemid, said);
      const say = (kind, sign, level, what) => matter(kind, sign, level, what, said, text(o.itemid || o.memberid || o.policyid));
      const it = type === 1003 ? say("mfa", "mfa-off", "medium", "The second check was switched off") : type === 1002 ? say("mfa", "mfa-changed", "low", "The second check of an account was changed")
        : type === 1007 || type === 1602 ? say("search", "search-export", "medium", "A password vault was exported") : type === 1601 ? say("deletions", "delete-many", "medium", "A whole password vault was emptied")
        : type === 1500 ? say("account", "account-new", "low", "A member was invited") : type === 1508 ? say("mfa", "mfa-changed", "low", "An administrator reset a member's password") : type === 1502 ? say("role", "role", "low", "A member's rights were changed") : type === 1700 ? say("policy", "policy-changed", "low", "A policy of the organisation was changed") : null;
      const out = note(t, said, who, ip, "Success", "Bitwarden", "", said, it);
      return type === 1102 || type === 1115 ? file(t, said, who, ip, "Bitwarden", "", text(o.itemid), true) : out;
    }

    function lastpass(o) {
      const t = time(o.time), action = text(o.action);
      if (!t || !action) return null;
      const who = text(o.username), ip = o.ipaddress, data = text(o.data), a = action.toLowerCase();
      if (/^(?:failed login attempt|login failed)/.test(a)) return entry(t, action, who, ip, 50126, "LastPass", "", {});
      if (/^log ?in$|^login$/.test(a)) return entry(t, action, who, ip, 0, "LastPass", "", {});
      if (/multifactor.*fail|fail.*multifactor/.test(a)) return entry(t, action, who, ip, 500121, "LastPass", "", {});
      if (/open secure note|copy (?:password|secure note)|show password|view password|form ?fill/.test(a)) return secretRead(t, who, ip, "LastPass", data || action, action);
      const detail = [action, data].filter(Boolean).join(", ");
      return note(t, action, who, ip, "Success", "LastPass", "", detail, words(action, detail, data));
    }

    function hashivault(o) {
      const t = time(o.time), request = obj(o.request), path = text(request.path), op = text(request.operation);
      if (!t || !path) return null;
      const auth = obj(o.auth), who = text(obj(auth.metadata).username || auth.displayname || auth.entityid), ip = request.remoteaddress, error = text(o.error);
      const detail = [op + " " + path, error].filter(Boolean).join(", ");
      const out = note(t, op + " " + path.split("/").slice(0, 2).join("/"), who, ip, error ? "Failure" : "Success", "HashiCorp Vault", "", detail, null);
      // A request is written twice: going in and coming back. What happened is in the second.
      if (!out || text(o.type) !== "response") return out;
      const login = /^auth\/[^/]+\/login(?:\/([^/]+))?$/.exec(path);
      if (login) return entry(t, "Signed in to Vault", who || text(login[1]), ip, error ? 50126 : 0, "HashiCorp Vault", "", {});
      if (error) return /permission denied/i.test(error) && ip ? [out, { t, companion: true, type: "api", op, who: account(who), ip: address(ip), result: "Failure", denied: true, app: "HashiCorp Vault", ua: "", details: detail }] : out;
      const say = (kind, sign, level, what) => { out.matter = matter(kind, sign, level, what, detail, path); };
      const change = /^(?:create|update|delete)$/.test(op);
      if (/^sys\/audit\//.test(path) && op === "delete") say("audit-off", "audit-off", "high", "An audit device of Vault was switched off");
      else if (/^sys\/audit\//.test(path) && change) say("audit-off", "audit-off", "low", "An audit device of Vault was set up or changed");
      else if (/^sys\/generate-root/.test(path) && change) say("role", "admin-role", "high", "A new root token of Vault was being made");
      else if (/^sys\/auth\//.test(path) && change) say("app", "identity-provider", "medium", "A way of signing in to Vault was added or changed");
      else if (/^sys\/polic(?:y|ies)\//.test(path) && change) say("policy", "policy-changed", "low", "A policy of Vault was made or changed");
      else if (/^sys\/(?:seal|step-down)$/.test(path) && change) say("command", "remote-command", "medium", "Vault was sealed or told to step down");
      else if (/^auth\/token\/create/.test(path)) say("app", "app-credential", "low", "A token was made");
      else if (arr(auth.policies).includes("root") && change) say("role", "admin-role", "medium", "A root token of Vault was used to change something");
      else if (!/^(?:sys|auth|identity|cubbyhole)\//.test(path)) {
        if (op === "read") return [out, Object.assign(secretRead(t, who, ip, "HashiCorp Vault", path, detail), { companion: true })];
        if (op === "delete" || /\/destroy\//.test(path)) return file(t, "Secret removed", who, ip, "HashiCorp Vault", "", path, true);
      }
      return ip ? [out, { t, companion: true, type: "api", op, who: account(who), ip: address(ip), result: "Success", denied: false, app: "HashiCorp Vault", ua: "", details: detail }] : out;
    }

    // CyberArk's vault and Delinea's (Thycotic's) Secret Server, as their CEF or audit records say it.
    const MACHINES = /^(?:passwordmanager|psmapp|psmgw|pvwaapp|pvwagw|prov_|aimwebservice|batch|system$)/i;
    function privileged(app, t, who, ip, said, object, detail) {
      const s = said.toLowerCase();
      if (/fail.{0,30}(?:log ?on|log ?in|authenticat)|(?:log ?on|log ?in|authenticat)[a-z]*.{0,10}fail/.test(s)) return entry(t, said, who, ip, 50126, app, "", {});
      if (/^(?:user )?-? ?(?:log ?on|log ?in)$|^logon$|^user - login$/.test(s)) return entry(t, said, who, ip, 0, app, "", {});
      if (/retrieve (?:password|file|ssh key)|secret - (?:view|password[_ ]?displayed|copy|launch|passwordcopied)/.test(s) && !MACHINES.test(who)) return secretRead(t, who, ip, app, object, said);
      const full = [said, object, detail].filter(Boolean).join(", ");
      let it = /add owner|update owner|add group member/.test(s) ? matter("role", "role", "low", "Somebody was given rights over stored passwords", full, object) : words(said, full, object);
      return note(t, said, who, ip, /fail/.test(s) ? "Failure" : "Success", app, "", full, it);
    }
    function cyberark(o) {
      let r = obj(obj(o.syslog).auditrecord || o.auditrecord);
      if (!r.action && !r.message && typeof o.raw === "string") {
        r = Object.create(null);
        for (const m of o.raw.slice(0, 20000).matchAll(/<(\w{1,40})>([^<]{0,2000})<\/\1>/g)) r[bareKey(m[1])] = m[2];
      }
      const t = time(r.isotimestamp || r.timestamp || o.logged), said = text(r.action || r.message || r.desc);
      if (!t || !said) return null;
      return privileged("CyberArk", t, text(r.issuer || r.sourceuser), r.station || r.gatewaystation, said, [text(r.safe), text(r.file)].filter(Boolean).join("/") || text(r.targetuser), text(r.reason));
    }
    function cef(o) {
      const t = time(o.rt || o.end || o.start || o.logged);
      if (!t) return null;
      const app = /cyber-?ark/i.test(o.vendor) ? "CyberArk" : "Secret Server";
      const safe = /safe/i.test(o.cs2label || "") ? o.cs2 : "";
      return privileged(app, t, text(o.suser || o.duser), o.src || o.shost, text(o.name), [safe, o.fname || o.fileid || o.cs4 || ""].filter(Boolean).join("/"), text(o.msg || o.reason));
    }

    function beyondinsight(o) {
      const t = time(o.createdate || o.starttime);
      if (!t) return null;
      if (o.sessionid !== undefined) return note(t, "Session on a managed account", text(o.username || o.userid), o.nodeid && "", "Success", "Password Safe", "", [text(o.assetname), text(o.managedaccountname || o.managedaccountid)].filter(Boolean).join(", "), null);
      const action = text(o.actiontype), section = text(o.section), detail = [action, section].filter(Boolean).join(" in ");
      return note(t, detail, o.username, o.ipaddress, "Success", "BeyondInsight", "", detail, words(section + " " + action, detail, section));
    }

    function keycloak(o) {
      const auth = obj(o.authdetails), details = obj(o.details);
      const logger = text(o.loglogger || o.loggername);
      // A line of the server's own log: only those of the events logger are events.
      if (logger) {
        const line = logger === "org.keycloak.events" ? TEXTS.keycloak("[org.keycloak.events] " + text(o.message)) : null;
        return line ? keycloak(lower(Object.assign(line, { time: o.timestamp }), 0)) : [];
      }
      const t = time(o.time);
      if (!t) return null;
      if (o.operationtype !== undefined) {
        const op = text(o.operationtype), kind = text(o.resourcetype), path = text(o.resourcepath), rep = str(o.representation);
        const who = text(auth.username || auth.userid || o.userid), ip = auth.ipaddress || o.ipaddress;
        const detail = [op, kind, path].filter(Boolean).join(" ");
        const say = (k, sign, level, what) => matter(k, sign, level, what, detail, path);
        let it = null;
        if (/ROLE_MAPPING/.test(kind) && op === "CREATE") { const admin = /"(?:admin|realm-admin|manage-users|manage-realm)"/.test(rep); it = say("role", admin ? "admin-role" : "role", admin ? "medium" : "low", "An account was given a role"); }
        else if (kind === "USER" && op === "CREATE") it = say("account", "account-new", "low", "A new account was made");
        else if (kind === "USER" && op === "ACTION" && /reset-password|credentials/.test(path)) it = say("mfa", "mfa-changed", "low", "A password of an account was reset");
        else if (kind === "REALM" && /"(?:eventsEnabled|adminEventsEnabled)"\s*:\s*false/.test(rep)) it = say("audit-off", "audit-off", "medium", "Keeping of events was switched off for a realm");
        else if (kind === "REALM" && /"bruteForceProtected"\s*:\s*false/.test(rep) && op === "UPDATE") it = say("policy", "policy-changed", "low", "A realm was saved with no protection against guessing");
        else if (/IDENTITY_PROVIDER/.test(kind) && op !== "DELETE") it = say("app", "identity-provider", "medium", "Another identity provider was added or changed");
        else if (/^CLIENT$/.test(kind) && op === "CREATE" || /secret/i.test(path) && op === "ACTION") it = say("app", "app-credential", "low", "A client or its secret was made");
        return note(t, detail, who, ip, o.error ? "Failure" : "Success", "Keycloak", "", detail, o.error ? null : it);
      }
      const type = text(o.type);
      if (!type) return null;
      const who = text(details.username || o.username || o.userid), ip = o.ipaddress, app = text(o.clientid) || "Keycloak", error = text(o.error);
      if (type === "LOGIN") return entry(t, type, who, ip, 0, app, "", {});
      if (type === "LOGIN_ERROR") return entry(t, type, who, ip, error === "invalid_user_credentials" ? 50126 : error === "user_not_found" ? 50034 : -1, app, "", { why: error.replace(/_/g, " ") });
      const detail = [type.replace(/_/g, " ").toLowerCase(), app, error].filter(Boolean).join(", ");
      const say = (k, sign, level, what) => (error ? null : matter(k, sign, level, what, detail));
      const it = /^REMOVE_(?:TOTP|CREDENTIAL)$/.test(type) ? say("mfa", "mfa-removed", "low", "A way of passing the second check was removed") : /^UPDATE_(?:TOTP|CREDENTIAL|PASSWORD|EMAIL)$/.test(type) ? say("mfa", "mfa-changed", "low", "A password, second check or way back into an account was changed")
        : type === "GRANT_CONSENT" ? say("consent", "consent", "low", "An account let an application in") : type === "IMPERSONATE" ? say("mailbox-access", "impersonation", "low", "Somebody acted as a user") : null;
      return note(t, type, who, ip, error ? "Failure" : "Success", app, "", detail, it);
    }

    function authentik(o) {
      const t = time(o.created), action = text(o.action);
      if (!t || !action) return null;
      const user = obj(o.user), context = obj(o.context), who = text(user.email || user.username || context.username), ip = o.clientip;
      if (action === "login") return entry(t, action, who, ip, 0, "authentik", "", { country: obj(context.geo).country, lat: obj(context.geo).lat, lon: obj(context.geo).long });
      if (action === "login_failed") return entry(t, action, text(context.username) || who, ip, 50126, "authentik", "", { country: obj(context.geo).country });
      const model = obj(context.model), detail = [action.replace(/_/g, " "), text(model.modelname), text(model.name)].filter(Boolean).join(", ");
      const say = (k, sign, level, what) => matter(k, sign, level, what, detail, text(model.name));
      const it = action === "impersonation_started" ? say("mailbox-access", "impersonation", "low", "Somebody acted as a user") : action === "suspicious_request" ? say("alert", "blocked", "medium", "authentik flagged a request as suspicious")
        : action === "authorize_application" ? say("consent", "consent", "low", "An account signed in to an application") : /^(?:secret|token)_view$/.test(action) ? say("app", "keys-read", "low", "A token or secret was looked at")
        : action === "model_created" && text(model.modelname) === "user" ? say("account", "account-new", "low", "A new account was made") : action === "model_deleted" && /authenticator|device/.test(text(model.modelname)) ? say("mfa", "mfa-removed", "low", "A way of passing the second check was removed") : null;
      return note(t, action, who, ip, "Success", "authentik", "", detail, it);
    }

    function pingone(o) {
      if (o.embedded && obj(o.embedded).activities) return arr(o.embedded.activities).map((x) => pingone(obj(x))).filter(Boolean);
      const t = time(o.recordedat || o.createdat), action = text(obj(o.action).type);
      if (!t || !action) return null;
      const actors = obj(o.actors), user = obj(actors.user), who = text(user.name || user.id || obj(actors.client).name || obj(actors.client).id), ip = o.ipaddress || obj(o.source).ipaddress;
      const ok = !/fail/i.test(text(obj(o.result).status)), target = text(obj(arr(o.resources)[0]).name);
      if (/^(?:PASSWORD\.CHECK_(?:SUCCEEDED|FAILED)|AUTHENTICATION\.(?:FAILED|SUCCEEDED))$/.test(action)) return entry(t, action, target || who, ip, /FAILED$/.test(action) ? 50126 : 0, "PingOne", "", {});
      const detail = [text(obj(o.action).description) || action, target].filter(Boolean).join(", ");
      return note(t, action, who, ip, ok ? "Success" : "Failure", "PingOne", "", detail, ok ? words(action, detail, target) : null);
    }
    // PingFederate's audit.log, in the order its default layout writes.
    function pingfed(o) {
      const t = time(o.time);
      if (!t || !o.event) return null;
      const ok = /success/i.test(o.status);
      if (o.event === "AUTHN_ATTEMPT") return o.status === "inprogress" ? note(t, o.event, o.subject, o.ip, "Success", "PingFederate", "", o.app, null) : entry(t, o.event, o.subject, o.ip, ok ? 0 : 50126, o.app || "PingFederate", "", {});
      return note(t, o.event, o.subject, o.ip, /fail/i.test(o.status) ? "Failure" : "Success", o.app || "PingFederate", "", [o.event, o.connectionid, o.description].filter(Boolean).join(", "), null);
    }

    function pingadmin(o) {
      const t = time(o.time);
      if (!t) return null;
      if (/^login was successful/i.test(o.message)) return entry(t, "Administrator sign-in", o.user, o.ip, 0, "PingFederate administration", "", {});
      if (/^login (?:was unsuccessful|failed)/i.test(o.message)) return entry(t, "Administrator sign-in", o.user, o.ip, 50126, "PingFederate administration", "", {});
      const detail = [o.component, o.action, o.message].filter(Boolean).join(", ");
      return note(t, [o.component, o.action].join(" "), o.user, o.ip, "Success", "PingFederate administration", "", detail, words(o.component + " " + o.action, detail, o.component));
    }

    function teleport(o) {
      const t = time(o.time), event = text(o.event);
      if (!t || !event) return null;
      const who = text(o.user || o.identityuser), ip = address(o.addrremote), server = text(o.serverhostname || o.kubernetescluster || o.dbservice || o.appname);
      const failed = o.success === false || /[0-9]W$/.test(text(o.code)) && /login|auth/.test(event);
      if (event === "user.login") return entry(t, "Signed in to Teleport", who, ip, failed ? 50126 : 0, "Teleport", "", { why: text(o.error) });
      const command = [text(o.path || o.program || o.command)].concat(arr(o.argv).map(text)).concat([text(o.dbquery)]).filter(Boolean).join(" ");
      const detail = [event.replace(/[._]/g, " "), server ? "on " + server : "", command ? show(command, 160) : "", text(o.name || o.error)].filter(Boolean).join(", ");
      const say = (k, sign, level, what) => matter(k, sign, level, what, detail, server);
      let it = null;
      if (event === "session.command" || event === "exec" || event === "session.start") it = say("command", "remote-command", "low", "Commands were run on a machine through Teleport");
      else if (/^(?:scp|sftp)$/.test(event) && /download/i.test(text(o.action))) return file(t, event, who, ip, "Teleport", "", text(o.path));
      else if (/^mfa\.delete/.test(event)) it = say("mfa", "mfa-removed", "low", "A way of passing the second check was removed");
      else if (/^mfa\.add/.test(event)) it = say("mfa", "mfa-added", "low", "A way of passing the second check was added or changed");
      else if (/^user\.create/.test(event)) it = say("account", "account-new", "low", "A new account was made");
      else if (/^(?:role\.created|role\.updated|user\.update)/.test(event)) it = say("role", "role", "low", "Rights in Teleport were changed");
      else if (/^(?:join_token\.create|trusted_cluster_token)/.test(event)) it = say("app", "app-credential", "low", "A token for joining the cluster was made");
      else if (/^(?:trusted_cluster\.create|github\.created|oidc\.created|saml\.created)/.test(event)) it = say("app", "identity-provider", "medium", "Another cluster or identity provider was added");
      else if (/^recovery_code\.used|^privilege_token/.test(event)) it = say("mfa", "mfa-changed", "low", "A way back into an account was used");
      return note(t, event, who, ip, failed ? "Failure" : "Success", "Teleport", "", detail, it);
    }

    // GitLab: audit_json.log, the audit events API and the API's own log.
    function gitlab(o) {
      const t = time(o.time || o.createdat);
      if (!t) return null;
      if (o.path !== undefined && o.method !== undefined) {
        const who = text(o.username || obj(o.meta).user || o.metauser || o.userid), ip = address(text(o.remoteip).split(",")[0]), path = text(o.path), status = Number(o.status) || 0, method = text(o.method), ua = text(o.ua);
        if (/\/repository\/archive|\/export\/download$/.test(path) && status < 400 && method === "GET") return file(t, "Downloaded", who, ip, "GitLab", ua, path);
        const out = note(t, method + " " + path, who, ip, status >= 400 ? "Failure" : "Success", "GitLab", ua, method + " " + tidy(path, 200) + " " + status, null);
        return out && ip && who ? [out, { t, companion: true, type: "api", op: method, who: account(who), ip, result: status === 401 || status === 403 ? "Failure" : "Success", denied: status === 401 || status === 403, app: "GitLab", ua: "", details: method + " " + tidy(path, 120) }] : out;
      }
      const d = o.details && typeof o.details === "object" ? o.details : o;
      const who = text(d.authorname || o.authorname || o.authorid), ip = d.ipaddress || o.ipaddress, target = text(d.targetdetails || d.entitypath || o.entitytype);
      if (d.with !== undefined && !d.custommessage) return entry(t, "Signed in", who, ip, 0, "GitLab", "", { client: text(d.with) });
      if (d.failedlogin !== undefined) return entry(t, "Failed to sign in", who || text(d.targetdetails), ip, 50126, "GitLab", "", {});
      const said = [d.custommessage && typeof d.custommessage === "string" ? d.custommessage : "", d.eventname || o.eventtype || "", d.change !== undefined ? "change " + text(d.change) + " to " + text(d.to) : "", d.add !== undefined ? "add " + text(d.add) : "", d.remove !== undefined ? "remove " + text(d.remove) : "", text(d.as)].map(text).filter(Boolean).join(" ");
      if (!said) return note(t, "Audit event", who, ip, "Success", "GitLab", "", target, null);
      const detail = [said, target].filter(Boolean).join(", ");
      return note(t, tidy(said, 80), who, ip, "Success", "GitLab", "", detail, words(said, detail, target));
    }

    // Atlassian: the organisation's events, Confluence's and Jira's audit records and the Data Center audit log.
    function atlassian(o) {
      const attributes = obj(o.attributes), type = obj(o.audittype || o.type), author = obj(o.author), actor = obj(attributes.actor);
      const stamp_ = obj(o.timestamp).epochsecond !== undefined ? o.timestamp.epochsecond : o.timestamp;
      const t = time(attributes.time || o.creationdate || o.created || stamp_);
      const said = text(attributes.action || type.action || o.summary || o.action);
      if (!t || !said) return null;
      const who = text(actor.email || actor.name || actor.id || author.name || author.displayname || author.publicname || o.authoraccountid || o.authorkey);
      const ip = address(obj(attributes.location).ip || o.remoteaddress || text(o.source).split(",")[0]);
      const target = text(obj(o.affectedobject).name || obj(o.objectitem).name || obj(arr(o.affectedobjects)[0]).name || obj(arr(attributes.context)[0]).id);
      if (/^user_login$|^user logged in$|^successful login$/i.test(said)) return entry(t, said, who, ip, 0, "Atlassian", "", {});
      if (/^user_login_failed$|^login failed$|^failed login$|authentication failed/i.test(said)) return entry(t, said, who, ip, 50126, "Atlassian", "", {});
      const detail = [said.replace(/_/g, " "), target].filter(Boolean).join(", ");
      return note(t, said, who, ip, "Success", "Atlassian", "", detail, words(said, detail, target));
    }

    function zoom(o) {
      if (o.operator !== undefined) {
        const t = time(o.time), detail = [text(o.categorytype), text(o.action), text(o.operationdetail)].filter(Boolean).join(", ");
        return t ? note(t, [text(o.categorytype), text(o.action)].join(" ").trim(), o.operator, "", "Success", "Zoom", "", detail, words(o.action + " " + o.categorytype + " " + o.operationdetail, detail, text(o.categorytype))) : null;
      }
      const t = time(o.time), type = text(o.type);
      if (!t || !type) return null;
      if (/^sign.?in$/i.test(type)) return entry(t, type, o.email, o.ipaddress, 0, "Zoom", "", { client: text(o.clienttype) });
      return note(t, type, o.email, o.ipaddress, "Success", "Zoom", "", text(o.clienttype), null);
    }

    // Salesforce: login history, event log files and the setup audit trail.
    function salesforce(o) {
      const type = text(o.eventtype || obj(o.attributes).type);
      const t = time(o.timestampderived || o.logintime || o.eventdate || o.createddate || o.timestamp || o.date);
      if (!t) return null;
      const who = text(o.username || o.user || o.usernamederived || o.useridderived || o.userid || o.createdbyid), ip = address(o.sourceip || o.clientip);
      if (o.logintime !== undefined || type === "Login" || o.logintype !== undefined) {
        const status = text(o.status || o.loginstatus);
        const code = /^(?:success|login_no_error|)$/i.test(status) ? 0 : /invalid.?password|invalid_password/i.test(status) ? 50126 : -1;
        return entry(t, "Sign-in", who, ip, code, "Salesforce", "", { why: code ? status : "", country: o.countryiso });
      }
      if (o.section !== undefined || type === "SetupAuditTrail") {
        const said = text(o.display || o.action), detail = [text(o.section), said].filter(Boolean).join(", ");
        return note(t, text(o.action) || said, who, ip, "Success", "Salesforce", "", detail, words(o.action + " " + said, detail, text(o.section)));
      }
      const detail = [type, text(o.uri || o.reportdescription || o.filetype)].filter(Boolean).join(", ");
      const say = (k, sign, level, what) => matter(k, sign, level, what, detail);
      const it = type === "ReportExport" ? say("search", "search", "low", "A report was exported") : type === "LoginAs" ? say("mailbox-access", "impersonation", "low", "Somebody signed in as a user") : type === "DataExport" ? say("search", "search-export", "medium", "Data was exported") : null;
      return note(t, type || "Event", who, ip, "Success", "Salesforce", "", detail, it);
    }

    // Zscaler's admin audit log, as Nanolog Streaming Service sends it.
    function zscaler(o) {
      const e = o.event && typeof o.event === "object" ? o.event : o;
      const t = time(e.time), action = text(e.action);
      if (!t || !action) return null;
      const who = text(e.adminid), ip = e.clientip, ok = !/fail/i.test(text(e.result));
      if (/^SIGN_?IN$/i.test(action)) return entry(t, action, who, ip, ok ? 0 : 50126, "Zscaler administration", "", {});
      const thing = [text(e.category), text(e.subcategory), text(e.resource)].filter(Boolean).join(" ").replace(/_/g, " "), detail = [action.toLowerCase(), thing].join(" ");
      return note(t, detail, who, ip, ok ? "Success" : "Failure", "Zscaler", "", detail, ok ? words(thing + " " + action.replace(/CREATE/i, "add"), detail, text(e.resource)) : null);
    }

    // Cloudflare's audit log: the API, Logpush and the second version.
    function cloudflare(o) {
      const action = obj(o.action), actor = obj(o.actor), resource = obj(o.resource);
      const t = time(o.when || action.time || o.actiontimestamp);
      const type = text(o.actiontype || action.type);
      if (!t || !type) return null;
      const who = text(o.actoremail || actor.email || actor.id), ip = o.actorip || o.actoripaddress || actor.ip || actor.ipaddress;
      const raw = o.actionresult !== undefined ? o.actionresult : action.result;
      const ok = raw === undefined || raw === "" || YES(raw);
      if (/^log_?in$/i.test(type)) return entry(t, type, who, ip, ok ? 0 : 50126, "Cloudflare", "", {});
      const thing = text(o.resourcetype || resource.type || resource.product), said = text(action.description || o.actiondescription), detail = [said || type, thing].filter(Boolean).join(", ").replace(/_/g, " ");
      return note(t, type + " " + thing, who, ip, ok ? "Success" : "Failure", "Cloudflare", "", detail, ok ? words(thing + " " + type + " " + said, detail, thing) : null);
    }

    // Which of them a JSON record is.
    function auditKind(key, some, has) {
      if (has(/\\?"apiVersion\\?"\s*:\s*\\?"audit\.k8s\.io\//)) return "k8s";
      if (key("session_uuid", "target_user", "category") || key("item_uuid", "vault_uuid", "used_version") || key("actor_uuid", "object_type", "object_uuid", "action")) return "onepassword";
      if (has(/"object"\s*:\s*"event"/) && key("type", "date") && some("actingUserId", "ipAddress", "itemId") || key("actingUserId", "type", "date")) return "bitwarden";
      if (key("Time", "Username", "IP_Address", "Action")) return "lastpass";
      if (has(/"type"\s*:\s*"(?:request|response)"/) && key("request", "operation", "path") && some("auth", "mount_type", "client_token")) return "hashivault";
      if (key("audit_record") && some("MessageID", "Issuer", "IsoTimestamp") || has(/"format"\s*:\s*"elastic"/) && has(/<audit_record>/)) return "cyberark";
      if (key("AuditID", "ActionType", "Section") || key("SessionID", "ManagedSystemID", "ManagedAccountID")) return "beyondinsight";
      if (has(/"(?:log\.logger|loggerName)"\s*:\s*"org\.keycloak\./)) return "keycloak";
      if (key("operationType", "resourceType", "authDetails") || key("type", "realmId", "ipAddress") && some("clientId", "userId", "sessionId")) return "keycloak";
      if (key("action", "client_ip", "context", "created") && some("app", "tenant", "brand", "user")) return "authentik";
      if (key("recordedAt", "actors", "action")) return "pingone";
      if (key("event", "code", "time") && has(/"code"\s*:\s*"T[A-Z0-9]{3,8}"/)) return "teleport";
      if (key("author_id", "entity_id", "entity_type") || key("duration_s", "method", "path", "remote_ip")) return "gitlab";
      if (key("attributes", "action", "actor", "time") && has(/"type"\s*:\s*"events?"/) || key("author", "timestamp") && some("auditType", "affectedObjects") || key("remoteAddress", "author", "creationDate", "summary") || key("summary", "created", "category") && some("authorKey", "authorAccountId", "objectItem", "eventSource")) return "atlassian";
      if (key("operator", "category_type", "operation_detail") || key("email", "time", "type", "ip_address", "client_type")) return "zoom";
      if (has(/"type"\s*:\s*"(?:LoginHistory|SetupAuditTrail|LoginEvent)"/) || key("EVENT_TYPE", "ORGANIZATION_ID", "TIMESTAMP") || key("LoginTime", "SourceIp", "LoginType") || key("CreatedDate", "Section", "Action", "Display") || key("LoginType", "SourceIp", "Status", "EventDate")) return "salesforce";
      if (has(/zscalernss-audit/) || key("adminid", "clientip", "auditlogtype") || key("adminid", "clientip", "recordid", "action")) return "zscaler";
      if (key("actor", "action", "owner", "when") || key("ActorEmail", "ActionType") && some("When", "ActionTimestamp") || key("action", "actor", "resource", "account") && some("raw", "zone")) return "cloudflare";
      return "";
    }

    // Logs that are lines of words: each line becomes a record, and a line that is none is passed over.
    const TEXTS = {
      cef(line) {
        const at = line.indexOf("CEF:0|");
        if (at < 0) return null;
        const part = line.slice(at).split(/(?<!\\)\|/);
        if (part.length < 8 || !/cyber-?ark|thycotic|delinea/i.test(part[1])) return null;
        const out = { vendor: part[1], name: part[5] }, ext = part.slice(7).join("|");
        const keys = [...ext.matchAll(/(?:^| )([A-Za-z][A-Za-z0-9]{0,30})=/g)].slice(0, 80);
        keys.forEach((m, i) => { out[m[1].toLowerCase()] = ext.slice(m.index + m[0].length, i + 1 < keys.length ? keys[i + 1].index : ext.length).replace(/\\([=|\\])/g, "$1"); });
        const before = /\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?|[A-Z][a-z]{2} [ \d]?\d \d{4} \d\d:\d\d:\d\d/.exec(line.slice(0, at));
        out.logged = before ? before[0] : "";
        return out;
      },
      cyberarksyslog(line) {
        const at = line.indexOf("{"), o = at < 0 ? null : json(line.slice(at));
        if (!o || typeof o !== "object") return null;
        const before = /\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?/.exec(line.slice(0, at));
        o.logged = before ? before[0] : "";
        return o;
      },
      keycloak(line) {
        const at = line.indexOf("[org.keycloak.events]");
        if (at < 0) return null;
        const out = { time: line.slice(0, 40).replace(",", ".").trim() };
        for (const m of line.slice(at + 21).matchAll(/\b([A-Za-z_]{2,40})=(?:"([^"]{0,2000})"|([^,\s"]{0,500}))/g)) out[m[1]] = m[2] !== undefined ? m[2] : m[3];
        return out.type || out.operationType ? out : null;
      },
      pingadmin(line) {
        const f = line.split("|").map((x) => x.trim());
        return f.length < 8 || !/^\d{4}-\d\d-\d\d +\d{1,2}:\d\d/.test(f[0]) ? null : { time: f[0].replace(/ +(\d):/, " 0$1:").replace(/ +/, " ").replace(",", "."), user: f[1], ip: f[3], component: f[5], action: f[6], message: f.slice(7).join(" ").replace(/^- */, "") };
      },
      pingfed(line) {
        const f = line.split("|").map((x) => x.trim());
        return f.length < 11 || !/^\d{4}-\d\d-\d\d \d\d:\d\d/.test(f[0]) ? null : { time: f[0].replace(",", "."), event: f[2], subject: f[3], ip: f[4], app: f[5], connectionid: f[6], status: f[10], description: f[12] || "" };
      },
    };
    function textKind(s) {
      const first = s.slice(s.search(/\S/), s.search(/\S/) + 4000).split("\n", 1)[0];
      if (/CEF:0\|(?:Cyber-Ark\|Vault|Thycotic Software\|Secret Server|Delinea[^|\n]{0,40}\|Secret Server)\|/.test(first)) return "cef";
      if (/^(?:<\d+>)?[^{\n]{0,200}\{.{0,300}(?:"audit_record"\s*:|<audit_record>)/.test(first) && first[0] !== "{") return "cyberarksyslog";
      if (/\[org\.keycloak\.events\][^\n]{0,200}(?:type|operationType)="?[A-Z_]+"?, realmId=/.test(s)) return "keycloak";
      if (/^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d{3}\| [^|\n]{0,100}\| (?:AUTHN_ATTEMPT|AUTHN_SESSION\w*|SSO|SLO|OAuth|SRTOKEN\w*)\|/.test(first)) return "pingfed";
      if (/^\d{4}-\d\d-\d\d +\d{1,2}:\d\d:\d\d,\d{3} \| [^|\n]{1,100} \| [\w, ]{0,100}Admin[\w, ]{0,100} \|/.test(first)) return "pingadmin";
      return "";
    }

    // A record of any of the JSON shapes or CSV layouts, as it was read.
    function normalise(kind, raw) {
      if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
      let o = lower(raw, 0);
      if (kind === "ual") {
        const data = typeof o.auditdata === "string" ? json(o.auditdata) : o.auditdata;
        if (o.auditdata !== undefined) return data && typeof data === "object" ? unified(lower(data, 0), o) : null;
        return unified(o, o);
      }
      if (kind === "signin") return signIn(o);
      if (kind === "audit") return entraAudit(o);
      const own_ = SERVICES[kind];
      if (own_) return own_(o);
      if (kind === "rules") return listed(o);
      if (kind === "trace") return traced(o);
      if (kind === "aws") {
        if (typeof o.cloudtrailevent === "string") { const inner = json(o.cloudtrailevent); if (!inner) return null; o = lower(inner, 0); }
        return aws(o);
      }
      return o.id && typeof o.id === "object" ? reports(o) : google(o);
    }
    const SERVICES = { k8s, onepassword, bitwarden, lastpass, hashivault, cyberark, cef, cyberarksyslog: cyberark, beyondinsight, keycloak, authentik, pingone, pingfed, pingadmin, teleport, gitlab, atlassian, zoom, salesforce, zscaler, cloudflare, okta, github, duo, auth0, jumpcloud, box, slack, defender, guardduty, azure, risk, gcp, mailclient, activity };

    // =================================================================================================== which kind
    const NAMES = { k8s: "Kubernetes audit log", onepassword: "1Password events", bitwarden: "Bitwarden events", lastpass: "LastPass report", hashivault: "HashiCorp Vault audit log", cyberark: "CyberArk audit log", cyberarksyslog: "CyberArk audit log", cef: "Password vault log (CEF)", beyondinsight: "BeyondInsight Password Safe records", keycloak: "Keycloak events", authentik: "authentik events", pingone: "PingOne audit activities", pingfed: "PingFederate audit log", pingadmin: "PingFederate administrator log", teleport: "Teleport audit log", gitlab: "GitLab log", atlassian: "Atlassian audit log", zoom: "Zoom sign-in or operation log", salesforce: "Salesforce log", zscaler: "Zscaler admin audit log", cloudflare: "Cloudflare audit log", okta: "Okta system log", github: "GitHub audit log", duo: "Duo log", auth0: "Auth0 log", jumpcloud: "JumpCloud events", box: "Box events", slack: "Slack audit log", defender: "Microsoft Defender export", guardduty: "AWS GuardDuty findings", azure: "Azure monitoring log", activity: "Azure activity log", risk: "Entra ID Protection risk export", gcp: "Google Cloud audit log", mailclient: "Exchange IMAP or POP log", ual: "Microsoft 365 unified audit log", signin: "Entra sign-in log", audit: "Entra audit log", rules: "List of mailbox rules", trace: "Message trace", aws: "AWS CloudTrail log", google: "Google Workspace audit log" };
    function headerKind(names) {
      const has = (...all) => all.every((n) => names.includes(n)), some = (...all) => all.some((n) => names.includes(n));
      if (has("auditdata") && some("creationdate", "recordid", "operation", "operations")) return "ual";
      if (has("dateutc", "ipaddress") && some("username", "user") && some("application", "clientapp", "signinerrorcode")) return "signin";
      if (some("dateutc", "activitydatetime") && some("activitydisplayname", "activity") && some("correlationid", "target1type", "actordisplayname", "actoruserprincipalname", "category")) return "audit";
      if (has("eventtype", "timestamp", "organizationid") || has("logintime", "sourceip", "status") || has("action", "section", "date", "user")) return "salesforce";
      if (has("time", "username", "ipaddress", "action", "data")) return "lastpass";
      if (has("name") && some("redirectto", "forwardto") && some("deletemessage", "movetofolder", "forwardasattachmentto")) return "rules";
      if (has("senderaddress") && some("recipientaddress", "recipientstatus") && some("received", "origintimestamputc", "origintimestamp")) return "trace";
      if (has("senderaddress", "recipientstatus", "messagesubject")) return "trace";
      if (has("date", "ipaddress") && some("event", "eventname") && some("actor", "user") && some("description", "eventdescription")) return "google";
      return "";
    }
    const AZURE_TRAFFIC = /\\?"category\\?"\s*:\s*\\?"(?:ApplicationGatewayAccessLog|ApplicationGatewayFirewallLog|FrontDoorAccessLog|FrontDoorWebApplicationFirewallLog|AppServiceHTTPLogs|NetworkSecurityGroupFlowEvent|FlowLogFlowEvent|AzureFirewallNetworkRule|AzureFirewallApplicationRule|AzureFirewallDnsProxy|AZFWNetworkRule|AZFWApplicationRule|AZFWNatRule|AZFWThreatIntel|AZFWIdpsSignature|AZFWDnsQuery)\\?"/i;
    const AZURE_AUDIT = /\\?"category\\?"\s*:\s*(?:\{[^{}]{0,100}?\\?"value\\?"\s*:\s*)?\\?"(?:\w*SignInLogs|AuditLogs|UserRiskEvents|RiskyUsers|ServicePrincipalRiskEvents|RiskyServicePrincipals|Administrative|Security|Policy|ServiceHealth|Alert|Recommendation|Autoscale|ResourceHealth|Action|Write|Delete|\\w*GraphActivityLogs|kube-audit[\w-]{0,20})\\?"/i;
    function jsonKind(s) {
      const has = (re) => re.test(s);
      const key = (...names) => names.every((n) => new RegExp('\\\\?"' + n + '\\\\?"\\s*:', "i").test(s));
      const some = (...names) => names.some((n) => key(n));
      // Azure's web server, flow and firewall logs are read elsewhere, unless audit records are among them.
      if (has(AZURE_TRAFFIC) && !has(AZURE_AUDIT)) return "";
      if (has(/type\.googleapis\.com\/google\.cloud\.audit\.AuditLog/) || key("protoPayload", "methodName")) return "gcp";
      if (has(/"category"\s*:\s*"(?:\w*SignInLogs|AuditLogs|UserRiskEvents|RiskyUsers|ServicePrincipalRiskEvents|RiskyServicePrincipals)"/i) && key("operationName") && some("resourceId", "tenantId")) return "azure";
      if (has(/"category"\s*:\s*"(?:\w*GraphActivityLogs|kube-audit[\w-]{0,20})"/i) && key("operationName") && some("resourceId", "tenantId")) return "azure";
      if (some("resourceId") && key("operationName") && some("callerIpAddress", "eventTimestamp", "correlationId") && has(/"resourceId"\s*:\s*"\/(?:subscriptions|SUBSCRIPTIONS|providers\/Microsoft)/i) && some("category", "eventTimestamp")) return "azure";
      // A record that only holds another one as words is an export of a log system: the lines in it are read instead.
      const audit = has(/"(?:message|original|_raw)"\s*:\s*"\s*(?:\{\s*\\"|<\d+>|CEF:0)/) ? "" : auditKind(key, some, has);
      if (audit) return audit;
      if (key("riskEventType") && some("userPrincipalName", "userDisplayName")) return "risk";
      if (has(/"@odata\.type"\s*:\s*"#microsoft\.graph\.security\.(?:alert|incident)"/i) || key("providerAlertId", "serviceSource") || key("incidentWebUrl") || has(/"category"\s*:\s*"AdvancedHunting-/)) return "defender";
      if (key("schemaVersion", "accountId", "severity", "resource", "service")) return "guardduty";
      if (key("eventType", "published", "actor") && some("legacyEventType", "displayMessage", "authenticationContext")) return "okta";
      if (has(/"action"\s*:\s*"[a-z_]+\.[a-z_.]+"/) && key("actor") && some("actor_id", "_document_id", "org_id", "business", "actor_location", "org", "repo") && some("created_at", "@timestamp")) return "github";
      if (key("access_device", "result") && some("auth_device", "txid") || key("isotimestamp", "action", "username") || key("activity_id", "actor", "action") || key("sekey", "surfaced_timestamp") || key("sekey", "bypass_status_enabled")) return "duo";
      if (key("log_id", "type", "date") && !has(/"(?:message|original|_raw)"\s*:\s*"\s*\{\s*\\"/)) return "auth0";
      if (key("event_type", "initiated_by") && some("client_ip", "service", "organization") || key("event_type", "organization", "timestamp", "client_ip")) return "jumpcloud";
      if (key("event_type", "created_by", "event_id", "created_at")) return "box";
      if (key("date_create", "action", "actor") && some("context", "entity")) return "slack";
      if (key("applicationName", "actor", "events") && some("time")) return "google";
      if (has(/"cloudtrailevent"\s*:/i) || has(/"eventtime"\s*:/i) && has(/"eventsource"\s*:/i) && has(/"eventname"\s*:/i) && has(/"(?:useridentity|awsregion)"\s*:/i)) return "aws";
      if (has(/admin#reports#activit/i)) return "google";
      if (has(/"auditdata"\s*:/i) || has(/"operation"\s*:/i) && has(/"creationtime"\s*:/i) && has(/"(?:workload|recordtype|organizationid)"\s*:/i)) return "ual";
      if (has(/"activitydisplayname"\s*:/i) && has(/"activitydatetime"\s*:/i)) return "audit";
      if (has(/"createddatetime"\s*:/i) && has(/"userprincipalname"\s*:/i) && has(/"ipaddress"\s*:/i) && has(/"(?:appdisplayname|clientappused|appid)"\s*:/i)) return "signin";
      if (has(/"(?:redirectto|forwardto)"\s*:/i) && has(/"(?:deletemessage|movetofolder)"\s*:/i) && has(/"name"\s*:/i)) return "rules";
      if (has(/"senderaddress"\s*:/i) && has(/"recipientaddress"\s*:/i) && has(/"received"\s*:/i)) return "trace";
      return "";
    }
    function csvLine(line, sep) {
      const out = [];
      for (let i = 0; i <= line.length && out.length < 400;) {
        if (line.charCodeAt(i) !== 34) { let e = line.indexOf(sep, i); if (e < 0) e = line.length; out.push(line.slice(i, e)); i = e + 1; continue; }
        let e = i + 1, part = "";
        for (;;) {
          const k = line.indexOf('"', e);
          if (k < 0) { part += line.slice(e); e = line.length; break; }
          part += line.slice(e, k);
          if (line.charCodeAt(k + 1) !== 34) { e = k + 1; break; }
          part += '"'; e = k + 2;
        }
        let next = line.indexOf(sep, e);
        if (next < 0) next = line.length;
        out.push(part + line.slice(e, next));
        i = next + 1;
      }
      return out;
    }
    // What an export is, from its first 64 KB, as text.
    function recognise(s) {
      s = s.replace(/^\uFEFF/, "");
      const first = s.search(/\S/);
      if (first < 0) return null;
      if (s[first] === "{" || s[first] === "[") {
        const kind = jsonKind(s);
        if (!kind) return null;
        if (s[first] === "[") return { kind, shape: "array" };
        const wrap = /^\s*\{(?:[^{}\[\]]|\{[^{}\[\]]{0,500}\}){0,2000}?("response"\s*:\s*\{[^{}\[\]]{0,500}?)?"(?:records|value|events|items|entries|logs|authlogs|findings|response|entities(?=")|(?:results|data|activity_logs|operation_logs)(?="\s*:\s*\[\s*[{\]]))"\s*:\s*\[/i.exec(s);
        if (wrap) return { kind, shape: "wrapped", depth: wrap[1] ? 3 : 2 };
        // One record a line, when the first line is a whole one.
        const end = s.indexOf("\n", first);
        if (end > 0 && json(s.slice(first, end).trim().replace(/,$/, ""))) return { kind, shape: "lines" };
        return { kind, shape: "loose" };
      }
      const lined = textKind(s);
      if (lined) return { kind: lined, shape: "text" };
      if (/^#Software: Microsoft Exchange Server/i.test(s)) {
        const fields = /^#Fields:\s*(.+)$/im.exec(s.slice(0, 4000)), names = fields ? fields[1].trim().split(",").map(bareKey) : [];
        if (names.includes("eventid") && names.includes("senderaddress") && names.includes("recipientaddress")) return { kind: "trace", shape: "csv", sep: "," };
        if (names.includes("seqnumber") && names.includes("cip") && names.includes("command")) return { kind: "mailclient", shape: "csv", sep: "," };
        return null;
      }
      for (const line of s.split("\n", 6)) {
        const l = line.replace(/\r$/, "");
        if (!l.trim() || l[0] === "#") continue;
        for (const sep of [",", ";", "\t"]) {
          if (l.indexOf(sep) < 0) continue;
          const names = csvLine(l, sep).map(bareKey), kind = headerKind(names);
          if (kind) return { kind, shape: "csv", sep };
        }
        return null;
      }
      return null;
    }

    // =================================================================================================== cutting
    // Records out of pieces of any size, without holding the file. on(bytes of one record, where it starts).
    function cutter(shape, sep, on, broken, depth) {
      const csv = shape === "csv", lines = shape === "lines", delimiter = sep ? sep.charCodeAt(0) : 44;
      let buf = new Uint8Array(1 << 16), have = 0, base = 0, p = 0, start = csv || lines ? 0 : -1;
      let inside = false, escaped = false, quote = false, stack = [];
      const reset = () => { inside = escaped = quote = false; stack = []; };
      const recordDepth = () => (shape === "wrapped" ? stack.length === depth && stack[depth - 1] === 91 : !stack.length || (stack.length === 1 && stack[0] === 91));
      function emit(a, b) { if (b > a) on(buf.subarray(a, b), base + a); }
      function overflow() {
        broken();
        const e = buf.subarray(0, have).indexOf(10, start);
        if (e < 0 || !(csv || lines)) { start = csv || lines ? p : -1; } else { start = e + 1; p = e + 1; }
        reset();
      }
      // JSON comes by the gigabyte, so what is needed for each byte of it is kept at hand.
      function scanJson() {
        const bytes = buf, end = have, limit = () => (start < 0 ? end : start + MOST.record);
        let at = p, text = inside, skip = escaped, most = limit();
        while (at < end) {
          const c = bytes[at++];
          if (text) {
            if (skip) skip = false;
            else if (c === 34) text = false;
            else if (c === 92) skip = true;
          } else if (c === 34) text = true;
          else if (c === 123 || c === 91) {
            if (c === 123 && start < 0 && recordDepth()) { start = at - 1; most = limit(); }
            if (stack.length < 200) stack.push(c);
          } else if (c === 125 || c === 93) {
            stack.pop();
            if (c === 125 && start >= 0 && recordDepth()) { emit(start, at); start = -1; most = end; }
          }
          if (at > most) { p = at; overflow(); text = skip = false; most = end; }
        }
        p = at; inside = text; escaped = skip;
      }
      function scan() {
        if (!csv && !lines) { scanJson(); return; }
        while (p < have) {
          const c = buf[p];
          if (csv) {
            if (inside) {
              if (quote) {
                quote = false;
                if (c === 34) { p++; continue; }
                // After the quote that ends a value comes the next value or the next line. Anything else means a quote was
                // never closed: the line it is on is left out, so that it does not take the ones after it along.
                if (c !== delimiter && c !== 10 && c !== 13) { overflow(); continue; }
                inside = false;
                continue;
              }
              if (c === 34) quote = true;
            } else if (c === 34 && (p === start || buf[p - 1] === delimiter)) inside = true;
            else if (c === 10) { emit(start, p); start = p + 1; }
          } else if (c === 10) { emit(start, p); start = p + 1; }
          p++;
          if (start >= 0 && p - start > MOST.record) {
            if (lines) { broken(); const e = buf.subarray(0, have).indexOf(10, p); if (e < 0) { start = p; } else { start = p = e + 1; } } else overflow();
          }
        }
      }
      function compact() {
        const keep = start >= 0 ? Math.min(start, p) : p;
        // One byte before stays, to know what a quote at the start of the rest follows.
        const from = Math.max(0, keep - 1);
        if (!from) return;
        buf.copyWithin(0, from, have);
        have -= from; base += from; p -= from;
        if (start >= 0) start -= from;
      }
      return {
        push(b) {
          for (let i = 0; i < b.length; i += MOST.block) {
            const piece = b.subarray(i, i + MOST.block);
            if (have + piece.length > buf.length) { const next = new Uint8Array(Math.max(buf.length * 2, have + piece.length)); next.set(buf.subarray(0, have)); buf = next; }
            buf.set(piece, have);
            have += piece.length;
            scan();
            compact();
          }
        },
        end() {
          // A quote that is never closed would swallow the rest, so the line it is on is left out and the rest read.
          for (let i = 0; csv && inside && !quote && i < MOST.retries; i++) { overflow(); scan(); }
          if (start >= 0 && start < have) {
            if ((csv && (!inside || quote)) || lines) emit(start, have);
            else broken();
          }
        },
      };
    }
    function widths(b) {
      const bom = b[0] === 0xff && b[1] === 0xfe ? "utf-16le" : b[0] === 0xfe && b[1] === 0xff ? "utf-16be" : "";
      if (bom) return bom;
      const n = Math.min(b.length, 512) & ~1;
      let odd = 0, even = 0;
      for (let i = 0; i < n; i += 2) { if (!b[i]) even++; if (!b[i + 1]) odd++; }
      return n >= 16 && odd > n * 0.4 && !even ? "utf-16le" : n >= 16 && even > n * 0.4 && !odd ? "utf-16be" : "";
    }
    const headText = (bytes) => { const head = bytes.subarray(0, MOST.head), w = widths(head); return new TextDecoder(w || "utf-8").decode(head); };
    function mine(head) { return !!(head && head.length && recognise(headText(head))); }

    // Takes pieces, finds the records and hands on each as it was written: on(parsed object, offset, length, number).
    function records(on) {
      const utf8 = new TextDecoder("utf-8"), encoder = new TextEncoder();
      let held = [], have = 0, cut_ = null, dead = false, wide = null, found = null, was = null, header = null, number = 0;
      const state = { odd: 0, broken: 0 };
      function one(bytes, offset) {
        let s = utf8.decode(bytes);
        if (found.shape === "csv") {
          s = s.replace(/\r$/, "").replace(/^\uFEFF/, "");
          if (!s.trim()) return;
          if (s[0] === "#") { if (/^#Fields:/i.test(s)) header = s.slice(8).trim().split(","); return; }
          if (!header) { header = csvLine(s, found.sep); return; }
          const f = csvLine(s, found.sep);
          number++;
          if (f.length < 2) { state.odd++; return; }
          const o = {};
          for (let i = 0; i < header.length; i++) if (header[i] && f[i] !== undefined) o[header[i]] = f[i];
          on(o, offset, bytes.length, number);
        } else {
          if (found.shape === "text") {
            const line = TEXTS[found.kind](s.replace(/\r$/, ""));
            if (line) { number++; on(line, offset, bytes.length, number); }
            return;
          }
          if (found.shape === "lines") { s = s.trim().replace(/^\uFEFF/, "").replace(/,$/, ""); if (!s || s === "[" || s === "]") return; }
          const o = json(s);
          number++;
          if (!o || typeof o !== "object") { state.odd++; return; }
          on(o, offset, bytes.length, number);
        }
      }
      const pass = (b) => cut_.push(wide ? encoder.encode(wide.decode(b, { stream: true })) : b);
      function begin() {
        let head = held.length === 1 ? held[0] : new Uint8Array(have);
        if (held.length !== 1) { let at = 0; for (const b of held) { head.set(b, at); at += b.length; } }
        held = [];
        const w = widths(head);
        if (w) wide = new TextDecoder(w);
        found = recognise(headText(head));
        if (!found) { dead = true; return; }
        cut_ = cutter(found.shape === "loose" ? "array" : found.shape === "text" ? "lines" : found.shape, found.sep, one, () => state.broken++, found.depth);
        pass(head);
      }
      return {
        push(b) {
          if (dead || !b || !b.length) return;
          if (cut_) { pass(b); return; }
          held.push(b.slice());
          have += b.length;
          if (have >= MOST.head) begin();
        },
        next() {
          if (!cut_ && !dead && have) begin();
          if (cut_) { cut_.end(); was = found; }
          held = []; have = 0; cut_ = null; dead = false; wide = header = found = null;
          return number;
        },
        end() {
          if (!cut_ && !dead && have) begin();
          if (cut_) { cut_.end(); was = found; }
          if (!was) return null;
          return { kind: was.kind, shape: was.shape, header, odd: state.odd + state.broken };
        },
      };
    }

    // =================================================================================================== counting
    function analysis() {
      const calls = new Map(), accounts = new Map(), ips = new Map(), domains = new Set(), countries = new Map(), apps = new Map(), actions = [], mailDomains = new Map();
      let n = 0, from = 0, to = 0, skipped = false, failedActions = 0;
      const bump = (map, key, by, most) => { if (map.has(key)) map.set(key, map.get(key) + by); else if (map.size < (most || 2000)) map.set(key, by); };
      function accountOf(name) {
        let a = accounts.get(name);
        if (!a) {
          if (accounts.size >= MOST.accounts) { skipped = true; return null; }
          accounts.set(name, (a = { name, first: 0, ips: new Map(), travel: new Map(), mfa: [], secrets: new Map(), graph: new Map(), starts: new Map(), refused: new Map(), asked: new Map(), reads: new Map(), readFirst: 0, readApps: new Map(), down: new Map(), gone: new Map(), sent: new Map() }));
        }
        return a;
      }
      function ipOf(name) {
        let x = ips.get(name);
        if (!x) {
          if (ips.size >= MOST.ips) { skipped = true; return null; }
          ips.set(name, (x = { name, n: 0, first: 0, last: 0, users: new Set(), signIns: 0, ordinary: new Set(), countries: new Set(), ops: new Set() }));
        }
        return x;
      }
      // One account at one address.
      function pairOf(a, ip) {
        let p = a.ips.get(ip);
        if (!p) {
          if (a.ips.size >= 3000) { skipped = true; return null; }
          a.ips.set(ip, (p = { ip, first: 0, last: 0, ok: 0, okFirst: 0, browser: 0, fails: [], oks: [], tools: new Map(), legacy: null, device: null, plainDevice: 0, risky: null }));
        }
        return p;
      }
      const span = (x, t) => { if (!x.first || t < x.first) x.first = t; if (t > x.last) x.last = t; };
      const tally = (box, t, line, more) => { if (!box) box = { n: 0, first: 0, last: 0, line, more: more || "" }; box.n++; span(box, t); return box; };
      // Records by day or by hour, with where they came from.
      function bucket(map, key, t, ip, sync, line, items) {
        let b = map.get(key);
        if (!b) { if (map.size >= 20000) return; map.set(key, (b = { n: 0, first: 0, last: 0, sync: 0, line, ips: new Map() })); }
        b.n += items || 1;
        if (sync) b.sync++;
        span(b, t);
        if (ip) bump(b.ips, ip, items || 1, 50);
      }

      const DOWNLOADS = /^(?:filedownloaded|filesyncdownloadedfull)$/i;
      const DELETES = /^(?:filedeleted|filerecycled|filedeletedfirststagerecyclebin|filedeletedsecondstagerecyclebin|folderrecycled|folderdeleted|softdelete|harddelete|movetodeleteditems)$/i;
      const SENDS = /^(?:send|sendas|sendonbehalf)$/i;
      // Operations that can be a matter of their own.
      const MATTERS = /^(?:searchcreated|searchstarted|searchqueryperformed_ediscovery|searchexported|searchexportdownloaded|viewedsearchexported|searchpreviewed|addmailboxpermissions|add-mailboxpermission|anonymouslinkcreated|companylinkcreated)$/i;
      function act(r) { if (actions.length < MOST.actions) actions.push(r); else skipped = true; }
      // One hour of one account: ``things`` is what it was about.
      function hourly(map, key, t, r, line, thing, app) {
        let b = map.get(key);
        if (!b) { if (map.size >= 3000) return null; map.set(key, (b = { n: 0, bad: 0, denied: 0, first: 0, last: 0, line, ip: r.ip, app: app || r.app, appid: r.appid, things: new Set(), more: new Map() })); }
        b.n++;
        if (r.ip) bump(b.from || (b.from = new Map()), r.ip, 1, 50);
        if (r.failed || r.result === "Failure") b.bad++;
        if (DENIED.test(r.result)) b.denied++;
        span(b, t);
        if (thing && b.things.size < 2000) b.things.add(thing);
        return b;
      }
      // What AWS's own records count towards: machines started, secrets read, things asked for and refused.
      function aws(a, r, line) {
        const t = r.t, req = r.req, hour = Math.floor(t / 3600), here = r.ip + " " + hour;
        if (r.op === "RunInstances") started(a, r, line, r.region, text(req.instancetype));
        const which = r.failed || r.service ? "" : r.op === "GetSecretValue" ? text(req.secretid) : r.op === "GetParameter" && req.withdecryption === true ? text(req.name) : "";
        const several = r.failed || r.service ? [] : r.op === "BatchGetSecretValue" ? req.secretidlist : r.op === "GetParameters" && req.withdecryption === true ? req.names : [];
        for (const one of [which, ...(Array.isArray(several) ? several.slice(0, 50) : [])]) if (one) hourly(a.secrets, String(hour), t, r, line, tidy(str(one).split(":secret:").pop(), 200), "AWS");
        if (r.op === "GetPasswordData" || (r.op === "DescribeInstanceAttribute" && /userdata/i.test(text(req.attribute)))) hourly(a.asked, here, t, r, line, text(req.instanceid));
        if (r.failed && r.ip && DENIED.test(r.result)) hourly(a.refused, here, t, r, line, r.op);
      }
      function started(a, r, line, region, size_) {
        const b = r.service ? null : hourly(a.starts, r.ip + " " + Math.floor(r.t / 3600), r.t, r, line, region);
        if (b && size_ && (b.more.has(size_) || b.more.size < 200)) b.more.set(size_, (b.more.get(size_) || 0) + 1);
      }

      function see(r, line) {
        if (!r.companion) n++;
        r.line = line;
        const t = r.t;
        if (t) { if (t < from || !from) from = t; if (t > to) to = t; }
        if (r.type === "listed") { if (domainOf(r.who)) domains.add(domainOf(r.who)); act(r); return; }
        const inside = r.ip && INSIDE.test(r.ip);
        const x = r.ip && !inside ? ipOf(r.ip) : null;
        if (x) { if (!r.companion) x.n++; if (t) span(x, t); }
        const failedSignIn = r.type === "signin" && r.code !== 0;
        if (r.type === "mail") {
          // Every message of a trace has the company on one side, so its domain is the one seen most.
          for (const d of new Set([r.who, ...r.to].map(domainOf))) if (d) bump(mailDomains, d, 1, 20000);
          const a = accountOf(r.who);
          if (a) { bucket(a.sent, Math.floor(t / 3600), t, r.ip, false, line, 1); const b = a.sent.get(Math.floor(t / 3600)); if (b) { b.to = b.to || new Set(); for (const m of r.to) if (b.to.size < 2000) b.to.add(m); } }
          return;
        }
        const name = r.type === "rule" || r.type === "read" ? r.who : r.owner && SENDS.test(r.op) ? r.owner : r.who;
        if (!name) { if (r.type === "note" && r.matter) act(r); return; }
        if (!failedSignIn && domainOf(name) && !/#ext#/i.test(name) && r.type !== "google") domains.add(domainOf(name));
        const a = accountOf(name);
        if (!a) return;
        if (t && (!a.first || t < a.first) && !failedSignIn) a.first = t;
        if (x) { x.users.add(name); if (x.ops.size < 8) x.ops.add(r.type === "signin" ? "sign-ins" : r.type === "read" ? "mail read" : "actions"); if (r.country) x.countries.add(r.country); }

        if (r.country && r.type === "note" && x) x.countries.add(r.country);
        if (r.type === "signin" || (r.type === "google" && (r.kind === "signin-ok" || r.kind === "signin-bad"))) {
          const code = r.type === "google" ? (r.kind === "signin-ok" ? 0 : 50126) : r.code;
          if (r.country) bump(countries, r.country + (code === 0 ? "" : " (failed)"), 1);
          if (r.app && code === 0) bump(apps, r.app, 1);
          const p = r.ip ? pairOf(a, r.ip) : null;
          if (!p) return;
          span(p, t);
          if (x) x.signIns++;
          const tool = program(r.ua);
          if (WRONG.has(code)) { if (p.fails.length < MOST.times) p.fails.push(t, line); if (tool) p.tools.set(tool, p.tools.get(tool) || null); return; }
          if (code === 500121) { if (a.mfa.length < MOST.times) a.mfa.push([t, r.ip, line]); return; }
          if (RIGHT.has(code)) { p.right = tally(p.right, t, line); return; }
          if (code !== 0) return;
          p.ok++;
          if (!p.okFirst || t < p.okFirst) p.okFirst = t;
          if (p.oks.length < MOST.times) p.oks.push(t, line);
          if (tool) { let box = p.tools.get(tool); box = tally(box, t, line, r.ua); p.tools.set(tool, box); }
          else if (!r.device && !r.legacy) { p.browser++; if (x) x.ordinary.add(name); }
          if (r.legacy) p.legacy = tally(p.legacy, t, line, r.client || r.ua);
          if (r.device) p.device = tally(p.device, t, line, r.app); else p.plainDevice++;
          if (r.risk === "high" || r.risk === "medium") { const settled = /dismissed|remediated|confirmedsafe/.test(r.state); if (!p.risky || (!settled && p.risky.settled) || (r.risk === "high" && p.risky.more !== "high")) p.risky = Object.assign(tally(p.risky, t, line, r.risk), { more: r.risk, settled }); else tally(p.risky, t, line); }
          if (r.interactive && r.country && r.country.length < 41 && a.travel.size < 5000) { const key = r.country + " " + Math.floor(t / 3600); if (!a.travel.has(key)) a.travel.set(key, [t, r.country, r.lat, r.lon, r.ip, line]); }
          return;
        }

        if (r.type === "api") {
          if (!r.ip) return;
          let c = calls.get(r.ip);
          if (!c && calls.size < 3000) calls.set(r.ip, (c = { no: [], yes: [] }));
          const list_ = c && (r.denied ? c.no : c.yes);
          if (list_ && list_.length < MOST.times) list_.push([t, name, line, r.app]);
          return;
        }
        if (r.type === "secret" || r.type === "graph") {
          const map = r.type === "secret" ? a.secrets : a.graph, key = (r.type === "graph" ? r.appid + " " : "") + Math.floor(t / 3600);
          hourly(map, key, t, r, line, r.object || r.thing);
          return;
        }

        const p = r.ip ? pairOf(a, r.ip) : null;
        if (p) span(p, t);
        if (r.start) started(a, r, line, r.start.region, r.start.size);
        if (r.result === "Failure") { if (r.type === "change" || r.type === "command") failedActions++; if (r.type !== "aws" && r.type !== "note") return; }
        if (r.type === "read") {
          const key = r.ip + "\n" + r.appid;
          let m = a.reads.get(key);
          if (!m && a.reads.size < 3000) a.reads.set(key, (m = { ip: r.ip, appid: r.appid, app: r.app, ua: r.ua, n: 0, items: 0, sync: 0, first: 0, last: 0, line }));
          if (m) { m.n++; m.items += r.items; if (r.sync) m.sync++; span(m, t); }
          if (!a.readFirst || t < a.readFirst) a.readFirst = t;
          return;
        }
        if (r.type === "action") {
          const op = r.op.toLowerCase();
          if (DOWNLOADS.test(op)) bucket(a.down, Math.floor(t / 86400), t, r.ip, op === "filesyncdownloadedfull", line, 1);
          else if (DELETES.test(op)) bucket(a.gone, Math.floor(t / 86400), t, r.ip, /secondstage|harddelete/.test(op), line, r.items);
          else if (SENDS.test(op)) bucket(a.sent, Math.floor(t / 3600), t, r.ip, false, line, 1);
          else if (MATTERS.test(op)) act(r);
          return;
        }
        if (r.type === "note") { if (r.matter) act(r); return; }
        // A sign-in to AWS's own console is one like any other, so guessing there is told the same way.
        if (r.type === "aws" && r.op === "ConsoleLogin" && p) {
          if (r.failed) { if (p.fails.length < MOST.times) p.fails.push(t, line); }
          else { p.ok++; if (!p.okFirst || t < p.okFirst) p.okFirst = t; if (p.oks.length < MOST.times) p.oks.push(t, line); }
        }
        if (r.type === "aws") { aws(a, r, line); if (AWS_ACTS.test(r.op) || r.identity === "Root") act(r); return; }
        act(r);
      }

      // ---- what it comes to
      function finish(file, kind, modified) {
        const events = new Map(), suspects = new Map(), lists = [], notes = [];
        const RANK = { low: 0, medium: 1, high: 2 };
        const at = (line) => `${file}, record ${count(line || 1)}`;
        const outside = (address_) => { const d = domainOf(address_); return !!d && domains.size > 0 && !domains.has(d); };
        // One event for each matter. More records of the same one only make it longer and, when worse, louder.
        function tell(key, e) {
          if (!(e.t > 0)) return;
          const had = events.get(key);
          const ev = { t: e.t, first: e.first || e.t, kind: e.kind, what: e.what, who: e.who || "", host: e.host || "", path: "", detail: show(e.detail, 600), count: e.count || 1, sign: e.sign, level: e.level, from: at(e.line) };
          if (!had) { events.set(key, ev); return; }
          const worse = RANK[ev.level] > RANK[had.level] || (ev.level === had.level && ev.t >= had.t);
          const first = Math.min(had.first, ev.first), last = Math.max(had.t, ev.t), total = had.count + ev.count;
          if (worse) Object.assign(had, ev);
          had.first = first; had.t = last; had.count = total;
        }
        const suspect = (ip, why, who) => { if (ip && !INSIDE.test(ip) && !suspects.has(ip)) suspects.set(ip, { why, who }); };
        const known = (a, ip) => { const x = ips.get(ip), p = a.ips.get(ip); return (x && x.ordinary.size >= 2) || (p && p.browser > 0); };

        // Within an hour, how many: the first time at which there were `most`, or 0.
        function reached(times, most) {
          for (let i = most - 1; i < times.length; i++) if (times[i] - times[i - most + 1] <= 3600) return times[i];
          return 0;
        }

        const busiest = [...mailDomains].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1))[0];
        if (busiest && !domains.size) domains.add(busiest[0]);

        // ---- sign-ins. Password spray first: it is one matter over many accounts.
        const sprays = new Map();
        for (const a of accounts.values()) for (const p of a.ips.values()) {
          if (!p.fails.length || INSIDE.test(p.ip)) continue;
          const tool = [...p.tools.keys()][0] || "";
          const key = tool && tool !== "BAV2ROPC" ? tool : p.ip;
          let s = sprays.get(key);
          if (!s) sprays.set(key, (s = { key, tool: tool && tool !== "BAV2ROPC" ? tool : "", tries: [], ips: new Set() }));
          s.ips.add(p.ip);
          for (let i = 0; i < p.fails.length && s.tries.length < 200000; i += 2) s.tries.push([p.fails[i], a.name, p.fails[i + 1]]);
        }
        for (const s of sprays.values()) {
          s.tries.sort((x, y) => x[0] - y[0] || (x[1] < y[1] ? -1 : 1));
          // Eight accounts or more inside one hour.
          const inHour = new Map();
          let start = 0, spread = false;
          for (const [t, who] of s.tries) {
            inHour.set(who, (inHour.get(who) || 0) + 1);
            while (t - s.tries[start][0] > 3600) { const w = s.tries[start++][1]; const k = inHour.get(w) - 1; if (k) inHour.set(w, k); else inHour.delete(w); }
            if (inHour.size >= 8) { spread = true; break; }
          }
          if (!spread) continue;
          const targets = new Set(s.tries.map((x) => x[1])), hit = [], right = [];
          let good = 0;
          for (const a of accounts.values()) for (const ip of s.ips) {
            const p = a.ips.get(ip);
            if (!p) continue;
            good += p.ok;
            if (p.ok && p.oks.length && targets.has(a.name)) { for (let i = 0; i < p.oks.length; i += 2) if (p.oks[i] >= s.tries[0][0]) { hit.push([a.name, ip]); break; } }
            if (p.right && targets.has(a.name)) right.push(a.name);
          }
          // An office where many people mistype has far more sign-ins that work than ones that do not, or most of those
          // who mistyped get in from that very address. A spray gets into few of the accounts it tries.
          if (good > s.tries.length || new Set(hit.map((h) => h[0])).size * 2 >= targets.size) continue;
          const host = s.ips.size === 1 ? [...s.ips][0] : "";
          for (const [who, ip] of hit) suspect(ip, "tried passwords on many accounts", who);
          if (!hit.length) for (const ip of s.ips) suspect(ip, "tried passwords on many accounts", "");
          tell("spray " + s.key, { t: s.tries[s.tries.length - 1][0], first: s.tries[0][0], line: s.tries[0][2], kind: "cloud-spray", sign: "password-spray", host, who: hit.length ? hit[0][0] : "", count: s.tries.length, level: hit.length ? "high" : "medium",
            what: hit.length ? "One password tried on many accounts, and one let it in" : "One password tried on many accounts",
            detail: `${plural(s.tries.length, "wrong password")} for ${plural(targets.size, "account")} from ${s.ips.size === 1 ? "one address" : plural(s.ips.size, "address", "addresses")}${s.tool ? " by the program " + s.tool : ""}` +
              (hit.length ? `. Signed in afterwards: ${[...new Set(hit.map((h) => h[0]))].slice(0, 5).join(", ")}` : right.length ? `. The password was right for ${[...new Set(right)].slice(0, 5).join(", ")}, and a second check stopped it` : ". No sign-in from there is in this log") });
        }

        for (const a of accounts.values()) {
          for (const p of a.ips.values()) {
            if (!p.ok) continue;
            const x = ips.get(p.ip), office = x && x.ordinary.size >= 2;
            // Guessing at one account.
            if (p.fails.length >= 20) {
              const fails = [];
              for (let i = 0; i < p.fails.length; i += 2) fails.push(p.fails[i]);
              fails.sort((m, k) => m - k);
              const tenth = reached(fails, 10);
              let after = 0, line = 0;
              for (let i = 0; tenth && i < p.oks.length; i += 2) if (p.oks[i] >= tenth && p.oks[i] - tenth <= 7200 && (!after || p.oks[i] < after)) { after = p.oks[i]; line = p.oks[i + 1]; }
              if (after) {
                const before = p.okFirst < fails[0] || office;
                if (!before) suspect(p.ip, "guessed a password", a.name);
                tell("guess " + a.name + p.ip, { t: after, first: fails[0], line, kind: "cloud-guessed", sign: "password-guessed", who: a.name, host: p.ip, count: fails.length, level: before ? "low" : "high", what: before ? "Many wrong passwords, then a sign-in from a known address" : "Many wrong passwords, then a sign-in",
                  detail: `${plural(fails.length, "wrong password")} and then a sign-in that worked, at ${stamp(after)}` + (before ? ". This address had signed in before, so it may be a device with an old password" : ". The account had not signed in from this address before") });
              }
            }
            for (const [tool, box] of p.tools) {
              if (!box) continue;
              const bav = tool === "BAV2ROPC", level = office ? "low" : bav ? "medium" : p.browser > 0 ? "low" : "high";
              if (level !== "low") suspect(p.ip, "signed in with a program and not a browser", a.name);
              tell("tool " + a.name + p.ip + tool, { t: box.last, first: box.first, line: box.line, kind: "cloud-program", sign: bav ? "old-mail-login" : "program-sign-in", who: a.name, host: p.ip, count: box.n, level, what: bav ? "Signed in the old way, with only a password (BAV2ROPC)" : "Signed in by a program and not a browser",
                detail: `The sign-in says it was made by ${tool}. ${bav ? "That is how old mail protocols sign in, and they ask for no second check" : "Phishing kits and tools that take over accounts sign in like this, and so do some programs a company writes"}. ${tidy(box.more, 160)}` });
            }
            if (p.legacy && !p.tools.get("BAV2ROPC")) {
              tell("legacy " + a.name + p.ip, { t: p.legacy.last, first: p.legacy.first, line: p.legacy.line, kind: "cloud-legacy", sign: "legacy-protocol", who: a.name, host: p.ip, count: p.legacy.n, level: suspects.has(p.ip) ? "medium" : "low", what: "Signed in by an old mail protocol",
                detail: `By ${tidy(p.legacy.more, 80)}. Old protocols ask for no second check. Printers and old mail programs use them too` });
            }
            if (p.device) {
              // Used before from here in the usual way, by this account or by others: a tool or a meeting room screen.
              const usual = p.plainDevice > 0 || (x && x.ordinary.size >= 1);
              if (!usual) suspect(p.ip, "signed in with a device code", a.name);
              tell("device " + a.name + p.ip, { t: p.device.last, first: p.device.first, line: p.device.line, kind: "cloud-device-code", sign: "device-code", who: a.name, host: p.ip, count: p.device.n, level: usual ? "low" : "high", what: "Signed in with a device code",
                detail: `To ${p.device.more || "an application"}. A code is typed on one machine and lets another one in. A common trick is to send somebody a code to type` + (usual ? ". This address is also used in the ordinary way" : ". Nothing else here was done from this address in the ordinary way") });
            }
            if (p.risky) {
              const loud = !p.risky.settled && p.risky.more === "high", level = p.risky.settled ? "low" : "medium";
              if (loud) suspect(p.ip, "was marked as a high risk by Microsoft", a.name);
              tell("risk " + a.name + p.ip, { t: p.risky.last, first: p.risky.first, line: p.risky.line, kind: "cloud-risky", sign: "risky-sign-in", who: a.name, host: p.ip, count: p.risky.n, level: loud ? "high" : level, what: "Sign-in that Microsoft marked as risky",
                detail: `Risk ${p.risky.more}${p.risky.settled ? ", and later marked as dealt with or safe" : ""}. The mark is Microsoft's own guess from the address and the way of signing in` });
            }
          }
          // Second check asked again and again.
          if (a.mfa.length >= 5) {
            a.mfa.sort((m, k) => m[0] - k[0]);
            const fifth = reached(a.mfa.map((m) => m[0]), 5);
            if (fifth) {
              // Only a sign-in from an address that asked counts. One from elsewhere is how the owner looks.
              const asked = new Set(a.mfa.map((m) => m[1]));
              let after = null, other = null;
              for (const p of a.ips.values()) for (let i = 0; i < p.oks.length; i += 2) {
                if (p.oks[i] < fifth || p.oks[i] - fifth > 3600) continue;
                if (asked.has(p.ip)) { if (!after || p.oks[i] < after[0]) after = [p.oks[i], p.ip]; }
                else if (!other || p.oks[i] < other[0]) other = [p.oks[i], p.ip];
              }
              const ip = after ? after[1] : a.mfa[a.mfa.length - 1][1];
              if (after && !known(a, ip)) suspect(ip, "got in after many refused second checks", a.name);
              tell("push " + a.name, { t: after ? after[0] : a.mfa[a.mfa.length - 1][0], first: a.mfa[0][0], line: a.mfa[0][2], kind: "cloud-mfa-push", sign: "mfa-push", who: a.name, host: ip, count: a.mfa.length, level: after ? "high" : "medium", what: after ? "Second check refused many times, then a sign-in" : "Second check refused many times",
                detail: `${plural(a.mfa.length, "time")} the password was right and the second check failed. Somebody who has the password can ask again and again until the owner says yes` + (!after && other ? `. Within the hour the account signed in from another address, ${other[1]}, and not from one that asked: that is how the owner signing in looks` : "") });
            }
          }
          // Two countries faster than anybody travels.
          const seenAt = [...a.travel.values()].sort((m, k) => m[0] - k[0] || (m[1] < k[1] ? -1 : 1));
          let jumps = 0, sample = null;
          for (let i = 1; i < seenAt.length; i++) {
            const [t1, c1, la1, lo1] = seenAt[i - 1], [t2, c2, la2, lo2, ip2, line] = seenAt[i];
            if (c1 === c2) continue;
            let far = t2 - t1 < 3600;
            if (la1 !== null && la2 !== null) {
              const rad = Math.PI / 180, h = Math.sin((la2 - la1) * rad / 2) ** 2 + Math.cos(la1 * rad) * Math.cos(la2 * rad) * Math.sin((lo2 - lo1) * rad / 2) ** 2;
              const km = 12742 * Math.asin(Math.min(1, Math.sqrt(h)));
              far = km > 1000 && km / Math.max((t2 - t1) / 3600, 0.02) > 900;
            }
            if (far) { jumps++; if (!sample) sample = { t: t2, first: t1, ip: ip2, line, c1, c2 }; }
          }
          if (sample) tell("travel " + a.name, { t: sample.t, first: sample.first, line: sample.line, kind: "cloud-travel", sign: "two-countries", who: a.name, host: sample.ip, count: jumps, level: "low", what: "Signed in from two countries too close together to travel",
            detail: `${sample.c1} and then ${sample.c2}, ${Math.max(1, Math.round((sample.t - sample.first) / 60))} minutes later. A VPN, a mobile network or a cloud service does this too` });
        }

        // ---- things somebody did. Which address they came from can make them louder.
        const created = new Map();
        for (const r of actions) if (r.type === "change" && /^add user\.?$/i.test(r.op) && r.target.upn) created.set(r.target.upn, r.t);
        function done(key, r, e) {
          const s = r.ip && suspects.get(r.ip);
          let level = e.level, detail = e.detail;
          if (s && e.raise !== false) { level = "high"; detail += `. The same address ${s.why}`; }
          tell(key, { t: r.t, line: r.line, who: r.who, host: r.ip, ...e, level, detail });
        }

        const standing = [];
        for (const r of actions) {
          if (r.type === "change") directory(r, done, created);
          else if (r.type === "command") command(r, done, outside);
          else if (r.type === "rule") inbox(r, done, outside);
          else if (r.type === "action") other(r, done);
          else if (r.type === "aws") amazon(r, done);
          else if (r.type === "note") { const m = r.matter; done("note " + m.kind + m.sign + r.who + m.object, r, { kind: m.kind, sign: m.sign, level: m.level, what: m.what, detail: m.detail || r.details, raise: m.kind !== "cloud-alert" }); }
          else if (r.type === "google") googleAct(r, done);
          else if (r.type === "listed") {
            const rule = ruleFrom(r.params, r.name), judged = judge(rule, outside);
            standing.push({ text: `${r.who}: ${tidy(r.name, 80) || "(no name)"}${r.on ? "" : " (off)"}`, note: [judged.does, judged.why].filter(Boolean).join(". ") });
            if (r.on && judged.level !== "low" && modified > 0) tell("listed " + r.who + r.name, { t: modified, line: r.line, kind: "cloud-mail-rule", sign: "mail-rule-now", who: r.who, level: judged.level, what: "A mailbox rule that is in place " + judged.what,
              detail: `Rule "${tidy(r.name, 80)}". ${[judged.does, judged.why].filter(Boolean).join(". ")}. The list has no time for the rule, so the time here is when the list was saved` });
          }
        }

        // ---- mail read, files fetched and removed, mail sent
        const usual = (map, key) => { const other_ = [...map].filter(([k]) => k !== key).map(([, b]) => b.n).sort((m, k) => m - k); return other_.length ? other_[other_.length >> 1] : 0; };
        const main = (b) => { let best = "", most = 0; for (const [ip, k] of b.ips) if (k > most) { best = ip; most = k; } return best; };
        // What of a bucket came from suspect addresses: [the one with most, how many from all of them], or null.
        const suspected = (b) => { let best = "", most = 0, all = 0; for (const [ip, k] of b.ips) if (suspects.has(ip)) { all += k; if (k > most) { best = ip; most = k; } } return all ? [best, all] : null; };
        for (const a of accounts.values()) {
          const fresh = [];
          for (const m of a.reads.values()) {
            const s = m.ip && suspects.get(m.ip);
            if (s) {
              tell("read " + a.name + m.ip, { t: m.last, first: m.first, line: m.line, kind: "cloud-mail-read", sign: "mail-read-suspect", who: a.name, host: m.ip, count: m.items, level: "high", what: "Mail read from an address behind a suspicious sign-in",
                detail: `${plural(m.items, "message or folder", "messages or folders")} by ${m.app || "an application"}. The address ${s.why}` + (m.sync ? ". Whole folders were copied down, so count everything in the mailbox as taken" : "") });
              continue;
            }
            // New to the account: nothing from there a day earlier, and the log goes back a few days before.
            const p = a.ips.get(m.ip), x = ips.get(m.ip);
            const newAddress = m.ip && !INSIDE.test(m.ip) && m.first - a.first > 3 * 86400 && p && p.first >= m.first - 86400 && (!x || x.users.size < 2);
            const appFirst = [...a.reads.values()].filter((k) => k.appid === m.appid).reduce((k, o) => Math.min(k, o.first), m.first);
            const newApp = !!m.appid && m.first === appFirst && appFirst - a.readFirst > 3 * 86400;
            if (newApp) tell("app " + a.name + m.appid, { t: m.last, first: m.first, line: m.line, kind: "cloud-mail-read", sign: "mail-read-new-app", who: a.name, host: m.ip, count: m.items, level: "low", what: "Mail read by an application this account had not used before",
              detail: `${m.app || m.appid}. A new phone or mail program does this too` });
            else if (newAddress) fresh.push(m);
          }
          if (fresh.length) {
            fresh.sort((m, k) => m.first - k.first);
            tell("new " + a.name, { t: fresh.reduce((k, m) => Math.max(k, m.last), 0), first: fresh[0].first, line: fresh[0].line, kind: "cloud-mail-read", sign: "mail-read-new-address", who: a.name, host: fresh[0].ip, count: fresh.reduce((k, m) => k + m.items, 0), level: "low", what: "Mail read from an address new to this account",
              detail: `${plural(new Set(fresh.map((m) => m.ip)).size, "address", "addresses")} not seen for this account before, among them ${[...new Set(fresh.map((m) => m.ip))].slice(0, 4).join(", ")}. A phone, a hotel or a home line does this too` });
          }
          for (const [day, b] of a.down) {
            const ip = main(b), bad = suspected(b);
            const middle = usual(a.down, day), many = b.n >= (middle ? 200 : 500) && b.n >= middle * 10;
            if (!bad && !many) continue;
            const synced = b.sync > b.n / 2;
            tell("down " + a.name + day, { t: b.last, first: b.first, line: b.line, kind: "cloud-downloads", sign: bad ? "download-suspect" : "download-many", who: a.name, host: bad ? bad[0] : ip, count: bad ? bad[1] : b.n, level: bad ? "high" : synced ? "low" : "medium", what: bad ? "Files downloaded from an address behind a suspicious sign-in" : "Far more files downloaded than usual",
              detail: (bad ? `${count(bad[1])} of the ${plural(b.n, "file")} downloaded` : plural(b.n, "file")) + ` on ${stamp(b.first).slice(0, 10)}` + (bad ? ` came from that address` : "") + (middle ? `, when a usual day for this account has ${count(middle)}` : "") + (synced ? ". Most were fetched by the sync client, as a new computer does" : "") + (bad ? `. The address ${suspects.get(bad[0]).why}` : "") });
          }
          for (const [day, b] of a.gone) {
            const bad = suspected(b);
            const middle = usual(a.gone, day), many = b.n >= 300 && b.n >= middle * 10;
            if (!many && !(bad && bad[1] >= 20)) continue;
            tell("gone " + a.name + day, { t: b.last, first: b.first, line: b.line, kind: "cloud-deletions", sign: "delete-many", who: a.name, host: bad ? bad[0] : main(b), count: bad ? bad[1] : b.n, level: bad ? "high" : b.sync > b.n / 2 ? "medium" : "low", what: "Many files or messages deleted",
              detail: (bad ? `${count(bad[1])} of the ${count(b.n)} deleted` : count(b.n)) + ` on ${stamp(b.first).slice(0, 10)}` + (bad ? ` came from that address` : "") + (b.sync ? `, ${plural(b.sync, "record")} of them removed for good` : "") + (bad ? `. The address ${suspects.get(bad[0]).why}` : ". Tidying up does this too") });
          }
          for (const [hour, b] of a.sent) {
            const bad = suspected(b);
            const middle = usual(a.sent, hour), many = b.n >= 100 && b.n >= middle * 10;
            if (!many && !bad) continue;
            // In a message trace everybody who writes to the company is a sender too.
            const to = b.to ? b.to.size : 0;
            if (b.to && (!domains.has(domainOf(a.name)) || (to < 50 && !bad))) continue;
            tell("sent " + a.name + (bad && !many ? bad[0] : hour), { t: b.last, first: b.first, line: b.line, kind: "cloud-mail-sent", sign: many ? "mail-burst" : "mail-sent-suspect", who: a.name, host: bad ? bad[0] : main(b), count: bad ? bad[1] : b.n, level: bad ? "high" : "medium", what: bad ? "Mail sent from an address behind a suspicious sign-in" : "Very many messages sent in one hour",
              detail: (bad ? `${count(bad[1])} of the ${plural(b.n, "message")}` : plural(b.n, "message")) + `${to ? " to " + plural(to, "address", "addresses") : ""} from ${a.name}` + (bad ? " in that hour came from that address" : "") + (middle ? `, when a usual hour has ${count(middle)}` : "") + (bad ? `. The address ${suspects.get(bad[0]).why}` : ". A mailing that was meant looks the same: read one of them") });
          }
        }

        // ---- secrets read one after another, the directory read through, and calls refused and then let in
        for (const a of accounts.values()) {
          const hours = [...a.secrets.values()];
          for (const b of hours) {
            const others = hours.filter((o) => o !== b).map((o) => o.things.size).sort((m, k) => m - k), middle = others.length ? others[others.length >> 1] : 0;
            const bad = [...(b.from || [])].find(([k]) => suspects.has(k)), s = bad && suspects.get(bad[0]);
            if (!(s && b.things.size >= 5) && !(b.things.size >= 25 && b.things.size >= middle * 5)) continue;
            tell("secrets " + a.name + Math.floor(b.first / 3600), { t: b.last, first: b.first, line: b.line, kind: "cloud-secrets", sign: s ? "secrets-suspect" : "secrets-many", who: a.name, host: bad ? bad[0] : b.ip, count: b.things.size, level: s ? "high" : "medium", what: "Very many secrets were read in a short time",
              detail: `${count(b.things.size)} different secrets of ${b.app} read by ${a.name} within an hour` + (middle ? `, when a usual hour has ${count(middle)}` : "") + (s ? `. ${count(bad[1])} of the ${plural(b.n, "request")} came from ${bad[0]}. The address ${s.why}` : "") });
          }
          for (const b of a.asked.values()) {
            if (b.things.size < 10) continue;
            tell("asked " + a.name + b.first, { t: b.last, first: b.first, line: b.line, kind: "cloud-secrets", sign: "machine-passwords", who: a.name, host: b.ip, count: b.n, level: "medium", what: "The passwords or start-up scripts of many machines were asked for",
              detail: `${plural(b.things.size, "machine")} asked about within an hour` + (b.bad ? `, and ${b.bad === b.n ? "every request was refused" : plural(b.bad, "request") + " refused"}` : ". Start-up scripts often hold passwords") });
          }
          // Machines started by the dozen where most are refused, or all over the world, are what stolen keys are used for first.
          for (const b of a.starts.values()) {
            const far = b.things.size;
            if (!(b.n >= 20 && b.bad * 2 >= b.n && (far >= 3 || b.denied >= 5)) && !(b.n >= 10 && far >= 4)) continue;
            const sizes = [...b.more].sort((m, k) => k[1] - m[1] || (m[0] < k[0] ? -1 : 1)).slice(0, 4).map(([k]) => k), got = b.n - b.bad;
            tell("starts " + a.name + b.ip, { t: b.last, first: b.first, line: b.line, kind: "cloud-machines", sign: "machines-many", who: a.name, host: b.ip, count: b.n, level: "high", what: got ? "Very many machines were started in a short time" : "Somebody tried to start very many machines, and was refused",
              detail: `${plural(b.n, "request")} within an hour${far > 1 ? ` in ${plural(far, "region")}` : ""}${sizes.length ? ", for sizes such as " + sizes.join(", ") : ""}. ${got ? `${plural(got, "request")} went through` : "None went through"}` });
          }
          // Somebody who holds a key and does not know what it is good for asks for everything.
          const wide = [...a.refused.values()].filter((b) => b.things.size >= 20);
          for (const b of wide) {
            const days = new Set(wide.filter((o) => o.ip === b.ip).map((o) => Math.floor(o.first / 86400))).size;
            tell("probed " + a.name + b.ip, { t: b.last, first: b.first, line: b.line, kind: "cloud-probed", sign: "refused-many", who: a.name, host: b.ip, count: b.n, level: days >= 4 ? "low" : "medium", what: "Keys were tried out on many different things, and refused",
              detail: `${count(b.things.size)} different kinds of request refused within an hour, such as ${[...b.things].slice(0, 5).join(", ")}` + (days >= 4 ? ". This address does so on several days, as a checking service with too few rights would" : "") });
          }
          // A program that reads the whole directory every day is at its work. One that does so once is worth a look.
          const through = [...a.graph.values()].filter((b) => b.n >= 100 && b.things.size >= 3);
          for (const b of through) {
            const days = new Set(through.filter((o) => o.appid === b.appid).map((o) => Math.floor(o.first / 86400))).size;
            tell("graph " + a.name + b.appid, { t: b.last, first: b.first, line: b.line, kind: "cloud-search", sign: "search", who: a.name, host: b.ip, count: b.n, level: days >= 3 ? "low" : "medium", what: "Users, groups and roles of the directory were read through in a short time",
              detail: `${plural(b.n, "request")} by ${b.app || "an application"} within an hour, for ${[...b.things].slice(0, 6).join(", ")}` + (days >= 3 ? ". It does this on several days" : "") });
          }
        }
        for (const [ip, c] of calls) {
          if (c.no.length < 20) continue;
          c.no.sort((m, k) => m[0] - k[0]);
          const tenth = reached(c.no.map((x) => x[0]), 20);
          const after = tenth && c.yes.filter((x) => x[0] >= tenth && x[0] - tenth <= 3600).sort((m, k) => m[0] - k[0])[0];
          if (!after) continue;
          const before = c.yes.some((x) => x[0] < c.no[0][0]);
          tell("refused " + ip, { t: after[0], first: c.no[0][0], line: after[2], kind: "cloud-refused", sign: "refused-then-in", who: after[1], host: ip, count: c.no.length, level: before ? "low" : "medium", what: "Many requests were refused, and then one was let through",
            detail: `${plural(c.no.length, "refused request")} to ${after[3]} from ${ip}, then one by ${after[1] || "an account"} that was allowed` + (before ? ". The address had been let in before" : "") });
        }

        // ---- lists
        const list = (title, rows) => { if (rows.length) lists.push({ title, who: "", from: file, t: to, rows: rows.slice(0, MOST.rows) }); };
        const byCount = (map) => [...map].sort((m, k) => k[1] - m[1] || (m[0] < k[0] ? -1 : 1)).map(([k, v]) => `${tidy(k, 100)}: ${count(v)}`);
        list("Sign-ins by country", byCount(countries));
        list("Sign-ins by application", byCount(apps));
        list("Addresses for each account", [...accounts.values()].filter((a) => a.ips.size).sort((m, k) => k.ips.size - m.ips.size || (m.name < k.name ? -1 : 1)).slice(0, MOST.rows).map((a) => {
          const all = [...a.ips.values()].sort((m, k) => k.ok - m.ok || (m.ip < k.ip ? -1 : 1));
          return { text: `${tidy(a.name, 100)}: ${plural(all.length, "address", "addresses")}`, note: cut(all.slice(0, 12).map((p) => p.ip + (suspects.has(p.ip) ? " (behind a warning)" : "")).join(", "), 280) };
        }));
        standing.sort((m, k) => (m.text < k.text ? -1 : 1));
        list("Mailbox rules as they stand now", standing);

        // An account that hides mail, sends it away or stops the recording is in the wrong hands. What it changed around that time is no daily work.
        const worst = new Map();
        for (const e of events.values()) if (e.level === "high" && e.who && /^cloud-(?:mail-rule|forwarding|audit-off|machines)$/.test(e.kind)) { const list_ = worst.get(e.who); if (list_) list_.push(e); else worst.set(e.who, [e]); }
        for (const e of worst.size ? events.values() : []) {
          if (e.level !== "low" || !/^cloud-(?:role|mailbox-access|account|app|app-credential|consent|mfa|device|aws-key|mail-rule)$/.test(e.kind)) continue;
          const near = (worst.get(e.who) || []).find((w) => w.t >= e.first - 86400 && w.first <= e.t + 86400);
          if (!near) continue;
          e.level = "medium";
          e.detail = cut(e.detail, 420) + `. Within a day the same account did this as well: ${near.what.charAt(0).toLowerCase()}${near.what.slice(1)}`;
        }

        let out = [...events.values()].sort((a, b) => a.t - b.t || a.first - b.first || (a.sign < b.sign ? -1 : a.sign > b.sign ? 1 : 0) || (a.who < b.who ? -1 : a.who > b.who ? 1 : 0) || (a.host < b.host ? -1 : 1));
        if (out.length > MOST.events) { notes.push(`${count(out.length - MOST.events)} older events are left out.`); out = out.slice(-MOST.events); }
        const seen = [...ips.values()].sort((a, b) => !!suspects.get(b.name) - !!suspects.get(a.name) || b.n - a.n || (a.name < b.name ? -1 : 1)).slice(0, MOST.seen).map((x) => ({ ip: x.name, n: x.n, first: x.first, last: x.last,
          note: cut([suspects.has(x.name) ? "Behind a warning: " + suspects.get(x.name).why : "", [...x.ops].sort().join(", "), [...x.countries].sort().slice(0, 4).join(", "), x.users.size ? plural(x.users.size, "account") : ""].filter(Boolean).join(". "), 200) }));

        if (kind === "signin" || kind === "ual") notes.push("A sign-in log shows that a password or a token was accepted. It does not show who was at the keyboard.");
        if (kind === "ual") notes.push("The audit log only has what was switched on and kept at the time. Something missing from it can still have happened.");
        if (kind === "ual" && !countries.size) notes.push("This log gives addresses and no countries. Add the Entra sign-in log to see where each sign-in came from.");
        if (kind === "rules") notes.push("A list of rules shows what is in place now. It cannot show when a rule was made or what was removed.");
        if (kind === "trace") notes.push("A message trace shows that mail was sent, and not what it said.");
        if (kind === "rules" && !modified) notes.push("The file has no date of its own, so the rules are only listed.");
        if (failedActions) notes.push(`${plural(failedActions, "change")} that failed ${failedActions === 1 ? "is" : "are"} not told as events.`);
        if (skipped) notes.push("There are too many different accounts, addresses or changes to keep them all, so some are not counted.");
        return { events: out, lists, seen, notes };
      }
      return { see, finish, get n() { return n; }, get from() { return from; }, get to() { return to; } };
    }

    // ---- what a mailbox rule does
    const HIDING = /^(?:\\|\/|:)?(?:inbox[\\/:])?(rss(?: feeds| subscriptions)?|conversation history|archive|junk(?: e-?mail)?|deleted items|notes|sync issues)\b/i;
    const MONEY = /invoice|payment|\bpay\b|payroll|bank|wire|transfer|remittance|direct deposit|iban|swift|purchase order|\bach\b|docusign/i;
    const ALARM = /password|security|hack|phish|\bspam\b|fraud|scam|virus|suspicious|compromis|unusual|helpdesk|mfa|verification|do not (?:reply|open)|mailer-daemon|postmaster|undeliver/i;
    const yes = (v) => /^(?:true|\$true|1)$/i.test(String(v || "").trim());
    const given = (v) => { const s = String(v || "").trim(); return !!s && !/^(?:\$null|null|false|\{\}|\[\])$/i.test(s); };
    const CONDITIONS = ["from", "fromaddresscontainswords", "subjectcontainswords", "subjectorbodycontainswords", "bodycontainswords", "sentto", "headercontainswords", "recipientaddresscontainswords", "hasattachment", "flaggedforaction", "withimportance", "messagetypematches", "mynameintobox", "mynameinccbox", "senttocconly", "senttome", "hasclassification", "receivedafterdate", "receivedbeforedate", "withinsizerangemaximum", "withinsizerangeminimum", "conditions"];
    function ruleFrom(p, name) {
      const words = ["subjectcontainswords", "subjectorbodycontainswords", "bodycontainswords", "fromaddresscontainswords", "headercontainswords", "from", "conditions"].map((k) => p[k]).filter(given).join(" ");
      const forward = ["forwardto", "forwardasattachmentto", "redirectto"].filter((k) => given(p[k])).map((k) => p[k]);
      return { name: name === undefined ? String(p.name || "") : name, words, forward, remove: yes(p.deletemessage) || yes(p.softdeletemessage), folder: given(p.movetofolder) ? String(p.movetofolder) : "", read: yes(p.markasread), stop: yes(p.stopprocessingrules),
        conditions: CONDITIONS.some((k) => given(p[k])) || given(p.description) && /\bif\b|\bthe message\b|from|subject|body/i.test(p.description) };
    }
    function judge(rule, outside) {
      const to = rule.forward.flatMap(mails), away = to.filter(outside);
      const name = rule.name.trim();
      const odd = !!name && (name.length === 1 || !/[\p{L}\p{N}]/u.test(name));
      const hides = HIDING.exec(rule.folder.trim());
      const hidden = hides && !/^(?:archive|junk|deleted)/i.test(hides[1]) ? 2 : hides ? 1 : 0;
      const money = MONEY.test(rule.words) || MONEY.test(name), alarm = ALARM.test(rule.words) || ALARM.test(name);
      const does = [rule.forward.length ? "Sends mail on to " + (to.length ? to.slice(0, 5).join(", ") : tidy(rule.forward.join(", "), 120)) : "", rule.remove ? "Deletes mail" : "", rule.folder ? "Moves mail to " + tidy(rule.folder, 60) : "", rule.read ? "Marks it as read" : "", rule.words ? "Looks at: " + tidy(rule.words, 120) : ""].filter(Boolean).join(". ");
      const why = [away.length ? "The address is outside the organisation" : "", odd ? "The name is hardly a name" : "", money && (rule.remove || hides || rule.forward.length) ? "It picks out mail about money" : "", alarm && (rule.remove || hides) ? "It picks out mail that would warn the owner" : "",
        hidden === 2 ? "Hardly anybody looks in that folder" : "", rule.remove && !rule.conditions ? "It has no condition, so it takes all mail" : ""].filter(Boolean).join(". ");
      const hiding = rule.remove || !!hides;
      let level = "low", what = "that sorts mail";
      if (away.length) { level = "high"; what = "sends mail outside the organisation"; }
      else if (rule.forward.length && !to.length) { level = "medium"; what = "sends mail on"; }
      else if (hiding && (odd || money || alarm)) { level = rule.remove || hidden || odd ? "high" : "medium"; what = "hides mail"; }
      else if (rule.remove && !rule.conditions) { level = "high"; what = "deletes all mail"; }
      else if (hidden === 2) { level = "medium"; what = "hides mail"; }
      else if (odd && (hiding || rule.forward.length)) { level = "medium"; what = "hides mail"; }
      else if (odd) { level = "medium"; what = "has hardly a name"; }
      else if (rule.forward.length) what = "sends mail on inside the organisation";
      else if (rule.remove) what = "deletes some mail";
      return { level, what, does, why, away };
    }
    function ruleEvent(r, done, rule, outside, verb) {
      const judged = judge(rule, outside);
      done("rule " + r.who + rule.name, r, { kind: "cloud-mail-rule", sign: judged.away.length ? "rule-forward" : judged.level === "low" ? "rule" : "rule-hide", level: judged.level, what: `Mailbox rule ${verb} that ${judged.what}`,
        detail: `Rule "${tidy(rule.name, 80) || "(no name)"}". ${[judged.does, judged.why].filter(Boolean).join(". ")}` });
    }
    // UpdateInboxRules: what Outlook and OWA do. The actions are JSON inside a value.
    function inbox(r, done, outside) {
      const p = r.props, operation = p.ruleoperation || "";
      const rule = { name: p.rulename || "", words: "", forward: [], remove: false, folder: "", read: false, conditions: given(p.rulecondition) };
      if (/remove|delete/i.test(operation)) { done("rule-off " + r.who + rule.name, r, { kind: "cloud-mail-rule", sign: "rule-removed", level: "low", raise: false, what: "Mailbox rule removed", detail: `Rule "${tidy(rule.name, 80)}", removed from Outlook or webmail` }); return; }
      const actions = json(p.ruleactions || "") || [];
      for (const a of Array.isArray(actions) ? actions.slice(0, 50) : [actions]) {
        const o = lower(a, 0);
        if (!o || typeof o !== "object") continue;
        const type = text(o.actiontype || o.name || o.type);
        if (/forward|redirect/i.test(type)) rule.forward.push(str(a));
        else if (/delete/i.test(type)) rule.remove = true;
        else if (/markasread/i.test(type)) rule.read = true;
        else if (/move|copy/i.test(type)) rule.folder = tidy(o.foldername || o.folderpath || o.folder || "a folder", 80);
      }
      const condition = p.rulecondition || "";
      rule.words = tidy((condition.match(/'([^']{2,60})'/g) || [condition]).join(" ").replace(/'/g, ""), 200);
      ruleEvent(r, done, rule, outside, /modify|set/i.test(operation) ? "changed" : "made");
    }

    const names = (s) => tidy(String(s || "").replace(/^smtp:/i, ""), 120);
    function command(r, done, outside) {
      const op = r.op.toLowerCase(), p = r.params;
      const object = r.object || "", target = tidy(p.identity || p.mailbox || object.split("\\")[0], 120);
      const say = (e) => done(op + " " + r.who + target + (e.sign || ""), r, e);
      if (op === "new-inboxrule" || op === "set-inboxrule") {
        const name = p.name || object.split("\\").pop() || "";
        const rule = ruleFrom(p, tidy(name, 120));
        // Turning a rule on or off and renaming it say little by themselves.
        rule.conditions = op === "set-inboxrule" ? true : rule.conditions;
        const who = mails(p.mailbox || object)[0];
        ruleEvent(who ? { ...r, who: who } : r, done, rule, outside, op === "new-inboxrule" ? "made" : "changed");
        return;
      }
      if (op === "remove-inboxrule" || op === "disable-inboxrule") { say({ kind: "cloud-mail-rule", sign: "rule-removed", level: "low", raise: false, what: "Mailbox rule removed or switched off", detail: `On ${object || target}` }); return; }
      if (op === "set-mailbox") {
        const to = given(p.forwardingsmtpaddress) ? names(p.forwardingsmtpaddress) : given(p.forwardingaddress) ? names(p.forwardingaddress) : "";
        if (to) {
          const away = outside(to.toLowerCase());
          say({ kind: "cloud-forwarding", sign: "mailbox-forwarding", level: away ? "high" : "low", what: away ? "Mailbox set to send all mail outside the organisation" : "Mailbox set to send all mail on", detail: `${target} now sends its mail to ${to}${yes(p.delivertomailboxandforward) ? " and keeps a copy" : ", and keeps no copy unless that was set before"}` });
        }
        if (p.auditenabled !== undefined && !yes(p.auditenabled)) say({ kind: "cloud-audit-off", sign: "mailbox-audit-off", level: "medium", what: "Audit log of a mailbox switched off", detail: `For ${target}` });
        return;
      }
      if (op === "set-adminauditlogconfig" && p.unifiedauditlogingestionenabled !== undefined && !yes(p.unifiedauditlogingestionenabled)) {
        say({ kind: "cloud-audit-off", sign: "audit-off", level: "high", what: "The audit log was switched off", detail: "UnifiedAuditLogIngestionEnabled was set to false. What happens while it is off is not recorded" });
        return;
      }
      if (op === "set-mailboxauditbypassassociation" && yes(p.auditbypassenabled)) { say({ kind: "cloud-audit-off", sign: "audit-bypass", level: "high", what: "An account was taken out of mailbox auditing", detail: `What ${target} does in mailboxes is no longer recorded` }); return; }
      if (op === "new-transportrule" || op === "set-transportrule") {
        const to = ["redirectmessageto", "blindcopyto", "copyto", "addtorecipients"].flatMap((k) => mails(p[k])), away = to.filter(outside), removes = yes(p.deletemessage);
        say({ kind: "cloud-forwarding", sign: "transport-rule", level: away.length ? "high" : removes ? "medium" : "low", what: away.length ? "A rule for all mail now sends a copy outside the organisation" : removes ? "A rule for all mail now deletes messages" : "A rule for all mail was made or changed", detail: `Rule "${tidy(p.name || object, 80)}". ${r.details}` });
        return;
      }
      if ((op === "set-remotedomain" || op === "new-remotedomain") && yes(p.autoforwardenabled)) { say({ kind: "cloud-forwarding", sign: "remote-domain", level: "medium", what: "Sending mail on automatically to other domains was allowed", detail: r.details }); return; }
      if (op === "set-hostedoutboundspamfilterpolicy" && /^on$/i.test(p.autoforwardingmode || "")) { say({ kind: "cloud-forwarding", sign: "forwarding-allowed", level: "medium", what: "Sending mail on automatically outside the organisation was allowed", detail: r.details }); return; }
      if (op === "add-mailboxpermission" || op === "add-recipientpermission") { say({ kind: "cloud-mailbox-access", sign: "mailbox-permission", level: "low", what: "Somebody was given access to a mailbox", detail: `${names(p.user || p.trustee)} got ${tidy(p.accessrights, 60)} on ${target}` }); return; }
      if (op === "new-compliancesearch" || op === "start-compliancesearch") { say({ kind: "cloud-search", sign: "search", level: "low", what: "A search over everybody's mail and files was run", detail: r.details }); return; }
      if (op === "new-compliancesearchaction" || op === "new-mailboxexportrequest") {
        const out = op === "new-mailboxexportrequest" || yes(p.export);
        say({ kind: "cloud-search", sign: out ? "search-export" : "search-action", level: "medium", what: out ? "Mail was exported in bulk" : "Messages were removed or acted on by a search", detail: r.details });
      }
    }

    const POWER = /global administrator|company administrator|privileged (?:role|authentication)|exchange administrator|sharepoint administrator|security administrator|application administrator|cloud application administrator|authentication administrator|user administrator|conditional access administrator/i;
    const PERMISSIONS = /\b(?:mail\.(?:read|readwrite|send)(?:\.all|\.shared)?|mailboxsettings\.readwrite|ews\.accessasuser\.all|full_access_as_app|imap\.accessasuser\.all|files\.readwrite\.all|files\.read\.all|sites\.read\.all|directory\.readwrite\.all|rolemanagement\.readwrite\.directory|application\.readwrite\.all)\b/gi;
    const BAD_APPS = /perfectdata|supermailer|newsletter software/i, WATCHED_APPS = /^(?:em client|cloudsponge|sigparser|rclone|fastmail)/i;
    function directory(r, done, created) {
      const op = r.op.toLowerCase().replace(/\.$/, "").replace(/\s+/g, " "), props = r.props, target = r.target;
      const whom = target.upn || target.name || "";
      const say = (e) => done(op + " " + whom + " " + (e.sign || ""), r, e);
      const about = whom ? "On " + whom : "";
      const all = () => Object.keys(props).filter((k) => !/^old/.test(k)).map((k) => unquote(props[k])).join(" ");
      if (/security info/.test(op) && /register|delet|chang|updat/.test(op)) {
        const said = r.raw || all(), password = /app password/i.test(said);
        say({ kind: "cloud-mfa", sign: password ? "app-password" : /delet/.test(op) ? "mfa-removed" : "mfa-added", level: password ? "medium" : "low", what: password ? "An app password was made" : /delet/.test(op) ? "A way of passing the second check was removed" : "A way of passing the second check was added or changed", detail: [r.op.replace(/\.$/, ""), tidy(said, 200), about].filter(Boolean).join(". ") });
        return;
      }
      if (/disable strong authentication/.test(op)) { say({ kind: "cloud-mfa", sign: "mfa-off", level: "medium", what: "The second check at sign-in was switched off for an account", detail: about }); return; }
      if (op === "update user" && /strongauthentication/.test(Object.keys(props).join(" "))) { say({ kind: "cloud-mfa", sign: "mfa-changed", level: "low", what: "The second check of an account was changed", detail: about }); return; }
      if (/^(?:app password created|create app password)/.test(op)) { say({ kind: "cloud-mfa", sign: "app-password", level: "medium", what: "An app password was made", detail: about }); return; }
      if (op === "consent to application") {
        const granted = unquote(props.consentactionpermissions || "") + " " + (props.scope || "");
        const scopes = [...new Set((granted.match(PERMISSIONS) || []).map((s) => s.toLowerCase()))];
        const admin = /true/i.test(props.consentcontextisadminconsent || ""), app = target.display || target.name;
        const bad = BAD_APPS.test(app), watched = WATCHED_APPS.test(app);
        const level = bad ? "high" : watched || (scopes.length && !admin) ? "medium" : "low";
        say({ kind: "cloud-consent", sign: bad || watched ? "consent-known-tool" : "consent", level, what: admin ? "An application was approved for the whole organisation" : "An account let an application in",
          detail: `Application "${tidy(app, 80)}"${scopes.length ? " may use " + scopes.slice(0, 8).join(", ") : ""}. It keeps that access after a password reset` + (bad || watched ? ". This application has been named in reports of stolen mail" : "") });
        return;
      }
      if (/add (?:delegated permission grant|app role assignment)/.test(op)) { say({ kind: "cloud-app", sign: "permission", level: "low", what: "An application was given permissions", detail: [about, tidy(all(), 160)].filter(Boolean).join(". ") }); return; }
      if (/(?:add|update) service principal credentials|certificates and secrets management|add service principal credential/.test(op)) { say({ kind: "cloud-app", sign: "app-credential", level: "low", what: "A secret or certificate was added to an application", detail: `${about}. Whoever holds it can sign in as the application` }); return; }
      if (op === "add user") { say({ kind: "cloud-account", sign: "account-new", level: "low", what: "A new account was made", detail: about }); return; }
      if (op === "invite external user") { say({ kind: "cloud-account", sign: "guest", level: "low", what: "A guest from outside was invited", detail: about }); return; }
      if (/^add (?:eligible |scoped )?member to role/.test(op)) {
        const role = tidy(unquote(props.roledisplayname || props.roletemplateid || ""), 80), power = POWER.test(role);
        const born = created.get(target.upn), young = power && born && r.t >= born && r.t - born <= 86400, top = /^(?:global|company|privileged role) administrator$/i.test(role);
        say({ kind: "cloud-role", sign: young ? "new-account-admin" : power ? "admin-role" : "role", level: young || top ? "medium" : "low", what: young ? "A new account was made an administrator" : top ? "An account was given the highest rights there are" : "An account was given a role", detail: `${whom || "An account"} was given ${role || "a role"}` + (young ? ", within a day of the account being made" : "") });
        return;
      }
      if (/conditional access policy|^(?:add|update|delete) policy$/.test(op)) {
        const now = all(), before = Object.keys(props).filter((k) => /^old/.test(k)).map((k) => unquote(props[k])).join(" ");
        if (!/conditional/.test(op) && !/"state"/.test(now + before)) return;
        const off = /"state"\s*:\s*"(?:disabled|enabledforreportingbutnotenforced)"/i.test(now) && !/"state"\s*:\s*"(?:disabled|enabledforreportingbutnotenforced)"/i.test(before);
        const gone = /^delete/.test(op);
        say({ kind: "cloud-policy", sign: gone ? "policy-removed" : off ? "policy-off" : "policy-changed", level: gone || off ? "medium" : "low", what: gone ? "A sign-in policy was deleted" : off ? "A sign-in policy was switched off" : "A sign-in policy was made or changed", detail: `Policy "${tidy(target.display || target.name, 80)}". Conditional Access decides who may sign in, from where and how` });
        return;
      }
      if (/disable security defaults/.test(op)) { say({ kind: "cloud-policy", sign: "policy-off", level: "medium", what: "Security defaults were switched off", detail: about }); return; }
      if (/^(?:register device|add registered owner to device|add device)$/.test(op)) { say({ kind: "cloud-device", sign: "device", level: "low", what: "A device was joined or registered", detail: `${about}. A registered device can keep access after a password reset` }); }
    }

    function other(r, done) {
      const op = r.op.toLowerCase();
      const say = (e) => done(op + " " + r.who + " " + e.sign, r, { ...e, detail: e.detail || `${r.op} by ${r.who}` });
      if (/export/.test(op)) say({ kind: "cloud-search", sign: "search-export", level: "medium", what: "Results of a search over mail and files were exported", detail: r.details });
      else if (/^search/.test(op)) say({ kind: "cloud-search", sign: "search", level: "low", what: "A search over mail and files was run", detail: r.details });
      else if (/mailboxpermission/.test(op)) say({ kind: "cloud-mailbox-access", sign: "mailbox-permission", level: "low", what: "Somebody was given access to a mailbox", detail: r.details });
      else if (suspectLinks.test(op)) say({ kind: "cloud-link", sign: "link", level: "low", what: "A link to a file was made for sharing", detail: r.details });
    }
    const suspectLinks = /linkcreated$/;

    // A policy without its statements that refuse: "Deny everybody unless encrypted" opens nothing. A policy can also be
    // written as text inside the request.
    function allowed(v, depth) {
      if (typeof v === "string" && v[0] === "{" && /"effect"/i.test(v)) { const o = json(v); return o ? JSON.stringify(allowed(o, depth + 1)) : v; }
      if (!v || typeof v !== "object" || depth > 8) return v;
      if (text(v.effect || v.Effect) === "Deny") return null;
      if (Array.isArray(v)) return v.map((x) => allowed(x, depth + 1)).filter((x) => x !== null);
      const out = {};
      for (const k of Object.keys(v)) out[k] = allowed(v[k], depth + 1);
      return out;
    }
    function amazon(r, done) {
      const op = r.op, req = r.req;
      const say = (e) => done("aws " + op + " " + r.who + " " + e.sign, r, e);
      const named = r.details;
      if (op === "GetCallerIdentity") {
        if (PROBE.test(r.ua)) say({ kind: "cloud-aws-probe", sign: "aws-probe", level: "high", what: "Keys were tried out with an attacker's tool", detail: `GetCallerIdentity, which only asks whose key this is, from ${tidy(r.ua, 160)}` });
        return;
      }
      if (op === "ConsoleLogin") {
        const mfa = text(r.extra.mfaused);
        if (!r.failed && /^no$/i.test(mfa) && (r.identity === "IAMUser" || r.identity === "Root")) say({ kind: "cloud-aws-signin", sign: "aws-no-mfa", level: r.identity === "Root" ? "medium" : "low", what: r.identity === "Root" ? "The root account signed in to the console with no second check" : "Signed in to the console with no second check", detail: named });
        else if (!r.failed && r.identity === "Root") say({ kind: "cloud-aws-root", sign: "aws-root", level: "medium", what: "The root account signed in to the console", detail: named });
        return;
      }
      const off = /^(?:StopLogging|DeleteTrail|DeleteDetector|StopConfigurationRecorder|DeleteConfigurationRecorder|DeletePublishingDestination|DisassociateFrom(?:Master|Administrator)Account|DisableSecurityHub|LeaveOrganization)$/.test(op);
      if (r.failed && off) say({ kind: "cloud-audit-off", sign: "aws-logging-tried", level: "medium", what: op === "LeaveOrganization" ? "Somebody tried to take the AWS account out of its organisation" : "Somebody tried to stop the recording or watching of what happens in AWS", detail: `${op}, which failed: ${r.result}. ${named}` });
      if (r.failed) return;
      if (op === "LeaveOrganization") say({ kind: "cloud-audit-off", sign: "aws-left", level: "high", what: "The AWS account was taken out of its organisation", detail: `The rules and the recording set for the whole organisation no longer hold. ${named}` });
      else if (op === "UpdateDetector") { if (req.enable === false) say({ kind: "cloud-audit-off", sign: "aws-logging-off", level: "high", what: "Threat detection (GuardDuty) was switched off", detail: named }); }
      else if (/^(?:DeletePublishingDestination|DisassociateFrom(?:Master|Administrator)Account|DisableSecurityHub)$/.test(op)) say({ kind: "cloud-audit-off", sign: "aws-watch-changed", level: "medium", what: "The watching of an AWS account was cut down", detail: `${op}. ${named}` });
      else if (/^PutBucketLifecycle/.test(op)) {
        const days = Math.min(...[...str(req).matchAll(/"expiration"\s*:\s*\{[^{}]*?"days"\s*:\s*"?(\d+)/g)].map((m) => Number(m[1])));
        if (days <= 7 && /trail|log|audit/i.test(text(req.bucketname))) say({ kind: "cloud-audit-off", sign: "aws-logs-expire", level: "medium", what: "Files in a bucket of logs are now deleted after a few days", detail: `After ${plural(days, "day")}. ${named}` });
      } else if (op === "PutEventSelectors" && /"includemanagementevents"\s*:\s*false/.test(str(req)) && !/"includemanagementevents"\s*:\s*true/.test(str(req))) say({ kind: "cloud-audit-off", sign: "aws-logging-cut", level: "medium", what: "Changes are no longer recorded by a trail of AWS", detail: `${op}. ${named}` });
      else if (/^(?:StopLogging|DeleteTrail|DeleteDetector|StopConfigurationRecorder|DeleteConfigurationRecorder)$/.test(op)) say({ kind: "cloud-audit-off", sign: "aws-logging-off", level: "high", what: op === "DeleteDetector" ? "Threat detection (GuardDuty) was removed" : "Recording of what happens in AWS was stopped or removed", detail: `${op}. ${named}` });
      else if (/^(?:UpdateTrail|PutEventSelectors|DeleteFlowLogs)$/.test(op)) say({ kind: "cloud-audit-off", sign: "aws-logging-changed", level: op === "DeleteFlowLogs" ? "medium" : "low", what: "Logging in AWS was changed", detail: `${op}. ${named}` });
      else if (op === "CreateAccessKey") say({ kind: "cloud-aws-key", sign: "aws-key", level: "low", what: "A new access key was made", detail: `For ${tidy(req.username || r.who, 80)}` });
      else if (/^(?:CreateLoginProfile|UpdateLoginProfile)$/.test(op)) say({ kind: "cloud-aws-key", sign: "aws-password", level: "low", what: "A console password was set for a user", detail: `For ${tidy(req.username || r.who, 80)}` });
      else if (op === "CreateUser") say({ kind: "cloud-account", sign: "account-new", level: "low", what: "A new AWS user was made", detail: named });
      else if (op === "DeactivateMFADevice") say({ kind: "cloud-mfa", sign: "mfa-off", level: "medium", what: "The second check at sign-in was switched off for an account", detail: `For ${tidy(req.username || r.who, 80)}` });
      else if (op === "CreateTrustAnchor") say({ kind: "cloud-aws-key", sign: "aws-trust-anchor", level: "medium", what: "Whoever has a certificate of a certain maker can now sign in to AWS", detail: `IAM Roles Anywhere, a way in without a user or a password. ${named}` });
      else if (/^Create(?:SAML|OpenIDConnect)Provider$/.test(op)) say({ kind: "cloud-aws-key", sign: "aws-provider", level: "low", what: "Another sign-in service was trusted by AWS", detail: `${op}. ${named}` });
      else if (/^(?:CreateRole|UpdateAssumeRolePolicy)$/.test(op)) {
        const doc = str(allowed(req.policydocument || req.assumerolepolicydocument || "", 0)), all = /"(?:AWS|Principal)"\s*:\s*\[?\s*"\*"/i.test(doc) && !/"Condition"/i.test(doc);
        const away = [...new Set([...doc.matchAll(/arn:aws[\w-]*:(?:iam|sts)::(\d{12}):|"AWS"\s*:\s*"(\d{12})"/g)].map((m) => m[1] || m[2]))].filter((id) => r.account && id !== r.account);
        if (all || away.length) say({ kind: "cloud-aws-key", sign: "aws-role-trust", level: all || op !== "CreateRole" ? "medium" : "low", what: all ? "A role in AWS can now be taken by anybody" : "A role in AWS can now be taken from another account", detail: `Role ${tidy(req.rolename, 80)}${away.length ? ", by account " + away.slice(0, 3).join(", ") : ""}. ${op}` });
      } else if (op === "AuthorizeSecurityGroupIngress") {
        const ports = openedPorts(req);
        if (ports.length) say({ kind: "cloud-aws-exposed", sign: "aws-port-open", level: "medium", what: "Remote control or a database was opened to the whole internet", detail: `${ports[0] === "all" ? "Every port" : "Port " + ports.slice(0, 6).join(", ")} of security group ${tidy(req.groupid || req.groupname, 60)}. ${r.region}` });
      } else if (/^AddPermission\d*/.test(op) || op === "CreateFunctionUrlConfig") {
        if (op === "CreateFunctionUrlConfig" ? /^none$/i.test(text(req.authtype)) : text(req.principal) === "*" && !req.sourcearn && !req.sourceaccount) say({ kind: "cloud-aws-exposed", sign: "aws-function-open", level: "medium", what: "Anybody can now start a program in AWS (Lambda)", detail: `Function ${tidy(text(req.functionname).split(":").pop(), 80)}. ${op}` });
      } else if (op === "SendCommand") { if (!r.service && /^(?:arn:.*\/)?AWS-Run(?:ShellScript|PowerShellScript|RemoteScript)$/.test(text(req.documentname))) say({ kind: "cloud-command", sign: "remote-command", level: "medium", what: "A command was run on machines from AWS", detail: `${text(req.documentname)} on ${tidy((Array.isArray(req.instanceids) ? req.instanceids : []).slice(0, 5).join(", ") || "machines chosen by their tags", 160)}. ${r.region}` }); }
      else if (op === "StartSession") say({ kind: "cloud-command", sign: "remote-session", level: "low", what: "A session on a machine was opened from AWS", detail: `${tidy(req.target, 80)}. ${r.region}` });
      else if (op === "SendSerialConsoleSSHPublicKey") say({ kind: "cloud-command", sign: "remote-console", level: "medium", what: "The console of a machine was opened from AWS", detail: `${tidy(req.instanceid, 80)}. ${r.region}` });
      else if (op === "ModifyInstanceAttribute") { if (req.userdata !== undefined) say({ kind: "cloud-command", sign: "start-script", level: "medium", what: "The script a machine runs when it starts was changed from AWS", detail: `${tidy(req.instanceid, 80)}. It runs as the machine's highest account. ${r.region}` }); }
      else if (/^(?:Attach(?:User|Role|Group)Policy|Put(?:User|Role|Group)Policy|CreatePolicy|CreatePolicyVersion)$/.test(op)) {
        const doc = str(allowed(req.policydocument || "", 0));
        const admin = /AdministratorAccess|IAMFullAccess/.test(str(req.policyarn || "")) || /"Action"\s*:\s*\[?\s*"\*(?::\*)?"/.test(doc) && /"Effect"\s*:\s*"Allow"/.test(doc);
        if (admin) say({ kind: "cloud-role", sign: "aws-admin", level: "medium", what: "Full administrator rights were given", detail: `${op}. ${named}` });
      } else if (/^(?:ModifySnapshotAttribute|ModifyImageAttribute|ModifyDB(?:Cluster)?SnapshotAttribute|PutBucketPolicy|PutBucketAcl|DeletePublicAccessBlock|DeleteBucketPublicAccessBlock)$/.test(op)) {
        // What is taken back is in the same request, and is no sharing.
        const all = str(allowed({ ...req, valuestoremove: undefined, launchpermission: { ...(req.launchpermission || {}), remove: undefined }, createvolumepermission: { ...(req.createvolumepermission || {}), remove: undefined } }, 0));
        const open = /"Principal"\s*:\s*(?:\\?"\*|\{\s*"AWS"\s*:\s*"\*)|AllUsers|"(?:group|valuestoadd)"\s*:\s*\[?\s*"all"/i.test(all) || /PublicAccessBlock/.test(op);
        const shared = /"userid"\s*:\s*"\d{12}"|"valuestoadd"\s*:\s*\[?\s*"\d{12}"/i.test(all);
        if (open || shared) say({ kind: "cloud-aws-exposed", sign: "aws-exposed", level: "medium", what: shared && !open ? "A copy of a disk or database was shared with another AWS account" : "Data was opened to everybody", detail: `${op}. ${named}` });
      }
      if (r.identity === "Root" && !r.service) say({ kind: "cloud-aws-root", sign: "aws-root", level: "medium", what: "The root account was used", detail: `${op}. ${named}` });
    }

    function googleAct(r, done) {
      const say = (e) => done("google " + r.kind + " " + r.who + " " + r.details, r, e);
      const detail = [r.op, r.details].filter(Boolean).join(". ");
      if (r.kind === "suspicious") say({ kind: "cloud-risky", sign: "google-suspicious", level: "medium", what: "Google marked something on an account as suspicious", detail });
      else if (r.kind === "forward") say({ kind: "cloud-forwarding", sign: "mailbox-forwarding", level: "high", what: "Mail set to be sent outside the organisation", detail });
      else if (r.kind === "mfa-off") say({ kind: "cloud-mfa", sign: "mfa-off", level: "medium", what: "The second check at sign-in was switched off for an account", detail });
      else if (r.kind === "mfa") say({ kind: "cloud-mfa", sign: "mfa-changed", level: "low", what: "A password, second check or way back into an account was changed", detail });
      else if (r.kind === "role") say({ kind: "cloud-role", sign: "role", level: "low", what: "An account was given a role", detail });
      else if (r.kind === "account") say({ kind: "cloud-account", sign: "account-new", level: "low", what: "A new account was made", detail });
      else if (r.kind === "consent") say({ kind: "cloud-consent", sign: "consent", level: "low", what: "An account let an application in", detail });
    }

    // =================================================================================================== reading
    const SHAPES = { csv: "CSV", array: "JSON", wrapped: "JSON", lines: "JSON lines", loose: "JSON", text: "text" };
    function open(where) {
      const file = String((where && where.name) || "cloud export"), modified = Math.floor((where && where.modified) || 0);
      const work = analysis();
      let kind = "", unread = 0, said = "";
      const feed = records((o, offset, length, number) => {
        const r = normalise(kind, o);
        if (Array.isArray(r)) { for (const one of r) work.see(one, number); } else if (r) work.see(r, number); else unread++;
      });
      // The kind is only known once the first records come, so it is asked for on the way in.
      let head = [], have = 0;
      const settle = () => {
        if (kind || !head.length) return;
        const all = new Uint8Array(have);
        let at = 0;
        for (const b of head) { all.set(b, at); at += b.length; }
        const start = headText(all), found = recognise(start), order = orderOf(start);
        kind = found ? found.kind : "-";
        dayFirst = !!order.day;
        said = said || order.note;
        head = [];
        feed.push(all);
      };
      return {
        push(b) {
          if (!b || !b.length || kind === "-") return;
          if (kind) { feed.push(b); return; }
          head.push(b.slice());
          have += b.length;
          if (have >= MOST.head) settle();
        },
        next() {
          settle();
          const number = feed.next();
          kind = ""; head = []; have = 0;
          return number;
        },
        end() {
          settle();
          const got = feed.end();
          if (!got) return null;
          const out = work.finish(file, got.kind, modified);
          const odd = got.odd + unread;
          const notes = out.notes;
          notes.unshift("The times are in UTC.");
          if (slashed && said) notes.push(said);
          if (odd) notes.push(`${plural(odd, "record")} could not be read: cut short, damaged or in another layout.`);
          if (!work.n) notes.push("No record of this export could be read.");
          const result = { what: `${NAMES[got.kind]} (${SHAPES[got.shape]})`, records: work.n, notes, events: out.events, lists: out.lists, seen: out.seen };
          if (work.from) { result.from = work.from; result.to = work.to; }
          return result;
        },
      };
    }
    function read(bytes, where) {
      if (!bytes || !bytes.length || !mine(bytes.subarray(0, MOST.head))) return null;
      const log = open(where);
      log.push(bytes);
      return log.end();
    }

    // =================================================================================================== the table
    function look(bytes, where) {
      if (!bytes || !bytes.length || !mine(bytes.subarray(0, MOST.head))) return null;
      const width = widths(bytes);
      if (width) bytes = new TextEncoder().encode(new TextDecoder(width).decode(bytes));
      let room = 4096, n = 0, header = null, kind = "";
      const types = { at: Float64Array, len: Uint32Array, t: Float64Array, op: Uint32Array, who: Uint32Array, ip: Uint32Array, result: Uint32Array, app: Uint32Array };
      const col = {};
      for (const k of Object.keys(types)) col[k] = new types[k](room);
      const words = [""], ids = new Map([["", 0]]);
      const idOf = (s) => { let i = ids.get(s); if (i === undefined) { i = words.length; words.push(s); ids.set(s, i); } return i; };
      const form = recognise(headText(bytes)) || {};
      kind = form.kind;
      dayFirst = !!orderOf(headText(bytes)).day;
      const feed = records((o, offset, length) => {
        const got_ = normalise(kind, o), r = Array.isArray(got_) ? got_[0] : got_;
        if (!r) return;
        if (n >= room) { room *= 2; for (const k of Object.keys(types)) { const next = new types[k](room); next.set(col[k]); col[k] = next; } }
        col.at[n] = offset; col.len[n] = length; col.t[n] = r.t;
        col.op[n] = idOf(show(r.op, 100)); col.who[n] = idOf(show(r.who, 120)); col.ip[n] = idOf(r.ip); col.result[n] = idOf(show(r.result, 80)); col.app[n] = idOf(show(r.app, 80));
        n++;
      });
      feed.push(bytes);
      const got = feed.end();
      if (!got) return null;
      header = got.header;
      const utf8 = new TextDecoder("utf-8");
      const sliced = (i) => utf8.decode(bytes.subarray(col.at[i], col.at[i] + col.len[i]));
      function original(i) {
        let s = sliced(i);
        if (got.shape === "csv") {
          const f = csvLine(s.replace(/\r$/, ""), form.sep), o = {};
          for (let j = 0; j < header.length; j++) if (header[j] && f[j] !== undefined && f[j] !== "") o[header[j]] = f[j];
          return o;
        }
        return json(s.trim().replace(/,$/, "")) || {};
      }
      const columns = [{ id: "t", label: "When", type: "time" }, { id: "op", label: "What", type: "text" }, { id: "who", label: "Account", type: "text" }, { id: "ip", label: "From", type: "text" }, { id: "result", label: "Result", type: "text" }, { id: "app", label: "App", type: "text" }, { id: "details", label: "Details", type: "text" }];
      const filters = [["op", "What"], ["who", "Account"], ["ip", "From"], ["result", "Result"], ["app", "App"]].map(([id, label]) => {
        const tally = new Map();
        for (let i = 0; i < n; i++) if (col[id][i]) tally.set(col[id][i], (tally.get(col[id][i]) || 0) + 1);
        return { id, label, options: [...tally].sort((a, b) => b[1] - a[1] || (words[a[0]] < words[b[0]] ? -1 : 1)).slice(0, 200).map(([v, k]) => ({ value: words[v], label: words[v], n: k })) };
      }).filter((f) => f.options.length);

      function rowOf(i) {
        const raw = original(i), got_ = normalise(kind, raw), r = (Array.isArray(got_) ? got_[0] : got_) || { details: "" }, safe = masked(raw, 0), more = [];
        const walk = (v, name) => {
          if (more.length >= 200 || v === "" || v === null || v === undefined) return;
          if (typeof v !== "object") { more.push({ label: tidy(name, 120), value: tidy(v, 4000) }); return; }
          if (Array.isArray(v)) v.forEach((x, k) => walk(x, `${name} ${k + 1}`));
          else for (const k of Object.keys(v)) walk(v[k], name ? name + "." + k : k);
        };
        walk(safe, "");
        return { cells: [col.t[i], words[col.op[i]], words[col.who[i]], words[col.ip[i]], words[col.result[i]], words[col.app[i]], show(r.details)], more };
      }

      let lastQ = "", hits = null, lastKey = "", lastRows = null;
      function view(given_) {
        const ask = given_ || {}, q = String(ask.q || "").trim().slice(0, 500).toLowerCase(), desc = ask.desc !== false;
        const sort = columns.some((c) => c.id === ask.sort) && ask.sort !== "details" ? ask.sort : "t";
        const picked = {};
        for (const f of filters) { const v = ask.filters && ask.filters[f.id]; if (v && v.length) picked[f.id] = new Set([].concat(v).map(String)); }
        const key = JSON.stringify([q, Object.keys(picked).map((k) => [k, [...picked[k]]]), sort, desc]);
        if (key !== lastKey) {
          if (q && q !== lastQ) {
            lastQ = q;
            hits = new Uint8Array(n);
            // What is secret is not searched for, so that nobody can guess at it.
            for (let i = 0; i < n; i++) {
              const s = sliced(i);
              if (/pass|secret|token|cookie|bearer|eyJ|key/i.test(s)) { if (JSON.stringify(masked(original(i), 0)).toLowerCase().includes(q)) hits[i] = 1; }
              else if (s.toLowerCase().includes(q)) hits[i] = 1;
            }
          }
          const rows = [];
          for (let i = 0; i < n; i++) {
            if (q && !hits[i]) continue;
            let ok = true;
            for (const id of Object.keys(picked)) if (!picked[id].has(words[col[id][i]])) { ok = false; break; }
            if (ok) rows.push(i);
          }
          if (sort === "t") rows.sort((a, b) => col.t[a] - col.t[b] || a - b);
          else rows.sort((a, b) => (words[col[sort][a]] < words[col[sort][b]] ? -1 : words[col[sort][a]] > words[col[sort][b]] ? 1 : a - b));
          if (desc) rows.reverse();
          lastKey = key;
          lastRows = rows;
        }
        const offset = Math.max(0, Math.floor(+ask.offset || 0)), limit = Math.max(1, Math.min(1000, Math.floor(+ask.limit || 200)));
        const notes = ["The times are in UTC."];
        if (got.odd) notes.push(`${plural(got.odd, "record")} could not be read.`);
        return { title: `${NAMES[got.kind]} (${SHAPES[got.shape]})`, at: "", columns, rows: lastRows.slice(offset, offset + limit).map(rowOf), total: lastRows.length, filters, notes };
      }
      return { view };
    }
    return { mine, read, open, look };
  }
  (root.TRAWL_READERS || (root.TRAWL_READERS = {})).cloud = reader;
})(typeof window !== "undefined" ? window : globalThis);
