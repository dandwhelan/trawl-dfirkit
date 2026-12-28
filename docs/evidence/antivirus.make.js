// Writes made-up logs of antivirus and other protection programs in the real formats, for the tests.
// docs/evidence/antivirus.js reads them. Each returns a Uint8Array of an ordinary day (updates, service starts, clean
// scans) with what you give added. Every name, account and address is made up.
//
//   const make = TRAWL_MAKERS.antivirus();
//   make.sophos([{ t: "02:00:00", name: "Troj/Example-A", file: "C:\\Users\\sam\\sample.exe", done: "stopped" }])
//
// An item: t (Unix seconds, or "HH:MM:SS" on 2026-03-07), name, file, done ("stopped", "left" or ""), who, machine,
// hash (hexadecimal), cls. A console writer also takes { off: true }, { signin: "ok" | "failed" } and { action: true },
// where its format has them.
// Writers: symantec, symantecSecurity, symantecManager, sophos, mcafee, endpointSecurity, trend, clamscan, clamd,
// removalTool, virlog, malwarebytes, eset, sophosCentral, bitdefender, trellix, trellixXml, crowdstrike, sentinel,
// cortex, carbonBlack, cisco, visionOne, cylance, withsecure.
(function (root) {
  "use strict";
  (root.TRAWL_MAKERS || (root.TRAWL_MAKERS = {})).antivirus = function maker() {
    const two = (n) => String(n).padStart(2, "0");
    const d = (t) => new Date(t * 1000);
    const iso = (t) => d(t).toISOString().slice(0, 19);
    const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    const DAYS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const ctime = (t) => `${DAYS[d(t).getUTCDay()]} ${MONTHS[d(t).getUTCMonth()]} ${String(d(t).getUTCDate()).padStart(2, " ")} ${iso(t).slice(11)} ${d(t).getUTCFullYear()}`;
    const usa = (t) => `${d(t).getUTCMonth() + 1}/${d(t).getUTCDate()}/${d(t).getUTCFullYear()}`;
    const start = Date.parse("2026-03-07T00:00:00Z") / 1000;
    const EARLY = start + 6 * 3600, LATE = start + 20 * 3600;
    function items(list) {
      return (list || []).map((i) => ({ name: "Trojan.Example", file: "C:\\Users\\sam\\Downloads\\sample.exe", done: "stopped", who: "sam", machine: "PC-EXAMPLE", hash: "", cls: "", ...i,
        t: typeof i.t === "string" ? Date.parse("2026-03-07T" + i.t + "Z") / 1000 : i.t === undefined ? start + 43200 : i.t })).sort((a, b) => a.t - b.t);
    }
    const bytes = (s) => new TextEncoder().encode(s);
    const lines = (all, end) => bytes(all.filter((l) => l !== "").join(end || "\r\n") + (end || "\r\n"));
    const utf16 = (s) => { const b = new Uint8Array(2 + s.length * 2); b[0] = 0xff; b[1] = 0xfe; for (let i = 0; i < s.length; i++) { b[2 + i * 2] = s.charCodeAt(i) & 255; b[3 + i * 2] = s.charCodeAt(i) >> 8; } return b; };
    const folderOf = (f) => f.slice(0, Math.max(f.lastIndexOf("\\"), f.lastIndexOf("/")) + 1);
    const nameOf = (f) => f.slice(folderOf(f).length);
    const jsonl = (all) => lines(all.map((o) => JSON.stringify(o)), "\n");

    const symHex = (t) => [d(t).getUTCFullYear() - 1970, d(t).getUTCMonth(), d(t).getUTCDate(), d(t).getUTCHours(), d(t).getUTCMinutes(), d(t).getUTCSeconds()].map((n) => n.toString(16).toUpperCase().padStart(2, "0")).join("");
    const quoted = (v) => (/[,"]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v);
    // The AV log: 39 fields, of which the reader uses the first fourteen and the version.
    function symLine(t, event, f) {
      const all = new Array(39).fill("");
      Object.assign(all, { 0: symHex(t), 1: event, 2: 2, 3: 1, 4: f.machine || "PC-EXAMPLE", 5: f.who || "SYSTEM", 6: f.name || "", 7: f.file || "", 8: 5, 9: 1, 10: f.action === undefined ? "" : f.action, 11: f.type || 0, 13: quoted(f.said || ""), 38: "14.3.1000.2000" });
      return all.join(",");
    }
    const symantec = (list) => lines([symLine(EARLY, 7, { said: "New virus definition file loaded. Version: 260306r." }), symLine(EARLY + 1, 14, {}),
      symLine(EARLY + 60, 3, { said: "Scan started" }), symLine(EARLY + 600, 2, { said: "Scan Complete:  Risks: 0   Scanned: 100" }), symLine(EARLY + 700, 4, { said: "LiveUpdate succeeded" }),
      ...items(list).map((i) => (i.off ? symLine(i.t, 57, {}) : symLine(i.t, 5, { name: i.name, file: i.file, who: i.who, machine: i.machine, action: { stopped: 1, left: 4, "": "" }[i.done] })))]);

    const fileTime = (t) => (BigInt(t + 11644473600) * 10000000n).toString(16).toUpperCase().padStart(16, "0");
    const hex8 = (n) => n.toString(16).padStart(8, "0");
    function securityLine(t, id, f) {
      const all = new Array(36).fill("");
      const back = (ip) => (ip ? ip.split(".").reverse().map((n) => two((+n).toString(16))).join("").toUpperCase() : "00000000");
      Object.assign(all, { 0: hex8(400), 1: fileTime(t), 2: hex8(id), 3: hex8(2), 5: back(f.host), 13: f.said || "", 15: f.process || "SYSTEM", 20: f.who || "sam", 30: f.name || "" });
      return all.join("\t");
    }
    const symantecSecurity = (list) => lines(["00000001\t00080000\t00000001\t00000000\t00000000", securityLine(EARLY, 207, { said: "Active Response ended." }),
      ...items(list).map((i) => securityLine(i.t, 206, { name: i.name, host: i.host, who: i.who, said: `[SID: 90001] ${i.name} attack ${i.done === "left" ? "detected but not blocked." : "blocked. Traffic has been blocked for this application: SYSTEM"}` }))]);

    const pairs = (o) => Object.entries(o).map(([k, v]) => `${k}: ${v}`).join(",");
    const at = (t) => iso(t).replace("T", " ");
    const symantecManager = (list) => lines([`Site: SITE1,Server: SEPM1,LiveUpdate started.`, `Site: SITE1,Server: SEPM1,Domain: Default,The management server received the client log successfully`,
      ...items(list).map((i) => {
        if (i.signin) return `Site: SITE1,Server: SEPM1,Domain: Default,Admin: ${i.who},Administrator${i.signin === "failed" ? "  log on failed" : " log on succeeded"}`;
        return `Security risk found,IP Address: 10.0.0.5,Computer name: ${i.machine},Source: Auto-Protect scan,Risk name: ${i.name},Occurrences: 1,${i.file},,Actual action: ${i.done === "left" ? "Left alone" : i.done ? "Quarantined" : "Details pending"},Requested action: Cleaned,Secondary action: Quarantined,Event time: ${at(i.t)},Inserted: ${at(i.t + 60)},User: ${i.who},Application hash: ${i.hash},Hash type: SHA2`;
      })], "\n");

    const savStamp = (t) => iso(t).replace(/-|:/g, "").replace("T", " ");
    const sophos = (list) => utf16([`${savStamp(EARLY)} Using detection data version 6.10 (detection engine 3.90.0). This version can detect 100 items.`, `${savStamp(EARLY + 5)} On-access scanning has been started.`, `${savStamp(EARLY + 600)} Scan 'Daily' completed.`,
      ...items(list).map((i) => (i.off ? `${savStamp(i.t)} On-access scanning has been disabled.` : i.done === "left" ? `${savStamp(i.t)} Virus/spyware '${i.name}' detected in '${i.file}'. Cleaning impossible.` : i.done ? `${savStamp(i.t)} File "${i.file}" belongs to virus/spyware '${i.name}'.\r\n${savStamp(i.t + 2)} The file "${i.file}" was cleaned.` : `${savStamp(i.t)} File "${i.file}" belongs to virus/spyware '${i.name}'.`))].join("\r\n") + "\r\n");

    const vse = (t, rest) => `${usa(t)}\t${d(t).getUTCHours() % 12 || 12}:${iso(t).slice(14)} ${d(t).getUTCHours() < 12 ? "AM" : "PM"}\t${rest.join("\t")}`;
    const mcafee = (list) => lines([vse(EARLY, ["Engine version\t=\t6500.0000"]), vse(EARLY, ["AntiVirus  DAT version\t=\t8000.0000"]), vse(EARLY + 30, ["Not scanned (The file is encrypted) ", "EXAMPLE\\sam", "C:\\Windows\\explorer.exe", "C:\\Users\\sam\\archive.zip"]),
      vse(EARLY + 40, ["Would be blocked by Access Protection rule  (rule is currently not enforced) ", "EXAMPLE\\sam", "C:\\Temp\\setup.exe", "C:\\Temp\\setup.tmp", "Common Maximum Protection:Prevent programs registering to autorun", "Action blocked : Create"]),
      ...items(list).map((i) => vse(i.t, [i.done === "left" ? "Delete failed " : i.done ? "Deleted " : "Not scanned (scan timed out)", i.who, "C:\\Windows\\explorer.exe", i.file, `${i.name} (${i.cls || "Trojan"})`]))]);
    const ensLine = (t, said) => `${iso(t).replace("T", " ")}.000Z \t|Activity|oasbl               |mfetp                     |       100|       200|OAS                 |oasbl.cpp(1)             | ${said}`;
    const endpointSecurity = (list) => lines([ensLine(EARLY, "On-Access Scanner started"), ensLine(EARLY + 60, "Content update completed"),
      ...items(list).map((i) => ensLine(i.t, `EXAMPLE\\${i.who} ran C:\\Windows\\explorer.exe, which attempted to access ${i.file}. The ${i.cls || "Trojan"} named ${i.name} was detected and ${i.done === "left" ? "would be blocked" : "deleted"}.`))]);

    const dayNo = (t) => iso(t).slice(0, 10).replace(/-/g, "");
    const trend = (list) => lines(items(list).map((i) => [dayNo(i.t), iso(i.t).slice(11, 16).replace(":", ""), i.name, i.done === "left" ? 5 : i.done ? 1 : 99, 1, "", folderOf(i.file), nameOf(i.file), "", i.t].join("<;>")));

    const clamSummary = (n) => ["", "----------- SCAN SUMMARY -----------", "Known viruses: 8000000", "Engine version: 1.3.0", "Scanned files: 100", `Infected files: ${n}`, "Time: 1.000 sec (0 m 1 s)", `Start Date: ${iso(EARLY).replace("T", " ").replace(/-/g, ":")}`, `End Date:   ${iso(LATE).replace("T", " ").replace(/-/g, ":")}`];
    const clamscan = (list) => lines(["/home/sam/notes.txt: OK"].concat(items(list).flatMap((i) => [`${i.file}: ${i.name} FOUND`, i.done === "stopped" ? `${i.file}: Removed.` : i.done === "left" ? `${i.file}: copied to '/var/quarantine/x'` : ""]), clamSummary((list || []).length)), "\n");
    const clamd = (list) => lines([`${ctime(EARLY)} -> +++ Started at ${ctime(EARLY)}`, `${ctime(EARLY + 1)} -> Reading databases from /var/lib/clamav`, `${ctime(EARLY + 600)} -> SelfCheck: Database status OK.`,
      ...items(list).map((i) => `${ctime(i.t)} -> ${i.file}: ${i.name}${i.hash ? `(${i.hash}:100)` : ""} FOUND`)], "\n");

    const removalTool = (list) => {
      const run = (t, body) => ["---------------------------------------------------------------------------------------", "Microsoft Windows Malicious Software Removal Tool v5.100, March 2026 (build 5.100.1)", `Started On ${ctime(t)}`, "", "Quick Scan Results:", "----------------", ...body, "", "Results Summary:", "----------------", body.length ? "" : "No infection found.", "Successfully Submitted Heartbeat Report", `Microsoft Windows Malicious Software Removal Tool Finished On ${ctime(t + 60)}`, "", `Return code: ${body.length ? "6 (0x6)" : "0 (0x0)"}`, ""];
      return utf16([...run(EARLY, []), ...items(list).flatMap((i) => run(i.t, [`Threat detected: ${i.name}${i.done === "stopped" ? " and Removed!" : i.done === "left" ? ", not removed." : ""}`, `file://${i.file}`, "    ->(SigSeq: 0x0000000000000001)"]))].join("\r\n") + "\r\n");
    };

    // ESET's binary log: a header, then records that start with 24 00 00 00 01 00 01 00 and hold tagged fields.
    function virlog(list) {
      const out = [];
      const u32 = (n) => [n & 255, (n >>> 8) & 255, (n >>> 16) & 255, (n >>> 24) & 255];
      const wide = (s) => Array.from(s + "\0").flatMap((c) => [c.charCodeAt(0) & 255, c.charCodeAt(0) >> 8]);
      const field = (tag, data) => [...u32(tag), ...u32(data.length), ...data];
      out.push(...new Array(16).fill(0));
      items(list).forEach((i, n) => {
        const ft = BigInt(i.t + 11644473600) * 10000000n;
        out.push(0x24, 0, 0, 0, 1, 0, 1, 0, ...u32(n + 1), ...u32(Number(ft & 0xffffffffn)), ...u32(Number(ft >> 32n)), 0, 0, 0, 0,
          ...field(0x004e0bbe, wide(i.file)), ...field(0x004e1d4d, wide(i.name)), ...field(0x004e03ee, wide(`${i.machine}\\${i.who}`)), ...field(0x004e2717, wide("30000 (20260306)")), ...field(0x004e0bc4, wide("C:\\Windows\\explorer.exe")),
          ...(i.hash.length === 40 ? field(0x0042139e, i.hash.match(/../g).map((x) => parseInt(x, 16))) : []));
      });
      return new Uint8Array(out);
    }

    const malwarebytes = (list) => bytes(JSON.stringify({ applicationVersion: "5.0.0", loggedOnUserName: "sam", threats: items(list).map((i) => ({ threatName: i.name, mainTrace: { objectPath: i.file, objectType: "file" }, linkedTraces: [] })), detectionDateTime: iso(items(list).length ? items(list)[0].t : EARLY) + "Z", threatsDetected: (list || []).length }, null, 2));

    const esetTime = (t) => `${two(d(t).getUTCDate())}-${MONTHS[d(t).getUTCMonth()]}-${d(t).getUTCFullYear()} ${iso(t).slice(11)}`;
    const eset = (list) => lines([`<12>1 ${iso(EARLY)}Z eraserver ERAServer 100 - - HEARTBEAT`, JSON.stringify({ event_type: "Audit_Event", hostname: "eset-server", occured: esetTime(EARLY), domain: "Policy", action: "Modify", target: "Default", user: "admin", result: "Success" }),
      ...items(list).map((i) => JSON.stringify(i.signin ? { event_type: "Audit_Event", hostname: "eset-server", occured: esetTime(i.t), domain: "Native user", action: "Login attempt", target: i.who, user: "", result: i.signin === "failed" ? "Failed" : "Success" }
        : { event_type: "Threat_Event", hostname: i.machine, occured: esetTime(i.t), threat_type: i.cls || "Trojan", threat_name: i.name, object_uri: "file:///" + i.file.replace(/\\/g, "/"), action_taken: i.done === "stopped" ? "Deleted" : i.done === "left" ? "Retained" : "", threat_handled: i.done !== "left", username: `${i.machine}\\${i.who}`, hash: i.hash }))], "\n");

    const sophosCentral = (list) => jsonl([{ type: "Event::Endpoint::UpdateSuccess", when: iso(EARLY) + ".000Z", name: "Update succeeded", location: "PC-EXAMPLE", source: "EXAMPLE\\sam", severity: "low" },
      ...items(list).map((i) => ({ type: i.off ? "Event::Endpoint::SavDisabled" : i.done === "left" ? "Event::Endpoint::Threat::CleanupFailed" : i.done ? "Event::Endpoint::Threat::CleanedUp" : "Event::Endpoint::Threat::Detected", when: iso(i.t) + ".000Z", threat: i.off ? "" : i.name, name: i.off ? "Real time protection disabled" : `Malware: '${i.name}' at '${i.file}'`, location: i.machine, source: `EXAMPLE\\${i.who}` }))]);

    const bitdefender = (list) => jsonl([{ module: "registration", computer_name: "PC-EXAMPLE", computer_fqdn: "pc.example.com" }, { module: "task-status", computer_name: "PC-EXAMPLE", computer_fqdn: "pc.example.com", status: 1 },
      ...items(list).map((i) => (i.off ? { module: "uninstall", computer_name: i.machine, computer_fqdn: "pc.example.com", timestamp: iso(i.t) + "Z" }
        : { module: "av", computer_name: i.machine, computer_fqdn: "pc.example.com", malware_type: "file", malware_name: i.name, file_path: i.file, hash: i.hash, final_status: i.done === "stopped" ? "deleted" : i.done === "left" ? "still present" : "", timestamp: iso(i.t) + "Z" }))]);

    const epo = (i) => ({ ThreatName: i.name, ThreatType: i.cls || "trojan", ThreatCategory: "av.detect", ThreatActionTaken: i.done === "stopped" ? "IDS_ALERT_ACT_TAK_DEL" : i.done === "left" ? "IDS_ALERT_ACT_TAK_NON" : "IDS_ALERT_ACT_TAK_UNKNOWN", DetectedUTC: at(i.t), TargetHostName: i.machine, TargetFileName: i.file, TargetUserName: `EXAMPLE\\${i.who}`, SourceProcessName: "C:\\Windows\\explorer.exe", TargetHash: i.hash });
    const trellix = (list) => jsonl([{ EPOEvent: { ThreatName: "none", ThreatCategory: "ops.update.end", DetectedUTC: at(EARLY), TargetHostName: "PC-EXAMPLE" } }, { "OrionAuditLog.CmdName": "Run Server Task", "OrionAuditLog.Message": "Pull from vendor site", "OrionAuditLog.UserName": "system", "OrionAuditLog.Success": true, "OrionAuditLog.StartTime": iso(EARLY) + "Z" },
      ...items(list).map((i) => (i.signin ? { "OrionAuditLog.CmdName": "Logon Attempt", "OrionAuditLog.UserName": i.who, "OrionAuditLog.Success": i.signin !== "failed", "OrionAuditLog.StartTime": iso(i.t) + "Z" } : { EPOEvent: epo(i) }))]);
    const xml = (v) => String(v).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
    const eventXml = (t, o) => `<29>1 ${iso(t)}.0Z epo.example.com EPOEvents - EventFwd [agentInfo@3401 tenantId="1"] <?xml version="1.0" encoding="UTF-8"?><EPOEvent>${Object.entries(o).map(([k, v]) => `<${k}>${xml(v)}</${k}>`).join("")}</EPOEvent>`;
    const trellixXml = (list) => lines([eventXml(EARLY, { ThreatName: "none", ThreatCategory: "ops.update.end", DetectedUTC: at(EARLY) }), ...items(list).map((i) => eventXml(i.t, epo(i)))], "\n");

    const falcon = (type, t, event) => ({ metadata: { customerIDString: "0".repeat(32), eventType: type, eventCreationTime: t * 1000 }, event });
    const crowdstrike = (list) => jsonl([falcon("AuthActivityAuditEvent", EARLY, { OperationName: "streamStarted", UserId: "api-client", Success: true }), falcon("UserActivityAuditEvent", EARLY, { OperationName: "detection_update", UserId: "analyst@example.com" }),
      ...items(list).map((i) => (i.signin ? falcon("AuthActivityAuditEvent", i.t, { OperationName: "userAuthenticate", UserId: i.who, UserIp: i.host || "198.51.100.7", UTCTimestamp: i.t, Success: i.signin !== "failed" })
        : i.action ? falcon("RemoteResponseSessionStartEvent", i.t, { UserName: i.who, HostnameField: i.machine, StartTimestamp: i.t })
          : falcon("DetectionSummaryEvent", i.t, { DetectName: i.name, ComputerName: i.machine, UserName: i.who, FileName: nameOf(i.file), FilePath: folderOf(i.file).replace(/^C:/i, "\\Device\\HarddiskVolume3"), SHA256String: i.hash, SeverityName: "Medium", ProcessStartTime: i.t, PatternDispositionDescription: i.done === "stopped" ? "Prevention/Quarantine, process was blocked from execution and quarantined." : i.done === "left" ? "Detection, process would have been blocked if related prevention policy setting was enabled." : "Detection", PatternDispositionFlags: { ProcessBlocked: i.done === "stopped" } })))]);

    const sentinel = (list) => jsonl([{ activityType: 90, createdAt: iso(EARLY) + "Z", primaryDescription: "Agent PC-EXAMPLE started full disk scan.", siteId: "1", data: { computerName: "PC-EXAMPLE" } },
      ...items(list).map((i) => (i.signin ? { activityType: 27, createdAt: iso(i.t) + "Z", primaryDescription: `The management user ${i.who} ${i.signin === "failed" ? "failed to log in to" : "logged in to"} the management console with IP Address 198.51.100.7.`, siteId: "1", data: { username: i.who, ipAddress: "198.51.100.7" } }
        : i.off ? { activityType: 76, createdAt: iso(i.t) + "Z", primaryDescription: `The management user ${i.who} added a new exclusion for C:\\Temp.`, siteId: "1", data: { username: i.who } }
          : { threatInfo: { threatName: i.name, filePath: i.file, sha1: i.hash, classification: i.cls || "Malware", mitigationStatus: i.done === "stopped" ? "mitigated" : i.done === "left" ? "not_mitigated" : "", createdAt: iso(i.t) + "Z" }, agentRealtimeInfo: { agentComputerName: i.machine } }))]);

    const cortex = (list) => jsonl(items(list).map((i, n) => ({ alert_id: String(n + 1), severity: "medium", name: i.name, category: "Malware", action: i.done === "stopped" ? "BLOCKED" : i.done === "left" ? "DETECTED" : "", action_pretty: i.done === "stopped" ? "Prevented (Blocked)" : i.done === "left" ? "Detected (Reported)" : "", detection_timestamp: i.t * 1000, host_name: i.machine, user_name: [`EXAMPLE\\${i.who}`], action_file_path: i.file, action_file_sha256: i.hash, actor_process_command_line: ["C:\\Windows\\explorer.exe"], agent_os_type: "AGENT_OS_WINDOWS" })));

    const carbonBlack = (list) => jsonl([{ eventTime: EARLY * 1000, orgName: "example.com", loginName: "api", clientIp: "198.51.100.9", description: "Connector updated" },
      ...items(list).map((i) => (i.signin ? { eventTime: i.t * 1000, orgName: "example.com", loginName: i.who, clientIp: "198.51.100.9", description: i.signin === "failed" ? "Login failed" : "Logged in successfully" }
        : { type: "CB_ANALYTICS", org_key: "EXAMPLE", reason: `A known virus (${i.name}) was detected running.`, severity: 5, first_event_timestamp: iso(i.t) + "Z", process_name: i.file, process_sha256: i.hash, device_name: i.machine, device_username: i.who, sensor_action: i.done === "stopped" ? "DENY" : i.done === "left" ? "ALLOW" : "", alert_url: "https://example.com/alerts/1" }))]);

    const cisco = (list) => jsonl([{ data: { date: iso(EARLY) + "+00:00", event_type: "Scan Completed, No Detections", event_type_id: 554696715, connector_guid: "x", computer: { hostname: "PC-EXAMPLE" } } },
      ...items(list).map((i) => ({ data: { date: iso(i.t) + "+00:00", event_type: i.done === "left" ? "Quarantine Failure" : i.done ? "Threat Quarantined" : "Threat Detected", event_type_id: 1090519054, connector_guid: "x", detection: i.name, computer: { hostname: i.machine, user: i.who }, file: { file_path: "\\\\?\\" + i.file, identity: { sha256: i.hash } } } }))]);

    const visionOne = (list) => jsonl([{ loggedDateTime: iso(EARLY) + "Z", loggedUser: "analyst", loggedRole: "Operator", category: "Settings", activity: "Viewed a report", result: "Successful" },
      ...items(list).map((i) => (i.signin ? { loggedDateTime: iso(i.t) + "Z", loggedUser: i.who, loggedRole: "Operator", category: "Logon and Logoff", activity: "Log on", result: i.signin === "failed" ? "Unsuccessful" : "Successful" }
        : { eventTimeDT: iso(i.t) + "Z", endpointHostName: i.machine, malName: i.name, fullPath: i.file, fileHash: i.hash, actResult: i.done === "stopped" ? "Quarantined successfully" : i.done === "left" ? "Unable to quarantine file" : "", productCode: "xes" }))]);

    const cylanceLine = (t, said) => `<44>1 ${iso(t)}.000000Z sysloghost CylancePROTECT - - - ${said}`;
    const cylance = (list) => lines([cylanceLine(EARLY, "Event Type: Device, Event Name: Device Updated, Device Name: PC-EXAMPLE"),
      ...items(list).map((i) => cylanceLine(i.t, i.signin ? `Event Type: AuditLog, Event Name: ${i.signin === "failed" ? "LoginFailure" : "LoginSuccess"}, Message: Provider: CylancePROTECT, User: ${i.who}`
        : `Event Type: Threat, Event Name: ${i.done === "stopped" ? "threat_quarantined" : "threat_found"}, Device Name: ${i.machine}, IP Address: (10.0.0.5), File Name: ${nameOf(i.file)}, Path: ${folderOf(i.file)}, SHA256: ${i.hash}, Status: ${i.done === "left" ? "Allowed" : i.done ? "Quarantined" : ""}, Threat Classification: ${i.name}`))], "\n");

    const withsecure = (list) => jsonl([{ engine: "systemEventsLog", severity: "info", clientTimestamp: iso(EARLY) + "Z", persistenceTimestamp: iso(EARLY) + "Z", message: "Operating system started", details: {}, device: { name: "PC-EXAMPLE" } },
      ...items(list).map((i) => ({ engine: i.off ? "setting" : "realtimeScanning", severity: "warning", action: i.done === "stopped" ? "quarantined" : i.done === "left" ? "reported" : "", clientTimestamp: iso(i.t) + "Z", persistenceTimestamp: iso(i.t) + "Z", details: i.off ? { alertType: "product.path.excluded", path: i.file, userName: i.who } : { infectionName: i.name, filePath: i.file, userName: i.who }, device: { name: i.machine } }))]);

    return { symantec, symantecSecurity, symantecManager, sophos, mcafee, endpointSecurity, trend, clamscan, clamd, removalTool, virlog, malwarebytes, eset, sophosCentral, bitdefender, trellix, trellixXml, crowdstrike, sentinel, cortex, carbonBlack, cisco, visionOne, cylance, withsecure };
  };
})(typeof window !== "undefined" ? window : globalThis);
