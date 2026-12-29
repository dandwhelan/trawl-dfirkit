// Writes made-up cloud log exports in the layouts docs/evidence/cloud.js reads, for the demo and the tests.
// Everything a caller gives is made up: accounts at example.com and addresses from the ranges kept for documents.
//
//   const M = TRAWL_MAKERS.cloud();
//   M.signInsCsv([{ t, user: "j.example@example.com", ip: "203.0.113.7", country: "GB", ua: "axios/1.7.9" }])
//   M.signInsJson([...])                    Graph's signIns, as { "value": [...] }
//   M.signInJson(e)                         one of them as an object
//   M.ualCsv(records)                       Purview's export: RecordId, CreationDate, RecordType, Operation, UserId, AuditData
//   M.ualOldCsv(records)                    Search-UnifiedAuditLog: CreationDate, UserIds, Operations, AuditData
//   M.ualLines(records) / M.ualArray(records)
//   M.record(t, operation, user, more)      one AuditData record
//   M.command(t, operation, user, ip, params, object)   an Exchange command, such as New-InboxRule
//   M.auditJson(list) / M.auditCsv(list)    Entra audit log: { t, op, by, ip, target, props: { name: value }, reason }
//   M.rulesCsv(list) / M.traceCsv(list) / M.cloudTrail(list) / M.googleCsv(list)
// Each returns a string. `t` is Unix seconds, UTC.
(function (root) {
  "use strict";
  (root.TRAWL_MAKERS || (root.TRAWL_MAKERS = {})).cloud = function maker() {
    const iso = (t) => new Date(t * 1000).toISOString().slice(0, 19);
    const quote = (v) => { const s = v === undefined || v === null ? "" : String(v); return /[",\r\n;]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s; };
    const csv = (header, rows) => [header.map(quote).join(",")].concat(rows.map((r) => r.map(quote).join(","))).join("\r\n") + "\r\n";
    const id = (i) => "00000000-0000-4000-8000-" + String(i).padStart(12, "0");

    function record(t, operation, user, more) {
      return Object.assign({ CreationTime: iso(t), Operation: operation, UserId: user, RecordType: 1, Workload: "Exchange", ResultStatus: "Succeeded", OrganizationId: id(1) }, more || {});
    }
    const command = (t, operation, user, ip, params, object) => record(t, operation, user, { ClientIP: ip.indexOf(":") >= 0 ? "[" + ip + "]:50100" : ip + ":50100", ObjectId: object || user, Parameters: Object.keys(params || {}).map((Name) => ({ Name, Value: String(params[Name]) })) });
    const ualCsv = (records) => csv(["RecordId", "CreationDate", "RecordType", "Operation", "UserId", "AuditData", "AssociatedAdminUnits", "AssociatedAdminUnitsNames"],
      records.map((r, i) => [id(i + 10), r.CreationTime + ".0000000Z", r.RecordType, r.Operation, r.UserId, JSON.stringify(r), "", ""]));
    const ualOldCsv = (records) => '#TYPE System.Management.Automation.PSCustomObject\r\n' + csv(["CreationDate", "UserIds", "Operations", "AuditData"], records.map((r) => [r.CreationTime, r.UserId, r.Operation, JSON.stringify(r)]));
    const ualLines = (records) => records.map((r) => JSON.stringify(r)).join("\n") + "\n";
    const ualArray = (records) => JSON.stringify(records, null, 2);

    function signInJson(e, i) {
      return { id: id(i || 0), createdDateTime: iso(e.t) + "Z", userPrincipalName: e.user, appId: id(2), appDisplayName: e.app || "Office 365 Exchange Online", ipAddress: e.ip, clientAppUsed: e.client || "Browser",
        userAgent: e.ua === undefined ? "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Edge/130.0" : e.ua, isInteractive: e.interactive !== false, authenticationProtocol: e.protocol || "none",
        riskLevelDuringSignIn: e.risk || "none", riskState: e.riskState || "none", status: { errorCode: e.code || 0, failureReason: e.code ? "Made up failure" : "Other." },
        deviceDetail: { browser: "Edge", operatingSystem: "Windows10" }, location: Object.assign({ city: "Example City", state: "Example", countryOrRegion: e.country || "GB" }, e.lat === undefined ? {} : { geoCoordinates: { latitude: e.lat, longitude: e.lon } }) };
    }
    const signInsJson = (list) => JSON.stringify({ "@odata.context": "https://graph.example.com/$metadata#auditLogs/signIns", value: list.map(signInJson) }, null, 1);
    const signInsCsv = (list) => csv(["Date (UTC)", "Request ID", "User agent", "User", "Username", "Application", "IP address", "Location", "Status", "Sign-in error code", "Failure reason", "Client app", "Authentication Protocol", "Browser", "Operating System"],
      list.map((e, i) => [iso(e.t) + "Z", id(i), e.ua === undefined ? "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Edge/130.0" : e.ua, "Sample Person", e.user, e.app || "Office 365 Exchange Online", e.ip, "Example City, Example, " + (e.country || "GB"),
        e.code ? "Failure" : "Success", e.code || 0, e.code ? "Made up failure" : "Other.", e.client || "Browser", e.protocol || "", "Edge", "Windows10"]));

    const auditObject = (e, i) => ({ id: id(i), category: "UserManagement", correlationId: id(i), result: e.result || "success", resultReason: e.reason || "", activityDisplayName: e.op, activityDateTime: iso(e.t) + "Z", loggedByService: "Core Directory",
      initiatedBy: { user: { userPrincipalName: e.by, ipAddress: e.ip || null } },
      targetResources: [{ type: "User", displayName: e.display || e.target, userPrincipalName: (e.target || "").indexOf("@") > 0 ? e.target : null, modifiedProperties: Object.keys(e.props || {}).map((k) => ({ displayName: k, oldValue: (e.old || {})[k] === undefined ? null : JSON.stringify(e.old[k]), newValue: JSON.stringify(e.props[k]) })) }] });
    const auditJson = (list) => JSON.stringify(list.map(auditObject), null, 1);
    const auditCsv = (list) => csv(["Date (UTC)", "CorrelationId", "Service", "Category", "ActivityDisplayName", "Result", "ResultReason", "ActorType", "ActorUserPrincipalName", "IPAddress", "Target1Type", "Target1DisplayName", "Target1UserPrincipalName", "Target1ModifiedProperty1Name", "Target1ModifiedProperty1NewValue", "Target1ModifiedProperty2Name", "Target1ModifiedProperty2NewValue"],
      list.map((e, i) => { const k = Object.keys(e.props || {}); return [iso(e.t) + "Z", id(i), "Core Directory", "UserManagement", e.op, e.result || "success", e.reason || "", "User", e.by, e.ip || "", "User", e.display || e.target || "", (e.target || "").indexOf("@") > 0 ? e.target : "",
        k[0] || "", k[0] ? JSON.stringify(e.props[k[0]]) : "", k[1] || "", k[1] ? JSON.stringify(e.props[k[1]]) : ""]; }));

    const RULE = ["MailboxOwnerId", "Name", "Enabled", "ForwardTo", "ForwardAsAttachmentTo", "RedirectTo", "DeleteMessage", "MoveToFolder", "MarkAsRead", "SubjectContainsWords", "Description"];
    const rulesCsv = (list) => csv(RULE, list.map((r) => RULE.map((k) => (r[k] === undefined ? (k === "Enabled" ? "True" : "") : r[k]))));
    const traceCsv = (list) => csv(["Received", "SenderAddress", "RecipientAddress", "Subject", "Status", "ToIP", "FromIP", "Size", "MessageId"],
      list.map((m, i) => [iso(m.t), m.from, m.to, m.subject || "Made up subject", "Delivered", "", m.ip || "", 1200, "<" + i + "@example.com>"]));

    const cloudTrail = (list) => JSON.stringify({ Records: list.map((e, i) => Object.assign({ eventVersion: "1.09", eventTime: iso(e.t) + "Z", eventSource: (e.service || "iam") + ".amazonaws.com", eventName: e.name, awsRegion: e.region || "eu-west-1", sourceIPAddress: e.ip || "203.0.113.10", userAgent: e.ua || "aws-cli/2.17 Python/3.11 Windows/10", eventID: id(i), eventType: "AwsApiCall",
      userIdentity: e.identity === "Root" ? { type: "Root", principalId: "000000000000", arn: "arn:aws:iam::000000000000:root" } : { type: e.identity || "IAMUser", accountId: "123456789012", userName: e.user || "sample.user", arn: "arn:aws:iam::123456789012:user/" + (e.user || "sample.user") },
      requestParameters: e.request || null, responseElements: e.response || null }, e.error ? { errorCode: e.error } : {}, e.extra ? { additionalEventData: e.extra } : {})) });

    const googleCsv = (list) => csv(["Date", "Event", "Description", "Actor", "IP address"], list.map((e) => [iso(e.t) + "+00:00", e.event, e.description || e.event, e.user, e.ip || "203.0.113.20"]));

    return { record, command, ualCsv, ualOldCsv, ualLines, ualArray, signInJson, signInsJson, signInsCsv, auditJson, auditCsv, rulesCsv, traceCsv, cloudTrail, googleCsv };
  };
})(typeof window !== "undefined" ? window : globalThis);
