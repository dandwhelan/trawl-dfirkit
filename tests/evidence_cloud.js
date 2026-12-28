// Runs docs/evidence/cloud.js in Node on made-up exports and prints what it read, as JSON.
// tests/test_evidence_cloud.py reads it. Every name and address here is made up.
//        node evidence_cloud.js <repo> fixes     each mistake once found, with the ordinary case beside it
// Usage: node evidence_cloud.js <repo> read      the telling and the ordinary cases, and an ordinary month
//        node evidence_cloud.js <repo> look      what is shown when an export is opened
//        node evidence_cloud.js <repo> damaged   cut short, scrambled and hostile files: nothing may hang or crash
//        node evidence_cloud.js <repo> large     a 40 MB audit log, read in pieces
//        node evidence_cloud.js <repo> services  the other services, each in its own layout
//        node evidence_cloud.js <repo> audit     audit logs of clusters, password vaults, identity and work services
const path = require("path");
const [root, what] = process.argv.slice(2);
if (+process.versions.node.split(".")[0] < 20) process.exit(3);
global.window = {};
require(path.resolve(root, "docs", "evidence", "cloud.js"));
require(path.resolve(root, "docs", "evidence", "cloud.make.js"));
// As the worker gets them: from their text alone.
const R = new Function("return (" + window.TRAWL_READERS.cloud.toString() + ")()")();
const M = new Function("return (" + window.TRAWL_MAKERS.cloud.toString() + ")()")();

const at = (text) => Date.parse(text.replace(" ", "T") + "Z") / 1000;
const T = at("2026-03-12 09:00:00"), DAY = 86400, HOUR = 3600;
const A = "alex@example.com", B = "blair@example.com", C = "casey@example.com", ADMIN = "admin@example.com";
const PEOPLE = Array.from({ length: 12 }, (_, i) => `user${i}@example.com`);
const OFFICE = "192.0.2.10", HOME = "198.51.100.7", PHONE = "198.51.100.80", BAD = "203.0.113.66", WORSE = "2001:db8::bad";
const S = "S3CR3T-NEVER-SHOWN";
const bytes = (s) => new TextEncoder().encode(s);
const where = (name, modified) => ({ path: "cloud/" + name, folder: "cloud", name, user: "", created: 0, modified: modified || T + 10 * DAY });
const read = (name, text, modified) => R.read(bytes(text), where(name, modified));

const ua = {
  axios: "axios/1.7.9", bav: "BAV2ROPC", node: "node-fetch/1.0", py: "python-requests/2.32.3",
};
const ok = (t, user, ip, more) => Object.assign({ t, user, ip, country: "GB" }, more || {});
const bad = (t, user, ip, more) => ok(t, user, ip, Object.assign({ code: 50126 }, more || {}));
// A week of ordinary work, so that what comes after has something to be new against.
const usual = (user, ip) => [0, 1, 2, 3, 4].map((d) => ok(T - (6 - d) * DAY, user, ip || OFFICE));

const rule = (t, user, ip, params, op) => M.command(t, op || "New-InboxRule", user, ip, Object.assign({ Name: "x" }, params), user + "\\" + (params.Name || "x"));
const owaRule = (t, user, ip, name, actions, condition, operation) => M.record(t, "UpdateInboxRules", user, { RecordType: 2, ClientIPAddress: ip, MailboxOwnerUPN: user,
  OperationProperties: [{ Name: "RuleOperation", Value: operation || "AddMailboxRule" }, { Name: "RuleName", Value: name }, { Name: "RuleActions", Value: JSON.stringify(actions) }, { Name: "RuleCondition", Value: condition || "" }] });
const accessed = (t, user, ip, app, items, sync) => M.record(t, "MailItemsAccessed", user, { RecordType: 50, ClientIPAddress: ip, MailboxOwnerUPN: user, AppId: app || "00000002-0000-0ff1-ce00-000000000000", ClientInfoString: "Client=OWA", OperationCount: items || 1,
  OperationProperties: [{ Name: "MailAccessType", Value: sync ? "Sync" : "Bind" }] });
const fileOp = (t, user, ip, operation, i) => M.record(t, operation || "FileDownloaded", user, { RecordType: 6, Workload: "OneDrive", ClientIP: ip, SourceFileName: `file${i}.docx`, SourceRelativeUrl: "Documents", ObjectId: `https://example.sharepoint.com/Documents/file${i}.docx` });
const logon = (t, user, ip, more) => M.record(t, "UserLoggedIn", user, Object.assign({ Workload: "AzureActiveDirectory", RecordType: 15, ClientIP: ip, ActorIpAddress: ip, ApplicationId: "d3590ed6-52b3-4102-aeff-aad2292ab01c", ExtendedProperties: [{ Name: "UserAgent", Value: "Mozilla/5.0" }] }, more || {}));
const many = (n, f) => Array.from({ length: n }, (_, i) => f(i));

// ---------------------------------------------------------------- telling and ordinary, sign by sign
const UAL = {
  "rule hides money mail": [rule(T, A, BAD, { Name: ".", SubjectContainsWords: "invoice;payment", MoveToFolder: "RSS Feeds", MarkAsRead: "True" })],
  "rule deletes warnings": [rule(T, A, BAD, { Name: "a1", SubjectOrBodyContainsWords: "hacked;phishing", DeleteMessage: "True" })],
  "rule forwards outside": [logon(T - 10, A, OFFICE), rule(T, A, OFFICE, { Name: "backup", ForwardTo: "drop@example.net" })],
  "rule sorts mail": [rule(T, A, OFFICE, { Name: "Newsletters", From: "news@example.org", MoveToFolder: "Reading" }), rule(T + 9, A, OFFICE, { Name: "Old alerts", SubjectContainsWords: "build alert", DeleteMessage: "True" }),
    logon(T - 10, B, OFFICE), rule(T + 20, A, OFFICE, { Name: "To Blair", ForwardTo: B })],
  "rule from webmail": [owaRule(T, A, BAD, ",,", [{ ActionType: "Move", FolderName: "Conversation History" }, { ActionType: "MarkAsRead" }], "SubjectContains 'invoice' 'wire'")],
  "rule from webmail forwards": [logon(T - 9, A, OFFICE), owaRule(T, A, OFFICE, "sync", [{ ActionType: "Forward", Recipients: [{ Address: "drop@example.net" }] }])],
  "rule from webmail ordinary": [owaRule(T, A, OFFICE, "Team", [{ ActionType: "Move", FolderName: "Team" }], "From 'blair@example.com'"), owaRule(T + 5, A, OFFICE, "Team", [], "", "RemoveMailboxRule")],
  "forwarding set": [logon(T - 9, A, OFFICE), M.command(T, "Set-Mailbox", A, BAD, { Identity: A, ForwardingSmtpAddress: "smtp:drop@example.net", DeliverToMailboxAndForward: "True" })],
  "forwarding inside": [logon(T - 9, A, OFFICE), M.command(T, "Set-Mailbox", ADMIN, OFFICE, { Identity: A, ForwardingSmtpAddress: "smtp:" + B }), M.command(T + 9, "Set-Mailbox", ADMIN, OFFICE, { Identity: A, ForwardingSmtpAddress: "" })],
  "transport rule": [logon(T - 9, ADMIN, OFFICE), M.command(T, "New-TransportRule", ADMIN, BAD, { Name: "journal", BlindCopyTo: "drop@example.net" })],
  "transport rule ordinary": [M.command(T, "New-TransportRule", ADMIN, OFFICE, { Name: "Disclaimer", ApplyHtmlDisclaimerText: "Made up words" })],
  "audit off": [M.command(T, "Set-AdminAuditLogConfig", ADMIN, BAD, { UnifiedAuditLogIngestionEnabled: "False" }), M.command(T + 9, "Set-MailboxAuditBypassAssociation", ADMIN, BAD, { Identity: A, AuditBypassEnabled: "True" })],
  "audit settings ordinary": [M.command(T, "Set-AdminAuditLogConfig", ADMIN, OFFICE, { AdminAuditLogAgeLimit: "180" }), M.command(T + 9, "Set-Mailbox", ADMIN, OFFICE, { Identity: A, AuditEnabled: "True" })],
  "search exported": [M.record(T, "SearchExported", ADMIN, { Workload: "SecurityComplianceCenter", ClientIP: OFFICE }), M.command(T + 60, "New-ComplianceSearchAction", ADMIN, OFFICE, { SearchName: "all", Export: "True" })],
  "search only": [M.record(T, "SearchCreated", ADMIN, { Workload: "SecurityComplianceCenter", ClientIP: OFFICE })],
  "downloads far above usual": [1, 2, 3, 4].flatMap((d) => many(5, (i) => fileOp(T - d * DAY + i, A, OFFICE, "FileDownloaded", i))).concat(many(600, (i) => fileOp(T + i, A, OFFICE, "FileDownloaded", i))),
  "downloads by a new computer": [1, 2, 3].flatMap((d) => many(5, (i) => fileOp(T - d * DAY + i, A, OFFICE, "FileDownloaded", i))).concat(many(900, (i) => fileOp(T + i, A, OFFICE, "FileSyncDownloadedFull", i))),
  "downloads ordinary": [1, 2, 3].flatMap((d) => many(40, (i) => fileOp(T - d * DAY + i, A, OFFICE, "FileDownloaded", i))),
  "many deleted": many(700, (i) => fileOp(T + i, A, OFFICE, "HardDelete", i)),
  "tidying": many(120, (i) => fileOp(T + i, A, OFFICE, "FileRecycled", i)),
  "mail burst": [logon(T - 9, A, OFFICE)].concat(many(250, (i) => M.record(T + i * 5, "Send", A, { RecordType: 2, ClientIPAddress: BAD, MailboxOwnerUPN: A, Item: { Subject: "Made up" } }))),
  "mail ordinary": [logon(T - 9, A, OFFICE)].concat(many(40, (i) => M.record(T + i * 60, "Send", A, { RecordType: 2, ClientIPAddress: OFFICE, MailboxOwnerUPN: A }))),
  "mail read from a phishing kit's address": [
    ...many(5, (d) => accessed(T - (6 - d) * DAY, A, OFFICE)),
    logon(T, A, BAD, { ExtendedProperties: [{ Name: "UserAgent", Value: ua.axios }] }),
    accessed(T + 300, A, BAD, "", 40, true), rule(T + 400, A, BAD, { Name: "n", From: "x@example.org", MoveToFolder: "Archive" }),
    fileOp(T + 500, A, BAD, "FileDownloaded", 1), M.record(T + 600, "Send", A, { RecordType: 2, ClientIPAddress: BAD, MailboxOwnerUPN: A })],
  "mail read by a new phone": [...many(6, (d) => accessed(T - (7 - d) * DAY, A, OFFICE)), logon(T, A, PHONE), accessed(T + 60, A, PHONE)],
  "mail read by a new application": [...many(6, (d) => accessed(T - (7 - d) * DAY, A, OFFICE)), accessed(T, A, OFFICE, "11111111-2222-3333-4444-555555555555", 3)],
  "sign-ins in the audit log": [logon(T, A, BAD, { ExtendedProperties: [{ Name: "UserAgent", Value: "Mozilla/5.0" }, { Name: "RequestType", Value: "Cmsi:Cmsi" }] }),
    logon(T + 5, B, "203.0.113.90", { ExtendedProperties: [{ Name: "UserAgent", Value: ua.bav }] })],
};

const SIGNIN = {
  "program": [...usual(A), ok(T, A, BAD, { ua: ua.axios, country: "NL" })],
  "program only": [ok(T, A, BAD, { ua: ua.node })],
  "office script": [...usual(A), ...usual(B), ok(T, A, OFFICE, { ua: ua.py })],
  "old protocol": [...usual(A), ok(T, A, OFFICE, { client: "Authenticated SMTP" }), ok(T + 5, A, HOME, { client: "IMAP4" })],
  "old way with a password only": [ok(T, A, BAD, { ua: ua.bav, client: "Other clients" })],
  "device code": [...usual(A), ok(T, A, BAD, { protocol: "deviceCode" })],
  "device code at the office": [...usual(A), ...usual(B), ok(T, A, OFFICE, { protocol: "deviceCode", app: "Azure CLI" })],
  "spray": [...many(12, (i) => bad(T + i * 30, PEOPLE[i], BAD)), ok(T + 900, PEOPLE[3], BAD)],
  "spray that failed": [...many(12, (i) => bad(T + i * 30, PEOPLE[i], BAD))],
  "spray over many addresses": [...many(12, (i) => bad(T + i * 30, PEOPLE[i], `203.0.113.${100 + i}`, { ua: ua.py }))],
  "monday at the office": [...many(9, (i) => bad(T + i * 30, PEOPLE[i], OFFICE)), ...many(30, (i) => ok(T + 400 + i, PEOPLE[i % 12], OFFICE))],
  "slow mistakes": [...many(12, (i) => bad(T + i * DAY, PEOPLE[i], BAD))],
  "guessed": [...many(25, (i) => bad(T + i * 20, A, BAD)), ok(T + 600, A, BAD)],
  "old password on a phone": [ok(T - DAY, A, PHONE), ...many(25, (i) => bad(T + i * 20, A, PHONE)), ok(T + 600, A, PHONE)],
  "mistyped": [...many(4, (i) => bad(T + i * 20, A, HOME)), ok(T + 600, A, HOME)],
  "second check pushed": [...many(6, (i) => ok(T + i * 60, A, BAD, { code: 500121 })), ok(T + 500, A, BAD)],
  "second check missed once": [ok(T, A, HOME, { code: 500121 }), ok(T + 60, A, HOME)],
  "risky": [ok(T, A, BAD, { risk: "high", riskState: "atRisk" })],
  "risky dealt with": [ok(T, A, HOME, { risk: "medium", riskState: "remediated" })],
  "two countries": [ok(T, A, HOME, { country: "GB", lat: 51.5, lon: -0.1 }), ok(T + 1200, A, BAD, { country: "NG", lat: 6.5, lon: 3.4 })],
  "a journey": [ok(T, A, HOME, { country: "GB" }), ok(T + 5 * HOUR, A, BAD, { country: "ES" })],
  "not a person": [ok(T, A, HOME, { country: "GB" }), ok(T + 60, A, BAD, { country: "US", interactive: false })],
};

const change = (t, op, target, more) => Object.assign({ t, op, by: ADMIN, ip: OFFICE, target, props: {} }, more || {});
const AUDIT = {
  "consent": [change(T, "Consent to application.", "", { by: A, ip: BAD, display: "Mail Helper", props: { "ConsentContext.IsAdminConsent": "False", "ConsentAction.Permissions": "[] => [Scope: offline_access Mail.Read Mail.Send]" } })],
  "consent to a known tool": [change(T, "Consent to application.", "", { by: A, display: "PERFECTDATA SOFTWARE", props: { "ConsentContext.IsAdminConsent": "False" } })],
  "consent ordinary": [change(T, "Consent to application.", "", { by: ADMIN, display: "Expenses", props: { "ConsentContext.IsAdminConsent": "True", "ConsentAction.Permissions": "[Scope: User.Read openid profile]" } })],
  "new administrator": [change(T, "Add user.", "new@example.com"), change(T + 600, "Add member to role.", "new@example.com", { props: { "Role.DisplayName": "Global Administrator" } })],
  "highest rights given": [change(T, "Add member to role.", B, { props: { "Role.DisplayName": "Global Administrator" } })],
  "role for somebody long there": [change(T, "Add member to role.", B, { props: { "Role.DisplayName": "Helpdesk Administrator" } }), change(T + 5, "Invite external user", "guest@example.org"), change(T + 9, "Add user.", "new@example.com")],
  "policy off": [change(T, "Update conditional access policy", "", { display: "Require MFA", old: { policy: { state: "enabled" } }, props: { policy: { state: "disabled" } } })],
  "policy gone": [change(T, "Delete conditional access policy", "", { display: "Require MFA" })],
  "policy edited": [change(T, "Update conditional access policy", "", { display: "Require MFA", old: { policy: { state: "enabled" } }, props: { policy: { state: "enabled" } } })],
  "app password": [change(T, "User registered security info", A, { by: A, ip: HOME, reason: "User registered App Password" })],
  "new phone": [change(T, "User registered security info", A, { by: A, ip: PHONE, reason: "User registered Mobile Phone" }), change(T - 60, "User deleted security info", A, { by: A, ip: PHONE, reason: "User deleted Mobile Phone" })],
  "second check off": [change(T, "Disable Strong Authentication.", A)],
  "application secret": [change(T, "Update application \u2013 Certificates and secrets management ", "", { display: "Backup" }), change(T + 9, "Add service principal credentials.", "", { display: "Backup" })],
  "failed change": [change(T, "Disable Strong Authentication.", A, { result: "failure" })],
};

const RULES = [
  { MailboxOwnerId: A, Name: "..", ForwardTo: "", DeleteMessage: "True", SubjectContainsWords: "invoice" },
  { MailboxOwnerId: A, Name: "out", ForwardTo: "\"Drop\" [SMTP:drop@example.net]" },
  { MailboxOwnerId: B, Name: "Newsletters", MoveToFolder: "Reading", Description: "If the message is from news@example.org" },
  { MailboxOwnerId: B, Name: "old", Enabled: "False", ForwardTo: "drop@example.net" },
];
const TRACE = {
  "burst": many(300, (i) => ({ t: T + i * 4, from: A, to: `person${i}@example.net`, subject: "Please see the made up document", ip: BAD })).concat(many(5, (i) => ({ t: T - DAY + i * 600, from: A, to: B }))),
  "ordinary": many(60, (i) => ({ t: T + i * 4, from: A, to: `person${i}@example.net`, subject: "Made up newsletter" })).concat(many(150, (i) => ({ t: T + i, from: "list@example.org", to: B })), many(200, (i) => ({ t: T + DAY + i, from: "news@example.org", to: `user${i}@example.com` }))),
};

const trail = (t, name, more) => Object.assign({ t, name }, more || {});
const AWS = {
  "logging stopped": [trail(T, "StopLogging", { service: "cloudtrail", ip: BAD }), trail(T + 9, "DeleteDetector", { service: "guardduty", ip: BAD })],
  "root used": [trail(T, "ConsoleLogin", { identity: "Root", extra: { MFAUsed: "No" }, response: { ConsoleLogin: "Success" } }), trail(T + 9, "CreateAccessKey", { identity: "Root" })],
  "administrator given": [trail(T, "CreateUser", { request: { userName: "svc" } }), trail(T + 5, "CreateAccessKey", { request: { userName: "svc" } }), trail(T + 9, "AttachUserPolicy", { request: { userName: "svc", policyArn: "arn:aws:iam::aws:policy/AdministratorAccess" } })],
  "keys tried": [trail(T, "GetCallerIdentity", { service: "sts", ip: BAD, ua: "aws-cli/2.1 Python/3.11 Linux/6.1-kali" }), trail(T + 60, "CreateAccessKey", { ip: BAD })],
  "data opened": [trail(T, "PutBucketPolicy", { service: "s3", request: { bucketName: "made-up", bucketPolicy: { Statement: [{ Effect: "Allow", Principal: "*", Action: "s3:GetObject" }] } } })],
  "ordinary": [trail(T, "GetCallerIdentity", { service: "sts" }), trail(T + 1, "ConsoleLogin", { extra: { MFAUsed: "No" }, response: { ConsoleLogin: "Success" } }), trail(T + 2, "AttachRolePolicy", { request: { roleName: "r", policyArn: "arn:aws:iam::aws:policy/ReadOnlyAccess" } }), trail(T + 3, "UpdateTrail", { service: "cloudtrail" })],
  "logging tried": [trail(T, "StopLogging", { service: "cloudtrail", error: "AccessDenied" }), trail(T + 60, "LeaveOrganization", { service: "organizations", error: "AccessDenied" })],
  "logging cut down": [trail(T, "PutEventSelectors", { service: "cloudtrail", request: { trailName: "all", eventSelectors: [{ readWriteType: "ReadOnly", includeManagementEvents: false }] } }), trail(T + 60, "PutBucketLifecycle", { service: "s3", request: { bucketName: "made-up-trail-logs", LifecycleConfiguration: { Rule: { ID: "x", Expiration: { Days: 1 }, Status: "Enabled" } } } })],
  "logging set right": [trail(T, "PutEventSelectors", { service: "cloudtrail", request: { trailName: "all", eventSelectors: [{ readWriteType: "All", includeManagementEvents: true }] } }), trail(T + 60, "PutBucketLifecycle", { service: "s3", request: { bucketName: "made-up-trail-logs", LifecycleConfiguration: { Rule: { ID: "x", Expiration: { Days: 365 }, Status: "Enabled" } } } })],
  "machines by the dozen": many(40, (i) => trail(T + i * 20, "RunInstances", { service: "ec2", ip: BAD, region: ["us-east-1", "eu-west-1", "ap-south-1", "sa-east-1"][i % 4], request: { instanceType: "p3.16xlarge" }, error: i % 10 ? "Client.UnauthorizedOperation" : undefined })),
  "machines at work": many(60, (i) => trail(T + i * 20, "RunInstances", { service: "ec2", request: { instanceType: "t3.micro" } })).concat(many(30, (i) => trail(T + 7200 + i * 20, "RunInstances", { service: "ec2", request: { instanceType: "t3.micro" }, error: "Server.InsufficientInstanceCapacity" }))),
  "key tried on everything": many(45, (i) => trail(T + i, "List" + "Thing".repeat(1 + (i % 9)) + (i % 5), { service: "made" + i, ip: BAD, error: "AccessDenied" })),
  "a program without a right": many(200, (i) => trail(T + i * 9, ["ListBuckets", "GetBucketAcl", "DescribeInstances"][i % 3], { service: "s3", error: "AccessDenied" })),
  "secrets read out": many(40, (i) => trail(T + i, "GetSecretValue", { service: "secretsmanager", request: { secretId: `arn:aws:secretsmanager:eu-west-2:123456789012:secret:made-up-${i}` } })),
  "one secret again and again": many(90, (i) => trail(T + i * 30, "GetSecretValue", { service: "secretsmanager", request: { secretId: "made-up" } })),
  "machine passwords": many(20, (i) => trail(T + i, "GetPasswordData", { service: "ec2", request: { instanceId: "i-0000" + i }, error: "Client.UnauthorizedOperation" })),
  "ways in added": [
    trail(T, "UpdateAssumeRolePolicy", { service: "iam", request: { roleName: "backup", policyDocument: '{"Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::999988887777:root"},"Action":"sts:AssumeRole"}]}' } }),
    trail(T + 60, "CreateTrustAnchor", { service: "rolesanywhere", request: { name: "made-up" } }), trail(T + 120, "DeactivateMFADevice", { service: "iam", request: { userName: "svc" } }),
    trail(T + 180, "AddPermission20150331v2", { service: "lambda", request: { functionName: "made-up", principal: "*", action: "lambda:InvokeFunction" } }),
    trail(T + 240, "AuthorizeSecurityGroupIngress", { service: "ec2", request: { groupId: "sg-1", ipPermissions: { items: [{ ipProtocol: "tcp", fromPort: 3389, toPort: 3389, ipRanges: { items: [{ cidrIp: "0.0.0.0/0" }] } }] } } }),
    trail(T + 300, "ModifyDBSnapshotAttribute", { service: "rds", request: { dBSnapshotIdentifier: "made-up", attributeName: "restore", valuesToAdd: ["999988887777"] } })],
  "ways in that are none": [
    trail(T, "UpdateAssumeRolePolicy", { service: "iam", request: { roleName: "backup", policyDocument: '{"Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::123456789012:root"},"Action":"sts:AssumeRole"}]}' } }),
    trail(T + 180, "AddPermission20150331v2", { service: "lambda", request: { functionName: "made-up", principal: "s3.amazonaws.com", action: "lambda:InvokeFunction" } }),
    trail(T + 240, "AuthorizeSecurityGroupIngress", { service: "ec2", request: { groupId: "sg-1", ipPermissions: { items: [{ ipProtocol: "tcp", fromPort: 443, toPort: 443, ipRanges: { items: [{ cidrIp: "0.0.0.0/0" }] } }, { ipProtocol: "tcp", fromPort: 22, toPort: 22, ipRanges: { items: [{ cidrIp: "10.0.0.0/8" }] } }] } } }),
    trail(T + 300, "ModifySnapshotAttribute", { service: "ec2", request: { snapshotId: "snap-1", createVolumePermission: { remove: { items: [{ userId: "999988887777" }] } } } }),
    trail(T + 360, "SendCommand", { service: "ssm", request: { documentName: "AWS-GatherSoftwareInventory" } })],
  "changes beside something worse": [trail(T, "DeleteTrail", { service: "cloudtrail" }), trail(T + 3600, "CreateUser", { request: { userName: "svc" } }), trail(T + 3 * DAY, "CreateAccessKey", { request: { userName: "svc" } })],
  "commands from outside": [trail(T, "SendCommand", { service: "ssm", request: { documentName: "AWS-RunShellScript", instanceIds: ["i-1"] } }), trail(T + 60, "ModifyInstanceAttribute", { service: "ec2", request: { instanceId: "i-1", userData: "<sensitiveDataRemoved>" } })],
};
const GOOGLE = {
  "forwarding": [{ t: T, event: "Out of domain email forwarding enabled", user: A }, { t: T + 5, event: "Suspicious login", user: A, ip: BAD }],
  "ordinary": [{ t: T, event: "Successful login", user: A }, { t: T + 5, event: "Failed login", user: A }, { t: T + 9, event: "2-step verification enroll", user: A }],
};

// An ordinary month: an office, three people who work from home and travel, admins who add accounts and change roles,
// a new phone, a new laptop that syncs, a newsletter, rules that sort mail and a meeting room signed in by code.
function month() {
  const signins = [], records = [], changes = [];
  const people = [A, B, C, ADMIN].concat(PEOPLE);
  for (let d = 0; d < 30; d++) {
    const t = T - 30 * DAY + d * DAY;
    people.forEach((p, i) => {
      signins.push(ok(t + i * 60, p, OFFICE), ok(t + 12 * HOUR + i, p, `198.51.100.${(d + i * 7) % 200}`, { interactive: d % 2 === 0 }));
      records.push(accessed(t + i * 60 + 30, p, OFFICE), accessed(t + 12 * HOUR + i + 30, p, `198.51.100.${(d + i * 7) % 200}`, "", 3));
      for (let k = 0; k < 3; k++) records.push(fileOp(t + 3600 + i * 10 + k, p, OFFICE, "FileDownloaded", k), M.record(t + 3700 + i * 10 + k, "Send", p, { RecordType: 2, ClientIPAddress: OFFICE, MailboxOwnerUPN: p }));
    });
    if (d % 7 === 0) people.slice(0, 9).forEach((p, i) => signins.push(bad(t + 600 + i, p, OFFICE)));
  }
  // A week in Spain, with a flight in the morning.
  signins.push(ok(T - 12 * DAY, B, "203.0.113.200", { country: "ES" }), ok(T - 12 * DAY + 600, B, "203.0.113.200", { country: "ES" }), ok(T - 5 * DAY, B, HOME));
  records.push(accessed(T - 12 * DAY + 100, B, "203.0.113.200", "", 5));
  signins.push(bad(T - 4 * DAY, C, HOME), bad(T - 4 * DAY + 30, C, HOME), ok(T - 4 * DAY + 60, C, HOME));
  signins.push(ok(T - 8 * DAY, ADMIN, OFFICE, { protocol: "deviceCode", app: "Azure CLI" }));
  signins.push(ok(T - 3 * DAY, A, OFFICE, { client: "Authenticated SMTP" }));
  records.push(...many(800, (i) => fileOp(T - 6 * DAY + i, C, OFFICE, "FileSyncDownloadedFull", i)), ...many(150, (i) => fileOp(T - 2 * DAY + i, A, OFFICE, "FileRecycled", i)),
    ...many(60, (i) => M.record(T - 9 * DAY + i * 20, "Send", A, { RecordType: 2, ClientIPAddress: OFFICE, MailboxOwnerUPN: A })),
    rule(T - 20 * DAY, A, OFFICE, { Name: "Newsletters", From: "news@example.org", MoveToFolder: "Reading" }), rule(T - 19 * DAY, C, OFFICE, { Name: "Done", SubjectContainsWords: "[done]", MoveToFolder: "Archive" }),
    M.command(T - 18 * DAY, "Set-Mailbox", ADMIN, OFFICE, { Identity: B, ForwardingSmtpAddress: "smtp:" + C }), M.command(T - 17 * DAY, "Add-MailboxPermission", ADMIN, OFFICE, { Identity: "info@example.com", User: A, AccessRights: "FullAccess" }),
    M.record(T - 16 * DAY, "SearchCreated", ADMIN, { Workload: "SecurityComplianceCenter", ClientIP: OFFICE }));
  changes.push(change(T - 25 * DAY, "Add user.", "new@example.com"), change(T - 25 * DAY + 90, "Add member to role.", "new@example.com", { props: { "Role.DisplayName": "Directory Readers" } }),
    change(T - 15 * DAY, "Add member to role.", B, { props: { "Role.DisplayName": "User Administrator" } }), change(T - 14 * DAY, "User registered security info", C, { by: C, ip: PHONE, reason: "User registered Authenticator App" }),
    change(T - 13 * DAY, "Invite external user", "guest@example.org"), change(T - 11 * DAY, "Update conditional access policy", "", { display: "Require MFA", old: { policy: { state: "enabled" } }, props: { policy: { state: "enabled" } } }),
    change(T - 10 * DAY, "Update application \u2013 Certificates and secrets management ", "", { display: "Backup" }), change(T - 9 * DAY, "Consent to application.", "", { by: ADMIN, display: "Expenses", props: { "ConsentContext.IsAdminConsent": "True", "ConsentAction.Permissions": "[Scope: User.Read]" } }),
    change(T - 9 * DAY, "Register device", "", { by: C, display: "LAPTOP" }));
  return { "month sign-ins": M.signInsCsv(signins), "month audit log": M.ualCsv(records), "month directory": M.auditCsv(changes) };
}

function inputs() {
  const all = {};
  for (const [name, records] of Object.entries(UAL)) all["ual " + name] = ["ual.csv", M.ualCsv(records)];
  for (const [name, list] of Object.entries(SIGNIN)) all["signin " + name] = ["signins.json", M.signInsJson(list)];
  for (const [name, list] of Object.entries(AUDIT)) all["audit " + name] = ["audit.json", M.auditJson(list)];
  all["rules list"] = ["rules.csv", M.rulesCsv(RULES)];
  all["rules list as JSON"] = ["rules.json", JSON.stringify(RULES.map((r) => ({ MailboxOwnerId: r.MailboxOwnerId, Name: r.Name, Enabled: r.Enabled !== "False", ForwardTo: r.ForwardTo || null, DeleteMessage: r.DeleteMessage === "True", MoveToFolder: r.MoveToFolder || null, RedirectTo: null, SubjectContainsWords: r.SubjectContainsWords ? [r.SubjectContainsWords] : null, Description: r.Description || null })))];
  for (const [name, list] of Object.entries(TRACE)) all["trace " + name] = ["trace.csv", M.traceCsv(list)];
  for (const [name, list] of Object.entries(AWS)) all["aws " + name] = ["trail.json", M.cloudTrail(list)];
  for (const [name, list] of Object.entries(GOOGLE)) all["google " + name] = ["google.csv", M.googleCsv(list)];
  return all;
}

// The same records in every layout, which must all be read the same.
function layouts() {
  const u = UAL["mail read from a phishing kit's address"], s = SIGNIN["spray"], a = AUDIT["new administrator"].concat(AUDIT.consent);
  const utf16 = (text) => { const b = Buffer.from("\ufeff" + text, "utf16le"); return new Uint8Array(b); };
  return {
    ual: { csv: bytes(M.ualCsv(u)), old: bytes(M.ualOldCsv(u)), lines: bytes(M.ualLines(u)), array: bytes(M.ualArray(u)), bom: bytes("\ufeff" + M.ualCsv(u)), utf16: utf16(M.ualCsv(u)),
      shell: bytes(JSON.stringify(u.map((r) => ({ RecordType: "ExchangeAdmin", CreationDate: r.CreationTime, UserIds: r.UserId, Operations: r.Operation, AuditData: JSON.stringify(r) })))) },
    signin: { csv: bytes(M.signInsCsv(s)), json: bytes(M.signInsJson(s)), array: bytes(JSON.stringify(s.map(M.signInJson))), lines: bytes(s.map((e, i) => JSON.stringify(M.signInJson(e, i))).join("\n")),
      pascal: bytes(JSON.stringify(s.map((e, i) => { const o = M.signInJson(e, i), up = (x) => (x && typeof x === "object" && !Array.isArray(x) ? Object.fromEntries(Object.entries(x).map(([k, v]) => [k[0].toUpperCase() + k.slice(1), up(v)])) : x); return up(o); }))) },
    audit: { json: bytes(M.auditJson(a)), csv: bytes(M.auditCsv(a)) },
    aws: { wrapped: bytes(M.cloudTrail(AWS["keys tried"])), lines: bytes(JSON.parse(M.cloudTrail(AWS["keys tried"])).Records.map((r) => JSON.stringify(r)).join("\n")),
      lookup: bytes(JSON.stringify({ Events: JSON.parse(M.cloudTrail(AWS["keys tried"])).Records.map((r) => ({ EventName: r.eventName, CloudTrailEvent: JSON.stringify(r) })) })) },
  };
}

const slim = (r) => r && { what: r.what, records: r.records, from: r.from, to: r.to, notes: r.notes, seen: r.seen, lists: r.lists, events: r.events };
const inPieces = (b, size, name) => { const log = R.open(where(name)); for (let i = 0; i < b.length; i += size) log.push(b.slice(i, i + size)); return log.end(); };

// ---------------------------------------------------------------- the other services, in their own layouts
if (what === "fixes") {
  const events = (name, records, kind) => read(name, records).events.filter((e) => e.kind === kind).map((e) => ({ sign: e.sign, level: e.level, host: e.host, count: e.count, detail: e.detail }));
  const rule = (ports) => M.cloudTrail([trail(T, "AuthorizeSecurityGroupIngress", { service: "ec2", request: { groupId: "sg-1", ipPermissions: { items: [Object.assign({ ipRanges: { items: [{ cidrIp: "0.0.0.0/0" }] } }, ports)] } } })]);
  const policy = (effect) => M.cloudTrail([trail(T, "PutBucketPolicy", { service: "s3", request: { bucketName: "b", bucketPolicy: { Version: "2012-10-17", Statement: [{ Effect: effect, Principal: "*", Action: "s3:GetObject", Resource: "arn:aws:s3:::b/*" }] } } })]);
  const told = (text) => read("ct.json", text).events.map((e) => e.what);
  const pushes = many(6, (i) => ok(T + i * 60, A, BAD, { code: 500121 }));
  const push = (ip) => events("signins.json", M.signInsJson(pushes.concat([ok(T + 1800, A, ip)])), "cloud-mfa-push");
  const monday = many(12, (i) => [bad(T + i * 100, PEOPLE[i], OFFICE), ok(T + i * 100 + 20, PEOPLE[i], OFFICE)]).flat();
  const spray = many(12, (i) => bad(T + i * 100, PEOPLE[i], BAD)).concat([ok(T + 1300, PEOPLE[3], BAD)]);
  const sprayed = (list) => events("signins.json", M.signInsJson(list), "cloud-spray");
  const stolen = [logon(T - 100, A, BAD, { ExtendedProperties: [{ Name: "UserAgent", Value: "axios/1.7.9" }] })];
  const files = stolen.concat(many(50, (i) => fileOp(T + i, A, OFFICE, "FileDownloaded", i)), [fileOp(T + 99, A, BAD, "FileDownloaded", 99)]);
  const dates = (list) => { const r = read("audit.csv", "CreationDate,UserIds,Operations,AuditData\r\n" + list.map((d) => `${d} 09:00:00,${A},x,"{""CreationTime"":""${d} 09:00:00"",""Operation"":""FileDownloaded"",""Workload"":""OneDrive"",""UserId"":""${A}""}"`).join("\r\n") + "\r\n"); return [r.from, r.to]; };
  process.stdout.write(JSON.stringify({
    ping: told(rule({ ipProtocol: "icmp", fromPort: -1, toPort: -1 })), every: told(rule({ ipProtocol: "-1" })),
    refuses: told(policy("Deny")), allows: told(policy("Allow")),
    owner: push(OFFICE), pushed: push(BAD), monday: sprayed(monday), spray: sprayed(spray),
    files: events("audit.csv", M.ualCsv(files), "cloud-downloads"),
    dayFirst: dates(["10/03/2026", "13/03/2026"]), monthFirst: dates(["03/10/2026", "03/13/2026"]),
  }), () => process.exit(0));
} else if (what === "services") {
  const iso = (t) => new Date(t * 1000).toISOString();
  const jl = (rows) => rows.map((r) => JSON.stringify(r)).join("\n") + "\n";
  const okta = (eventType, result, more) => Object.assign({ uuid: "u1", published: iso(T), eventType, legacyEventType: "x", displayMessage: eventType, actor: { type: "User", alternateId: A }, client: { ipAddress: BAD, userAgent: { rawUserAgent: "Mozilla/5.0" }, geographicalContext: { country: "Testland" } }, outcome: { result: result || "SUCCESS" }, target: [{ alternateId: B }] }, more || {});
  const gh = (action, more) => Object.assign({ "@timestamp": T * 1000, _document_id: "d1", action, actor: "alex-example", org: "example-org", repo: "example-org/thing" }, more || {});
  const duoAuth = (result, reason) => ({ access_device: { ip: BAD, location: { country: "Testland" } }, auth_device: { name: "phone" }, application: { name: "VPN" }, factor: "duo_push", isotimestamp: iso(T), reason, result, txid: "t1", user: { name: A } });
  const gcp = (methodName, request) => ({ insertId: "i1", logName: "projects/example/logs/cloudaudit.googleapis.com%2Factivity", protoPayload: { "@type": "type.googleapis.com/google.cloud.audit.AuditLog", authenticationInfo: { principalEmail: A }, methodName, requestMetadata: { callerIp: BAD }, resourceName: "projects/example/sinks/all", serviceName: "logging.googleapis.com", request }, timestamp: iso(T) });
  const az = (category, operationName, properties) => ({ time: iso(T), resourceId: "/tenants/11111111-1111-1111-1111-111111111111/providers/Microsoft.aadiam", tenantId: "11111111-1111-1111-1111-111111111111", category, operationName, callerIpAddress: BAD, correlationId: "c1", properties });
  const cases = {
    "okta ordinary": jl([okta("user.session.start"), okta("user.authentication.sso"), okta("user.mfa.factor.activate")]),
    "okta reported": JSON.stringify({ events: [okta("user.account.report_suspicious_activity_by_enduser"), okta("user.mfa.factor.reset_all")] }, null, 2),
    "github ordinary": jl([gh("repo.create"), gh("git.clone")]),
    "github protection off": jl([gh("protected_branch.destroy"), gh("repo.access", { visibility: "public" })]),
    "duo ordinary": jl([duoAuth("success", "user_approved")]),
    "duo fraud": jl([duoAuth("fraud", "user_marked_fraud")]),
    "duo admin wrapper": JSON.stringify({ response: { adminlogs: [] }, stat: "OK" }) + "\n" + jl([{ action: "bypass_create", isotimestamp: iso(T), object: A, timestamp: T, username: "Admin Person", description: "{}" }]),
    "auth0 ordinary": jl([{ log_id: "1", data: { date: iso(T), type: "s", ip: OFFICE, user_name: A } }]),
    "auth0 leaked": jl([{ log_id: "2", data: { date: iso(T), type: "pwd_leak", ip: BAD, user_name: A } }]),
    "jumpcloud wipe": jl([{ event_type: "device_command", command: "Erase Device", client_ip: BAD, organization: "o1", initiated_by: { email: ADMIN, type: "admin" }, resource: { name: "PC-1" }, success: true, timestamp: iso(T) }]),
    "box shield": jl([{ event_type: "SHIELD_ALERT", event_id: "e1", created_at: iso(T), created_by: { login: A }, ip_address: BAD, additional_details: { shield_alert: { rule_name: "Odd place", risk_score: 80, alert_summary: { description: "Made up words" } } } }]),
    "box ordinary": jl([{ event_type: "UPLOAD", event_id: "e2", created_at: iso(T), created_by: { login: A }, ip_address: OFFICE, source: { name: "a.txt" } }]),
    "slack ordinary": JSON.stringify({ entries: [{ id: "1", date_create: T, action: "user_login", actor: { user: { email: A } }, entity: { type: "user" }, context: { ip_address: OFFICE, ua: "Mozilla/5.0" } }] }),
    "slack export": jl([{ id: "2", date_create: T, action: "manual_export_started", actor: { user: { email: ADMIN } }, entity: { type: "workspace" }, context: { ip_address: BAD } }]),
    "gcp logging removed": jl([gcp("google.logging.v2.ConfigServiceV2.DeleteSink")]),
    "gcp ordinary": jl([gcp("v1.compute.instances.list")]),
    "azure role": jl([az("AuditLogs", "Add member to role", { activityDisplayName: "Add member to role", activityDateTime: iso(T), result: "success", initiatedBy: { user: { userPrincipalName: ADMIN } }, targetResources: [{ type: "User", userPrincipalName: B, modifiedProperties: [{ displayName: "Role.DisplayName", newValue: "\"Global Administrator\"" }] }] })]),
    "azure records wrapper": JSON.stringify({ records: [az("SignInLogs", "Sign-in activity", { createdDateTime: iso(T), userPrincipalName: A, ipAddress: OFFICE, appDisplayName: "Office", status: { errorCode: 0 } })] }),
    "defender alert": jl([{ "@odata.type": "#microsoft.graph.security.alert", id: "a1", providerAlertId: "p1", serviceSource: "microsoftDefenderForEndpoint", title: "Made up alert", severity: "high", createdDateTime: iso(T) }]),
    "guardduty": jl([{ schemaVersion: "2.0", accountId: "111122223333", type: "Backdoor:EC2/Example", severity: 8, updatedAt: iso(T), resource: { resourceType: "Instance" }, service: { action: { networkConnectionAction: { remoteIpDetails: { ipAddressV4: BAD } } } } }]),
    "exchange tracking": "#Software: Microsoft Exchange Server\n#Log-type: Message Tracking Log\n#Fields: date-time,client-ip,server-ip,source,event-id,recipient-address,message-subject,sender-address,total-bytes\n" + iso(T) + ",192.0.2.20,192.0.2.21,SMTP,RECEIVE," + B + ",hello," + A + ",100\n",
    "okta token": jl([okta("system.api_token.create", "SUCCESS", { debugContext: { debugData: { token: S } } })]),
  };
  const out = {};
  for (const [name, text] of Object.entries(cases)) {
    const got = read(name.replace(/ /g, "-") + ".json", text);
    out[name] = got ? { records: got.records, events: got.events.map((e) => [e.level, e.sign]).sort(), who: got.events.map((e) => e.user || e.who || "") } : null;
    if (got && JSON.stringify(got).includes(S)) out[name].leak = true;
  }
  process.stdout.write(JSON.stringify(out), () => process.exit(0));
}

// ---------------------------------------------------------------- audit logs of clusters, vaults, identity and work services
if (what === "audit") {
  const iso = (t) => new Date(t * 1000).toISOString();
  const jl = (rows) => rows.map((r) => JSON.stringify(r)).join("\n") + "\n";

  // Kubernetes
  const kube = (verb, resource, user, ip, more, ref) => Object.assign({ kind: "Event", apiVersion: "audit.k8s.io/v1", level: "RequestResponse", stage: "ResponseComplete", verb, user: { username: user }, sourceIPs: [ip], userAgent: "kubectl/v1.30",
    objectRef: Object.assign({ resource, namespace: "shop", name: "web" }, ref || {}), responseStatus: { code: 200 }, requestReceivedTimestamp: iso(T), stageTimestamp: iso(T), requestURI: "/api/v1/namespaces/shop/" + resource }, more || {});
  const SA = "system:serviceaccount:shop:builder", ANON = "system:anonymous", CTL = "system:serviceaccount:kube-system:daemon-set-controller";
  const podExec = (user, command) => kube("create", "pods", user, BAD, { requestURI: "/api/v1/namespaces/shop/pods/web/exec?" + command.map((c) => "command=" + encodeURIComponent(c)).join("&") + "&container=web" }, { subresource: "exec" });
  const hostPod = { requestObject: { spec: { containers: [{ name: "c", image: "example/tool", securityContext: { privileged: true } }], volumes: [{ name: "host", hostPath: { path: "/" } }] } } };
  const bind = (role, to) => ({ requestObject: { roleRef: { name: role }, subjects: [{ kind: "User", name: to }] } });

  // 1Password, Bitwarden, LastPass, Vault
  const opIn = (category, t) => ({ uuid: "u", session_uuid: "s", timestamp: iso(t || T), category, type: category === "success" ? "credentials_ok" : "password_secret_bad", target_user: { email: A }, client: { app_name: "1Password", ip_address: BAD }, location: { country: "NL" } });
  const opUse = (action, item, t) => ({ uuid: "u" + item, timestamp: iso(t || T), used_version: 1, vault_uuid: "v1", item_uuid: "item" + item, user: { email: A }, client: { ip_address: BAD }, action });
  const opAudit = (action, type) => ({ uuid: "a", timestamp: iso(T), actor_uuid: "x", actor_details: { email: ADMIN }, action, object_type: type, object_uuid: "o1", session: { ip: BAD } });
  const bw = (type, i, t) => ({ object: "event", type, date: iso(t || T), actingUserId: "u-1", itemId: "i" + (i || 0), ipAddress: BAD });
  const lp = (Action, Data, t) => ({ Time: iso(t || T).slice(0, 19).replace("T", " "), Username: A, IP_Address: BAD, Action, Data: Data || "" });
  const vault = (operation, path, more, error) => Object.assign({ time: iso(T), type: "response", auth: { display_name: "userpass-alex", client_token: "hmac-sha256:" + S, policies: ["default"] }, request: { id: "r", operation, path, remote_address: BAD }, response: {} }, more || {}, error ? { error } : {});

  // CyberArk, Delinea, BeyondInsight
  const ark = (action, file, issuer, t) => ({ format: "elastic", version: "1.0", syslog: { audit_record: { IsoTimestamp: iso(t || T), Vendor: "Cyber-Ark", MessageID: "295", Action: action, Message: action, Issuer: issuer || "alex", Safe: "Servers", File: file || "root", Station: BAD } } });
  const cef = (name, item) => `May 12 09:00:00 SS01 CEF:0|Thycotic Software|Secret Server|11.0|10004|${name}|2|msg=Made up event suid=2 suser=alex src=${BAD} rt=Mar 12 2026 09:00:00 fileId=${item} fname=Item ${item}`;
  const insight = { AuditID: 1, ActionType: "Add", Section: "Users", UserName: ADMIN, IPAddress: BAD, CreateDate: iso(T) };

  // Identity services
  const kc = (type, more) => Object.assign({ time: T * 1000, type, realmId: "shop", clientId: "web", userId: "u-1", ipAddress: BAD, details: { username: A } }, more || {});
  const kcAdmin = (operationType, resourceType, representation) => ({ time: T * 1000, realmId: "shop", authDetails: { userId: "admin-1", ipAddress: BAD }, operationType, resourceType, resourcePath: "users/u-1", representation });
  const kcLine = (type, error) => `2026-03-12 09:00:00,000 WARN  [org.keycloak.events] (default task-1) type="${type}", realmId="shop", clientId="web", userId="u-1", ipAddress="${BAD}"${error ? `, error="${error}"` : ""}, username="${A}"`;
  const ak = (action, context) => ({ pk: "p", action, app: "authentik.events", client_ip: BAD, created: iso(T), context: context || {}, user: { email: A, username: "alex" } });
  const au = { log_id: "90020260312090000000000000000000001", data: { date: iso(T), type: "s", ip: BAD, user_name: A, client_name: "Shop" } };
  const p1 = (type, status) => ({ id: "i", recordedAt: iso(T), actors: { user: { name: "alex" } }, action: { type, description: type.replace(/[._]/g, " ").toLowerCase() }, resources: [{ name: A }], result: { status: status || "SUCCESS" } });
  const pf = (event, status) => `2026-03-12 09:00:00,123| tid:abc| ${event}| alex| ${BAD}| app| conn| SAML20| sso| IdP| ${status}| adapter| | 12`;
  const tp = (event, more) => Object.assign({ event, code: "T1000I", time: iso(T), user: "alex", "addr.remote": BAD + ":5000", cluster_name: "example", success: true }, more || {});

  // Work services
  const glAudit = (details) => ({ id: 1, author_id: 2, entity_id: 3, entity_type: "Project", created_at: iso(T), details: Object.assign({ author_name: "Alex", ip_address: BAD, target_details: "shop/web" }, details) });
  const glApi = (path, status) => ({ time: iso(T), severity: "INFO", duration_s: 0.1, method: "GET", path, status, remote_ip: BAD, username: "alex", ua: "git/2" });
  const atl = (action) => ({ id: "1", type: "events", attributes: { time: iso(T), action, actor: { email: A }, location: { ip: BAD } } });
  const dc = (action) => ({ timestamp: iso(T), author: { name: "alex", type: "user" }, auditType: { action, category: "Security" }, affectedObjects: [{ name: "shop" }], changedValues: [], source: BAD });
  const zoomOp = (action, category, detail) => ({ time: iso(T), operator: ADMIN, category_type: category, action, operation_detail: detail });
  const zoomIn = { email: A, time: iso(T), type: "Sign in", ip_address: BAD, client_type: "Browser", version: "1" };
  const sfIn = (Status) => ({ attributes: { type: "LoginHistory" }, LoginTime: iso(T), SourceIp: BAD, Status, LoginType: "Application", UserId: "005000000000001" });
  const sfSetup = (Display) => ({ attributes: { type: "SetupAuditTrail" }, CreatedDate: iso(T), Section: "Security Controls", Action: "change", Display, CreatedById: "005000000000001" });
  const zs = (action, category, resource, result) => ({ sourcetype: "zscalernss-audit", event: { time: "Thu Mar 12 09:00:00 2026", recordid: "1", action, category, resource, adminid: ADMIN, clientip: BAD, result: result || "SUCCESS", auditlogtype: "ZIA" } });
  const cf = (type, resource) => ({ actor: { email: ADMIN, ip: BAD, type: "user" }, action: { type, result: true }, owner: { id: "o" }, resource: { type: resource }, when: iso(T), id: "1", metadata: {}, newValue: "", oldValue: "" });

  // Azure Graph
  const graph = (path, i, t, ua, app) => ({ time: iso(t || T + i), category: "MicrosoftGraphActivityLogs", operationName: "Microsoft Graph Activity", resourceId: "/TENANTS/1/PROVIDERS/MICROSOFT.AADIAM", tenantId: "1", callerIpAddress: BAD,
    properties: { requestMethod: "GET", requestUri: "https://graph.microsoft.com/v1.0/" + path, responseStatusCode: 200, appId: app || "app-1", userId: "user-1", userAgent: ua || "made-up/1" } });
  const through = (at) => many(150, (i) => graph(["users", "groups", "directoryRoles"][i % 3], i, at + i));

  const CASES = {
    "k8s exec by a person": [podExec(A, ["ls"])],
    "k8s exec reading a token": [podExec(SA, ["cat", "/var/run/secrets/kubernetes.io/serviceaccount/token"])],
    "k8s all secrets listed": [kube("list", "secrets", A, BAD, {}, { namespace: "", name: "" })],
    "k8s secrets read without signing in": [kube("get", "secrets", ANON, BAD)],
    "k8s anonymous let in": [kube("get", "pods", ANON, BAD)],
    "k8s cluster admin": [kube("create", "clusterrolebindings", SA, BAD, bind("cluster-admin", "eve"), { namespace: "" })],
    "k8s rights for everybody": [kube("create", "clusterrolebindings", A, BAD, bind("view", "system:anonymous"), { namespace: "" })],
    "k8s host pod": [kube("create", "pods", A, BAD, hostPod)],
    "k8s token": [kube("create", "serviceaccounts", SA, BAD, {}, { subresource: "token" })],
    "k8s audit settings removed": [kube("delete", "configmaps", A, BAD, {}, { name: "audit-policy" })],
    "k8s refused and then let in": many(25, (i) => kube("list", "secrets", ANON, BAD, { responseStatus: { code: 403 }, stageTimestamp: iso(T + i) })).concat([kube("list", "pods", SA, BAD, { stageTimestamp: iso(T + 100) })]),
    "k8s controllers": [kube("create", "pods", CTL, "10.0.0.2", hostPod), kube("list", "secrets", "system:kube-controller-manager", "10.0.0.2", {}, { namespace: "", name: "" }), kube("create", "serviceaccounts", "system:node:n1", "10.0.0.3", {}, { subresource: "token" }),
      kube("get", "configmaps", ANON, BAD, {}, { namespace: "kube-public", name: "cluster-info" })],
    "1password refused then in": many(21, (i) => opIn("credentials_failed", T + i)).concat([opIn("success", T + 60)]),
    "1password export": [opUse("export", 1)],
    "1password many reveals": many(40, (i) => opUse("reveal", i, T + i)),
    "1password mfa off": [opAudit("dsblmfa", "user")],
    "bitwarden export and second check off": [bw(1007), bw(1003)],
    "bitwarden a few copies": many(5, (i) => bw(1111, i)),
    "lastpass export": [lp("Log in"), lp("Export"), lp("Open Secure Note", "note")],
    "vault audit device off": [vault("delete", "sys/audit/file")],
    "vault ordinary": [vault("read", "secret/data/shop/db"), vault("update", "auth/userpass/login/alex")],
    "vault many secrets": many(40, (i) => vault("read", "secret/data/item" + i)),
    "cyberark many passwords": many(30, (i) => ark("Retrieve password", "acct" + i, "alex", T + i)),
    "cyberark machine account": many(30, (i) => ark("Retrieve password", "acct" + i, "PasswordManager", T + i)),
    "cyberark new owner": [ark("Add Owner", "x")],
    "beyondinsight": [insight],
    "keycloak second check removed": [kc("LOGIN"), kc("REMOVE_TOTP")],
    "keycloak admin role": [kcAdmin("CREATE", "REALM_ROLE_MAPPING", '[{"name":"admin"}]')],
    "keycloak events off": [kcAdmin("UPDATE", "REALM", '{"eventsEnabled":false}')],
    "authentik": [ak("login"), ak("impersonation_started"), ak("model_created", { model: { model_name: "user", name: "eve" } })],
    "auth0 single": [au],
    "pingone": [p1("PASSWORD.CHECK_SUCCEEDED"), p1("POLICY.DELETED")],
    "teleport": [tp("user.login"), tp("session.command", { path: "/bin/ls", server_hostname: "web" })],
    "gitlab": [glAudit({ custom_message: "Disabled two factor authentication" }), glAudit({ change: "visibility", from: "private", to: "public" })],
    "gitlab api ordinary": [glApi("/api/v4/projects", 200), glApi("/api/v4/user", 401)],
    "atlassian": [atl("user_login"), atl("api_token_created")],
    "atlassian data center": [dc("Audit log retention removed"), dc("User created")],
    "zoom": [zoomIn, zoomOp("Disable", "Security", "Two-Factor Authentication disabled")],
    "salesforce": [sfIn("Success"), sfSetup("Disabled two-factor authentication for profile")],
    "zscaler": [zs("SIGN_IN", "LOGIN", "admin"), zs("DELETE", "USER_MANAGEMENT", "SAML_SETTINGS")],
    "cloudflare": [cf("login", "user"), cf("delete", "logpush_job")],
    "graph read through once": through(T),
    "graph every day": through(T).concat(through(T + DAY), through(T + 2 * DAY)),
    "graph ordinary": many(30, (i) => graph("users", i)),
    "graph attack tool": [graph("users", 0, T, "azurehound/v2")],
  };
  const LINES = {
    "keycloak log": [kcLine("LOGIN"), "2026-03-12 09:00:00,000 INFO  [org.keycloak.services] (main) made up line", kcLine("REMOVE_TOTP")],
    "delinea": [cef("USER - LOGIN", 1), cef("SECRET - EXPORT", 2)],
    "cyberark syslog": [`<5>1 2026-03-12T09:00:00Z VAULT ${JSON.stringify(ark("Add Owner", "x"))}`],
    "pingfederate": [pf("AUTHN_ATTEMPT", "success"), pf("AUTHN_ATTEMPT", "failure")],
  };
  const told = (r) => r && r.events.map((e) => [e.level, e.sign]).sort();
  const out = { results: {}, shapes: [], wrapped: [], records: {} };
  for (const [name, rows] of Object.entries(CASES)) {
    const got = read(name.replace(/ /g, "-") + ".json", jl(rows));
    out.results[name] = told(got);
    out.records[name] = got && [got.records, rows.length];
    const whole = JSON.stringify(got && got.events.map((e) => [e.t, e.sign, e.who, e.count]));
    for (const [shape, text] of [["array", JSON.stringify(rows)], ["pretty", JSON.stringify(rows, null, 2)]]) {
      const other = read("x", text);
      if (JSON.stringify(other && other.events.map((e) => [e.t, e.sign, e.who, e.count])) !== whole) out.shapes.push(name + " " + shape);
    }
    for (const one of [JSON.stringify(rows[0]), JSON.stringify(rows[0], null, 2)]) if (!R.mine(bytes(one)) || !read("x", one)) out.shapes.push(name + " one record");
    const inPiece = inPieces(bytes(jl(rows)), 777, "x");
    if (JSON.stringify(inPiece && inPiece.events.map((e) => [e.t, e.sign, e.who, e.count])) !== whole) out.shapes.push(name + " pieces");
    // In a log system's export the line is read, not the record round it: the worker unwraps it.
    if (name !== "keycloak admin role") for (const field of ["message", "original"]) if (R.mine(bytes(jl(rows.slice(0, 3).map((r) => (field === "message" ? { "@timestamp": iso(T), message: JSON.stringify(r) } : { event: { original: JSON.stringify(r) } })))))) out.wrapped.push(name + " " + field);
  }
  for (const [name, rows] of Object.entries(LINES)) out.results[name] = told(read(name.replace(/ /g, "-") + ".log", rows.join("\n") + "\n"));
  const list = read("x", JSON.stringify({ kind: "EventList", apiVersion: "audit.k8s.io/v1", metadata: {}, items: CASES["k8s cluster admin"] }));
  out.eventlist = told(list);
  const aks = { time: iso(T), category: "kube-audit", operationName: "x", resourceId: "/SUBSCRIPTIONS/1/RESOURCEGROUPS/a", properties: { log: JSON.stringify(podExec(SA, ["id"])) } };
  out.aks = told(read("x", jl([aks])));
  out.counted = read("x", jl(CASES["vault ordinary"])).records;

  // An ordinary month of a cluster, a vault and a directory.
  const month = [];
  for (let d = 0; d < 28; d++) {
    const t = T - 28 * DAY + d * DAY;
    for (const r of CASES["k8s controllers"].concat([podExec(A, ["ls"]), kube("get", "secrets", SA, "10.0.0.5"), kube("list", "secrets", "system:serviceaccount:monitoring:operator", "10.0.0.6", {}, { namespace: "", name: "" }), kube("update", "daemonsets", "system:serviceaccount:deploy:ci", "10.0.0.7", hostPod)])) month.push(Object.assign({}, r, { stageTimestamp: iso(t), requestReceivedTimestamp: iso(t) }));
  }
  const usualVault = many(28, (d) => many(30, (i) => Object.assign(vault("read", "secret/data/item" + i), { time: iso(T - (28 - d) * DAY + i) }))).flat().slice(30);
  out.month = [jl(month), jl(many(28, (d) => [opIn("success", T - d * DAY), opUse("fill", d % 5, T - d * DAY)]).flat()), jl(many(28, (d) => through(T - (28 - d) * DAY)).flat())]
    .map((text) => read("x", text).events.filter((e) => e.level !== "low").map((e) => [e.level, e.sign, e.detail]));
  // A vault application that reads the same thirty secrets every day is told at most for the first day it was seen.
  out.vaultDaily = read("x", jl(usualVault)).events.filter((e) => e.level !== "low").length;

  // Nothing secret comes out, in the events or when the export is opened.
  const secretObject = { kind: "Secret", data: { password: S }, stringData: { key: S } };
  const hidden = [
    jl([kube("create", "secrets", A, BAD, { requestObject: secretObject, responseObject: secretObject }, {}), podExec(SA, ["mysql", "--password=" + S]),
      kube("create", "pods", A, BAD, { requestObject: { spec: { containers: [{ env: [{ name: "DB_PASSWORD", value: S }] }] } } }),
      kube("patch", "secrets", A, BAD, { requestObject: { data: { other: S } } })]),
    jl([vault("update", "secret/data/x", { request: { id: "r", operation: "update", path: "secret/data/x", remote_address: BAD, data: { value: S } }, response: { data: { value: S } } })]),
    jl([tp("session.command", { path: "/usr/bin/tool", argv: ["--token", S] })]),
    jl([zs("CREATE", "USER_MANAGEMENT", "USER")].map((r) => (r.event.postaction = { password: S }, r))),
  ];
  out.secrets = hidden.map((text) => {
    const seen = R.look(bytes(text), where("x")), view = seen.view({});
    const rows = view.rows.map((r, i) => seen.view({ offset: i, limit: 1 }).rows[0]);
    return JSON.stringify([rows, read("x", text)]).includes(S);
  });

  // Azure's web server, flow and firewall logs are another reader's.
  const azure = (category) => ({ time: iso(T), category, operationName: "x", resourceId: "/SUBSCRIPTIONS/1/PROVIDERS/MICROSOFT.NETWORK/X", correlationId: "c", callerIpAddress: BAD, properties: {} });
  const categories = ["ApplicationGatewayAccessLog", "ApplicationGatewayFirewallLog", "FrontDoorAccessLog", "FrontDoorWebApplicationFirewallLog", "AppServiceHTTPLogs", "NetworkSecurityGroupFlowEvent", "FlowLogFlowEvent",
    "AzureFirewallNetworkRule", "AzureFirewallApplicationRule", "AzureFirewallDnsProxy", "AZFWNetworkRule", "AZFWApplicationRule", "AZFWNatRule", "AZFWThreatIntel", "AZFWIdpsSignature", "AZFWDnsQuery", "applicationgatewayaccesslog"];
  out.azure = categories.filter((c) => [JSON.stringify(azure(c)), jl([azure(c), azure(c)]), JSON.stringify({ records: [azure(c)] })].some((text) => R.mine(bytes(text))));
  out.azureMixed = R.mine(bytes(JSON.stringify({ records: [azure("AppServiceHTTPLogs"), azure("AuditLogs")] })));
  process.stdout.write(JSON.stringify(out), () => process.exit(0));
}

if (what === "read") {
  const results = {}, mine = {}, pieces = [], formats = {};
  for (const [name, [file, text]] of Object.entries(inputs())) {
    results[name] = slim(read(file, text));
    mine[name] = R.mine(bytes(text).subarray(0, 65536));
  }
  for (const [kind, shapes] of Object.entries(layouts())) {
    formats[kind] = {};
    for (const [shape, b] of Object.entries(shapes)) {
      const r = R.read(b, where("export"));
      formats[kind][shape] = r && { records: r.records, mine: R.mine(b.subarray(0, 65536)), events: r.events.map((e) => [e.t, e.level, e.sign, e.who, e.host, e.count]) };
      const whole = JSON.stringify(r);
      for (const size of [1, 7, 4096, 100000]) if (size > 1 || b.length < 40000) if (JSON.stringify(inPieces(b, size, "export")) !== whole) pieces.push(`${kind} ${shape} ${size}`);
    }
  }
  for (const [name, text] of Object.entries(month())) results[name] = slim(read(name + ".csv", text));
  // The month's records together in one file, so that each kind of sign has all the others beside it.
  const other = {};
  for (const [name, text] of Object.entries({ words: "hello, world\nsecond line\n", csv: "Name,Value\na,1\n", json: '{"a":1,"records":[1,2]}', web: '192.0.2.1 - - [12/Mar/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 10', xml: "<Events></Events>", empty: "", binary: "\u0000\u0001\u0002\u0003MZ", w3c: "#Fields: date time c-ip cs-uri-stem\n", procmon: '"Time of Day","Process Name","PID","Operation","Path","Result","Detail"\n' })) other[name] = [R.mine(bytes(text)), R.read(bytes(text), where(name))];
  console.log(JSON.stringify({ results, mine, pieces, formats, other }));
} else if (what === "look") {
  const u = [M.command(T, "Set-Mailbox", ADMIN, BAD, { Identity: A, Password: S, ForwardingSmtpAddress: "smtp:drop@example.net" }),
    M.record(T + 1, "Add service principal credentials.", ADMIN, { RecordType: 8, Workload: "AzureActiveDirectory", ModifiedProperties: [{ Name: "ClientSecret", NewValue: S, OldValue: "" }, { Name: "Note", NewValue: "password: " + S, OldValue: "" }], access_token: S, ExtendedProperties: [{ Name: "RefreshToken", Value: S }] }),
    owaRule(T + 2, A, BAD, "r", [{ ActionType: "Delete" }], "SubjectContains 'eyJ0eXAiOiJKV1QiLCJhbGci." + S + "'")];
  const aws = M.cloudTrail([trail(T, "CreateAccessKey", { ip: BAD, response: { accessKey: { accessKeyId: "AKIAEXAMPLEEXAMPLE12", secretAccessKey: S, sessionToken: S } }, request: { password: S } })]);
  const out = {};
  for (const [name, text] of Object.entries({ ual: M.ualCsv(u), lines: M.ualLines(u), aws, signin: M.signInsCsv(SIGNIN["spray"]) })) {
    const seen = R.look(bytes(text), where(name));
    const all = seen.view({}), q = seen.view({ q: "DROP@example.net" }), none = seen.view({ q: S.toLowerCase() }), pick = all.filters.find((f) => f.id === "result");
    out[name] = { title: all.title, columns: all.columns.map((c) => c.label), total: all.total, rows: all.rows, q: q.total, secret: none.total, filtered: pick ? seen.view({ filters: { result: [pick.options[0].value] } }).total : 0,
      first: pick && pick.options[0].n, oldest: seen.view({ sort: "t", desc: false, limit: 1 }).rows[0].cells[0], page: seen.view({ offset: 1, limit: 1 }).rows.length, byWho: seen.view({ sort: "who", desc: false }).rows.map((r) => r.cells[2]) };
  }
  const shown = JSON.stringify(out) + JSON.stringify([R.read(bytes(M.ualCsv(u)), where("x")), R.read(bytes(aws), where("y"))]);
  console.log(JSON.stringify({ out, secrets: shown.includes("S3CR3T"), keyid: shown.includes("AKIAEXAMPLEEXAMPLE12") }));
} else if (what === "damaged") {
  const good = layouts(), bad_ = [];
  let n = 0, seed = 7;
  const random = (k) => { seed = (Math.imul(seed, 1103515245) + 12345) >>> 0; return (seed >>> 8) % k; };
  const attempt = (name, b) => {
    n++;
    const start = Date.now();
    try {
      const r = R.read(b, where(name));
      if (r && !Array.isArray(r.events)) bad_.push(name + ": no events list");
      const seen = R.look(b, where(name));
      if (seen) seen.view({ q: "a", sort: "who" });
    } catch (e) { bad_.push(name + ": " + e.stack.slice(0, 300)); }
    if (Date.now() - start > 8000) bad_.push(name + " took " + (Date.now() - start) + " ms");
  };
  for (const [kind, shapes] of Object.entries(good)) for (const [shape, b] of Object.entries(shapes)) {
    for (const cut of [1, 60, 200, b.length >> 1, b.length - 3]) attempt(`${kind} ${shape} cut ${cut}`, b.slice(0, cut));
    for (let k = 0; k < 6; k++) {
      const c = b.slice();
      for (let i = 0; i < 40; i++) c[200 + random(c.length - 200)] = [34, 44, 10, 123, 125, 91, 93, 92, 0, 255][random(10)];
      attempt(`${kind} ${shape} scrambled ${k}`, c);
    }
  }
  const head = M.ualCsv(UAL["rule hides money mail"]), one = M.ualLines(UAL["rule hides money mail"]);
  attempt("a quote never closed", bytes(head + '"' + "x,".repeat(50000) + "\n" + head.split("\r\n")[1] + "\r\n"));
  attempt("quotes on every line", bytes(head + '"open\n'.repeat(20000)));
  attempt("very long line", bytes(head + "a".repeat(6e6) + "\r\n"));
  attempt("very deep", bytes('{"Records":[{"eventTime":"2026-03-12T09:00:00Z","eventSource":"x","eventName":"y","userIdentity":{},"a":' + "[".repeat(100000)));
  attempt("braces without end", bytes('[{"CreationTime":"2026-03-12T09:00:00","Operation":"x","Workload":"y","a":"' + "{".repeat(5e6)));
  attempt("odd values", bytes('[{"CreationTime":"2026-03-12T09:00:00","Operation":"UpdateInboxRules","Workload":"Exchange","UserId":{"a":1},"OperationProperties":"no"},{"CreationTime":"x","Operation":5},{"CreationTime":"2026-03-12T09:00:00","Operation":"New-InboxRule","Parameters":[null,3,{"Name":null}],"Workload":"Exchange"},{"CreationTime":"2026-03-12T09:00:00","Operation":"Add member to role.","Workload":"AzureActiveDirectory","ModifiedProperties":[null],"Target":null},null,7,"s",{"constructor":1,"__proto__":2,"toString":3,"CreationTime":"2026-03-12T09:00:00","Operation":"constructor","Workload":"__proto__","UserId":"__proto__"}]'));
  // A damaged line loses itself and nothing else.
  const lines = one + "{ not a record\n" + M.ualLines(UAL["audit off"]);
  const quoted = head + '"never closed,1,2\r\n' + M.ualCsv(UAL["audit off"]).split("\r\n").slice(1).join("\r\n");
  const kept = (t) => { const r = read("x", t); return { records: r.records, signs: r.events.map((e) => e.sign), notes: r.notes }; };
  console.log(JSON.stringify({ tried: n, bad: bad_, lines: kept(lines), quoted: kept(quoted) }));
} else if (what === "large") {
  const block = [];
  for (let i = 0; i < 2000; i++) block.push(accessed(T + i, PEOPLE[i % 12], `198.51.100.${i % 50}`), fileOp(T + i, PEOPLE[i % 12], OFFICE, "FileDownloaded", i));
  const text = M.ualCsv(block), cut = text.indexOf("\r\n") + 2, head = bytes(text.slice(0, cut)), body = bytes(text.slice(cut));
  const log = R.open(where("big.csv"));
  log.push(head);
  let size = head.length, copies = 0;
  const start = Date.now();
  while (size < 40e6) { log.push(body); size += body.length; copies++; }
  const r = log.end();
  console.log(JSON.stringify({ size, records: r.records, expected: copies * block.length, events: r.events.length, seconds: (Date.now() - start) / 1000 }));
}
