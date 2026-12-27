// Puts each text into a made-up SOFTWARE hive as the notice before sign-in, and prints for which of them the reader says "ransom".
// Usage: node registry_notice.js <repo> < a JSON list of texts
const path = require("path"), fs = require("fs"), root = path.resolve(process.argv[2]);
global.window = {}; global.self = global;
for (const n of ["registry.js", "registry.make.js"]) require(path.join(root, "docs", "evidence", n));
const get = (from) => new Function("return (" + from.toString() + ")()")(), reader = get(window.TRAWL_READERS.registry), maker = get(window.TRAWL_MAKERS.registry);
const out = JSON.parse(fs.readFileSync(0, "utf8")).map((legalnoticetext) => {
  const hive = maker.hive({ keys: { "Microsoft\\Windows NT\\CurrentVersion": { values: { ProductName: "Windows 11 Pro" } }, "Microsoft\\Windows\\CurrentVersion\\Policies\\System": { t: 1773392400, values: { legalnoticetext } } } });
  const got = reader.read(hive, { path: "C/Windows/System32/config/SOFTWARE", folder: "Windows\\System32\\config", name: "SOFTWARE", size: hive.length, user: "", modified: 1773392400 });
  return (got.events || []).some((e) => e.kind === "ransom-message");
});
process.stdout.write(JSON.stringify(out), () => process.exit(0));
