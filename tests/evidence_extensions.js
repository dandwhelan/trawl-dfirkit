// Runs the browser reader on made-up settings files, for tests/test_evidence_extensions.py. Everything here is made up.
// Usage: node evidence_extensions.js <repo> <json: { chrome: [...], firefox: [...] }> [folder to write both files to]
const fs = require("fs"), path = require("path"), [root, asked, to] = process.argv.slice(2), T = 1773358800;
global.window = {};
for (const name of ["browser.js", "browser.make.js"]) require(path.join(root, "docs", "evidence", name));
const get = (f) => new Function("return (" + f.toString() + ")()")(), browser = get(window.TRAWL_READERS.browser), maker = get(window.TRAWL_MAKERS.browser);
const given = JSON.parse(fs.readFileSync(asked, "utf8")), HOME = "Users\\j.example\\AppData\\";
const files = { "Secure Preferences": [maker.settings(given.chrome), HOME + "Local\\Google\\Chrome\\User Data\\Default"], "extensions.json": [maker.addons(given.firefox), HOME + "Roaming\\Mozilla\\Firefox\\Profiles\\abcd1234.default-release"] };
// The history Quick Assist keeps: opened and left again, then a session. Chrome's has the same pages, which mean nothing there.
if (to) {
  const HELP = "https://remoteassistance.support.services.microsoft.com/", pages = (...list) => ({ visits: list.map(([t, page]) => ({ t: T + t, url: HELP + page, title: "Quick Assist" })) });
  const session = pages([0, "roleselection"], [90000, "roleselection"], [90060, "screenshare"], [90900, "status/ended"]);
  for (const [name, history] of [["helped", session], ["opened", pages([0, "roleselection"])], ["chrome", session]]) fs.writeFileSync(path.join(to, name), maker.chrome(history));
}
const out = {};
for (const [name, [bytes, folder]] of Object.entries(files)) {
  const where = { path: "C/" + folder.replace(/\\/g, "/") + "/" + name, folder, name, user: "j.example" };
  if (to) fs.writeFileSync(path.join(to, name), bytes);
  const open = browser.look(bytes, where);
  out[name] = { result: browser.read(bytes, where), view: open.view({}), found: open.view({ q: "hand", filters: { how: ["Not from a store"] } }) };
  // Cut short, it is damaged and says so. With other contents under the same name it is no settings file.
  const say = (b) => { try { return browser.read(b, where); } catch (e) { return e.message; } };
  out[name].cut = say(bytes.slice(0, bytes.length >> 1)); out[name].other = say(new TextEncoder().encode("not json")); out[name].bare = say(new TextEncoder().encode('{"extensions":{"settings":[1,null]},"addons":[null,3]}'));
  out[name].strange = say(new TextEncoder().encode(JSON.stringify({ extensions: { settings: { ["a".repeat(32)]: { location: 4, path: 7, first_install_time: {}, manifest: { name: 5, permissions: "x", update_url: 9 }, active_permissions: { api: {} } }, constructor: { location: 1 } } }, addons: [{ type: "extension", id: 4, defaultLocale: 3, userPermissions: { permissions: 5 } }] })));
}
process.stdout.write(JSON.stringify(out), () => process.exit(0));
