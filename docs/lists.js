"use strict";
// Your threat lists: addresses, sites and file hashes that somebody else calls bad, held against the case that is open. Here is
// what was added, its dialog, and where to find a list. Reading and matching them is docs/worker.js ("lists somebody added") with
// docs/intel.js. Trawl comes with none and fetches none: a person downloads one from its own address and adds the file. They are
// added in this dialog only, because a text or CSV file that is dropped on the page may be evidence. docs/app.js hands in the
// open case (``attach``) and says when one opens or closes.
window.TrawlLists = (() => {
  const { el, num } = window.Visuals;

  // One entry is one place to get a list. ``has`` is what Trawl read from it when it was measured, and ``size`` the download then.
  // ``file`` is the name the browser gives it, which is how one that is loaded is told apart. ``keep`` says what its terms ask.
  const measured = "December 2026";
  const ZIP = "Download the zip and add it here. There is no need to unzip it.", TEXT = "It opens as a page of text. Save the page (Ctrl and S), then add the file here.";
  const repo = (name, branch) => ({ page: "https://github.com/" + name, url: `https://github.com/${name}/archive/refs/heads/${branch}.zip`, file: `${name.split("/")[1]}-${branch}.zip`, how: ZIP });
  const FIND = [
    { name: "The report on your own case", start: true, by: "Whoever wrote about it", licence: "See the report", what: "When you know which ransomware or group it is, the list in a report on that one is worth more than all the others. CISA puts a file (STIX, as .json or .xml) beside each of its advisories, and many companies put a table at the end.",
      page: "https://www.cisa.gov/news-events/cybersecurity-advisories", how: "Download the file at the top of the advisory, or copy the table into a text file, and add it here." },
    { name: "Unit 42: timely threat intel", by: "Palo Alto Networks", licence: "GPL-3.0", ...repo("PaloAltoNetworks/Unit42-timely-threat-intel", "main"), size: "1.2 MB", has: 20137, what: "New campaigns, often the same week: stealers, fake updates, remote control programs, phishing." },
    { name: "Cisco Talos", by: "Cisco Talos", licence: "CC0 1.0", ...repo("Cisco-Talos/IOCs", "main"), size: "2.7 MB", has: 40408, what: "One file for each of its reports since 2022." },
    { name: "ESET", by: "ESET Research", licence: "BSD 2-Clause", ...repo("eset/malware-ioc", "master"), size: "2.1 MB", has: 31268, what: "Its reports on groups and malware, many of them about spying." },
    { name: "Sophos", by: "Sophos", licence: "None is named, so ask before you pass it on", ...repo("sophoslabs/IoCs", "master"), size: "1.4 MB", has: 22874, what: "Mostly ransomware, and what its responders met on the way." },
    { name: "Zscaler ThreatLabz", by: "Zscaler", licence: "MIT", ...repo("ThreatLabz/iocs", "main"), size: "0.3 MB", has: 15180, what: "Loaders, stealers and ransomware, one folder for each." },
    { name: "Volexity", by: "Volexity", licence: "BSD 2-Clause", ...repo("volexity/threat-intel", "main"), size: "1.0 MB", has: 2122, what: "Break-ins through VPNs, mail servers and other devices at the edge of a network." },
    { name: "signature-base: hashes", by: "Florian Roth and others", licence: "Detection Rule License 1.1", page: "https://github.com/Neo23x0/signature-base", url: "https://raw.githubusercontent.com/Neo23x0/signature-base/master/iocs/hash-iocs.txt", file: "hash-iocs.txt", size: "0.5 MB", has: 4314, how: TEXT, what: "File hashes of tools and malware, each with what it is. Amcache gives Trawl the hashes to hold against it." },
    { name: "signature-base: control servers", by: "Florian Roth and others", licence: "Detection Rule License 1.1", page: "https://github.com/Neo23x0/signature-base", url: "https://raw.githubusercontent.com/Neo23x0/signature-base/master/iocs/c2-iocs.txt", file: "c2-iocs.txt", size: "0.04 MB", has: 1862, how: TEXT, what: "Addresses and sites that malware was controlled from, each with the report it is from." },
    { name: "abuse.ch: URLhaus, MalwareBazaar and ThreatFox", by: "abuse.ch and Spamhaus", licence: "Free within its fair use. A company may need a subscription", page: "https://threatfox.abuse.ch/export/", what: "The largest shared lists of malware sites, files and control servers. They need a free key.", how: "Make a key at auth.abuse.ch, download a CSV with it, and add that here." },
    { name: "Spamhaus DROP", by: "The Spamhaus Project", licence: "Free. Its date and name have to stay with it", page: "https://www.spamhaus.org/blocklists/do-not-route-or-peer/", url: "https://www.spamhaus.org/drop/drop.txt", file: "drop.txt", size: "0.05 MB", has: 1768, how: TEXT, what: "Networks run by criminals. For the logs of a server or a firewall: anything there that got in is worth a look." },
    { name: "IPsum, level 3", by: "Miroslav Stampar", licence: "Unlicense", page: "https://github.com/stamparm/ipsum", url: "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt", file: "3.txt", size: "0.3 MB", has: 21241, how: TEXT, what: "Addresses that are on three or more public blocklists today. Most of them only knock, and Trawl says which did more." },
    { name: "Tor exits", by: "The Tor Project", licence: "Public", page: "https://check.torproject.org/", url: "https://check.torproject.org/torbulkexitlist", file: "torbulkexitlist.txt", size: "0.02 MB", has: 1341, how: TEXT, what: "Where Tor comes out today. For an older day, the Tor link beside an address on a finding is the better answer." },
  ];

  const ENDS = /\.(?:txt|csv|tsv|json|stix2?|misp|xml|ioc|list|lst|netset|ipset|md5|sha1|sha256|gz|zip)$/i;
  let to = null, batches = [], keep = false, turn = 0, busy = null, result = null, box = null, said = "", finding = false, known = Promise.resolve();
  const clean = (kept) => (Array.isArray(kept) ? kept.filter((b) => b && typeof b.label === "string" && Array.isArray(b.files) && b.files.every((f) => f && typeof f.name === "string" && f.file instanceof Blob)) : []);
  const sized = (b) => b.files.reduce((n, f) => n + f.file.size, 0);

  async function store() {
    if (!keep || !batches.length) return to.kept.drop();
    if (!(await to.kept.put(batches))) { keep = false; said = "The browser would not keep them. They stay in this tab."; draw(); }
  }

  // Holds what is loaded against the open case. A newer run takes the place of one that is under way.
  async function run() {
    const mine = ++turn;
    result = null;
    if (!to.live()) return paint();
    busy = batches.length ? { what: "Reading your lists", fraction: 0 } : null;
    paint();
    try {
      const got = batches.length ? await to.ask("listsRun", { files: batches.flatMap((b) => b.files) }) : await to.ask("listsClear", {});
      if (mine !== turn || got.replaced) return;
      result = batches.length ? got : null;
      busy = null;
      paint();
      await to.changed();
    } catch (e) {
      if (mine !== turn) return;
      busy = null;
      if (e.message !== "Stopped") to.say(said = "Your lists could not be held against this case. " + e.message, true);
      paint();
    }
  }
  const stop = () => { if (busy && to.live()) to.ask("listsStop", {}).catch(() => {}); };
  const paint = () => { to.paint(); draw(); };

  async function add(files) {
    said = "";
    const empty = [], twice = [], left = [];
    let fresh = 0;
    for (const file of files) {
      let one = { label: file.name, files: [{ name: file.name, file }] };
      if (!ENDS.test(file.name) && file.name.includes(".")) { empty.push(file.name); continue; }
      if (/\.zip$/i.test(file.name)) {
        busy = { what: "Looking in " + file.name, fraction: 0 };
        draw();
        const got = await to.alone("listZip", { file, path: file.name }).catch(() => ({ files: [], left: 0 }));
        busy = null;
        if (!got.files.length) { empty.push(file.name); continue; }
        if (got.left) left.push(`${num(got.left)} of the files in ${file.name} were left out, because together they are more than can be held.`);
        one = { label: file.name, files: got.files };
      }
      if (batches.some((b) => b.label === one.label && sized(b) === sized(one))) { twice.push(file.name); continue; }
      batches = [...batches.filter((b) => b.label !== one.label), one]; // a newer copy takes the place of the older
      fresh++;
    }
    said = [empty.length ? `Nothing in ${empty.slice(0, 3).join(", ")}${empty.length > 3 ? " and " + num(empty.length - 3) + " more" : ""} is a list Trawl can read.` : "", twice.length ? `${twice.slice(0, 3).join(", ")} ${twice.length === 1 ? "is" : "are"} here already.` : "", ...left].filter(Boolean).join(" ");
    if (fresh) { store(); await run(); } else draw();
  }

  // ---- the dialog

  const link = (href, words, more = {}) => el("a", { href, target: "_blank", rel: "noopener noreferrer", ...more }, words);
  const loaded = (p) => !!p.file && batches.some((b) => b.label.replace(/ ?\(\d+\)(?=\.\w+$)/, "").replace(/\.txt$/i, "").toLowerCase() === p.file.replace(/\.txt$/i, "").toLowerCase());
  function flip(on) {
    finding = on;
    delete box.dataset.find;
    draw();
    box.scrollTop = 0;
    const heading = box.querySelector("h2");
    heading.tabIndex = -1;
    heading.focus();
  }
  function drawFind() {
    // Drawn again only when what is loaded changes, so that a run does not take the focus away.
    const now = FIND.map(loaded).join();
    if (box.dataset.find === now) return;
    box.dataset.find = now;
    const back = () => el("button", { type: "button", className: "rules-back", onclick: () => flip(false) }, "Back to your lists");
    box.replaceChildren(el("h2", {}, "Threat lists"), back(),
      el("p", {}, "Trawl comes with none of these. Download one from its own address, go back to your lists and add the file. This page makes no request."),
      el("ul", { className: "rule-notes" },
        el("li", {}, "They are other people\u2019s work, and each is only as good as the day it was made. A match is a reason to look, not proof."),
        el("li", {}, "Start with the report on your own case. Then add two or three that fit: more is not better."),
        el("li", {}, "Lists of addresses are for the logs of servers and firewalls. For an ordinary PC, take those from reports.")),
      el("ul", { className: "rule-packs" }, ...FIND.map((p) => el("li", {},
        el("h3", {}, p.name, p.start ? el("em", {}, "Start here") : "", loaded(p) ? el("em", { className: "on" }, "Loaded") : ""),
        el("p", {}, p.what),
        el("dl", {}, ...[["Made by", p.by], ["Licence", p.licence], p.has ? ["Trawl reads", `${num(p.has)} entries, counted ${measured}`] : null, ["To add it", p.how]].filter(Boolean).map(([term, words]) => el("div", {}, el("dt", {}, term), el("dd", {}, words)))),
        el("p", { className: "pack-links" }, p.url ? link(p.url, p.how === TEXT ? `Open ${p.file.replace(/^torbulkexitlist\.txt$/, "the list")} (${p.size})` : `Download ${p.file} (${p.size})`, { className: "pack-get" }) : "", link(p.page, p.url ? "Its page" : "Open its page", p.url ? { ariaLabel: "The page of " + p.name } : { className: "pack-get" }))))),
      el("p", { className: "small" }, "Anything else with an address, a site or a hash on each line does as well: an event saved from MISP, a STIX file, a CSV from your own tools, or lines you paste into a text file."),
      el("div", { className: "review-buttons" }, back(), el("button", { type: "button", className: "main-button", onclick: () => box.close() }, "Close")));
  }
  const rows = (lists) => {
    const ul = el("ul", { className: "rule-list" }), more = el("button", { type: "button", className: "link", onclick: () => next() });
    let shown = 0;
    const next = () => {
      ul.append(...lists.slice(shown, shown + 100).map((l) => el("li", {}, el("b", {}, l.name), el("small", {}, l.why || [`${num(l.entries)} ${l.entries === 1 ? "entry" : "entries"}`, l.matched ? `${num(l.matched)} in this case` : "", l.left ? `${num(l.left)} passed over, because very many machines have them` : ""].filter(Boolean).join(", ")))));
      shown = Math.min(lists.length, shown + 100);
      more.hidden = shown >= lists.length;
      more.textContent = `Show more of the ${num(lists.length - shown)}`;
    };
    next();
    return [ul, more];
  };
  const fold = (title, lists, open) => {
    const d = el("details", { open: !!open }, el("summary", {}, title, el("i", {}, num(lists.length))));
    const fill = () => { if (d.open && d.children.length === 1) d.append(...rows(lists)); };
    d.addEventListener("toggle", fill);
    fill();
    return d;
  };
  function results() {
    const some = result.lists.filter((l) => l.matched), none = result.lists.filter((l) => !l.matched && !l.why), odd = result.lists.filter((l) => l.why);
    return [el("h3", {}, "What happened on this case"), el("p", {}, result.said + (result.matched ? " Each says in Investigate what the list says of it." : " That does not show that nothing happened: a list only has what others met.")),
      result.stopped ? el("p", { className: "notice" }, "Stopped part-way, so it is not finished. ", el("button", { type: "button", onclick: run }, "Go through them again")) : "",
      result.matched && to.show ? el("p", {}, el("button", { type: "button", className: "rules-find", onclick: () => { box.close(); to.show(); } }, "See them in Investigate")) : "",
      some.length ? fold("With something from this case", some, some.length < 6) : "", none.length ? fold("With nothing from this case", none) : "", odd.length ? fold("Nothing could be read from these", odd) : ""];
  }
  function draw() {
    if (!box) return;
    if (finding) return drawFind();
    const input = el("input", { type: "file", accept: ".txt,.csv,.tsv,.json,.stix,.stix2,.misp,.xml,.ioc,.list,.lst,.netset,.ipset,.gz,.zip", multiple: true, className: "sr", onchange: () => { const files = [...input.files]; input.value = ""; add(files); } });
    const kept = el("input", { type: "checkbox", checked: keep, onchange: () => { keep = kept.checked; store(); draw(); } });
    const opened = new Set([...box.querySelectorAll("details[open] > summary")].map((s) => s.firstChild.textContent));
    box.replaceChildren(el("h2", {}, "Your threat lists"),
      el("p", {}, "A threat list has addresses, sites and file hashes that somebody met in a break-in or calls bad. Trawl holds yours against everything the records of this case name. It is read inside this tab and is sent nowhere."),
      el("p", {}, el("label", { className: "main-button rules-add" }, "Add a list", input), el("button", { type: "button", className: "rules-find", onclick: () => flip(true) }, "Find a threat list")),
      el("p", { className: "small" }, "Text, CSV, STIX or MISP files, or a zip of them. Add them here, and not by dropping them on the page: a file dropped there is taken for evidence."),
      said ? el("p", { className: "notice", role: "status" }, said) : "",
      batches.length ? el("ul", { className: "rule-batches" }, ...batches.map((b) => el("li", {}, el("span", {}, el("b", {}, b.label), el("small", {}, b.files.length === 1 ? "1 file" : num(b.files.length) + " files")),
        el("button", { type: "button", ariaLabel: "Take off " + b.label, onclick: () => { batches = batches.filter((x) => x !== b); said = ""; store(); run(); } }, "Take off")))) : el("p", { className: "small" }, "No list is loaded."),
      batches.length ? el("label", { className: "check" }, kept, el("span", {}, el("b", {}, "Keep these lists in this browser"),
        el("small", {}, keep ? "They are here the next time too, until you take them off or press Clear what Trawl keeps. Lists get old, so take a new copy now and then." : "They are kept in this tab only. After a refresh, or when the tab is closed, they are gone."))) : "",
      batches.length && !to.live() ? el("p", { className: "notice" }, "Open a case and they will be held against its records.") : "",
      busy ? el("p", { className: "notice", role: "status" }, `${busy.what}. ${Math.floor(busy.fraction * 100)}%. `, el("button", { type: "button", onclick: stop }, "Stop")) : "",
      ...(result && batches.length ? results() : []),
      el("details", { className: "rule-help" }, el("summary", {}, "What this cannot do"),
        el("ul", {},
          el("li", {}, "It looks for addresses, sites, web addresses, email addresses and file hashes. File names, registry keys and YARA rules in a list are passed over."),
          el("li", {}, "Windows keeps few hashes. Amcache has the SHA-1 of programs, Sysmon and Defender have some, and nothing has one for every file."),
          el("li", {}, "Sites of Windows and browsers, and Microsoft\u2019s own files, are passed over also when a list has them."),
          el("li", {}, "Addresses change hands. One on a list today may have been somebody else\u2019s on the day of the break-in."),
          el("li", {}, "An offline copy does not have them, and nor does a saved review. Marks on what they found fit again once the same list is added."))),
      el("div", { className: "review-buttons" }, el("button", { type: "button", className: "main-button", onclick: () => box.close() }, "Close")));
    for (const s of box.querySelectorAll("details > summary")) if (opened.has(s.firstChild.textContent)) s.parentElement.open = true;
  }
  async function open(find = false) {
    await known;
    if (box) return;
    document.querySelector("dialog.lists")?.close();
    finding = find === true;
    box = el("dialog", { className: "story rules threat-lists" });
    box.addEventListener("close", () => { box.remove(); box = null; said = ""; finding = false; });
    document.body.append(box);
    draw();
    box.showModal();
  }

  return {
    // ``with``: { live() , ask(type, args), alone(type, args), changed(), say(words, hold), paint(), show(), kept: { get, put, drop } }
    attach(with_) {
      to = with_;
      known = to.kept.get().then((kept) => { const was = clean(kept); if (!batches.length && was.length) { batches = was; keep = true; } }, () => {});
    },
    open,
    stop,
    // A case was opened, or closed.
    opened() { const job = to.live(); result = null; busy = null; turn++; known.then(() => { if (to.live() === job && batches.length) run(); }); },
    closed() { turn++; result = null; busy = null; },
    clear() { batches = []; keep = false; turn++; result = null; busy = null; draw(); },
    progress(data) { if (busy) { busy = data; paint(); } },
    get busy() { return busy; },
    get loaded() { return batches.length ? { n: batches.length, keep } : null; },
    FIND,
  };
})();
