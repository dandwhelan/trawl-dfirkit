"use strict";
// The website: reads a listing in a worker and hands it to the file browser in
// explorer.js. The listing itself stays in the worker.
(() => {
  // GitHub Pages cannot send a header that stops other sites framing this page.
  if (window.top !== window.self) {
    document.body.textContent = "Open this page in its own tab to use it.";
    return;
  }
  const $ = (id) => document.getElementById(id);
  // The start page comes up with a few small scripts. Where the page has a <template id="rest">, the others are listed
  // in it and come after (fetchRest). Until then ``here`` is false, and RULES and everything else they bring is missing.
  let RULES = window.JEB_RULES, here = !$("rest"), coming = null, wanted = null;
  const { el, icon, num, size } = Visuals;
  // ``live`` is the listing that is open, which may be out of sight behind the start page. ``next`` is one being
  // read. ``pending`` is one from before a refresh that has not been read yet.
  let live = null, next = null, pending = null, nextId = 0;
  let sayTimer = 0, held = false;
  // What an import has to say is held, because the file browser clears this line at its first step.
  const say = (text, hold) => {
    if (!text && held) return;
    clearTimeout(sayTimer);
    held = !!(text && hold);
    $("message").textContent = text || "";
    $("message").hidden = !text;
    if (text) sayTimer = setTimeout(() => { held = false; say(""); }, hold ? 30000 : 12000);
  };

  // A blob: worker takes on this page's security policy. See worker.js.
  function workerUrl() {
    // [kit
    // The readers in docs/evidence go in as text, ahead of the worker: each is one function with all it needs.
    const readers = Object.entries(window.TRAWL_READERS || {}).map(([kind, reader]) => `try { self.TRAWL_READ[${JSON.stringify(kind)}] = (${reader.toString()})(); } catch (e) { /* that kind is left unread */ }\n`);
    const url = URL.createObjectURL(new Blob(['"use strict";\nself.TRAWL_READ = {};\nself.TRAWL_NOTES = ', JSON.stringify(window.TRAWL_NOTES || null), ';\nself.TRAWL_HASHES = ', JSON.stringify(window.TRAWL_HASHES || null), ';\nself.TRAWL_SIGMA = (', (window.TRAWL_SIGMA || null) + "", ');\nself.TRAWL_INTEL = (', (window.TRAWL_INTEL || null) + "", ');\nself.TRAWL_HOLES = ', JSON.stringify(window.TRAWL_HOLES || null), ';\nself.TRAWL_RESPOND = ', JSON.stringify(window.TRAWL_RESPOND || null), ';\nself.TRAWL_OPEN = (', window.TRAWL_UNPACK.toString(), ")();\n", ...readers, "(", window.JEB_WORKER.toString(), ")();\n"], { type: "text/javascript" }));
    // kit]
    // pii: const url = URL.createObjectURL(new Blob(['"use strict";\nself.TRAWL_OPEN = (', window.TRAWL_UNPACK.toString(), ")();\n(", window.JEB_WORKER.toString(), ")();\n"], { type: "text/javascript" }));
    return url;
  }
  // [kit
  // One question for a worker with no listing in it, such as whether a zip is rules.
  function askAlone(type, args) {
    return new Promise((resolve, reject) => {
      const url = workerUrl(), w = new Worker(url), done = () => { w.terminate(); URL.revokeObjectURL(url); };
      w.onmessage = ({ data }) => { if (data.type !== "reply") return; done(); if (data.error) reject(new Error(data.error)); else resolve(data.result); };
      w.onerror = () => { done(); reject(new Error("The reader stopped.")); };
      w.postMessage({ type, id: 1, ...args });
    });
  }
  // kit]
  function startWorker(job) {
    const url = workerUrl(), w = new Worker(url);
    let started = false;
    w.onmessage = ({ data }) => {
      if (!started) { started = true; URL.revokeObjectURL(url); }  // some browsers load it late
      if (job === next || job === live) receive(job, data);
    };
    w.onerror = () => failed(job, "The reader stopped, most likely because the browser ran out of memory. Close other tabs, or split the listing.");
    return w;
  }

  const screen = (name) => { for (const id of ["start", "working", "browser"]) $(id).hidden = id !== name; };

  // ------------------------------------------------------------- the rest of the scripts
  // They are all asked for at once and run in the order they are listed. One that did not come is asked for again the
  // next time, and only that one: a script that ran must not run twice.
  function fetchRest() {
    if (here) return Promise.resolve();
    if (coming) return coming;
    const one = (listed) => new Promise((done, fail) => {
      const script = el("script", { src: listed.getAttribute("src"), async: false });
      script.onload = () => { listed.remove(); done(); };
      script.onerror = () => { script.remove(); fail(); };
      document.head.append(script);
    });
    coming = Promise.allSettled([...$("rest").content.querySelectorAll("script")].map(one)).then((all) => {
      coming = null;
      if (all.some((got) => got.status === "rejected")) throw new Error("Part of Trawl could not be loaded. Check the internet connection and try again.");
      here = true;
      settle();
    });
    return coming;
  }
  // Something is to be opened, which needs all of them. If they are not here yet it waits on the reading screen, where
  // Cancel works. False when it was cancelled, something else was asked for meanwhile, or they did not come.
  async function scriptsFor(name) {
    if (here) return true;
    const mine = wanted = {};
    say("");
    document.querySelector("dialog.welcome")?.close();
    screen("working");
    scrollTo(0, 0);
    $("working-name").textContent = name;
    $("progress").removeAttribute("value");
    $("progress-text").textContent = "Getting Trawl ready";
    $("progress-needs").textContent = "";
    let why = "";
    try { await fetchRest(); } catch (e) { why = e.message; }
    if (wanted !== mine) return false;
    wanted = null;
    if (!why) { screen("start"); return true; }
    startPage();
    say(why);
    return false;
  }
  // [kit
  // The same for a button whose answer is on the start page itself. Only the last one pressed is answered.
  let pressed = 0;
  function whenHere(act) {
    if (here) return act();
    const mine = ++pressed;
    say("One moment, the rest of Trawl is still loading.");
    fetchRest().then(() => { if (mine !== pressed || $("start").hidden) return; say(""); act(); }, (e) => { if (mine === pressed && !$("start").hidden) say(e.message); });
  }
  // kit]

  // Put a listing away for good: its worker and what is on the page.
  function dispose(job) {
    job.worker.terminate();
    for (const { reject } of job.waiting.values()) reject(new Error("Stopped"));
    job.waiting.clear();
    job.explorer?.close();
  }

  // ------------------------------------------------------------- history
  // Under a listing's first entry is one of this page's own, the start page. It has ``home`` so that
  // explorer.js leaves it alone. The listing's entries are { key, pos }.
  const HOME = { trawl: "start", home: true };
  const depth = () => {
    const state = history.state;
    if (state && typeof state.key === "string" && state.key.startsWith("explorer") && Number.isInteger(state.pos)) return state.pos + 1;
    return state && state.trawl === "in" ? 1 : 0;
  };
  let arrived = null, rewinding = null;
  // Go back down to the start page's entry. Nothing is drawn on the way.
  function toHome() {
    if (rewinding) return rewinding;
    const steps = depth();
    if (!steps) return Promise.resolve();
    rewinding = new Promise((done) => {
      const finish = () => { clearTimeout(late); arrived = rewinding = null; done(); };
      const late = setTimeout(finish, 1500);
      arrived = finish;
      history.go(-steps);
    });
    return rewinding;
  }
  // Where the open listing's own history stands.
  const position = () => { const s = live?.explorer?.snapshot?.(); return s ? (s.base || 0) + s.pos : 0; };

  // The start page in front of a listing that is still in memory.
  function setAside() {
    if (!live || $("browser").hidden) return;
    live.resumeAt = position();
    live.scroll = $("browser").querySelector(".main")?.scrollTop || 0;
    document.querySelector("dialog.story")?.close();
    const tip = $("tip");
    if (tip) tip.hidden = true;
    startPage();
    keep();
    scrollTo(0, 0);
  }
  function showListing() {
    screen("browser");
    const main = $("browser").querySelector(".main");
    if (main) main.scrollTop = live.scroll || 0;
    if (live.forgotten) { live.forgotten = false; keepHandles(live); }
    keep();
  }
  function goBackIn() {
    const job = live;
    if (!depth()) history.go((job.resumeAt || 0) + 1);
    // If the browser no longer has the entry, show the listing all the same.
    setTimeout(() => { if (live === job && !next && $("browser").hidden) showListing(); }, 700);
  }

  addEventListener("popstate", (e) => {
    const steps = depth();
    if (arrived) {
      if (!steps) { e.stopImmediatePropagation(); arrived(); }
      return;
    }
    if (next) {
      // Forward to the listing underneath while another is being read: show it and stop reading.
      if (live && steps) { dropNext(); showListing(); }
    } else if (live) {
      if (!steps) setAside();
      else if ($("browser").hidden) {
        // One press of Forward goes all the way to where they were.
        const more = (live.resumeAt || 0) - (steps - 1);
        if (more > 0) { e.stopImmediatePropagation(); history.go(more); }
        else showListing();
      }
    } else if (steps) {
      toHome(); // an entry left by a listing that is gone
    }
  }, true);

  // ------------------------------------------------------------- keeping the place

  const restorable = (job) => job.saved && (!job.real || job.stored);
  const askFirst = (e) => { e.preventDefault(); e.returnValue = ""; };
  // The browser asks before leaving only when a refresh or a return could not bring the listing back.
  function guardLeaving() {
    if (live && !restorable(live)) addEventListener("beforeunload", askFirst);
    else removeEventListener("beforeunload", askFirst);
  }
  function keep() {
    if (live && !live.forgotten) {
      live.saved = Remember.write({ v: 1, label: live.label, made: live.made, real: live.real, handles: !!live.stored,
        aside: $("browser").hidden, used: live.used, place: live.place });
      if (live.stored && Date.now() - live.touched > 36e5) { live.touched = Date.now(); Remember.handles.put(live.handles); }
      if (live.listed && !listing) listing = setTimeout(() => { listing = 0; if (live) enlist(live); }, 3000);
    }
    guardLeaving();
  }
  // The list of what was opened before. A listing is on it once its files have been looked at again.
  let recents = [], listing = 0, asking = null, allRows = false;
  // [kit
  const idOf = (job) => job.real ? job.real.print + "|" + (job.made ? job.made.story || "made" : "") : "";
  // kit]
  // pii: const idOf = (job) => job.real ? job.real.print + "|" + (job.made ? "made" : "") : "";
  const enlist = (job) => job.listed ? Remember.recent.put({ id: idOf(job), when: Date.now(), label: job.label, made: job.made, real: job.real,
    used: job.used, place: Remember.trim(job.place), handles: job.stored || job.pointed ? job.handles : null }) : Promise.resolve(false);
  // Keep the pointers to the files, but only if reading them again gives the same files. Some browsers leave
  // files out of a folder, shortcuts among them.
  async function keepHandles(job) {
    let same = false;
    if (job.real && job.handles) {
      try { same = Remember.print(await Remember.filesFrom(job.handles)) === job.real.print; } catch { /* cannot be read again */ }
    }
    if (live !== job || job.forgotten) return;
    const stored = same && await Remember.handles.put(job.handles);
    if (!stored) await Remember.handles.drop();
    if (live !== job) return;
    if (job.forgotten) { Remember.handles.drop(); return; }
    job.stored = job.pointed = !!stored;
    job.listed = !!job.real;
    job.touched = Date.now();
    enlist(job);
    keep();
  }
  addEventListener("pagehide", () => {
    if (!live || live.forgotten) return;
    if (live.place && live.explorer?.snapshot) live.place = live.explorer.snapshot();
    keep();
    enlist(live);
  });

  // ------------------------------------------------------------- the card on the start page

  const carryNow = el("div", { className: "carry-now" }), carryList = el("div", { className: "carry-list" });
  $("carry").append(carryNow, carryList);
  const showCarry = () => { $("carry").hidden = !carryNow.childNodes.length && !carryList.childNodes.length; };
  // [kit
  // Whether a case is open or waiting, for the line about keeping Trawl on this computer (install.js).
  const tellInstall = () => window.TrawlInstall?.show(!!(live || next || pending));
  // kit]
  function card(label, words, buttons) {
    carryNow.replaceChildren(el("h2", {}, "Carry on with ", el("span", {}, label)), el("p", { role: "status" }, words),
      el("div", { className: "carry-buttons" }, ...buttons.map(([text, act], i) => el("button", { type: "button", className: i === buttons.length - 1 ? "second-button" : "main-button", onclick: act }, text))));
    showCarry();
    drawList();
    // [kit
    tellInstall();
    // kit]
  }
  const noCard = () => { carryNow.replaceChildren(); showCarry(); drawList();/*[kit*/ tellInstall();/*kit]*/ };

  const ago = (when) => {
    const minutes = Math.round((Date.now() - when) / 6e4), hours = Math.round(minutes / 60), days = Math.round(hours / 24);
    return minutes < 2 ? "just now" : minutes < 60 ? `${minutes} minutes ago` : hours < 2 ? "an hour ago" : hours < 24 ? `${hours} hours ago` : days < 2 ? "yesterday" : `${days} days ago`;
  };
  // What was opened before, under the card: a press opens it where it was left.
  function drawList() {
    const own = live ? idOf(live) : pending ? idOf(pending) : "", rows = recents.filter((r) => r.id !== own), few = 3;
    if (!rows.length) { carryList.replaceChildren(); showCarry(); return; }
    const on = carryNow.childNodes.length;
    const row = (was) => {
      const said = el("p", { className: "small", role: "status" }), more = el("div", { className: "carry-buttons" }), item = el("li", {});
      const tell = (words, buttons) => {
        said.textContent = words;
        more.replaceChildren(...buttons.map(([text, act]) => el("button", { type: "button", className: "second-button", onclick: act }, text)));
        if (!said.isConnected) item.append(said, more);
      };
      const files = was.real.count;
      item.append(el("button", { type: "button", className: "carry-open", onclick: () => resume(true, was, tell) },
        el("b", {}, was.label), el("small", {}, `${files > 1 ? num(files) + " files, " : ""}${size(+was.real.print.split(".")[1])}, opened ${ago(was.when)}`)),
      el("button", { type: "button", className: "round", title: "Forget this", ariaLabel: "Forget " + was.label, onclick: () => forgetOne(was) }, icon("close")));
      return item;
    };
    carryList.replaceChildren(
      el("div", { className: "carry-top" }, el(on ? "h3" : "h2", {}, "Opened before"), el("button", { type: "button", className: "link", onclick: forgetAll }, "Forget all")),
      el("ul", {}, ...rows.slice(0, allRows ? rows.length : few).map(row)),
      ...(rows.length > few && !allRows ? [el("button", { type: "button", className: "link", onclick: () => { allRows = true; drawList(); } }, `Show ${rows.length - few} more`)] : []));
    showCarry();
  }
  async function readList() {
    // [kit
    recents = await Remember.recent.list();
    // kit]
    // pii: // A made-up break-in from before Trawl DFIR Kit was a tool of its own is only there now.
    // pii: recents = (await Remember.recent.list()).filter((r) => !r.made?.story);
    drawList();
  }
  async function forgetOne(was) {
    recents = recents.filter((r) => r !== was);
    drawList();
    await Remember.recent.drop(was.id);
  }
  function forgetAll() {
    if (live) live.listed = false;
    recents = [];
    drawList();
    Remember.recent.clear();
  }

  function startPage() {
    screen("start");
    if (live) card(live.label, "It is still open in this tab, where you left it.", [["Carry on", goBackIn], ["Forget this", forgetIt]]);
    else if (pending) offer();
    else noCard();
    readList();
  }

  function forgetIt() {
    const was = live || pending;
    Remember.forget();
    if (was && was.real) {
      was.listed = false;
      recents = recents.filter((r) => r.id !== idOf(was));
      Remember.recent.drop(idOf(was));
    }
    pending = null;
    if (live) dispose(live);
    live = null;
    // [kit
    window.TrawlAnalyst?.forget();
    window.TrawlLists?.closed();
    rulesRun++;
    rulesBusy = rulesResult = null;
    paintBusy();
    // kit]
    noCard();
    guardLeaving();
    toHome();
  }

  // Everything this page keeps, in one go. ``settings`` is the countries, colours and tour too.
  async function clearOut(settings) {
    if (next) dropNext();
    if (live) live.listed = false;
    recents = [];
    forgetIt();
    // [kit
    batches = [];
    keepRules = false;
    window.TrawlLists?.clear();
    rulesRun++;
    rulesBusy = rulesResult = null;
    paintBusy();
    // kit]
    const gone = await Remember.wipe(settings);
    if (settings) {
      toured = false;
      if (here) {
        countries = RULES.defaultRegions;
        for (const box of $("countries").querySelectorAll("input")) box.checked = countries.includes(box.value);
        showCountries();
      }
      Look.pick("");
      // [kit
      listsOff = [];
      // kit]
    }
    held = false;
    startPage();
    scrollTo(0, 0);
    say(gone ? "Cleared. Trawl keeps nothing of what you opened in this browser." : "The browser did not let go of the list. Close the other tabs that have Trawl open, then try again.", true);
  }
  async function askToClear() {
    // [kit
    // The lists are in a script that comes after the start page. Until then, whether any were kept is asked for.
    const theirs = here ? window.TrawlLists.loaded : (await Remember.lists.any()) ? { keep: true } : null;
    // kit]
    const too = el("input", { type: "checkbox" }), box = el("dialog", { className: "story space" });
    const listed = recents.length, open = live && live.label;
    box.append(el("h2", {}, "Clear what Trawl keeps"),
      el("p", {}, "A zip is unpacked inside the browser, not into a folder. The space it takes is given back when you open something else or close the tab."),
      el("ol", {},
        // [kit
        open ? el("li", {}, el("span", {}, el("b", {}, open), el("small", {}, "Open now. It will be closed, with its ticks, marks and notes. Save review keeps those."))) : "",
        batches.length ? el("li", {}, el("span", {}, el("b", {}, "Your rules"), el("small", {}, keepRules ? "Kept in this browser. They will be removed." : "In this tab. They will be taken off."))) : "",
        theirs ? el("li", {}, el("span", {}, el("b", {}, "Your threat lists"), el("small", {}, theirs.keep ? "Kept in this browser. They will be removed." : "In this tab. They will be taken off."))) : "",
        // kit]
        // pii: open ? el("li", {}, el("span", {}, el("b", {}, open), el("small", {}, "Open now. It will be closed, with the folders you ticked. Save review keeps those."))) : "",
        el("li", {}, el("span", {}, el("b", {}, "Opened before"), el("small", {}, listed ? `${num(listed)} on the list, with where you were in each` : "Nothing on the list"))),
        el("li", {}, el("label", { className: "check" }, too, el("span", {}, el("b", {}, "My settings too"), el("small", {}, "Countries, colours and whether the tour was offered"/*[kit*/ + ", which threat lists are off and which news you have seen"/*kit]*/))))),
      // [kit
      el("p", {}, "The files you opened, a collector's zip and anything you downloaded are ordinary files, and often the largest. Trawl cannot delete those, so do that yourself."),
      el("p", {}, "If you chose to keep Trawl on this computer to use without the internet, that is separate: remove it on the start page."),
      // kit]
      // pii: el("p", {}, "The files you opened and anything you downloaded are ordinary files, and often the largest. Trawl cannot delete those, so do that yourself."),
      el("div", { className: "review-buttons" },
        el("button", { type: "button", className: "main-button", onclick: () => { box.close(); clearOut(too.checked); } }, "Clear it all"),
        el("button", { type: "button", onclick: () => box.close() }, "Cancel")));
    box.addEventListener("close", () => box.remove());
    document.body.append(box);
    box.showModal();
  }

  // [kit
  // ------------------------------------------------------------- rules somebody added
  // Sigma rules, kept in this tab, and in the browser only when that is ticked. Reading them and running them is
  // worker.js; here is what was added, the dialog, and the line that says they are running.
  let batches = [], keepRules = false, rulesRun = 0, rulesBusy = null, rulesResult = null, rulesBox = null, rulesSaid = "", packsShown = false;
  const rulesKept = Remember.rules.get().then((kept) => {
    if (batches.length || !Array.isArray(kept)) return;
    batches = kept.filter((b) => b && typeof b.label === "string" && Array.isArray(b.files) && b.files.every((f) => f && typeof f.name === "string" && typeof f.text === "string"));
    keepRules = batches.length > 0;
  });
  const ruleFiles = () => batches.flatMap((b) => b.files);
  async function saveRules() {
    if (!keepRules || !batches.length) return Remember.rules.drop();
    if (!(await Remember.rules.put(batches))) { keepRules = false; rulesSaid = "The browser would not keep them. They stay in this tab."; drawRules(); }
  }

  // Take the rules out of what was dropped or chosen: a .yml or .yaml file by itself, a folder with nothing else in it,
  // or a zip with rules in it and nothing Trawl reads. A .yml inside a collection is part of the evidence, and is left
  // where it is. ``said`` is the Add rules button: the person has said these are rules, so a zip gives up its rules
  // whatever else it holds.
  const isYaml = (path) => /\.ya?ml$/i.test(path), besideRules = (path) => /(?:^|\/)(?:readme|licen[cs]e|version|changelog|notice|\.git[^/]*)(?:\.\w+)?$|(?:^|\/)[^/$][^/]*\.md$/i.test(path);
  const rulesOnly = (real) => real.length <= 20000 && real.some((f) => isYaml(f.path)) && real.every((f) => isYaml(f.path) || besideRules(f.path));
  async function splitRules(real, said = false) {
    const out = { rest: [], added: [], not: [], why: "", aside: [] }, loose = [], folders = rulesOnly(real), byFolder = new Map();
    for (const one of real) {
      if (folders && !isYaml(one.path)) continue; // the licence and the like, beside the rules
      if (folders && one.path.includes("/")) loose.push(one);
      else if (one.path.includes("/")) out.rest.push(one);
      else if (/\.ya?ml$/i.test(one.path)) loose.push(one);
      else if (/\.zip$/i.test(one.path) && one.file.size < 64 * 1024 ** 2) {
        say("Looking in " + one.path);
        const got = await askAlone("sigmaZip", { file: one.file, path: one.path, said }).catch(() => ({ rules: false }));
        say("");
        if (!got.rules) out.rest.push(one);
        else if (got.why) out.why = got.why;
        else {
          out.added.push({ label: one.path, files: got.files });
          if (got.evidence) out.aside.push(one.path);
        }
      } else out.rest.push(one);
    }
    let total = 0;
    for (const { file, path } of loose) {
      let text = "";
      // One too large to be a rule is passed on as too large, so that it is listed with that reason.
      try { if (file.size <= 2e6 && (total += file.size) <= 40 * 1024 ** 2) text = await file.text(); else if (file.size > 2e6) text = "detection:\n" + " ".repeat(2000001); } catch { /* said below */ }
      if (!/^["']?(?:detection|correlation|filter|logsource)["']?[ \t]*:/m.test(text)) { out.not.push(path); continue; }
      // A folder is one line in the list, whatever is in it.
      const label = path.includes("/") ? path.slice(0, path.indexOf("/")) : path;
      if (!byFolder.has(label)) { byFolder.set(label, { label, files: [] }); out.added.push(byFolder.get(label)); }
      byFolder.get(label).files.push({ name: path, text });
    }
    return out;
  }
  function addRules(added) {
    const have = new Set(ruleFiles().map((f) => f.text));
    let fresh = 0;
    for (const b of added) {
      const files = b.files.filter((f) => !have.has(f.text) && have.add(f.text));
      if (files.length) { batches = [...batches, { label: b.label, files }]; fresh += files.length; }
    }
    rulesSaid = fresh ? "" : "Those rules are here already.";
    if (fresh) { rulesResult = null; saveRules(); runRules(); }
  }
  // Everything that was chosen or dropped that is rules is taken here. Gives what is left, and says what happened.
  async function takeRules(real, handles) {
    if (!rulesOnly(real) && !real.some((f) => !f.path.includes("/") && /\.(?:ya?ml|zip)$/i.test(f.path))) return { real, handles };
    await rulesKept;
    const got = await splitRules(real);
    say("");
    if (got.not.length) say(`Nothing in ${got.not.slice(0, 3).join(", ")}${got.not.length > 3 ? " and " + num(got.not.length - 3) + " more" : ""} is a Sigma rule, so ${got.not.length === 1 ? "it was" : "they were"} left out.`, true);
    if (got.why) say(got.why, true);
    if (got.added.length) addRules(got.added);
    const used = new Set(real.filter((f) => !got.rest.includes(f)).map((f) => f.path));
    if (got.added.length && !got.rest.length) rulesDialog();
    return { real: got.rest, handles: handles && handles.filter((h) => !used.has(h.name)) };
  }

  const busyLine = el("div", { className: "rules-busy", hidden: true }), busyWords = el("span", { role: "status" }), busyBar = el("progress", { max: 1, value: 0, ariaLabel: "Running your rules" });
  // One line for the rules and the threat lists (docs/lists.js). When both are at work it says the rules first.
  const busyWith = el("button", { type: "button", onclick: () => (rulesBusy ? rulesDialog() : window.TrawlLists.open()) }, "Your rules");
  busyLine.append(busyWords, busyBar, el("button", { type: "button", onclick: () => (rulesBusy ? stopRules() : window.TrawlLists.stop()) }, "Stop"), busyWith);
  document.body.append(busyLine);
  function paintBusy() {
    const theirs = rulesBusy ? null : window.TrawlLists?.busy;
    busyLine.hidden = !rulesBusy && !theirs;
    busyWith.textContent = theirs ? "Your threat lists" : "Your rules";
    busyBar.ariaLabel = theirs ? "Reading your lists" : "Running your rules";
    if (theirs) { busyWords.textContent = `${theirs.what}. ${Math.floor(theirs.fraction * 100)}%.`; busyBar.value = theirs.fraction; }
    if (rulesBusy) { busyWords.textContent = `${rulesBusy.what}. ${Math.floor(rulesBusy.fraction * 100)}% of the logs${rulesBusy.matched ? ", " + num(rulesBusy.matched) + (rulesBusy.matched === 1 ? " rule has matched" : " rules have matched") : ""}.`; busyBar.value = rulesBusy.fraction; }
    drawRules();
  }
  function stopRules() {
    if (rulesBusy && live) ask("sigmaStop", {}).catch(() => {});
  }
  // Run what is loaded over the case that is open. A newer run takes the place of one that is under way.
  async function runRules() {
    const job = live, mine = ++rulesRun;
    if (!job) return;
    rulesBusy = { what: "Reading your rules", fraction: 0, matched: 0 };
    rulesResult = null;
    paintBusy();
    try {
      const got = batches.length ? await ask("sigmaRun", { files: ruleFiles() }) : await ask("sigmaClear", {});
      if (mine !== rulesRun || job !== live || got.replaced) return;
      rulesResult = batches.length ? got : null;
      rulesBusy = null;
      paintBusy();
      await job.explorer.rulesChanged();
    } catch (e) {
      if (mine !== rulesRun || job !== live) return;
      rulesBusy = null;
      rulesSaid = e.message === "Stopped" ? "" : "The rules could not be run. " + e.message;
      paintBusy();
      if (rulesSaid) say(rulesSaid, true);
    }
  }

  // A group's rows, drawn when it is first opened, a few hundred at a time.
  function ruleRows(rows) {
    const list = el("ul", { className: "rule-list" }), more = el("button", { type: "button", className: "link" });
    let shown = 0;
    const next = () => {
      list.append(...rows.slice(shown, shown + 200).map((r) => el("li", {}, el("b", {}, r.title), r.n ? el("span", {}, ` ${num(r.n)} ${r.n === 1 ? "event" : "events"}`) : "", r.why ? el("small", {}, r.why) : "", el("small", { className: "rule-file" }, r.file))));
      shown = Math.min(rows.length, shown + 200);
      more.hidden = shown >= rows.length;
      more.textContent = `Show more of the ${num(rows.length - shown)}`;
    };
    more.onclick = next;
    next();
    return [list, more];
  }
  const fold = (title, count, inside) => {
    const box = el("details", {}, el("summary", {}, title, el("i", {}, num(count))));
    box.addEventListener("toggle", () => { if (box.open && box.children.length === 1) box.append(...inside()); });
    return box;
  };
  function ruleResults() {
    const r = rulesResult, out = [];
    out.push(el("h3", {}, "What happened on this case"), el("p", {}, el("b", {}, num(r.read)), r.read === 1 ? " rule read, " : " rules read, ", el("b", {}, num(r.couldRun)), " could run on this case, ", el("b", {}, num(r.matched)), " matched."
      + (r.twice ? ` ${num(r.twice)} were there twice, and run once.` : "")));
    if (r.stopped) out.push(el("p", { className: "notice" }, "Stopped part-way. What was found is listed, but not all the logs were read, so it is not finished. ", el("button", { type: "button", onclick: runRules }, "Run them again")));
    if (!r.logs) out.push(el("p", { className: "notice" }, "This case has no Windows event logs (.evtx), so no rule could look at anything."));
    if (r.unread.length) out.push(el("p", { className: "notice" }, `${num(r.unread.length)} ${r.unread.length === 1 ? "log" : "logs"} could not be read, or not all of it, so a match can be missing:`), el("ul", { className: "rule-list" }, ...r.unread.map((x) => el("li", {}, el("b", {}, x.path), el("small", {}, x.why)))));
    for (const g of r.groups) {
      if (!g.count) continue;
      // Those that did not run are put together by why.
      out.push(fold(g.name, g.count, () => {
        if (g.id !== "unrun") return ruleRows(g.rows);
        const why = new Map();
        for (const row of g.rows) (why.get(row.why) || why.set(row.why, []).get(row.why)).push(row);
        return [...why].sort((a, b) => b[1].length - a[1].length).map(([reason, rows]) => fold(reason, rows.length, () => ruleRows(rows.map((x) => ({ ...x, why: "" })))));
      }));
    }
    return out;
  }
  // The packs page: where to get rules. Trawl holds none and fetches none. It is in docs/packs.js.
  const packLoaded = (p) => batches.some((b) => b.label.replace(/ ?\(\d+\)(?=\.zip$)/i, "").toLowerCase() === p.file.toLowerCase());
  function showPacks(on) {
    packsShown = on;
    delete rulesBox.dataset.packs;
    drawRules();
    rulesBox.scrollTop = 0;
    const heading = rulesBox.querySelector("h2");
    heading.tabIndex = -1;
    heading.focus();
  }
  function drawPacks() {
    // Drawn again only when what is loaded changes, so that a run of the rules does not take the focus away.
    const loaded = window.TRAWL_PACKS.map(packLoaded), now = loaded.join();
    if (rulesBox.dataset.packs === now) return;
    rulesBox.dataset.packs = now;
    const link = (href, words, more = {}) => el("a", { href, target: "_blank", rel: "noopener noreferrer", ...more }, words);
    const back = () => el("button", { type: "button", className: "rules-back", onclick: () => showPacks(false) }, "Back to your rules");
    rulesBox.replaceChildren(el("h2", {}, "Rule packs"), back(),
      el("p", {}, "Trawl comes with none of these. Download one from its own address, go back to your rules and add the file. This page makes no request."),
      el("ul", { className: "rule-notes" },
        el("li", {}, "These rules are other people's work. Trawl has not checked them for false alarms."),
        el("li", {}, "A case answers only the rules it has the logs for."),
        el("li", {}, "SigmaHQ's Core is inside Core++, so add one of them.")),
      el("ul", { className: "rule-packs" }, ...window.TRAWL_PACKS.map((p, i) => el("li", {},
        el("h3", {}, p.name, p.start ? el("em", {}, "Start here") : "", loaded[i] ? el("em", { className: "on" }, "Loaded") : ""),
        el("p", {}, p.what),
        el("dl", {}, ...[["Made by", p.by], ["Licence", `${p.licence}. ${p.asks}`],
          ["Trawl can run", `${num(p.run)} of its ${num(p.of)} Windows rules, measured ${p.measured}`],
          ["Without Sysmon", p.sysmon], ["To add it", p.how]].map(([term, words]) => el("div", {}, el("dt", {}, term), el("dd", {}, words)))),
        el("p", { className: "pack-links" }, link(p.url, `Download ${p.file} (${p.size})`, { className: "pack-get" }), link(p.page, "Its page", { ariaLabel: "The page of " + p.name }))))),
      el("div", { className: "review-buttons" }, back(), el("button", { type: "button", className: "main-button", onclick: () => rulesBox.close() }, "Close")));
  }
  function drawRules() {
    if (!rulesBox) return;
    if (packsShown) return drawPacks();
    const input = el("input", { type: "file", accept: ".yml,.yaml,.zip", multiple: true, className: "sr", onchange: async () => {
      const files = [...input.files].map((file) => ({ file, path: file.name }));
      input.value = "";
      const got = await splitRules(files, true);
      if (got.added.length) addRules(got.added);
      if (got.aside.length) rulesSaid = `Only the rules in ${got.aside.join(", ")} were taken. Other files in it, which look like evidence, were not opened. To open them as a case, drop the zip on the page.`;
      const odd = [...got.not, ...got.rest.map((f) => f.path)];
      if (got.why) rulesSaid = got.why;
      else if (odd.length) rulesSaid = `Nothing in ${odd.slice(0, 3).join(", ")}${odd.length > 3 ? " and " + num(odd.length - 3) + " more" : ""} is a Sigma rule.`;
      drawRules();
    } });
    const keep = el("input", { type: "checkbox", checked: keepRules, onchange: () => { keepRules = keep.checked; saveRules(); drawRules(); } });
    const open = rulesBox.querySelector("details.rule-help[open]");
    const opened = new Set([...rulesBox.querySelectorAll("details[open] > summary")].map((s) => s.textContent));
    rulesBox.replaceChildren(el("h2", {}, "Your rules"),
      el("p", {}, "Trawl can run your own Sigma rules over the Windows event logs of a case. They are read inside this tab and are sent nowhere. A match is marked as from your rules."),
      el("p", {}, el("label", { className: "main-button rules-add" }, "Add rules", input), el("button", { type: "button", className: "rules-find", onclick: () => showPacks(true) }, "Find a rule pack")),
      el("p", { className: "small" }, ".yml or .yaml files, or a zip of them. You can also drop them, or a folder of them, on the page."),
      rulesSaid ? el("p", { className: "notice", role: "status" }, rulesSaid) : "",
      batches.length ? el("ul", { className: "rule-batches" }, ...batches.map((b) => el("li", {}, el("span", {}, el("b", {}, b.label), el("small", {}, b.files.length === 1 ? "1 file" : num(b.files.length) + " files")),
        el("button", { type: "button", ariaLabel: "Take off " + b.label, onclick: () => { batches = batches.filter((x) => x !== b); rulesResult = null; rulesSaid = ""; saveRules(); runRules(); drawRules(); } }, "Take off")))) : el("p", { className: "small" }, "No rules are loaded."),
      batches.length ? el("label", { className: "check" }, keep, el("span", {}, el("b", {}, "Keep these rules in this browser"),
        el("small", {}, keepRules ? "They are here the next time too, until you take them off or press Clear what Trawl keeps." : "They are kept in this tab only. After a refresh, or when the tab is closed, they are gone."))) : "",
      batches.length && !live ? el("p", { className: "notice" }, "Open a case and they will be run over its event logs.") : "",
      rulesBusy ? el("p", { className: "notice", role: "status" }, `${rulesBusy.what}. ${Math.floor(rulesBusy.fraction * 100)}% of the logs. The case can be used meanwhile. `, el("button", { type: "button", onclick: stopRules }, "Stop")) : "",
      ...(rulesResult && batches.length ? ruleResults() : []),
      el("details", { className: "rule-help" }, el("summary", {}, "What this cannot do"),
        el("ul", {},
          el("li", {}, "It reads Windows event logs only. Rules for Linux, macOS, cloud services, web servers and proxies are listed and not run."),
          el("li", {}, "Rules that count events, watch a span of time, link rules together or need your own values filled in are not run."),
          el("li", {}, "Without Sysmon, a program's start is event 4688, which has no hash and no original file name, and a command line only if Windows was set to record it. A rule that needs those says it could not look."),
          el("li", {}, "A long PowerShell script is written as several events. Each is matched, and so is the whole, put together."),
          el("li", {}, "Event 5156 gives a drive as a number, which is taken to be C:. A match from one says so."),
          el("li", {}, "A rule that takes too long is stopped, and said to be."),
          el("li", {}, "An offline copy does not have them. Finding nothing is not proof that nothing happened: logs roll over, and much is never logged."))),
      el("div", { className: "review-buttons" }, el("button", { type: "button", className: "main-button", onclick: () => rulesBox.close() }, "Close")));
    for (const s of rulesBox.querySelectorAll("details > summary")) if (opened.has(s.textContent)) s.parentElement.open = true;
  }
  async function rulesDialog() {
    await rulesKept;
    if (rulesBox) return;
    document.querySelector("dialog.lists")?.close();
    rulesBox = el("dialog", { className: "story rules" });
    rulesBox.addEventListener("close", () => { rulesBox.remove(); rulesBox = null; rulesSaid = ""; packsShown = false; });
    document.body.append(rulesBox);
    drawRules();
    rulesBox.showModal();
  }
  // kit]

  // [kit
  // How it works, in three steps, from the link at the top. It does not open by itself: the page has the example and the break-ins.
  // It says where to go, and can start the tutorial on made-up data. Closing it in any way counts as an answer.
  const STEPS = [
    ["Collect from the machine", "Run Trawl\u2019s collector on it. It only reads, and gives you one zip. A collection from KAPE, CyLR, Velociraptor or UAC works too, and so does a plain list of files. The start page has the collector."],
    ["Drop it on this page", "It is read inside this tab. Nothing is uploaded."],
    ["Work through six steps", "Evidence, Triage, Investigate, Toolkit, Respond and Report run left to right along the top. In a hurry, go straight to Investigate and its checklist."]];
  // kit]
  // pii: // How it works, in three steps: shown the first time somebody comes here, and from the link at the top after that.
  // pii: // It says where to go, and can start the tour on made-up files. Closing it in any way counts as an answer.
  // pii: const STEPS = [
  // pii:   ["Make a list of the files", "One command does it, on Windows, Linux or a NAS. It copies names, sizes and dates, and opens nothing. The start page has each command, under How to get a listing."],
  // pii:   ["Drop it on this page", "It is read inside this tab. Nothing is uploaded."],
  // pii:   ["Start with the red folders", "Red is where the names look most sensitive. Open one to see which files and why, untick what does not matter, then download the list."]];
  let toured = false;
  try { toured = localStorage.getItem("trawl-dfir-tour-offered") === "1"; } catch { /* storage is off */ }
  function welcome() {
    const box = el("dialog", { className: "story welcome" });
    // [kit
    box.append(el("h2", {}, "How Trawl works"), el("p", {}, "It works out what happened on a machine, with Windows, Linux or VMware ESXi on it, from the records it kept."),
    // kit]
    // pii: box.append(el("h2", {}, "How Trawl works"), el("p", {}, "It shows where personal data is likely to be on a server or drive, from the names of the files alone."),
      el("ol", {}, ...STEPS.map(([title, words], i) => el("li", {}, el("b", { ariaHidden: "true" }, String(i + 1)), el("strong", {}, title), el("span", {}, words)))),
      el("div", { className: "review-buttons" },
        // [kit
        el("button", { type: "button", className: "main-button", onclick: () => { box.close(); load({ made: { story: "paste" }, tour: true }); } }, "Show me on a made-up break-in"),
        // kit]
        // pii: el("button", { type: "button", className: "main-button", onclick: () => { box.close(); load({ made: {}, tour: true }); } }, "Show me on made-up files"),
        el("button", { type: "button", onclick: () => box.close() }, "Skip")),
      el("p", { className: "small" }, "How it works, at the top of the start page, brings this back."));
    box.addEventListener("close", () => { toured = true; if (here) Explorer.toured.mark(); box.remove(); });
    document.body.append(box);
    box.showModal();
  }

  const DENIED = "The browser did not allow it. Press Carry on to try again.";
  // The card for a listing from before a refresh, in whichever state it is.
  function offer(words) {
    const was = pending, forget = ["Forget this", forgetIt];
    if (!was.real || was.handles) card(was.label, words || (was.real ? "The browser may ask if this page can read it again." : "It is made up, so there is nothing to choose."), [["Carry on", () => resume(true)], forget]);
    else card(was.label, words || chooseAgain(was), [[was.real.count > 1 ? "Choose the files" : "Choose the file", () => pick(/*[kit*/false/*kit]*/)], forget]);
  }
  const chooseAgain = (was) => was.real.count > 1
    ? "This browser cannot reopen these for you. Choose or drop the same files or folder again to carry on where you were."
    : "This browser cannot reopen it for you. Choose the same file again to carry on where you were.";

  const madeFiles = (made) => {
    if (!made) return [];
    // [kit
    if (made.story) return window.JEB_SAMPLE.collection(made.story);
    // kit]
    const file = window.JEB_SAMPLE.file();
    return [{ file, path: file.name }];
  };
  // [kit
  const storyOf = (made) => made && window.JEB_SAMPLE.stories.find((s) => s.id === made.story) || null;
  // kit]

  // Read a listing from before a refresh again. ``clicked`` is true from the card's button, when the browser
  // may be asked for permission. One from the list brings ``tell``, which says what went wrong in its own row.
  async function resume(clicked, was = pending, tell = null) {
    if (!was) return;
    asking = was;
    let real = [], handles = null;
    const stale = () => asking !== was || next || wanted || (!tell && (pending !== was || live));
    const trouble = (words, buttons) => tell ? tell(words, buttons) : card(was.label, words, [...buttons, ["Forget this", forgetIt]]);
    if (was.real) {
      handles = tell ? was.handles : was.handles ? await Remember.handles.get() : null;
      if (stale()) return;
      if (!handles) {
        if (tell) tell(chooseAgain(was), [[was.real.count > 1 ? "Choose the files" : "Choose the file", () => pick(/*[kit*/false/*kit]*/)]]);
        else { was.handles = false; offer(); }
        return;
      }
      const may = await Remember.allowed(handles, clicked);
      if (stale()) return;
      if (!may) {
        if (tell) tell("The browser did not allow it.", [["Try again", () => resume(true, was, tell)]]);
        else offer(clicked ? DENIED : "");
        return;
      }
      try { real = await Remember.filesFrom(handles); } catch (e) {
        if (!stale()) trouble(e && e.name === "NotFoundError"
          ? "It could not be found. It may have been moved, renamed or deleted since you were last here."
          : "It could not be read. It may be in use, or the drive it is on may be gone.",
          [["Try again", () => resume(true, was, tell)]]);
        return;
      }
      if (stale()) return;
      if (Remember.print(real) !== was.real.print) {
        trouble("It has changed since you were last here, so your earlier place cannot be used.",
          [["Open it as it is now", () => { Remember.recent.drop(idOf(was)); load({ real, handles, made: was.made }); }]]);
        return;
      }
    }
    load({ real, handles, made: was.made, was });
  }

  // Files someone has just chosen or dropped. After a refresh they may be the ones from before.
  async function chosenFiles(real, handles) {
    if (!here && !(real.length && await scriptsFor(real[0].file.name))) return;
    // [kit
    ({ real, handles } = await takeRules(real, handles));
    // kit]
    if (!real.length) return;
    if (real.length === 1 && await isReview(real[0]).catch(() => false)) {
      if (live && !$("browser").hidden) return putReview(real[0].file);
      // [kit
      return say("This is a saved review. Open its listing or collection first, then choose Load review.");
      // kit]
      // pii: return say("This is a saved review. Open its listing first, then choose Load review.");
    }
    // [kit
    if (live && !$("browser").hidden) {
      const how = await addOrOpen(real);
      if (!how) return;
      if (how === "add") return addFiles(real, handles);
    }
    // kit]
    const was = !live && pending && pending.real ? pending : null;
    const print = Remember.print(real), known = recents.find((r) => !r.made && r.real.print === print);
    // One from the list goes back to its place too, unless it was asked for with other countries or records this time.
    const alike = known && (asking === known || JSON.stringify(known.used) === JSON.stringify({ countries, deleted: $("deleted").checked }));
    if (was && print === was.real.print) load({ real, handles, made: was.made, was });
    else if (alike && known.place && !(live && idOf(live) === known.id)) load({ real, handles, was: known, note: "You have opened this before, so this is where you left it." });
    else load({ real, handles, note: was ? "This is not the same file as before, so your earlier place was not used." : "" });
  }

  // ------------------------------------------------------------- reading

  // ``real`` is the files that were chosen, as { file, path }, and ``handles`` points to all of them or is null.
  // ``made`` is the made-up listing they are on top of, if any. ``was`` is what to carry on from.
  function load(what) {
    if (here) begin(what);
    else scriptsFor(what.was?.label || what.real?.[0]?.file.name || "The made-up data").then((ready) => { if (ready) begin(what); });
  }
  // [kit
  function begin({ real = [], handles = null, made = null, was = null, note = "", more = false, tour = false, lesson = null, choices = null, carry = "", back = "" }) {
  // kit]
  // pii: function begin({ real = [], handles = null, made = null, was = null, note = "", tour = false }) {
    const files = [...madeFiles(made), ...real];
    // [kit
    if (was && was.used.choices) choices = was.used.choices;
    // kit]
    if (!files.length) return;
    say("");
    document.querySelector("dialog.welcome")?.close();
    const fromListing = !!(live && !$("browser").hidden) || !!next?.fromListing;
    if (live && !$("browser").hidden) live.resumeAt = position();
    dropNext();
    if (live) enlist(live);
    if (was) {
      countries = was.used.countries.filter((code) => known.has(code));
      for (const box of $("countries").querySelectorAll("input")) box.checked = countries.includes(box.value);
      showCountries();
      $("deleted").checked = !!was.used.deleted;
    }
    const/*[kit*/ told = storyOf(made),/*kit]*/ name = files[0].file.name + (files.length > 1 ? ` and ${num(files.length - 1)} more` : "");
    const top = real[0]?.path.split("/")[0], folder = real[0]?.path.includes("/") && real.every((f) => f.path.startsWith(top + "/"));
    const job = {
      // [kit
      files, made, told, name, handles, note, fromListing,
      label: told ? told.title : made ? "the made-up data" : folder ? top : name,
      // kit]
      // pii: files, made, name, handles, note, fromListing,
      // pii: label: made ? "the made-up data" : folder ? top : name,
      real: real.length ? { count: real.length, print: Remember.print(real) } : null,
      // [kit
      // A made-up break-in opens on Investigate, on the tutorial, or on a lesson.
      lesson, carry, start: back ? back : tour ? "tour" : lesson ? (lesson.walk ? "walk" : "learn") : more || (told && !was) ? "investigate" : "",
      // kit]
      // pii: start: tour ? "tour" : "",
      used: { countries: [...countries], deleted: $("deleted").checked/*[kit*/, ...(choices ? { choices } : {})/*kit]*/ },
      // Pointers that have just been read back are already kept. One from the list has an ``id``: it is new to this tab.
      stored: !!(was && handles && !was.id), touched: Date.now(),
      place: was && was.place ? was.id ? { ...was.place, key: "explorer" + Date.now() + Math.random() } : was.place : null,
      waiting: new Map(), custom: false, explorer: null,
    };
    next = job;
    if (fromListing) toHome();
    job.worker = startWorker(job);
    screen("working");
    scrollTo(0, 0);
    $("announce").textContent = "";
    $("progress").value = 0;
    $("progress-text").textContent = "Opening";
    $("progress-needs").textContent = "";
    $("working-name").textContent = name;
    // Rules and detectors that belong to a country only run when it is ticked.
    const on = new Set(countries), use = (x) => !x.region || on.has(x.region);
    const rules = { ...RULES, patterns: RULES.patterns.filter(use), detectors: RULES.detectors.filter(use), folderDetectors: RULES.folderDetectors.filter(use)/*[kit*/, off: listsOff/*kit]*/ };
    job.worker.postMessage({ type: "load", files, rules, includeDeleted: job.used.deleted/*[kit*/, choices: job.used.choices || null/*kit]*/ });
  }

  function dropNext() {
    if (next) dispose(next);
    next = null;
  }
  function cancel() {
    if (wanted) { wanted = null; startPage(); return; }
    const job = next;
    if (!job) return;
    dropNext();
    startPage();
    if (live && job.fromListing) goBackIn();
  }
  function failed(job, message) {
    if (job === next) dropNext();
    else if (job === live) { dispose(live); live = null; pending = Remember.read(); toHome(); }
    else return;
    startPage();
    guardLeaving();
    held = false;
    say(message);
  }

  // The chosen countries are remembered in this browser only.
  let known = new Set(), countries = [];
  function showCountries() {
    const names = RULES.regions.filter(([code]) => countries.includes(code)).map(([, name]) => name);
    $("countries-now").textContent = names.length ? names.join(", ") : "none, general terms only";
  }
  function drawCountries() {
    known = new Set(RULES.regions.map(([code]) => code));
    countries = RULES.defaultRegions;
    try {
      const saved = JSON.parse(localStorage.getItem("jeb-countries"));
      if (Array.isArray(saved)) countries = saved.filter((code) => known.has(code));
    } catch { /* storage is off, or holds something else */ }
    for (const continent of new Set(RULES.regions.map((r) => r[2]))) {
      const group = el("fieldset", {}, el("legend", {}, continent));
      for (const [code, name, where] of RULES.regions) {
        if (where !== continent) continue;
        const box = el("input", { type: "checkbox", value: code, checked: countries.includes(code) });
        box.onchange = () => {
          countries = RULES.regions.map(([c]) => c).filter((c) => c === code ? box.checked : countries.includes(c));
          try { localStorage.setItem("jeb-countries", JSON.stringify(countries)); } catch { /* not remembered */ }
          showCountries();
        };
        group.append(el("label", { className: "check" }, box, name));
      }
      $("countries").append(group);
    }
    showCountries();
  }

  // [kit
  // The public lists that are switched off, remembered in this browser only. An open case is told at once.
  let listsOff = [];
  const cleanOff = (ids) => RULES.lists.names.map(([id]) => id).filter((id) => Array.isArray(ids) && ids.includes(id));
  const listRows = () => RULES.lists.names.map(([id, name, what]) => ({ id, name, what, on: !listsOff.includes(id) }));
  const lists = {
    rules: () => rulesDialog(),
    threats: () => window.TrawlLists.open(),
    get: async () => listRows(),
    async set(off) {
      listsOff = cleanOff(off);
      try { localStorage.setItem("trawl-dfir-lists-off", JSON.stringify(listsOff)); } catch { /* not remembered */ }
      if (live) await ask("lists", { off: listsOff });
      return listRows();
    },
  };
  $("settings").onclick = () => whenHere(() => Explorer.settings(lists, (rows) => live?.explorer?.relist(rows)));
  // kit]

  // What reading takes, when it is a lot. No browser says how much memory is free, and only some say about how much there is.
  function roomFor(bytes) {
    const gb = bytes / 1e9, has = navigator.deviceMemory || 0;
    return gb < 1 ? "" : `This needs about ${gb.toFixed(gb < 10 ? 1 : 0)} GB of memory.`
      + (has && gb > has / 3 ? " That may be a lot for this computer. If it slows down or stops, close other programs and try again." : "");
  }
  function receive(job, data) {
    if (data.type === "progress") {
      if (job !== next) return;
      $("progress").value = data.fraction;
      if (data.needs) $("progress-needs").textContent = roomFor(data.needs);
      $("progress-text").textContent = data.sorting ? "Sorting " + num(data.files) + " files into folders"
        : (data.what ? data.what + ". " : "") + Math.floor(data.fraction * 100) + "% done" + (data.files ? ", " + num(data.files) + " files" : "");
    // [kit
    } else if (data.type === "sigma") {
      if (job !== live) return;
      if (data.lists) window.TrawlLists.progress(data);
      else if (rulesBusy) { rulesBusy = data; paintBusy(); }
    // kit]
    } else if (data.type === "error") {
      failed(job, data.message);
    } else if (data.type === "done") {
      if (job === next) browse(job, data.summary);
    } else {
      const reply = job.waiting.get(data.id);
      job.waiting.delete(data.id);
      if (!reply) return;
      if (data.error) reply.reject(new Error(data.error));
      else reply.resolve(data.result);
    }
  }

  function ask(type, args) {
    return new Promise((resolve, reject) => {
      if (!live) return reject(new Error("Stopped"));
      const id = ++nextId;
      live.waiting.set(id, { resolve, reject });
      live.worker.postMessage({ type, id, ...args });
    });
  }

  // [kit
  // Whether the small program on this computer serves the page (analyst.py). It is what analyst.js goes by too.
  const served = !!document.querySelector('meta[name="trawl-ai"][content="1"]');
  // kit]
  const tick = async (seq, on) => { const job = live, { custom } = await ask("tick", { seq, on }); job.custom = custom; };
  const source = {
    folders: (o) => ask("folders", o),
    map: (o) => ask("map", o),
    cells: (o) => ask("cells", o),
    hot: (o) => ask("hot", o),
    files: ({ offset, limit, ...filters }) => ask("files", { filters, offset, limit }),
    ticked: () => !!live?.custom,
    tick: (f, on) => tick(f.seq, on),
    tickAll: (on) => tick(0, on),
    index: () => ({ rows: [...RULES.patterns, ...RULES.detectors, ...RULES.folderDetectors], countries: RULES.regions, on: live?.used.countries || countries }),
    // [kit
    findings: () => ask("findings", {}),
    get learn() { return window.TRAWL_LEARN || {}; },
    lists,
    check: (o) => ask("check", o),
    mark: (o) => ask("mark", o),
    // kit]
    // The confidence bar: with a number it is moved there. Either way, where it is and what it leaves out.
    bar: (level) => ask("bar", { level }),
    // [kit
    // What a collection held besides its file list, and everything its evidence saw between two times.
    evidence: () => ask("evidence", {}),
    events: (o) => ask("events", o),
    addEvidence: () => pick(true),
    // One file of the case read as another kind, or an archive in it opened. The case is read again with that.
    readAs: (choice) => readAs(choice),
    // The Toolkit: what there is to open, one tool's records, and one collected file opened whole.
    toolkit: () => ask("toolkit", {}),
    tool: ({ id, ...o }) => ask("tool", { tool: id, ...o }),
    look: (o) => ask("look", o),
    // The top search box, in everything besides the file list.
    searchCase: (o) => ask("searchCase", o),
    // kit]
    choices: async (o) => { const job = live, got = await ask("choices", o); job.custom = got.custom; return got; },
    // [kit
    named: (o) => ask("named", o),
    rules: { open: () => rulesDialog() },
    // What to do about it, who else may know about what a finding names, the addresses, sites and hashes to look for on
    // other machines, and the threat lists somebody added.
    respond: (o) => ask("respond", o),
    about: (o) => ask("about", o),
    indicators: (o) => ask("indicators", o),
    threats: { open: (find) => window.TrawlLists.open(find) },
    // The AI review, only where the small program on this computer serves the page.
    ...(served ? { ai: { page: (nav) => window.TrawlAnalyst.page(nav), claims: () => window.TrawlAnalyst.claims(), putIn: (on) => window.TrawlAnalyst.putIn(on) } } : {}),
    // kit]
  };

  async function browse(job, s) {
    // [kit
    const { name, told } = job;
    // kit]
    // pii: const { name } = job;
    // Only now is the listing before this one let go.
    const old = live;
    live = null;
    // [kit
    window.TrawlAnalyst?.forget();
    // kit]
    if (old) dispose(old);
    // The browser's entries from before a refresh still work if they belong to the place being put back.
    const sameEntries = !!job.place?.key && history.state?.key === job.place.key;
    if (!sameEntries) await toHome();
    if (next !== job) return;
    next = null;
    live = job;
    pending = null;
    noCard();
    if (!sameEntries) {
      if (!depth()) history.replaceState(HOME, "");
      history.pushState({ trawl: "in" }, "");
    }
    $("announce").textContent = "Results ready. " + num(s.files) + " files, " + num(s.high) + " high sensitivity.";
    screen("browser");
    // [kit
    // More was added to a case: what was marked, ticked and noted in it comes along.
    let dates = null;
    if (job.carry) try { const got = await ask("restore", { text: job.carry, sure: true }); job.custom = got.custom; dates = got.dates; } catch (e) { say("Your marks could not be carried over: " + e.message); }
    job.carry = "";
    if (live !== job) return;
    // kit]
    job.explorer = Explorer.open($("browser"), source, {
      say, start: job.start/*[kit*/ || (s.still ? "evidence" : s.logs)/*kit]*/, resume: job.place,
      changed: (snapshot) => { if (live !== job) return; job.place = snapshot; keep(); },
      // What was done by hand, saved to a file and put back from one.
      review: { save: () => saveReview(name), load: () => $("review").click() },
      clear: askToClear,
      // [kit
      // The Report page: the case report as it will be downloaded, and the rest there is to take away.
      report: { preview: () => caseReport(name), ai: () => aiText(name), items: [
        ["Report", "one HTML file", "What was read, the machine, every finding with what it shows, and how to check each one by hand. Prints to PDF.", () => report(name)],
        ["Time line", "CSV", "Every finding and everything the evidence saw, oldest first. Opens in Excel, Timeline Explorer and Timesketch.", () => download("timeline")],
        ["Findings", "CSV", "The checklist: what was found, what it shows, what it cannot show, ticked or not.", () => download("findings")],
        ["ATT&CK layer", "JSON", "Which techniques the findings point to, to open in MITRE's ATT&CK Navigator. It holds no names from the case, only the kinds of finding, how many and their days.", attackLayer],
        ["What to look for", "five forms", "The addresses, sites and file hashes the findings name, to look for on other machines or to block: as text, a CSV, STIX, a MISP event or a hunting query.", () => job.explorer.share()],
        ["Offline copy", "one HTML file", "The file browser with this listing inside, to reopen later or hand to a colleague.", () => offline(name)]] },
      // The Learn view. ``story`` is the made-up break-in that is open, and none where there are files of somebody's own.
      lessons: window.TRAWL_LESSONS ? { list: window.TRAWL_LESSONS, story: job.real ? "" : job.made?.story || "", begin: job.lesson, open: openLesson } : null,
      // kit]
      left: [el("span", { className: "brand" }, el("button", { type: "button", className: "to-home", title: "Home", onclick: goHome }, Visuals.logo(), "Trawl"), el("small", { title: name }, name)),
        el("button", { type: "button", className: "home", title: "Home: the start page, to open something else. What is open now waits for you there.", onclick: goHome }, icon("home"), "Home")],
      right: [
        // [kit
        ...(told ? [el("button", { type: "button", title: "The story: what happened, to check against what was found", onclick: () => tell(told) }, icon("book"), "The story")] : []),
        // kit]
        Explorer.menu("Download", "download", [
          ["Files here and below", () => download("files"), "CSV of this folder or search, without folders left out"],
          ["Folder summary", () => download("folders"), "CSV of every ticked folder. These hold file names, so store them safely."],
          // [kit
          ["Time line", () => download("timeline"), "CSV of every finding and everything the evidence saw, oldest first. Timesketch and Timeline Explorer open it."],
          ["Findings", () => download("findings"), "CSV of what Investigate found, with the checklist and what each one shows"],
          ["ATT&CK layer", attackLayer, "Which techniques the findings point to, for MITRE's ATT&CK Navigator. It holds no names from the case"],
          ["What to look for", () => job.explorer.share(), "The addresses, sites and file hashes the findings name, for other machines: text, CSV, STIX, MISP or a hunting query"],
          // kit]
          // [kit
          ["Save review", () => saveReview(name), "Your ticks, marks, notes and dates in one small file, to carry on from later or hand to a colleague"],
          ["Load review", () => $("review").click(), "Put back a review that was saved, once its collection is open"],
          ["AI export", () => aiText(name), "The key findings and their time line as plain text, to paste into an AI chat. Names can be hidden"],
          ["Case report", () => report(name), "One page to keep or print: what was read, the machine, and every finding with what it shows and what to do next"],
          // kit]
          // pii: ["Save review", () => saveReview(name), "The folders you ticked, in one small file, to carry on from later or hand to a colleague"],
          // pii: ["Load review", () => $("review").click(), "Put back a review that was saved, once its listing is open"],
          ["Offline copy", () => offline(name), "One HTML file with this view inside, to open without internet. It holds every file name."]]),
      ],
    });
    // [kit
    if (dates) { await job.explorer.restored(dates); if (live !== job) return; }
    // kit]
    keep();
    keepHandles(job);
    // [kit
    if (window.TrawlAnalyst?.on()) window.TrawlAnalyst.attach({ ask, name, say, scope: () => job.explorer.scope(),
      // From the start page, the listing is gone back into first.
      show: () => { if (!$("browser").hidden) return job.explorer.openAi(); addEventListener("popstate", () => setTimeout(() => { if (live === job) job.explorer.openAi(); }, 50), { once: true }); goBackIn(); } });
    rulesRun++;
    rulesBusy = rulesResult = null;
    paintBusy();
    rulesKept.then(() => { if (live === job && batches.length) runRules(); });
    window.TrawlLists.opened();
    // kit]
    say([job.note, ...(s.warnings.length ? [/*[kit*/s.logs ? "" : /*kit]*/`Read as ${s.format}.`, ...s.warnings] : [])].filter(Boolean).join(" "), true);
  }

  // The start page, with the listing held until another is opened. A refresh no longer brings it back, but it stays
  // on the list of what was opened before.
  function goHome() {
    if (live.explorer?.snapshot && live.place) live.place = live.explorer.snapshot();
    enlist(live);
    held = false;
    say("");
    live.forgotten = true;
    live.stored = live.saved = false;
    Remember.forget();
    guardLeaving();
    if (depth()) history.go(-depth());
    else setAside();
  }

  // [kit
  // A lesson's walk is on a made-up break-in. With somebody's own case open, it asks first, and says what stays of it.
  async function openLesson(lesson, walk) {
    const open = () => load({ made: { story: lesson.story }, lesson: { id: lesson.id, walk } });
    if (!live?.real) return open();
    const job = live;
    if (job.explorer?.snapshot && job.place) job.place = job.explorer.snapshot();
    const kept = await enlist(job);
    if (live !== job) return;
    const box = el("dialog", { className: "story" }, el("h2", {}, "Open the practice case?"),
      el("p", {}, "This lesson uses a made-up break-in. It opens in place of your case."),
      el("p", {}, kept ? "Yours stays under \u201cOpened before\u201d on the start page for seven days, with your ticks and marks. You may have to choose the same files again there. Notes you typed are not kept in that list: press Save review first to keep them."
        : "Yours is not on the \u201cOpened before\u201d list, so it closes. Press Save review first to keep your ticks, marks and notes."),
      el("div", { className: "review-buttons" },
        el("button", { type: "button", className: "main-button", onclick: () => { box.close(); open(); } }, "Open the practice case"),
        el("button", { type: "button", onclick: () => saveReview(job.name) }, "Save review first"),
        el("button", { type: "button", onclick: () => box.close() }, "Cancel")));
    box.addEventListener("close", () => box.remove());
    document.body.append(box);
    box.showModal();
  }
  // What happened in a made-up break-in, to check against what Investigate found.
  function tell(story) {
    const box = el("dialog", { className: "story" }, el("h2", {}, story.title),
      el("p", {}, "This one is made up, so here is what happened. Zoom in on each day of the time line to follow it."),
      el("ol", {}, ...story.steps.map(([when, what]) => el("li", {}, el("b", {}, when), el("span", {}, what)))),
      el("button", { type: "button", className: "main-button", onclick: () => box.close() }, "Close"));
    box.addEventListener("close", () => box.remove());
    document.body.append(box);
    box.showModal();
  }
  // kit]

  function saveAs(blob, name) {
    const a = el("a", { href: URL.createObjectURL(blob), download: name });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 60000);
  }

  // [kit
  // The AI export: the text on show, with a way to copy it, save it and say what goes in. It is made again when a
  // choice changes, so it is ready when Copy is pressed: a browser only lets a page copy at the press itself.
  function aiText(name) {
    const SIZES = [["short", "Short: fits most chats"], ["long", "Long: for large models"], ["all", "Everything"]];
    const hide = el("input", { type: "checkbox", checked: true }), size = el("select", {}, ...SIZES.map(([value, words]) => el("option", { value }, words)));
    const text = el("textarea", { readOnly: true, spellcheck: false, ariaLabel: "The text" }), told = el("p", { className: "ai-told", role: "status" }), key = el("details", { className: "ai-key", hidden: true });
    const copy = el("button", { type: "button", className: "main-button" }, "Copy"), save = el("button", { type: "button" }, "Download as text");
    const box = el("dialog", { className: "story ai" }, el("h2", {}, "AI export"),
      el("p", {}, "What Trawl found and when, in plain text, with a note to the AI on how to read it. It was made in this tab and has gone nowhere. Pasting it into an AI chat does share it, so check you are allowed to."),
      el("div", { className: "aix-choices" }, el("label", { className: "check" }, hide, el("span", {}, el("b", {}, "Hide names"), el("small", {}, "Accounts, computers and addresses become stand-ins. File names, commands and web pages stay, so read it before you share it."))),
        el("label", { className: "aix-size" }, el("span", {}, "How much"), size)),
      told, text, key, el("div", { className: "review-buttons" }, copy, save, el("button", { type: "button", onclick: () => box.close() }, "Close")));
    let turn = 0;
    async function make() {
      const mine = ++turn;
      copy.disabled = save.disabled = true;
      told.textContent = "Writing it.";
      try {
        const got = await ask("aiExport", { hide: hide.checked, size: size.value, scope: await live.explorer.scope() });
        if (mine !== turn || !box.open) return;
        text.value = got.text;
        text.scrollTop = 0;
        // About four characters to a token in plain words; times and paths take more, so three and a half.
        told.textContent = `${num(got.findings)} ${got.findings === 1 ? "finding" : "findings"} and ${got.moments < got.all ? num(got.moments) + " of " + num(got.all) : num(got.all)} moments on the time line. About ${num(Math.ceil(got.text.length / 3500) * 1000)} tokens.`
          + (got.moments < got.all ? " The weakest were left out: the text says so." : "");
        key.hidden = !got.key.length;
        key.replaceChildren(el("summary", {}, `Who is who (${num(got.key.length)})`), el("p", {}, "To read the AI's answer with. This list is not in the text."),
          el("dl", {}, ...got.key.slice(0, 500).map(([stand, real]) => el("div", {}, el("dt", {}, stand), el("dd", {}, real)))));
        copy.disabled = save.disabled = false;
        copy.textContent = "Copy";
      } catch (e) { if (mine === turn) told.textContent = e.message; }
    }
    copy.onclick = async () => {
      try { await navigator.clipboard.writeText(text.value); copy.textContent = "Copied"; setTimeout(() => { copy.textContent = "Copy"; }, 1600); }
      catch { text.focus(); text.select(); told.textContent = "The browser did not allow it. The text is selected: press Ctrl+C, or Command+C on a Mac."; }
    };
    save.onclick = () => saveAs(new Blob([text.value], { type: "text/plain;charset=utf-8" }), "trawl-ai-export.txt");
    hide.onchange = size.onchange = make;
    box.addEventListener("close", () => { turn++; box.remove(); });
    document.body.append(box);
    box.showModal();
    make();
  }
  const caseReport = async (name) => ask("report", { name, learn: window.TRAWL_LEARN || {}, scope: await live.explorer.scope(), first: await live.explorer.first(), ai: window.TrawlAnalyst?.inReport() || null });
  async function report(name) {
    say("");
    try { saveAs(await caseReport(name), "trawl-case-report.html"); }
    catch (e) { if (e.message !== "Stopped") say(e.message); }
  }
  // Which ATT&CK techniques the findings point to, as a file for MITRE's own viewer.
  async function attackLayer() {
    held = false;
    say("");
    try {
      saveAs(await ask("layer", { scope: await live.explorer.scope() }), "trawl-attack-layer.json");
      say("ATT&CK layer saved. It holds no names from the case. In MITRE's ATT&CK Navigator, choose Open Existing Layer, then Upload from local.", true);
    } catch (e) { if (e.message !== "Stopped") say(e.message, true); }
  }
  // kit]

  async function saveReview(name) {
    held = false;
    say("");
    try {
      // [kit
      saveAs(await ask("review", { name, dates: live.explorer.dates() }), "trawl-review-" + new Date().toISOString().slice(0, 10) + ".json");
      say("Review saved. It holds your notes and the name of this listing, so keep it with the case.", true);
      // kit]
      // pii: saveAs(await ask("review", { name }), "trawl-review-" + new Date().toISOString().slice(0, 10) + ".json");
      // pii: say("Review saved. It holds the folders you ticked, as numbers, and the name of this listing.", true);
    } catch (e) { if (e.message !== "Stopped") say(e.message); }
  }
  // A saved review from another listing is not put on this one without asking.
  const sureOf = (got) => new Promise((done) => {
    const finish = (yes) => { box.close(); box.remove(); done(yes); };
    const box = el("dialog", { className: "story" }, el("h2", {}, "This review is from another listing"),
      el("p", {}, "It was saved from ", el("b", {}, got.name || "a listing with no name"), ` (${num(got.files)} files${got.saved ? ", " + got.saved.slice(0, 10) : ""}). `,
        // [kit
        !got.marks ? "It has no marks on findings, only ticks." : got.fits ? `${num(got.fits)} of its ${num(got.marks)} marks are on findings that are here too.` : `None of its ${num(got.marks)} marks are on a finding that is here.`),
        // kit]
        // pii: "The folders ticked in it may not be here."),
      el("div", { className: "review-buttons" }, el("button", { type: "button", onclick: () => finish(true) }, "Load it anyway"),
        el("button", { type: "button", className: "main-button", autofocus: true, onclick: () => finish(false) }, "Cancel")));
    box.addEventListener("cancel", () => finish(false));
    document.body.append(box);
    box.showModal();
  });
  async function putReview(file) {
    if (!file || !live) return;
    const job = live;
    held = false;
    say("");
    try {
      if (file.size > 2e7) throw new Error("That file is too big to be a saved review.");
      const text = await file.text();
      let got = await ask("restore", { text });
      if (got.other) {
        if (!(await sureOf(got)) || live !== job) return;
        got = await ask("restore", { text, sure: true });
      }
      // [kit
      const mine = job.explorer.dates(), kept = got.dates && mine && (mine.from !== got.dates.from || mine.to !== got.dates.to);
      job.custom = got.custom;
      await job.explorer.restored(got.dates);
      const parts = [[got.relevant, "relevant"], [got.aside, "not relevant"], [got.checked, "ticked as checked"], [got.ticked, got.ticked === 1 ? "folder choice" : "folder choices"]].filter(([n]) => n).map(([n, what]) => num(n) + " " + what);
      say("Review loaded" + (parts.length ? ": " + parts.join(", ") : "") + "." + (got.missing ? ` ${num(got.missing)} of its marks ${got.missing === 1 ? "is on a finding that is" : "are on findings that are"} not here.` : "")
        + (kept ? " The dates you had chosen were kept." : ""), true);
      // kit]
      // pii: job.custom = got.custom;
      // pii: await job.explorer.restored();
      // pii: say("Review loaded" + (got.ticked ? `: ${num(got.ticked)} folder ${got.ticked === 1 ? "choice" : "choices"}` : "") + "."
      // pii:   + (got.marks ? " It also has marks made in Investigate, which are for Trawl DFIR Kit." : ""), true);
    } catch (e) { if (e.message !== "Stopped") say(e.message); }
  }
  // Somebody may drop a saved review where a listing goes.
  const isReview = async ({ file }) => /\.json$/i.test(file.name) && file.size < 2e7 && (await file.slice(0, 200).text()).includes('"what": "Trawl review"');

  async function download(kind) {
    say("");
    // [kit
    try { saveAs(await ask("csv", { kind, filters: live.explorer.filters(), scope: kind === "findings" ? await live.explorer.scope() : null }), (kind === "timeline" || kind === "findings" ? "trawl-" : "triage-") + kind + ".csv"); }
    // kit]
    // pii: try { saveAs(await ask("csv", { kind, filters: live.explorer.filters() }), "triage-" + kind + ".csv"); }
    catch (e) { if (e.message !== "Stopped") say(e.message); }
  }

  // The page an offline copy is made from is only fetched when one is asked for.
  let offlinePage = null;
  const offlineParts = () => offlinePage || (offlinePage = new Promise((resolve, reject) => {
    const script = el("script", { src: "offline.js" });
    script.onload = () => resolve(window.JEB_OFFLINE);
    script.onerror = () => { offlinePage = null; script.remove(); reject(new Error("The offline page could not be loaded. Check the connection and try again.")); };
    document.head.append(script);
  }));

  // One HTML file: the file browser with the ticked folders' results inside it.
  async function offline(name) {
    say("Making the offline copy.");
    try {
      const [head, tail] = await offlineParts();
      const used = live?.used.countries || countries;
      const names = RULES.regions.filter(([code]) => used.includes(code)).map(([, n]) => n);
      const { data, files } = await ask("pack", { name, countries: names });
      saveAs(new Blob([head, data, tail], { type: "text/html" }), "trawl-offline.html");
      say("Offline copy saved with " + num(files) + " files. It holds every file name, so store it safely.");
    } catch (e) { if (e.message !== "Stopped") say(e.message); }
  }

  const chosen = (input) => [...input.files].map((file) => ({ file, path: file.webkitRelativePath || file.name }));
  // [kit
  // More files for what is open: everything is read again together.
  async function addFiles(files, handles) {
    ({ real: files, handles } = await takeRules(files, handles));
    if (!live || !files.length) return;
    const before = live.files.slice(live.files.length - (live.real?.count || 0));
    const both = !handles || (live.real && !live.handles) ? null : [...(live.handles || []), ...handles];
    load({ real: [...before, ...files], handles: both, made: live.made, more: true, choices: live.used.choices, carry: await carried() });
  }
  // What was done by hand in the open case, to put on it again once it is read with more in it.
  async function carried() {
    if (!live || !live.explorer) return "";
    try { return await (await ask("review", { name: "", dates: live.explorer.dates() })).text(); } catch (e) { return ""; }
  }
  // Somebody said what a file is, or asked to look into an archive.
  async function readAs({ open, as, mark }) {
    if (!live) return;
    const had = live.used.choices || {}, choices = { as: { ...had.as, ...(as ? { [mark]: as } : {}) }, open: [...new Set([...(had.open || []), ...(open ? [open] : [])])] };
    load({ real: live.files.slice(live.files.length - (live.real?.count || 0)), handles: live.handles, made: live.made, more: true, choices, carry: await carried(), back: "toolkit:" + ({ linux: "commands", weblog: "web" }[as] || as || "unread") });
  }
  // Files dropped on an open case can belong to it, or be another case.
  const addOrOpen = (files) => new Promise((done) => {
    const finish = (how) => { box.close(); box.remove(); done(how); };
    const box = el("dialog", { className: "story" }, el("h2", {}, files.length === 1 ? "Add this file to the open case?" : `Add these ${num(files.length)} files to the open case?`),
      el("p", {}, el("b", {}, files[0].file.name), files.length > 1 ? ` and ${num(files.length - 1)} more. ` : ". ", "Added files are read together with what is open, on one time line. Your marks and notes stay."),
      el("div", { className: "review-buttons" }, el("button", { type: "button", className: "main-button", autofocus: true, onclick: () => finish("add") }, "Add to this case"),
        el("button", { type: "button", onclick: () => finish("open") }, "Open by itself"), el("button", { type: "button", onclick: () => finish("") }, "Cancel")));
    box.addEventListener("cancel", () => finish(""));
    document.body.append(box);
    box.showModal();
  });
  // kit]
  $("file").onchange = () => { const files = chosen($("file")); $("file").value = ""; chosenFiles(files, null); };
  $("clear").onclick = askToClear;
  $("how").onclick = welcome;
  $("review").onchange = () => { const file = $("review").files[0]; $("review").value = ""; putReview(file); };
  // [kit
  $("more").onchange = () => { const files = chosen($("more")); $("more").value = ""; addFiles(files, null); };
  // kit]

  // Where the browser can, files are chosen in a way that lets them be read again after a refresh. The plain
  // file inputs are used everywhere else.
  let useInput = !(window.showOpenFilePicker && window.isSecureContext);
  async function pick(/*[kit*/more/*kit]*/) {
    // [kit
    const input = $(more ? "more" : "file");
    // kit]
    // pii: const input = $("file");
    if (useInput) return input.click();
    let handles, files;
    try {
      handles = await showOpenFilePicker({ multiple: true });
    } catch (e) {
      // Cancelled, or the browser refused the folder: Chrome does that for AppData and Windows, and does not say which.
      if (e.name === "AbortError") {
        say("Nothing was chosen. If the browser said it cannot open files from that folder, ");
        $("message").append(el("button", { type: "button", className: "link", onclick: () => { say(""); input.click(); } }, "choose them another way"), ". A file chosen like that has to be chosen again after a refresh.");
        return;
      }
      useInput = true;
      return input.click();
    }
    try {
      files = await Promise.all(handles.map(async (handle) => ({ file: await handle.getFile(), path: handle.name })));
    } catch {
      return say("The browser could not read that file. Try dropping it on the page instead.");
    }
    // [kit
    if (more) addFiles(files, handles);
    else chosenFiles(files, handles);
    // kit]
    // pii: chosenFiles(files, handles);
  }
  document.querySelector(".dropzone").addEventListener("click", (e) => {
    // [kit
    if (useInput || e.target === $("more")) return;
    // kit]
    // pii: if (useInput) return;
    e.preventDefault();
    pick(/*[kit*/false/*kit]*/);
  });
  // What was dropped: files, and every file in any folder, each with its path.
  async function dropped(items) {
    const out = [], entries = [...items].map((item) => (item.webkitGetAsEntry ? item.webkitGetAsEntry() : null) || item.getAsFile()).filter(Boolean);
    const walk = async (entry) => {
      if (out.length >= 200000) return;
      if (entry instanceof File) out.push({ file: entry, path: entry.name });
      else if (entry.isFile) out.push({ file: await new Promise((done, fail) => entry.file(done, fail)), path: entry.fullPath.replace(/^\//, "") });
      else if (entry.isDirectory) {
        const reader = entry.createReader();
        for (;;) {
          const some = await new Promise((done, fail) => reader.readEntries(done, fail));
          if (!some.length) break;
          for (const one of some) await walk(one);
        }
      }
    };
    for (const entry of entries) await walk(entry);
    return Remember.byPath(out);
  }
  // Stop the browser opening a file dropped anywhere on the page.
  addEventListener("dragover", (e) => { e.preventDefault(); document.body.classList.add("over"); });
  addEventListener("dragleave", (e) => { if (!e.relatedTarget) document.body.classList.remove("over"); });
  addEventListener("drop", (e) => {
    e.preventDefault();
    document.body.classList.remove("over");
    if (!e.dataTransfer || !e.dataTransfer.items.length) return;
    // Both have to be asked for now, before the drop is over.
    const items = [...e.dataTransfer.items].filter((item) => item.kind === "file");
    const pointers = Promise.all(items.map((item) => item.getAsFileSystemHandle ? item.getAsFileSystemHandle().catch(() => null) : null));
    Promise.all([dropped(items), pointers.catch(() => [])]).then(
      ([files, handles]) => chosenFiles(files, handles.length && handles.every(Boolean) ? handles : null),
      () => say("The browser could not read what was dropped. Choose the files instead."));
  });
  $("cancel").onclick = cancel;
  // [kit
  $("demo").onclick = () => load({ made: { story: "" } });
  // kit]
  // pii: $("demo").onclick = () => load({ made: {} });
  // [kit
  // The break-ins on the page, and the others when they are asked for.
  const openStory = (button) => { button.onclick = () => load({ made: { story: button.dataset.story } }); return button; };
  $("stories").querySelectorAll("button").forEach(openStory);
  $("demo-more").onclick = () => whenHere(() => {
    const shown = new Set(["paste", ...[...$("stories").children].map((b) => b.dataset.story)]); // paste is the example at the top
    const others = window.JEB_SAMPLE.stories.filter((s) => !shown.has(s.id)).map((s) => {
      const button = el("button", { type: "button" }, el("small", {}, s.tag), el("b", {}, s.title), el("span", {}, s.line.split(" Modelled on")[0]));
      button.dataset.story = s.id;
      return openStory(button);
    });
    $("stories").append(...others);
    $("demo-more").remove();
    others[0]?.focus();
  });
  // The look-up. What was typed too early is answered when the lists are here.
  const lookUp = () => $("lookup").value.trim() || here ? whenHere(() => window.TRAWL_LOOKUP.show($("lookup").value, $("lookup-said"), $("lookup-found"), el)) : null;
  $("lookup").oninput = lookUp;
  $("lookup-try").querySelectorAll("button").forEach((b) => { b.onclick = () => { $("lookup").value = b.textContent; lookUp(); }; });
  $("to-lookup").onclick = () => { $("lookup").scrollIntoView({ block: "center" }); $("lookup").focus({ preventScroll: true }); };
  // kit]

  // Once, when every script is here: what the start page could not show or do without them.
  function settle() {
    RULES = window.JEB_RULES;
    if (toured) Explorer.toured.mark();
    drawCountries();
    // [kit
    try { listsOff = cleanOff(JSON.parse(localStorage.getItem("trawl-dfir-lists-off"))); } catch { /* storage is off, or holds something else */ }
    window.TrawlLists.attach({ live: () => live, ask, alone: askAlone, say, paint: paintBusy, kept: Remember.lists,
      changed: async () => { await live?.explorer?.rulesChanged(); }, show: () => live?.explorer?.showLists() });
    // kit]
  }

  // [kit
  // Served by the program on this computer, the page can ask it and nothing else. The start page has to say so.
  if (served) {
    $("ai-note").textContent = "This is the copy on your own computer, so there is an optional AI review of a case. Nothing goes to Anthropic unless you open it, choose Claude, tick that you may send the evidence and press Start. A model on your own computer can do it too.";
    $("stays").textContent = "Your file stays in this browser tab unless you start an AI review. A review by Claude sends findings and lines from the records, through the program on this computer, to Anthropic. It asks you first. A review by a model on this computer gives them to the program that runs the model.";
    document.querySelector(".dropzone").after($("ai-note")); // from the foot of the page to where a file is dropped
  }
  // kit]
  // pii: $("brand").prepend(Visuals.logo());
  $("drop-art").append(Visuals.folderArt([1, 1, 1, 0, 0]));
  $("working-art").append(Visuals.folderArt([1, 1, 1, 0, 0]));
  Visuals.terminals($("ways"));
  // [kit
  $("demo-story").onclick = () => load({ made: { story: "paste" } });
  // The first lesson with a made-up break-in, on its page and not on its walk.
  $("demo-learn").onclick = async () => {
    if (!(await scriptsFor("The first lesson"))) return;
    const first = window.TRAWL_LESSONS.find((l) => l.story);
    load({ made: { story: first.story }, lesson: { id: first.id, walk: false } });
  };
  for (const button of document.querySelectorAll(".collect-run button")) button.onclick = async () => {
    const line = button.previousElementSibling;
    try { await navigator.clipboard.writeText(line.textContent); button.textContent = "Copied"; }
    catch { getSelection().selectAllChildren(line); button.textContent = "Press Ctrl+C"; }
    setTimeout(() => { button.textContent = "Copy"; }, 2000);
  };
  // kit]
  // pii: const show = Visuals.dots($("show"), window.JEB_SAMPLE.cells, null);
  // pii: $("show-choice").append(Visuals.choice("Group the dots by", [["severity", "Sensitivity"], ["rule", "Type"], ["year", "Year"]], "severity", show.group));

  if (here) settle();
  // Carry on from before a refresh.
  if (!depth()) history.replaceState(HOME, "");
  Remember.handles.sweep();
  pending = Remember.read();
  // [kit
  if (pending && !(pending.used && Array.isArray(pending.used.countries))) pending = null;
  // kit]
  // pii: if (pending && (pending.made?.story || !(pending.used && Array.isArray(pending.used.countries)))) pending = null;
  if (pending) {
    offer();
    // Read it straight away, unless they were on the start page or the browser has to ask first.
    if (!pending.aside && (!pending.real || pending.handles)) resume(false);
  } else {
    toHome();
    // pii: if (!toured) welcome();
    // [kit
    tellInstall();
    // kit]
  }
  readList();
  // The rest is fetched when the start page is up, so that it never waits for it. If that fails, the next press tries again.
  const after = () => setTimeout(() => fetchRest().catch(() => {}));
  if (document.readyState === "complete") after();
  else addEventListener("load", after);

  if (!window.DecompressionStream) say("This browser is old. Zip and gzip files will not open. Use a current Chrome, Edge or Firefox.");
})();
