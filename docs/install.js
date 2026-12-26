// The line on the start page about keeping Trawl on this computer, to use without the
// internet. Nothing is registered or stored until the person says yes: this is a tool for
// investigators, and what it leaves on a machine is their choice. sw.js does the keeping.
// app.js calls show() whenever the start page changes, saying whether a case is open.
"use strict";
window.TrawlInstall = (() => {
  const ABOUT = "5 MB"; // written by tools/build_static.py
  const KEY = "trawl-dfir-app-offered", PREFIX = "trawl-dfir-app-";
  // The program that serves the AI review is on this computer already, and serves no worker to keep it with.
  const can = window.top === window.self && !document.querySelector('meta[name="trawl-ai"]') && /^https?:$/.test(location.protocol) && window.isSecureContext && "serviceWorker" in navigator && "caches" in window;
  if (!can) return null;

  const box = document.getElementById("keep");
  const scope = new URL("./", location.href).href;
  // ``reg`` is there when Trawl is kept here. ``kept`` is its version, ``loaded`` the version this page started with.
  let reg = null, kept = "", loaded = "", open = true, keeping = false, removed = false, sure = false, note = "", looked = 0, prompt = null;
  const watched = new WeakSet();

  // The browser's own offer to add the site as an app is held back until they say yes here.
  addEventListener("beforeinstallprompt", (e) => { e.preventDefault(); prompt = e; });

  const offered = () => { try { return localStorage.getItem(KEY) !== null; } catch { return false; } };
  const mine = async () => {
    const found = await navigator.serviceWorker.getRegistration(scope);
    return found && found.scope === scope ? found : null;
  };
  const versionOf = (worker) => new Promise((done) => {
    const line = new MessageChannel(), late = setTimeout(() => done(""), 3000);
    line.port1.onmessage = (e) => { clearTimeout(late); line.port1.close(); done(String(e.data)); };
    worker.postMessage("version", [line.port2]);
  });
  // Waits until a worker has reached ``state``. One that gives up is "redundant".
  const reached = (worker, state) => new Promise((done, fail) => {
    const states = ["installing", "installed", "activating", "activated"];
    const see = () => {
      if (worker.state === "redundant") fail(new Error("redundant"));
      else if (states.indexOf(worker.state) >= states.indexOf(state)) done();
      else return false;
      worker.removeEventListener("statechange", see);
      return true;
    };
    if (!see()) worker.addEventListener("statechange", see);
  });

  const line = (words) => Object.assign(document.createElement("p"), { textContent: words });
  const button = (words, act, kind = "second-button") => Object.assign(document.createElement("button"), { type: "button", textContent: words, className: kind, onclick: act });
  const row = (...buttons) => { const d = document.createElement("div"); d.className = "keep-buttons"; d.append(...buttons); return d; };

  function draw() {
    const parts = [];
    let kind = "keep";
    const ready = reg && !open && (reg.waiting || (loaded && kept && kept !== loaded));
    if (keeping) {
      const bar = document.createElement("progress");
      bar.setAttribute("aria-label", "Keeping Trawl on this computer");
      parts.push(line("Keeping Trawl on this computer\u2026"), bar);
    } else if (reg) {
      parts.push(line(`Trawl is kept on this computer and works without the internet.${kept ? " Version " + kept + "." : ""}`));
      if (ready) parts.push(row(Object.assign(document.createElement("strong"), { textContent: "A new version is ready." }), button("Use it now", useNow, "main-button")));
      if (sure) parts.push(line("Remove it? You will need the internet to open Trawl again."), row(button("Remove it", removeIt), button("Keep it", () => { sure = false; draw(); }, "link")));
      else parts.push(row(button("Look for a new version", look, "link"), button("Remove it from this computer", () => { sure = true; note = ""; draw(); }, "link")));
    } else if (!open && !removed) { // in an app window too: one added from the browser's own menu has nothing kept yet
      if (offered()) {
        kind = "keep keep-quiet";
        parts.push(row(button("Keep Trawl on this computer, to use without the internet", keepIt, "link")));
      } else {
        parts.push(line(`Trawl can be kept on this computer, to use without the internet. It takes about ${ABOUT}.`),
          row(button("Keep it on this computer", keepIt), button("Not now", () => {
            try { localStorage.setItem("trawl-dfir-app-offered", "1"); } catch { /* storage is off */ }
            note = "";
            draw();
          }, "link")));
      }
    }
    if (note) parts.push(Object.assign(line(note), { className: "keep-note" }));
    // The offer waits at the foot of the page. A new version is said at the top.
    const head = document.querySelector(".start > header"), foot = document.getElementById("home-end");
    if (ready) { if (box.previousElementSibling !== head) head.after(box); } else if (box.parentElement !== foot) foot.append(box);
    box.className = kind;
    box.replaceChildren(...parts);
    box.hidden = !parts.length;
  }

  // Notice a new version that the browser finds by itself.
  function watch(found) {
    if (!found || watched.has(found)) return;
    watched.add(found);
    found.addEventListener("updatefound", () => {
      const next = found.installing;
      if (next) reached(next, "installed").then(refresh, () => {});
    });
  }
  async function refresh() {
    reg = await mine();
    watch(reg);
    kept = reg && reg.active ? (await versionOf(reg.active)).slice(0, 8) : "";
    if (!loaded) loaded = kept;
    draw();
  }

  async function keepIt() {
    // Both in the same click: the browser only shows its offer for an action of the person's.
    const ask = prompt;
    prompt = null;
    if (ask) Promise.resolve(ask.prompt()).catch(() => {});
    keeping = true;
    note = "";
    draw();
    try {
      const made = await navigator.serviceWorker.register("sw.js", { updateViaCache: "none" });
      await reached(made.installing || made.waiting || made.active, "activated");
      removed = false;
      note = "Trawl works without the internet now." + (ask || matchMedia("(display-mode: standalone)").matches ? "" : " To open it again, bookmark this page. In Safari you can also choose File, then Add to Dock.");
    } catch {
      const left = await mine().catch(() => null);
      if (left && !left.active) await left.unregister();
      note = "It could not be kept: not all of it downloaded properly, or the browser did not allow it. Try again later.";
    }
    keeping = false;
    await refresh();
  }

  async function look() {
    if (!reg) return;
    note = "Looking\u2026";
    draw();
    try {
      await reg.update();
    } catch {
      note = "Could not look. Check the internet connection. The copy here still works.";
      return draw();
    }
    const next = reg.installing || reg.waiting;
    if (next) {
      note = "Downloading the new version\u2026";
      draw();
      try {
        await reached(next, "installed");
        note = open ? "A new version has downloaded. It will be offered when this case is closed." : "";
      } catch {
        note = "The new version did not download properly, so the one you have is kept. Try again later.";
      }
    } else note = "You have the newest version.";
    await refresh();
  }

  async function useNow() {
    if (open) return;
    const next = reg.waiting;
    if (next) {
      next.postMessage("take-over");
      try { await reached(next, "activated"); } catch { return refresh(); }
    }
    // A case opened while it was taking over is left alone.
    if (!open) location.reload();
  }

  async function removeIt() {
    sure = false;
    if (reg) await reg.unregister();
    for (const name of await caches.keys()) if (name.startsWith(PREFIX)) await caches.delete(name);
    removed = true;
    loaded = "";
    note = "Removed from this computer. If you added it as an app, remove that the way you remove any app.";
    await refresh();
  }

  async function show(caseOpen) {
    open = caseOpen;
    sure = false;
    note = ""; // what was said last time the start page was up is old news
    try {
      await refresh();
      // A look for a new version when the start page opens with the internet there, at most once a minute.
      if (reg && navigator.onLine && !document.getElementById("start").hidden && Date.now() - looked > 60000) {
        looked = Date.now();
        reg.update().catch(() => {});
      }
    } catch { box.hidden = true; /* the browser does not allow it here */ }
  }

  return { show };
})();
