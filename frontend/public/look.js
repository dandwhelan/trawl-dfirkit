"use strict";
// The colours of the page: Pine to begin with, or another theme, dark or light. Loaded in
// the head, before anything is drawn, so a dark page never flashes white. The themes are at
// the top of explorer.css; this file only names one on the page and keeps the choice.
window.Look = (() => {
  const KEY = "trawl-look", SHADE = "trawl-shade", LIT = "trawl-light", DARK = "pine", LIGHT = "light", root = document.documentElement;
  const DARKS = [["pine", "Pine"], ["slate", "Slate"], ["graphite", "Graphite"], ["plum", "Plum"], ["ocean", "Ocean"], ["indigo", "Indigo"], ["wine", "Wine"], ["cocoa", "Cocoa"]];
  const LIGHTS = [["light", "Daylight"], ["paper", "Paper"], ["sage", "Sage"], ["lilac", "Lilac"], ["contrast", "High contrast"]];
  const DEVICE = [["device", "Same as this device"]], LOOKS = [...DARKS, ...LIGHTS, ...DEVICE];
  const among = (list, id) => list.some(([one]) => one === id);
  const night = matchMedia("(prefers-color-scheme: dark)");
  const read = (key, list) => { try { const kept = localStorage.getItem(key); return among(list, kept) ? kept : ""; } catch { return ""; } };
  const keep = (key, id) => { try { if (id) localStorage.setItem(key, id); else localStorage.removeItem(key); } catch { /* kept for this visit only */ } };
  // What was picked, or nothing yet, and the dark and the light theme last worn: the ones to go back to.
  let picked, shade, lit;
  function recall() { picked = read(KEY, LOOKS); shade = read(SHADE, DARKS) || DARK; lit = read(LIT, LIGHTS) || LIGHT; }

  const now = () => picked === "device" ? (night.matches ? shade : lit) : picked || DARK;
  function wear() {
    const look = now(), dark = !among(LIGHTS, look);
    root.dataset.look = look;
    root.toggleAttribute("data-dark", dark);
    root.classList.toggle("dark", dark);
    dispatchEvent(new Event("trawl-look"));
  }
  function pick(id) {
    picked = id;
    keep(KEY, id);
    if (among(DARKS, id)) keep(SHADE, shade = id);
    if (among(LIGHTS, id)) keep(LIT, lit = id);
    if (!id) recall();
    wear();
  }
  const flip = () => pick(among(LIGHTS, now()) ? shade : lit);

  // A small window in the theme's own colours. The device's row is half light, half dark.
  function swatch(id) {
    const box = document.createElement("span");
    box.className = "look-swatch";
    for (const look of id === "device" ? [lit, shade] : [id]) {
      const part = document.createElement("i");
      part.dataset.look = look;
      part.append(document.createElement("b"));
      box.append(part);
    }
    return box;
  }

  const drawn = (path) => '<svg viewBox="0 0 24 24" class="icon" aria-hidden="true"><path d="' + path + '"/></svg>';
  const SUN = drawn("M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM12 2.5v2M12 19.5v2M2.5 12h2M19.5 12h2M5.3 5.3l1.4 1.4M17.3 17.3l1.4 1.4M5.3 18.7l1.4-1.4M17.3 6.7l1.4-1.4"), MOON = drawn("M19.5 14.2A8 8 0 0 1 9.8 4.5a8 8 0 1 0 9.7 9.7z");

  // One click goes between light and dark. The arrow beside it drops down the themes. Every page uses this one.
  function picker() {
    const box = document.createElement("span"), turn = document.createElement("button"), more = document.createElement("details"), top = document.createElement("summary"), list = document.createElement("div");
    box.className = "look";
    turn.type = "button";
    turn.className = "look-flip";
    turn.addEventListener("click", flip);
    more.className = "menu look-more";
    top.title = "Themes";
    top.setAttribute("aria-label", "Themes");
    top.innerHTML = drawn("M7 10l5 5 5-5");
    list.className = "look-list";
    list.setAttribute("role", "group");
    list.setAttribute("aria-label", "Themes");
    const rows = new Map(), rowOf = ([id, name]) => {
      const row = document.createElement("button"), words = document.createElement("span");
      row.type = "button";
      words.textContent = name;
      row.append(swatch(id), words);
      row.addEventListener("click", () => pick(id));
      rows.set(id, row);
      return row;
    };
    for (const [title, of] of [["Dark", DARKS], ["Light", LIGHTS], ["", DEVICE]]) {
      const part = document.createElement("div"), head = document.createElement("strong");
      head.textContent = title;
      if (title) part.append(head); else part.className = "look-device";
      part.append(...of.map(rowOf));
      list.append(part);
    }
    more.append(top, list);
    box.append(turn, more);
    const mark = () => {
      const light = among(LIGHTS, now());
      turn.innerHTML = (light ? MOON : SUN) + "<span>" + (light ? "Dark" : "Light") + "</span>";
      turn.title = light ? "Switch to dark" : "Switch to light";
      turn.setAttribute("aria-label", turn.title);
      for (const [id, row] of rows) row.setAttribute("aria-pressed", String(id === (picked || DARK)));
      rows.get("device").firstChild.replaceWith(swatch("device"));
    };
    mark();
    addEventListener("trawl-look", mark);
    document.addEventListener("click", (e) => { if (!more.contains(e.target)) more.open = false; });
    more.addEventListener("keydown", (e) => { if (e.key === "Escape" && more.open) { more.open = false; top.focus(); e.stopPropagation(); } });
    return box;
  }

  recall();
  wear();
  night.addEventListener("change", wear);
  // Another tab of the same site changed it.
  addEventListener("storage", (e) => { if ([KEY, SHADE, LIT].includes(e.key)) { recall(); wear(); } });
  addEventListener("DOMContentLoaded", () => document.querySelector(".start > header")?.append(picker()));
  return { picker, pick, flip, now };
})();
