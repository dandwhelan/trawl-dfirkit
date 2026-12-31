"use strict";
// The map of sign-ins: the Toolkit's list "Sign-ins and accounts" as a picture. The worker says what is on it ("the map of
// sign-ins" in worker.js) and toolkit.js puts it on the page; this draws it, as visuals.js draws the time line: SVG, no library,
// every colour from explorer.css. The machines that came in are at the left, the machine the records are from is in the middle,
// and where somebody went on to is at the right. Where there is no room for that, as on a phone, the same goes from top to bottom.
//
// Whatever can be pressed has an ``id``, which is a filter of the list, so its number is the number of rows the filter leaves.
// Names, accounts and addresses are untrusted: they only reach the page through textContent.
window.SignMap = (() => {
  const V = window.Visuals, { el, svg, icon, tip, num, sayTime } = V;
  const BOTH = 780, ONE = 600; // room for machines on both sides of this one, and on one side
  const R = 13, HEAD = 40; // a machine's circle, and the height of the line of names over a machine's part of the map
  // What a machine is, drawn in its circle.
  const SIGNS = {
    internet: "M12 4a8 8 0 1 0 0 16 8 8 0 0 0 0-16zM4 12h16M12 4c2.4 2.2 3.6 4.9 3.6 8s-1.2 5.8-3.6 8c-2.4-2.2-3.6-4.9-3.6-8S9.6 6.2 12 4z",
    machine: "M4 5.5h16v10H4zM9 19.5h6M12 15.5v4",
    self: "M17.5 8.5A7 7 0 1 0 19 12M18.5 4.5v4.500h-4.5",
    many: "M3.5 8h10v7h-10zM8 15v3M10.5 5h10v7h-4M6 18h4",
  };
  const WHERE = { internet: "on the internet", inside: "in a private network", shared: "in a range that Tailscale and some providers use", self: "itself, as through a tunnel", name: "" };
  const RANK = { first: "Look at this first", worth: "Worth a look" }, rankOf = (x) => (x.worth ? "worth" : RANK[x.cls] ? x.cls : "");
  const still = () => matchMedia("(prefers-reduced-motion: reduce)").matches;

  // ------------------------------------------------------------ words

  const counted = (n, one, many = one + "s") => `${num(n)} ${n === 1 ? one : many}`;
  const list = (names, most = 3) => { const some = names.slice(0, most), more = names.length - some.length, all = more ? [...some, `${num(more)} more`] : some; return all.length > 1 ? all.slice(0, -1).join(", ") + " and " + all[all.length - 1] : all[0] || ""; };
  const full = (t) => sayTime(t * 1000), day = (t) => sayTime(t * 1000, false);
  // "15 Mar 2026 02:46 to 06:58", or only the days when it is longer than one. ``exact`` has both clocks always.
  function span([from, to], exact = false) {
    if (!from) return "";
    if (full(from) === full(to)) return full(from);
    if (day(from) === day(to)) return `${full(from)} to ${full(to).slice(-5)}`;
    if (exact) return `${full(from)} to ${full(to)}`;
    return `${day(from).slice(-4) === day(to).slice(-4) ? day(from).slice(0, -5) : day(from)} to ${day(to)}`;
  }
  const tries = (n) => counted(n, "failed try", "failed tries");
  const machines = (x) => (x.internet === x.machines ? counted(x.machines, x.more ? "more address" : "address", x.more ? "more addresses" : "addresses") : counted(x.machines, x.more ? "more machine" : "machine"));
  const nameOf = (x) => (x.machines ? machines(x) : x.name);
  function underOf(x) {
    if (x.machines) return x.cls === "knocked" ? "only knocked" : x.internet && x.internet < x.machines ? `${num(x.internet)} on the internet` : x.cls === "plain" ? "nothing unusual" : "";
    return x.elsewhere ? "named by another finding" : x.here ? "has a part of this map too" : x.says.length ? list(x.says, 2) : WHERE[x.where];
  }
  // An account, and beside it the one that was used at the other end when that was a different one.
  const whoOf = (l) => (l.accounts ? counted(l.accounts, l.more ? "more account" : "account") : l.who || "No account name"), used = (l) => (l.used && l.used.length ? "as " + l.used.join(" or ") : "");
  // Where there is no room for all of it, an account goes without its domain, and a machine too, before anything is cut.
  const bare = (who) => who.replace(/^.*\\/, "");
  const whoForms = (l) => [...(used(l) ? [`${whoOf(l)} ${used(l)}`, `${whoOf(l)} ${used(l).replace(/[^ ]*\\/g, "")}`] : []), whoOf(l), bare(whoOf(l))];
  // Under a line: how it came in, how often and when, the longest that there is room for.
  function detailsOf(x) {
    const way = (x.by || []).join(" and "), at = x.loose ? " (own time)" : "", saved = x.saved && x.saved === x.n + x.failed;
    if (saved) return [`Saved as a file, ${span(x.met)}${at}: that is no sign-in`, "Saved as a file: that is no sign-in", "Saved, no sign-in"];
    if (!x.n) return [`${way ? way + ": " : ""}${tries(x.failed)}, ${span(x.tried)}${at}`, `${tries(x.failed)}, ${span(x.tried)}${at}`, tries(x.failed)];
    const n = counted(x.n, "record"), and = x.failed ? ` and ${tries(x.failed)}` : "", one = (x.by || [])[0];
    return [`${way ? way + ": " : ""}${n}, ${span(x.met)}${at}${and}`, `${one ? one + ": " : ""}${n}, ${span(x.met)}${at}${and}`, `${n}, ${span(x.met)}${at}${and}`, `${span(x.met)}${at}${and}`, `${n}${and}`];
  }
  // The same in full, for the box that follows the pointer and for a screen reader.
  function allOf(x) {
    const own = x.loose ? ", in the machine's own time" : "";
    return [x.also ? `Also written as ${list(x.also)}.` : "", x.n ? `${counted(x.n, "record")}, ${span(x.met, true)}${own}` : "Never got in", x.failed ? `${tries(x.failed)}, ${span(x.tried, true)}${own}` : "", x.how && x.how.length ? x.how.join(", ") + "." : "",
      x.saved ? `${counted(x.saved, "record")} of a connection saved as a file, which does not show that it was used.` : ""];
  }
  const about = (x) => (x.title ? `${RANK[rankOf(x)] || "Finding"}: ${x.title}` : "");

  // What the whole map says, over it.
  function sentence(m) {
    const all = m.blocks.flatMap((b) => [...b.in, ...b.out]), names = (cls) => [...new Set(all.filter((x) => x.cls === cls && !x.machines).map((x) => x.name))];
    const bold = (some, n) => { const out = [], shown = some.slice(0, 3), rest = n - shown.length; shown.forEach((name, i) => out.push(i ? (i === shown.length - 1 && rest < 1 ? " and " : ", ") : "", el("b", {}, name))); if (rest > 0) out.push(` and ${num(rest)} more`); return out; };
    const { first, worth } = m.ends, a = names("first"), b = names("worth");
    if (first && a.length) return ["Look first at ", ...bold(a, first), ".", ...(worth && b.length ? [" Also worth a look: ", ...bold(b, worth), "."] : [])];
    if (worth && b.length) return ["Nothing on this map has a finding to look at first. Worth a look: ", ...bold(b, worth), "."];
    return ["Nothing on this map has a finding that stands out. A stolen password looks like any other sign-in, so look for a machine, an account or an hour that you do not expect."];
  }

  // ------------------------------------------------------------ measuring

  const pen = document.createElement("canvas").getContext("2d");
  const wide = (text, px, weight = 400) => { pen.font = `${weight} ${px}px 'Segoe UI', system-ui, sans-serif`; return pen.measureText(text).width; };
  function fit(text, room, px, weight) {
    if (wide(text, px, weight) <= room) return text;
    let lo = 0, hi = text.length;
    while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (wide(text.slice(0, mid) + "\u2026", px, weight) <= room) lo = mid; else hi = mid - 1; }
    return lo > 1 ? text.slice(0, lo).trimEnd() + "\u2026" : "";
  }
  // On one line, or on two when it is too long for that.
  function lined(text, room, px) {
    const words = text.split(" ");
    let n = words.length;
    while (n > 1 && wide(words.slice(0, n).join(" "), px) > room) n--;
    return [fit(words.slice(0, n).join(" "), room, px), ...(n < words.length ? [fit(words.slice(n).join(" "), room, px)] : [])];
  }
  const fitName = (name, room, px, weight) => longest([name, ...(/^[\d.]+$|:| /.test(name) ? [] : [name.replace(/\..*$/, "")])], room, px, weight);
  const longest = (forms, room, px, weight) => forms.find((x) => wide(x, px, weight) <= room) || fit(forms[forms.length - 1], room, px, weight);

  // ------------------------------------------------------------ the map

  // ``on.pick(id)`` when a part is pressed. What comes back is kept by the page, and told with ``press`` what is chosen.
  function make(model, on) {
    const box = el("div", { className: "sm-box" }), root = el("div", { className: "sm" }, el("p", { className: "sm-say" }, ...sentence(model)), box, keys(model));
    let parts = [], pressed = [], drawn = 0, focus = "";
    // An account that came in and then went on is one way through the machine: whatever part of it is pressed, all of it is lit.
    const paths = new Map(), wayOf = (id) => [...(paths.get(id) || [])], before = new Map(); // where the account of a line had come in from
    for (const b of model.blocks) {
      const at = new Map(b.in.flatMap((end) => (end.lines || []).map((l) => [l.id, end])));
      for (const end of b.out) for (const l of end.lines || []) if (at.has(l.after)) {
        const came = at.get(l.after), all = [came.id, l.after, l.id, end.id];
        for (const id of all) paths.set(id, new Set([...wayOf(id), ...all]));
        before.set(l.id, nameOf(came));
      }
    }

    // Something that can be pressed. ``also`` are the ids that light it up as well: a machine is lit with its lines.
    function part(cls, id, also, label, lines) {
      const g = svg("g", { class: cls, role: "button", tabindex: -1, "aria-pressed": "false", "aria-label": [label, ...lines].filter(Boolean).join(". ").replace(/\.\./g, ".") });
      tip(g, label, ...lines);
      g.addEventListener("click", () => { focus = id; on.pick(id); });
      g.addEventListener("focus", () => { focus = id; for (const p of parts) p.g.setAttribute("tabindex", p.g === g ? 0 : -1); });
      parts.push({ id, also, g });
      return g;
    }
    box.addEventListener("keydown", (e) => {
      const own = parts.filter((p) => !p.thread), i = own.findIndex((p) => p.g === document.activeElement);
      if (i < 0 || e.altKey || e.ctrlKey || e.metaKey) return;
      const to = { ArrowDown: i + 1, ArrowRight: i + 1, ArrowUp: i - 1, ArrowLeft: i - 1, Home: 0, End: own.length - 1 }[e.key];
      if (to !== undefined) { e.preventDefault(); if (own[to]) own[to].g.focus(); }
      else if (e.key === "Enter" || e.key === " ") { e.preventDefault(); on.pick(own[i].id); }
    });
    // The same account wherever else it is on the map, while one of its lines is pointed at.
    const accounts = new Map();
    function follows(g, l) {
      const keys = [...new Set([l.who, ...(l.used || [])].map((who) => String(who || "").split("\\").pop().toLowerCase()).filter(Boolean))];
      for (const key of keys) accounts.set(key, [...(accounts.get(key) || []), g]);
      const light = (yes) => { for (const key of keys) { const all = accounts.get(key) || []; if (all.length > 1) for (const x of all) x.classList.toggle("near", yes); } };
      g.addEventListener("pointerenter", () => light(true));
      g.addEventListener("pointerleave", () => light(false));
    }

    const text = (x, y, words, cls = "", anchor = "start") => svg("text", { x: x.toFixed(1), y: y.toFixed(1), class: cls, "text-anchor": anchor }, words);
    const line = (d, cls) => svg("path", { d, class: cls });
    const arrow = (x, y, cls) => line(`M${x - 7} ${y - 4.5}L${x} ${y}L${x - 7} ${y + 4.5}Z`, "sm-head " + cls);
    function sign(name, x, y, px) { const g = svg("g", { class: "sm-sign", transform: `translate(${(x - px / 2).toFixed(1)} ${(y - px / 2).toFixed(1)}) scale(${(px / 24).toFixed(3)})` }); g.append(line(SIGNS[name], "")); return g; }
    const flag = (x, y, l) => { const g = svg("g", { class: "sm-flag " + rankOf(l), transform: `translate(${x} ${y}) scale(.58)` }); g.append(line("M6 21V4h11l-2.5 4L17 12H6", "")); return g; };
    function circle(x, y, end) {
      const g = svg("g"), sits = end.machines ? "many" : end.where === "internet" || end.where === "self" ? end.where : "machine";
      if (end.machines) g.append(svg("circle", { cx: x + 4, cy: y - 3, r: R, class: "sm-dot" }));
      g.append(svg("circle", { cx: x, cy: y, r: R, class: "sm-dot" }), sign(sits, x, y, 15));
      return g;
    }
    // A line is solid when somebody got in with that account, and broken and stopped short when nobody did.
    const kindOf = (l) => (l.n ? "" : " sm-out");
    const lineLabel = (l, end, way) => `${whoOf(l)} ${way === "in" ? "from" : "to"} ${nameOf(end)}${used(l) ? ", " + used(l) : ""}`;
    const lineLines = (l) => [...allOf(l), before.has(l.id) ? `The same account had come in here from ${before.get(l.id)}.` : "", about(l)];
    const endLines = (end) => [end.machines ? "" : [WHERE[end.where], ...(end.says.length ? [`also called ${list(end.says)}`] : [])].filter(Boolean).join(", "), ...(end.rows > end.n + end.failed ? [`${counted(end.rows, "record")} in all`] : allOf(end)), end.machines ? `${counted(end.accounts, "account")}. The busiest is ${end.busiest}.` : "", about(end)];
    // The finding made from a line's records is named under it when it stands out.
    const toldOf = (l, room) => (rankOf(l) && l.title ? lined(l.title, room, 12.5) : []);
    // Machines that are joined have one line, which is a part of them and is not pressed by itself.
    const lineOf = (l, end, way, b) => (l.group ? svg("g", { class: "sm-group" + kindOf(l) }) : part(`sm-line ${l.cls}${kindOf(l)}`, l.id, [end.id, b.id, ...wayOf(l.id)], lineLabel(l, end, way), lineLines(l)));
    const linesOf = (end) => end.lines || [{ ...end, id: "", accounts: 0, who: counted(end.accounts, "account"), title: "", group: true }];

    // ---------------------------------------------------------- side by side

    function across(width) {
      const blocks = model.blocks, some = (way) => blocks.some((b) => b[way].length), room = (way, most) => (some(way) ? Math.min(most, Math.ceil(Math.max(way === "in" ? 84 : 76, ...blocks.flatMap((b) => b[way].flatMap((x) => [wide(nameOf(x), 14, 600), wide(underOf(x), 12.5)])))) + 2) : 0);
      const left = room("in", width > 1000 ? 230 : 170), right = room("out", width > 1000 ? 210 : 150), mid = Math.min(180, Math.max(118, ...blocks.map((b) => wide(b.name || "This machine", 15, 650) + 30)));
      const edge = (names) => (names ? names + 8 + R * 2 + 4 : 0), free = width - edge(left) - edge(right) - mid - 4;
      const lane = left && right ? [Math.min(470, free * .54), Math.min(400, free * .46)] : left ? [Math.min(560, free), 0] : [0, Math.min(560, free)];
      const inAt = left + 8 + R, boxAt = left ? inAt + R + 4 + lane[0] : 2, outFrom = boxAt + mid, outAt = outFrom + lane[1] + 4 + R;
      const total = right ? outAt + R + 8 + right : outFrom + 2, stage = svg("svg", { role: "group", "aria-label": "Map of sign-ins. The arrow keys go from one part to the next, and Enter shows its records." });
      let y = 0;
      blocks.forEach((b, i) => {
        if (i) { stage.append(line(`M0 ${y + 10.5}H${total.toFixed(0)}`, "sm-rule")); y += 22; }
        const top = y, under = svg("g"), over = svg("g"), at = new Map();
        const side = (way) => {
          let row = top + HEAD;
          for (const end of b[way]) {
            const lines = linesOf(end), cy = row + 20, cx = way === "in" ? inAt : outAt, ids = lines.map((l) => l.id).filter(Boolean);
            const node = part(`sm-end ${end.cls}`, end.id, [...ids, b.id, ...wayOf(end.id)], nameOf(end), endLines(end)), names = way === "in" ? left : right, x = way === "in" ? left : cx + R + 8, anchor = way === "in" ? "end" : "start", small = underOf(end);
            node.append(svg("rect", { x: way === "in" ? 0 : cx - R - 3, y: row + 1, width: names + R * 2 + 11, height: 40, rx: 9, class: "sm-hit" }), circle(cx, cy, end),
              text(x, small ? cy - 1 : cy + 5, fitName(nameOf(end), names, 14, 600), "sm-name", anchor), ...(small ? [text(x, cy + 14, fit(small, names, 12.5), "sm-small", anchor)] : []));
            let last = cy;
            lines.forEach((l, k) => {
              const ly = row + 20, from = way === "in" ? cx + R + 3 : outFrom, to = way === "in" ? boxAt : cx - R - 3, start = way === "in" && k ? cx + 9 : from, stop = way === "out" && k ? cx - 9 : to, words = way === "in" ? cx + R + 14 : outFrom + 14, space = (way === "in" ? boxAt : cx - R) - words - 16, under = way === "in" ? space + 12 : total - words;
              const g = lineOf(l, end, way, b), told = toldOf(l, under - 14), high = 42 + told.length * 16;
              // The first line leaves the circle at its side, and the others from under it.
              const bend = !k ? "" : way === "in" ? `M${cx} ${ly - 9}Q${cx} ${ly} ${start} ${ly}` : `M${stop} ${ly}Q${cx} ${ly} ${cx} ${ly - 9}`;
              g.append(svg("rect", { x: Math.min(from, start) + 1, y: row + 1, width: Math.max(0, Math.max(to, stop) - Math.min(from, start) - 2), height: high - 2, rx: 7, class: "sm-hit" }),
                line(`${way === "in" ? bend : ""}M${start} ${ly}H${l.n ? (way === "in" ? to - 6 : stop - (k ? 0 : 6)) : (way === "in" ? to - 12 : stop - 12)}${way === "out" ? bend : ""}`, "sm-path"),
                l.n ? (way === "in" || !k ? arrow(way === "in" ? to - 1 : to, ly, "") : "") : line(`M${(way === "in" ? to : stop) - 10} ${ly - 6}V${ly + 6}`, "sm-stop"),
                text(words, ly - 6, longest(whoForms(l), space, 13.5, 600), "sm-who"), text(words, ly + 15, longest(detailsOf(l), space, 12.5), "sm-small"),
                ...(told.length ? [flag(words - 2, ly + 20, l)] : []), ...told.map((one, i) => text(words + 14, ly + 31 + i * 16, one, "sm-told")));
              if (l.group) node.append(g); else { follows(g, l); over.append(g); }
              at.set(l.id, { y: ly, l });
              last = ly;
              row += high;
            });
            if (last > cy) under.append(line(`M${cx} ${cy + R}V${last - 9}`, "sm-trunk"));
            over.append(node);
            row += 6;
          }
          return row;
        };
        const low = Math.max(side("in"), side("out"), top + HEAD + 34);
        const name = b.name || "This machine", holder = b.id ? part("sm-machine", b.id, [], name, ["Everything on this machine"]) : svg("g", { class: "sm-machine" });
        holder.append(svg("rect", { x: boxAt, y: top + 1, width: mid, height: low - top - 2, rx: 11, class: "sm-hit" }), text(boxAt + mid / 2, top + 25, fitName(name, mid - 16, 15, 650), "sm-title", "middle"));
        // The same account coming in and then going on is one thread through the machine.
        const threads = svg("g", { class: "sm-threads" });
        for (const { y: to, l } of at.values()) {
          const came = l.after && at.get(l.after);
          if (!came) continue;
          const g = svg("g", { class: `sm-thread ${came.l.cls}` });
          g.append(line(`M${boxAt} ${came.y}C${boxAt + mid * .5} ${came.y} ${boxAt + mid * .5} ${to} ${boxAt + mid} ${to}`, "sm-path"));
          threads.append(g);
          parts.push({ id: "", also: [b.id, ...wayOf(l.id)], g, thread: true });
        }
        const heads = svg("g", { class: "sm-heads" });
        if (b.in.length) heads.append(text(left, top + 24, "Came in from", "sm-small", "end"));
        if (b.out.length) heads.append(text(outAt + R + 8, top + 24, "Went on to", "sm-small"));
        stage.append(heads, holder, under, threads, over);
        y = low;
      });
      return [stage, Math.ceil(total), Math.ceil(y + 2)];
    }

    // ---------------------------------------------------------- from top to bottom

    function down(width) {
      const total = Math.min(width, 640), stage = svg("svg", { role: "group", "aria-label": "Map of sign-ins. The arrow keys go from one part to the next, and Enter shows its records." }), cx = R + 2, x = cx + R + 9, words = x + 32;
      let y = 0;
      model.blocks.forEach((b, i) => {
        if (i) { stage.append(line(`M0 ${y + 12.5}H${total}`, "sm-rule")); y += 26; }
        const under = svg("g"), backs = svg("g"), over = svg("g"), name = b.name || "This machine"; // backs: a circle that has stepped back shows no line through it
        const side = (way) => {
          if (!b[way].length) return null;
          over.append(text(x, y + 14, way === "in" ? "Came in from" : "Went on to", "sm-small"));
          y += 22;
          const from = y + 17;
          let last = from;
          for (const end of b[way]) {
            const lines = linesOf(end), cy = last = y + 17, small = underOf(end), node = part(`sm-end ${end.cls}`, end.id, [...lines.map((l) => l.id).filter(Boolean), b.id, ...wayOf(end.id)], nameOf(end), endLines(end));
            node.append(svg("rect", { x: 0, y: y + 1, width: total, height: 34, rx: 9, class: "sm-hit" }), circle(cx, cy, end), text(x, small ? cy - 1 : cy + 5, fitName(nameOf(end), total - x - 4, 14.5, 600), "sm-name"), ...(small ? [text(x, cy + 14, fit(small, total - x - 4, 12.5), "sm-small")] : []));
            backs.append(svg("circle", { cx, cy, r: R, class: "sm-back" }));
            y += 36;
            for (const l of lines) {
              const ly = y + 12, space = total - words - 4, came = before.has(l.id) ? 16 : 0, told = toldOf(l, space - 14), high = 37 + came + told.length * 16;
              const g = lineOf(l, end, way, b);
              g.append(svg("rect", { x: x - 4, y: y - 1, width: total - x + 4, height: high - 1, rx: 7, class: "sm-hit" }), line(`M${x} ${ly}H${l.n ? x + 18 : x + 15}`, "sm-path"), l.n ? arrow(x + 24, ly, "") : line(`M${x + 19} ${ly - 6}V${ly + 6}`, "sm-stop"),
                text(words, ly + 4.5, longest(whoForms(l), space, 13.5, 600), "sm-who"), text(words, ly + 20, longest(detailsOf(l), space, 12.5), "sm-small"),
                ...(came ? [text(words, ly + 36, fit("had come in from " + before.get(l.id), space, 12.5), "sm-small")] : []),
                ...(told.length ? [flag(words - 2, ly + 25 + came, l)] : []), ...told.map((one, i) => text(words + 14, ly + 36 + came + i * 16, one, "sm-told")));
              if (l.group) node.append(g); else { follows(g, l); over.append(g); }
              y += high;
            }
            over.append(node);
            y += 6;
          }
          return [from, last];
        };
        const came = side("in"), holder = b.id ? part("sm-machine", b.id, [], name, ["Everything on this machine"]) : svg("g", { class: "sm-machine" });
        if (came) { under.append(line(`M${cx} ${came[0]}V${y + 6}`, "sm-trunk"), line(`M${cx - 4.5} ${y + 3}L${cx} ${y + 10}L${cx + 4.5} ${y + 3}Z`, "sm-tip")); y += 11; }
        holder.append(svg("rect", { x: 1, y: y + 1, width: total - 2, height: 38, rx: 10, class: "sm-hit" }), sign("machine", cx + 3, y + 20, 18), text(x + 2, y + 25, fitName(name, total - x - 10, 15, 650), "sm-title"));
        y += 40;
        const from = y, went = side("out");
        if (went) under.append(line(`M${cx} ${from}V${went[1]}`, "sm-trunk"));
        stage.append(under, backs, holder, over);
      });
      return [stage, Math.ceil(total), Math.ceil(y + 2)];
    }

    // ---------------------------------------------------------- on the page

    function draw() {
      const width = Math.floor(box.clientWidth) || 960, both = model.blocks.some((b) => b.in.length) && model.blocks.some((b) => b.out.length), had = box.contains(document.activeElement);
      parts = [];
      accounts.clear();
      drawn = width;
      const [stage, w, h] = width >= (both ? BOTH : ONE) ? across(width) : down(width);
      stage.setAttribute("class", "sm-map");
      stage.setAttribute("viewBox", `0 0 ${w} ${h}`);
      stage.setAttribute("width", w);
      stage.setAttribute("height", h);
      box.replaceChildren(stage);
      parts = parts.sort((a, b) => !!a.thread - !!b.thread);
      const keys = parts.filter((p) => !p.thread), now = keys.find((p) => p.id === focus) || keys[0];
      if (now) { now.g.setAttribute("tabindex", 0); if (had) now.g.focus({ preventScroll: true }); }
      light();
    }
    // What is chosen stays as it is and the rest steps back.
    function light() {
      const want = new Set(pressed), hit = parts.some((p) => p.id && want.has(p.id));
      box.classList.toggle("sm-chosen", hit);
      for (const p of parts) {
        const own = !!p.id && want.has(p.id);
        p.g.classList.toggle("on", own || p.also.some((id) => id && want.has(id)));
        if (p.id) p.g.setAttribute("aria-pressed", String(own));
      }
    }
    V.resized(box, () => { if (Math.floor(box.clientWidth) !== drawn) draw(); });
    return { node: root, fit: draw, model: JSON.stringify(model), press(ids) { pressed = ids; light(); } };
  }

  // Everything on the map with this id, to say something about what was pressed.
  function find(model, id) {
    const all = model.blocks.flatMap((b) => [...b.in, ...b.out].flatMap((x) => [x, ...(x.lines || [])])).filter((x) => x.id === id);
    return all.sort((a, b) => (b.cls === "first") - (a.cls === "first") || (b.cls === "worth") - (a.cls === "worth"))[0] || null;
  }

  // ------------------------------------------------------------ under it

  // What the marks mean, for the ones that are there.
  function keys(model) {
    const ends = model.blocks.flatMap((b) => [...b.in, ...b.out]), lines = ends.flatMap((x) => x.lines || [x]), key = (cls, words, ...draw) => { const s = svg("svg", { class: "sm-map " + cls, viewBox: "0 0 30 14", width: 30, height: 14, "aria-hidden": "true" }); s.append(...draw); return el("span", { className: "sm-key" }, s, words); };
    const path = (d, cls) => svg("path", { d, class: cls }), g = (cls, ...kids) => { const x = svg("g", { class: cls }); x.append(...kids); return x; };
    const pole = (cls) => g(cls, g("sm-flag", path("M10 13V2h11l-2.5 3.300L21 8.500H10", "")));
    return el("p", { className: "sm-keys" }, ...[lines.some((l) => l.n) ? key("", model.blocks.some((b) => b.out.length) ? "Got in, or went on" : "Got in", g("sm-line", path("M1 7H22", "sm-path"), path("M21 2.500L28 7L21 11.500Z", "sm-head"))) : "",
      lines.some((l) => !l.n) ? key("", "Only failed tries", g("sm-line sm-out", path("M1 7H21", "sm-path"), path("M25 1V13", "sm-stop"))) : "",
      model.ends.first ? key("", "A finding to look at first", pole("first")) : "", model.ends.worth ? key("", "A finding worth a look", pole("worth")) : ""].filter(Boolean));
  }
  // What is not on the map, and how far it can be believed.
  function foot(model, on) {
    const lines = model.blocks.flatMap((b) => [...b.in, ...b.out]).flatMap((x) => x.lines || [x]);
    const loose = lines.filter((l) => l.loose).length, time = !loose ? "Times are UTC." : loose === lines.length ? "Times are the machine's own: its log does not say which time zone they are in." : "Times are UTC, apart from those that say \u201cown time\u201d: that log does not say which time zone it is in.";
    const more = (id, words) => el("button", { type: "button", className: "link", onclick: () => on.pick(id) }, words);
    const rest = [model.more ? [more(model.more.id, counted(model.more.machines, "more machine")), ` ${model.more.machines === 1 ? "has" : "have"} sign-ins too.`] : null,
      model.here ? [more(model.here.id, counted(model.here.n + model.here.failed, "record")), ` ${model.here.n + model.here.failed === 1 ? "is" : "are"} of somebody at the machine itself, or of its own tasks.`] : null,
      model.apart ? [`${counted(model.apart, "record")} ${model.apart === 1 ? "has" : "have"} nobody at the other end, such as changes to accounts. They are in the list.`] : null].filter(Boolean);
    return el("div", { className: "sm-foot" }, el("p", {}, time, ` The map has what ${model.blocks.length > 1 ? "the records of these machines" : "this machine's records"} say. Whether the next machine let somebody in, and where they went from there, is in that machine's records.`), ...(rest.length ? [el("p", {}, ...rest.flatMap((x, i) => [i ? " " : "", ...x]))] : []));
  }

  return { make, foot, find, about, still };
})();
