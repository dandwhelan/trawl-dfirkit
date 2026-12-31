"use strict";
// The Respond page: how far it got, what to do about it, and what to look for on other machines. docs/worker.js makes the plan
// from the findings that stand ("what to do about it"), with the words of docs/respond.js. Here it is drawn. This file also has
// the box that shares what was found, and the part of a finding's card that says who may know more. explorer.js hands in the
// ways to a finding, a tool and the rest. Everything from a case goes in as text, and nothing here sends anything anywhere: a
// link to another site opens it when somebody presses it.
window.RespondView = (() => {
  const V = window.Visuals, { el, icon, num, plural } = V;
  const SHOWN = 8; // of a list at the side, before "Show all"
  const away = (href, words, title = "") => el("a", { href, target: "_blank", rel: "noopener noreferrer", title }, words);
  const dayOf = (stamp) => (V.timeOf(stamp) === null ? "" : V.sayTime(V.timeOf(stamp), false));
  // Where the long parts of an address may be cut, so that it does not push the page wide.
  const broken = (words) => String(words).split(/(?<=[/.:\\@?&=_-])/).flatMap((x, i) => (i ? [document.createElement("wbr"), x] : [x]));

  // ---- how far it got: a stop for each stage of ATT&CK, in its order. One with nothing is there too, because a gap says
  // something as well: either it did not happen, or its records were not collected.
  function stages(rows, { on = "", pick }) {
    return el("ol", { className: "rs-stages", ariaLabel: "How far it got, stage by stage" }, ...rows.map((s, i) => {
      const said = s.n ? [plural(s.n, "finding"), s.strong ? `${num(s.strong)} to look at first` : "", s.first ? "from " + dayOf(s.first) : s.early ? "with dates from before the rest, which can be when a file was made" : ""].filter(Boolean).join(", ") : "Nothing found";
      const b = el("button", { type: "button", className: "rs-stop w" + s.top, disabled: !s.n, ariaPressed: String(on === s.id), ariaLabel: `${s.plain}: ${said}`, onclick: () => pick(s.id) },
        el("i", { ariaHidden: "true" }, s.n ? num(s.n) : ""), el("b", {}, s.plain), el("small", {}, s.n ? (s.first ? dayOf(s.first) : s.early ? "Dated earlier" : "No date") : "Nothing found"));
      V.tip(b, s.plain + (s.name && s.name !== s.plain ? ` (ATT&CK: ${s.name})` : ""), said, ...s.kinds.slice(0, 4).map((k) => `${k.title}${k.n > 1 ? ", " + num(k.n) : ""}`), s.kinds.length > 4 ? `and ${num(s.kinds.length - 4)} more kinds` : "", s.n ? "Press to see them" : "");
      const li = el("li", {}, b);
      li.style.setProperty("--at", String(i)); // when it lights up
      return li;
    }));
  }

  // ---- the page

  function page(ctx) {
    const { got } = ctx, plan = got.phases.flatMap((p) => p.steps), total = plan.length;
    const root = el("div", { className: "respond" }), done = el("span", { className: "rs-count", role: "status" });
    const isDone = (x) => !!ctx.checked()["plan-" + x.id], tellings = [];
    const tell = () => { const n = plan.filter(isDone).length; done.textContent = total ? `${num(n)} of ${plural(total, "step")} done` : ""; for (const f of tellings) f(); };
    root.append(el("div", { className: "results-top rs-top" }, el("h2", {}, "Respond"), done, el("span", { className: "gap" }),
      ctx.share ? el("button", { type: "button", className: "rs-button", onclick: ctx.share }, icon("copy"), "Share what to look for") : "",
      el("button", { type: "button", onclick: ctx.back }, icon("close"), "Back to Triage")));
    if (got.off.length) root.append(el("p", { className: "notice" }, `Switched off in Settings, so not counted here: ${got.off.join(", ")}.`));
    const begin = dayOf(got.first), end = dayOf(got.last);
    const zone = !got.utc ? "Times are as the listing gives them." : got.loose ? "Times are UTC, apart from those of a log that does not say its time zone: they can be hours out." : "Times are UTC.";
    if (got.only) root.append(el("p", { className: "rs-lead" }, got.only.say, " ", got.only.then, " ", zone), el("ul", { className: "rs-only" }, ...got.only.because.map((b) => el("li", {}, el("button", { type: "button", className: "link", onclick: () => ctx.open(b.key) }, b.title), b.n > 1 ? el("small", {}, `${num(b.n)} findings`) : ""))));
    else root.append(el("p", { className: "rs-lead" }, total ? `${plural(got.strong, "finding")} to look at first${begin ? `, ${got.within < got.strong ? num(got.within) + " of them " : ""}from ${begin}${end && end !== begin ? " to " + end : " on"}` : ""}. Each step says which of them it is there for. Findings are leads and not proof, so check one before you act on it. ${zone}`
      : "Nothing here is marked \u201cLook at first\u201d, so there is no plan to follow. That does not show that nothing happened: Evidence says which records were not collected."));
    // The stops light up one after another the first time in a case, and not each time the page is drawn again.
    // Without a strong finding, or with only remote support, nothing says that there was anybody to get far.
    if (got.strong && !got.only && got.stages.some((s) => s.n)) root.append(el("section", { className: "rs-far" + (ctx.state.shown ? "" : " fresh"), ariaLabel: "How far it got" }, el("h3", {}, "How far it got", ctx.explain("stages"), el("small", {}, "What these findings would be if an intruder did them, in the order MITRE\u2019s ATT&CK has them")), stages(got.stages, { pick: ctx.stage })));
    const steps = el("div", { className: "rs-steps" }), side = el("aside", { className: "rs-side", ariaLabel: "Who and what is involved" });
    for (const p of got.phases) {
      const count = el("small", {});
      tellings.push(() => { const n = p.steps.filter(isDone).length; count.textContent = n ? `${num(n)} of ${num(p.steps.length)} done` : ""; });
      steps.append(el("section", { className: "rs-phase" }, el("h3", {}, p.name, count), el("ol", {}, ...p.steps.map((x) => step(x, ctx, isDone, tell)))));
    }
    if (!total && ctx.evidence) steps.append(el("p", {}, el("button", { type: "button", className: "rs-button", onclick: ctx.evidence }, "See what was collected")));
    const people = involved("Accounts", got.who, got.whoAll, ctx), machines = involved("Other machines", got.hosts, got.hostsAll, ctx), things = thingsOf(got.things, ctx);
    if (people || machines || things) side.append(el("h3", {}, "Who and what is involved"), ...[people, machines, things].filter(Boolean));
    if (got.books.length) side.append(el("section", { className: "rs-books" }, el("h4", {}, "Whole plans, by others"), el("ul", {}, ...got.books.map(([name, what, href]) => el("li", {}, away(href, name), el("small", {}, what))))));
    root.append(el("div", { className: "rs-layout" }, steps, side));
    ctx.state.shown = true;
    tell();
    return root;
  }

  // One step: a tick, what to do, and inside it why it is there, what it is about and who has written more.
  function step(x, ctx, isDone, tell) {
    const li = el("li", { className: "rs-step" }), names = x.because.slice(0, 2).map((b) => b.title);
    const why = x.late ? "Nothing found says how they got in" : names.length ? names.join(" \u00b7 ") + (x.kinds > names.length ? ` \u00b7 and ${plural(x.kinds - names.length, "more kind")}` : "") : x.items.length ? itemsSaid(x) : "Always, when something is marked \u201cLook at first\u201d";
    const tick = el("input", { type: "checkbox", checked: isDone(x), ariaLabel: "Done: " + x.title, onchange: async () => {
      const on = tick.checked;
      try { await ctx.check("plan-" + x.id, on); } catch (e) { tick.checked = !on; ctx.say(String((e && e.message) || e)); }
      li.classList.toggle("done", tick.checked);
      tell();
    } });
    li.classList.toggle("done", tick.checked);
    const finding = (key, words) => (key ? el("button", { type: "button", className: "link", onclick: () => ctx.open(key) }, ...broken(words)) : el("b", {}, ...broken(words)));
    const box = el("details", { open: ctx.state.open.has(x.id), ontoggle: () => { if (box.open) ctx.state.open.add(x.id); else ctx.state.open.delete(x.id); if (box.open && box.children.length === 1) box.append(inside()); ctx.note(); } }, el("summary", {}, el("b", {}, x.title), el("small", {}, why)));
    const inside = () => el("div", { className: "rs-body" }, ...x.say.map((words) => el("p", {}, words)),
      x.items.length ? el("ul", { className: "rs-items" }, ...x.items.map((it) => el("li", {}, finding(it.key, it.name), it.note ? el("small", {}, it.note) : "")),
        x.more ? el("li", { className: "rs-rest" }, x.list === "things" && ctx.tool ? el("button", { type: "button", className: "link", onclick: () => ctx.tool({ tool: "indicators" }) }, `And ${num(x.more)} more, in the Toolkit`) : `And ${num(x.more)} more.`) : "") : "",
      x.list === "things" ? el("p", { className: "rs-do" }, ctx.share ? el("button", { type: "button", className: "rs-button", onclick: ctx.share }, icon("copy"), "Share what to look for") : "") : "",
      x.because.length ? el("div", { className: "rs-because" }, el("h4", {}, "It is here because of"), el("ul", {}, ...x.because.map((b) => el("li", {}, finding(b.key, b.title), b.n > 1 ? el("small", {}, plural(b.n, "finding")) : "")), x.kinds > x.because.length ? el("li", { className: "rs-rest" }, `And ${plural(x.kinds - x.because.length, "more kind")} of finding.`) : "")) : "",
      x.links.length ? el("p", { className: "rs-links" }, el("b", {}, "Read more"), ...x.links.map(([name, href]) => away(href, name))) : "");
    if (box.open) box.append(inside());
    li.append(el("label", { className: "rs-tick" }, tick), box);
    return li;
  }
  const itemsSaid = (x) => { const n = x.items.length + x.more; return { things: `${num(n)} to look for`, accounts: plural(n, "account"), hosts: plural(n, "machine"), cut: plural(n, "machine"), stay: `${num(n)} set to stay`, holes: plural(n, "program") }[x.list] || x.items[0].name; };

  // Accounts or machines, with the finding that says most of each.
  function involved(name, rows, all, ctx) {
    if (!rows.length) return "";
    const line = (x) => el("li", {}, el("button", { type: "button", className: "link", onclick: () => ctx.open(x.key) }, ...broken(x.name)), el("small", {}, [plural(x.n, "finding"), x.last && "last " + dayOf(x.last), x.how].filter(Boolean).join(" \u00b7 ")));
    return listOf(name, num(all), rows.map(line), all > rows.length ? `And ${num(all - rows.length)} more.` : "");
  }
  function thingsOf(t, ctx) {
    if (!t.total) return "";
    // A file is known by its name, with the start of its hash under it.
    const named = window.TRAWL_INTEL().nameOf, line = (x) => el("li", {}, el("button", { type: "button", className: "link", title: x.value, onclick: () => (ctx.tool ? ctx.tool({ tool: "indicators", q: x.value }) : ctx.open(x.key)) }, ...broken(x.file || x.value)),
      el("small", {}, x.file ? `${named(x.kind)} ${x.value.slice(0, 12)}\u2026 \u00b7 ${x.why}` : x.why));
    const box = listOf("Addresses, sites and files", num(t.total), t.rows.map(line), t.total > t.rows.length ? `And ${num(t.total - t.rows.length)} more in the Toolkit.` : "", 5);
    box.append(el("p", { className: "rs-do" }, ctx.share ? el("button", { type: "button", className: "rs-button", onclick: ctx.share }, "Share them") : "", ctx.lists ? el("button", { type: "button", className: "rs-button", onclick: ctx.lists }, "Check them against a threat list") : ""));
    return box;
  }
  function listOf(name, count, lines, after, shown = SHOWN) {
    const list = el("ul", {}, ...lines.slice(0, shown)), rest = lines.slice(shown), more = el("button", { type: "button", className: "link", onclick: () => { list.append(...rest); more.replaceWith(after ? el("p", { className: "small" }, after) : ""); rest[0].querySelector("button")?.focus({ preventScroll: true }); } }, `Show ${num(rest.length)} more`);
    return el("section", {}, el("h4", {}, name, el("small", {}, count)), list, rest.length ? more : after ? el("p", { className: "small" }, after) : "");
  }

  // ---- sharing what was found: the addresses, sites and hashes a finding names, in the form somebody asked for

  const FORMS = [["text", "Text to paste", "For a mail, a ticket or a chat. Addresses are written so that nobody follows one by accident."],
    ["csv", "Spreadsheet", "A CSV with when each was seen, the finding that names it and where it was read."],
    ["stix", "STIX 2.1", "For threat intelligence platforms that take STIX."],
    ["misp", "MISP event", "To import into MISP as an event of its own."],
    ["kql", "Hunting query", "KQL, to look for the same things on your other machines in Microsoft Defender or Sentinel."]];
  const SHOWS = 60000; // letters of it on show. All of it is copied and saved
  let form = "text", tlp = "amber";
  function share({ ask, scope = null, say = () => {}, day = new Date().toISOString().slice(0, 10) }) {
    const TLP = window.TRAWL_INTEL().TLP, box = el("dialog", { className: "story rules rs-share" });
    let turn = 0, whole = "", end = "txt", type = "text/plain";
    const said = el("p", { role: "status" }), left = el("ul", { className: "rule-notes" }), text = el("textarea", { readOnly: true, rows: 12, spellcheck: false, ariaLabel: "What will be shared" }), about = el("small", {});
    const sure = el("input", { type: "checkbox", onchange: () => draw() }), only = el("label", { className: "check", hidden: true }, sure, el("span", {}, el("b", {}, "Only what I marked relevant"), el("small", {}, "Leaves out what comes only from findings nobody has marked yet.")));
    const forms = el("div", { className: "rs-forms", role: "radiogroup", ariaLabel: "In which form" }, ...FORMS.map(([id, name]) => { const pick = el("input", { type: "radio", name: "rs-form", value: id, checked: id === form, onchange: () => { form = id; draw(); } }); return el("label", {}, pick, el("span", {}, name)); }));
    const who = el("select", { onchange: () => { tlp = who.value; draw(); } }, ...Object.entries(TLP).map(([id, [name, words]]) => el("option", { value: id, selected: id === tlp }, `${name}: ${words.charAt(0).toLowerCase()}${words.slice(1)}`)));
    const copy = el("button", { type: "button", className: "main-button", onclick: async () => {
      try { await navigator.clipboard.writeText(whole); copy.textContent = "Copied"; setTimeout(() => { copy.textContent = "Copy"; }, 1600); } catch { text.focus(); text.select(); say("The browser did not allow the copy. The text is marked: press Ctrl and C."); }
    } }, "Copy");
    const save = el("button", { type: "button", onclick: () => { const url = URL.createObjectURL(new Blob([whole], { type: type + ";charset=utf-8" })), a = el("a", { href: url, download: `trawl-indicators-${day}.${end}` }); document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 10000); } }, "Save as a file");
    box.append(el("h2", {}, "Share what to look for"), el("p", {}, "The addresses, sites and file hashes that findings name, for somebody to look for on other machines or to block. It is only copied or saved: nothing is sent."),
      said, only, forms, el("p", { className: "small rs-about" }, about), el("label", { className: "rs-who" }, el("b", {}, "Who may see it"), who), text, left,
      el("div", { className: "review-buttons" }, copy, save, el("button", { type: "button", onclick: () => box.close() }, "Close")));
    async function draw() {
      const mine = ++turn, o = { scope, sure: sure.checked };
      about.textContent = FORMS.find(([id]) => id === form)[2] + (form === "csv" || form === "kql" ? " It has no line for who may see it, so say so yourself." : "");
      who.disabled = form === "csv" || form === "kql";
      try {
        const [got, out] = await Promise.all([ask(o), ask({ ...o, format: form, tlp })]);
        if (mine !== turn) return;
        only.hidden = !got.sure && !sure.checked;
        said.replaceChildren(...(got.total ? [el("b", {}, num(got.total)), ": " + got.kinds.map(([, name, n]) => `${num(n)} ${n === 1 ? name.replace(/^[A-Z](?=[a-z])/, (c) => c.toLowerCase()) : manyOf(name)}`).join(", ") + ". Look each one up before you block it: an address can be shared by many sites."]
          : [sure.checked ? "No finding you marked relevant names an address, a site or a hash that can be shared." : "No finding to look at names an address, a site or a hash that can be shared."]));
        whole = got.total ? out.text : "";
        ({ end, type } = out);
        text.value = whole.length > SHOWS ? whole.slice(0, SHOWS) + "\n\u2026 the rest is in what you copy or save" : whole;
        text.hidden = copy.disabled = save.disabled = !got.total;
        left.replaceChildren(...[got.quiet && `${num(got.quiet)} left out, because very many machines have them: sites of Windows, browsers and the makers of known programs, sites anybody can put something on, public name servers and Microsoft\u2019s own files.`,
          got.own && `${num(got.own)} left out, because ${got.own === 1 ? "it is" : "they are"} this organisation\u2019s own, going by the accounts and computers in the records.`,
          got.only && `${num(got.only)} ${got.only === 1 ? "address" : "addresses"} left out, because all ${got.only === 1 ? "it" : "they"} did was knock. Every machine on the internet meets those.`,
          got.more && `Only the first ${num(got.total)} are here, the ones the strongest findings name. ${num(got.more)} more are in the Toolkit.`, "Names of your own network, private addresses and accounts are never in it. A file\u2019s name is there as it is on this machine."].filter(Boolean).map((words) => el("li", {}, words)));
      } catch (e) { if (mine === turn) said.textContent = String((e && e.message) || e); }
    }
    box.addEventListener("close", () => { turn++; box.remove(); });
    document.body.append(box);
    draw();
    box.showModal();
  }
  const manyOf = (name) => { const low = name.replace(/^[A-Z](?=[a-z])/, (c) => c.toLowerCase()); return /ss$/.test(low) ? low + "es" : /hash$/.test(low) ? low + "es" : low + "s"; };

  // ---- who else knows about what a finding names

  // The part of its card. ``got`` is the worker's "about": what the records name, and what kind of thing this is.
  function lookUp(got, { tool } = {}) {
    if (!got.things.length && !got.other.length) return null;
    const links = (sites) => el("span", { className: "rs-sites" }, ...sites.map((s) => away(s.href, s.name, s.what.charAt(0).toUpperCase() + s.what.slice(1))));
    return el("section", { className: "rs-look" }, el("h4", {}, "Look it up"),
      el("ul", {}, ...got.things.map((x) => el("li", {}, el("b", { className: "rs-value", title: x.value }, ...broken(x.value)), el("small", {}, x.name), links(x.sites))), ...got.other.map((x) => el("li", {}, el("b", {}, x.what), x.note ? el("small", {}, x.note) : "", links(x.sites)))),
      got.more && tool ? el("button", { type: "button", className: "link", onclick: () => tool({ tool: "indicators" }) }, `${num(got.more)} more, in the Toolkit`) : "",
      el("p", { className: "small" }, "Each opens another site, which then sees what you look up. Trawl itself asks nobody."));
  }

  return { page, stages, share, lookUp };
})();
