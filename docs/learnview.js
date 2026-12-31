"use strict";
// The Learn view: a lesson on each kind of break-in, from docs/lessons.js. explorer.js hands ``page`` the open case's
// findings and the ways to them. It also runs the walk, on the tour's ring and card. All words go in as text.
window.LearnView = (() => {
  // A time as the findings and the lessons write it, in UTC.
  const read = (text) => {
    const m = /^(\d{4}-\d\d-\d\d)(?:[ T](\d\d:\d\d(?::\d\d)?))?/.exec(text || "");
    return m ? Date.parse(m[1] + "T" + (m[2] || "00:00") + "Z") : null;
  };
  // What a finding says, for a step that names one among several of a rule.
  const said = (f) => [f.name, f.folder, f.machine, f.event?.what, f.event?.who, f.event?.detail, f.event?.command, ...(f.names || [])].filter(Boolean).join(" ").toLowerCase();
  // The finding a step or question is about: of its rule, not one that looks ordinary, nearest its time, or else the
  // first in time. ``t`` is the time of the record that matched. The tests use this too.
  function pick(findings, step) {
    if (!step.rule) return null;
    const at = read(step.at), far = (t) => (t === null ? Infinity : at === null ? t : Math.abs(t - at));
    let best = null;
    for (const f of findings) {
      if (f.rule !== step.rule || f.calm || (step.name && !said(f).includes(step.name.toLowerCase()))) continue;
      const times = (at === null ? [f.when] : [f.when, f.first, ...(f.ran ? f.ran.runs : [])]).map(read).filter((t) => t !== null);
      const t = times.sort((a, b) => far(a) - far(b))[0] ?? null;
      if (!best || far(t) < far(best.t)) best = { f, t };
    }
    return best;
  }
  // A sign in the open case: how many findings of its rules stand, and why there are none where there are none.
  function held(data, sign) {
    const all = data.findings.filter((f) => sign.rules.includes(f.rule)), standing = all.filter((f) => !f.calm && !data.aside[f.key]);
    const time = (f) => read(f.when) ?? Infinity;
    return { n: standing.length, first: standing.sort((a, b) => time(a) - time(b))[0], ordinary: all.some((f) => f.calm), aside: all.some((f) => data.aside[f.key]) };
  }

  function page(ctx) {
    const { el, icon, lessons, data, state } = ctx;
    const lesson = lessons.find((l) => l.id === state.id) || lessons[0];
    state.id = lesson.id;
    const root = el("div", { className: "learn" });
    const list = el("nav", { className: "learn-list", ariaLabel: "Lessons" }), article = el("article", { className: "learn-lesson" });
    const toggle = el("button", { type: "button", className: "learn-pick", ariaExpanded: "false", onclick: () => { toggle.ariaExpanded = String(list.classList.toggle("open")); } },
      el("span", {}, "All lessons"), icon("chevron"));
    for (const group of new Set(lessons.map((l) => l.group))) {
      list.append(el("h3", {}, group), el("ul", {}, ...lessons.filter((l) => l.group === group).map((l) => {
        const b = el("button", { type: "button", onclick: () => {
          state.id = l.id;
          state.quiz = null;
          list.classList.remove("open");
          toggle.ariaExpanded = "false";
          const next = page(ctx);
          root.replaceWith(next);
          next.querySelector(".learn-lesson h3").focus();
          ctx.note();
        } }, el("b", {}, l.name), el("small", {}, l.line));
        if (l === lesson) b.setAttribute("aria-current", "true");
        return el("li", {}, b);
      })));
    }
    root.append(el("div", { className: "results-top" }, el("h2", {}, "Learn to spot a break-in"), el("button", { type: "button", onclick: ctx.back }, icon("close"), "Back to Triage")),
      el("p", { className: "learn-sub" }, "What each kind looks like, what it does and how to find it on the time line."),
      el("div", { className: "learn-layout" }, el("div", { className: "learn-side" }, toggle, list), article));

    const web = (url) => /^https?:\/\//i.test(url || "");
    const section = (title, ...inside) => el("section", {}, el("h4", {}, title), ...inside);
    const bullets = (items, tag = "ul") => el(tag, {}, ...items.map((x) => el("li", {}, x)));
    const here = data.ready ? lesson.signs.map((sign) => held(data, sign)) : null;
    const mine = !!lesson.story && ctx.story === lesson.story;
    const quiz = el("section", { className: "learn-quiz" });
    const walk = lesson.story && lesson.walk && lesson.walk.length ? el("button", { type: "button", className: "main-button learn-walk", onclick: () => (mine ? ctx.walk(lesson) : ctx.open(lesson, true)) }, "Walk me through it") : "";
    const test = lesson.quiz && lesson.quiz.length ? el("button", { type: "button", onclick: () => { state.quiz = { i: 0, right: 0 }; ask(true); } }, "Test yourself") : "";

    const sign = (s, i) => {
      const got = here && here[i];
      return el("li", { className: got && got.n ? "found" : "" },
        el("div", {}, el("b", {}, s.name), el("small", {}, s.where)),
        el("p", {}, s.words),
        got ? el("div", { className: "learn-here" }, el("span", {}, got.n ? `In this case: ${got.n}` : got.ordinary ? "Not in this case: only ordinary-looking ones" : got.aside ? "Not in this case: only ones you set aside" : "Not in this case"),
          got.n ? el("button", { type: "button", ariaLabel: "Show " + s.name, onclick: () => ctx.show(got.first.key) }, "Show") : "") : "");
    };
    article.append(
      el("h3", { tabIndex: -1 }, lesson.name),
      lesson.lately.length ? el("ul", { className: "learn-lately", ariaLabel: "Seen lately" }, ...lesson.lately.map((x) => el("li", {},
        el("span", {}, web(x.url) ? el("a", { href: x.url, target: "_blank", rel: "noopener noreferrer" }, x.name) : el("b", {}, x.name), el("small", {}, x.when)), el("span", {}, x.words)))) : "",
      walk || test ? el("div", { className: "learn-go" }, walk, test) : "",
      section("What it is", ...lesson.what.map((p) => el("p", {}, p))),
      section("What it does, in order", bullets(lesson.does, "ol")),
      section("How to spot it",
        here ? el("p", { className: "learn-count" }, `${here.filter((x) => x.n).length} of ${lesson.signs.length} signs are in the case that is open. Signs are leads: having some does not say that this is what happened.`)
          : el("p", { className: "notice" }, data.why),
        data.ready && data.off && data.off.length ? el("p", { className: "notice" }, `Switched off in Settings, so not counted: ${data.off.join(", ")}.`) : "",
        data.ready && data.partial ? el("p", { className: "notice" }, "This listing holds only the records Chainsaw flagged, so most signs will not be in it.") : "",
        el("ul", { className: "learn-signs" }, ...lesson.signs.map(sign))),
      section("What only looks like it", bullets(lesson.ordinary)),
      section("What you cannot see", bullets(lesson.blind)),
      section("What to do next", bullets(lesson.next)),
      test ? quiz : "");

    // One question at a time. ``state.quiz`` holds how far it is, for a look at a finding and back. Nothing is kept.
    const status = el("p", { className: "learn-said", role: "status" }), body = el("div", {});
    if (test) quiz.append(el("h4", {}, "Test yourself"), status, body);
    // Goes to what a question is about, where the made-up case of this lesson is the one open.
    function showMe(q) {
      const got = data.ready && pick(data.findings, q);
      if (got) return ctx.show(got.f.key);
      const at = read(q.at);
      if (at !== null) ctx.time(at);
    }
    function ask(move) {
      const now = state.quiz;
      status.textContent = "";
      if (!now) return body.replaceChildren(el("p", {}, `${lesson.quiz.length} ${lesson.quiz.length === 1 ? "question" : "questions"}. Nothing is saved.`), el("button", { type: "button", onclick: () => { state.quiz = { i: 0, right: 0 }; ask(true); } }, "Start"));
      if (now.i >= lesson.quiz.length) {
        const again = el("button", { type: "button", onclick: () => { state.quiz = { i: 0, right: 0 }; ask(true); } }, "Try again");
        body.replaceChildren(again);
        status.textContent = `${now.right} of ${lesson.quiz.length} right.`;
        if (move) again.focus();
        return;
      }
      const q = lesson.quiz[now.i], done = now.chosen !== undefined, title = el("p", { className: "learn-q", tabIndex: -1 }, q.q);
      const next = el("button", { type: "button", className: "main-button", onclick: () => { state.quiz = { i: now.i + 1, right: now.right }; ask(true); } }, now.i + 1 < lesson.quiz.length ? "Next question" : "See the result");
      const hint = q.hint && !done ? el("button", { type: "button", className: "link", onclick: () => { now.hinted = true; ask(false); status.textContent = "Hint: " + q.hint; } }, "Hint") : "";
      body.replaceChildren(el("p", { className: "small" }, `Question ${now.i + 1} of ${lesson.quiz.length}`), title,
        el("ul", { className: "learn-options" }, ...q.options.map((words, i) => {
          const b = el("button", { type: "button", disabled: done, onclick: () => { now.chosen = i; if (i === q.right) now.right++; ask(false); body.querySelector(".main-button").focus(); } }, el("span", {}, words),
            done && (i === q.right || i === now.chosen) ? el("small", {}, i === q.right ? (i === now.chosen ? "Your answer, right" : "The right answer") : "Your answer, not right") : "");
          if (done) b.className = i === q.right ? "right" : i === now.chosen ? "wrong" : "";
          return el("li", {}, b);
        })),
        done ? el("p", {}, q.why) : hint,
        done ? el("div", { className: "learn-go" }, mine && (q.rule || q.at) ? el("button", { type: "button", onclick: () => showMe(q) }, "Show me") : "", next) : "");
      if (done) status.textContent = now.chosen === q.right ? "Right." : "Not right. The answer is: " + q.options[q.right];
      else if (now.hinted) status.textContent = "Hint: " + q.hint;
      if (move) title.focus();
    }
    if (test) ask(false);
    // Back from a walk: the keyboard goes to its button, or on to the questions. The page is on screen by then.
    const go = state.go;
    state.go = "";
    if (go) setTimeout(() => {
      if (!root.isConnected) return;
      if (go === "quiz") { quiz.scrollIntoView({ block: "start" }); quiz.querySelector(".learn-q")?.focus({ preventScroll: true }); }
      else walk?.focus({ preventScroll: true });
    }, 50);
    return root;
  }

  return { page, pick };
})();
