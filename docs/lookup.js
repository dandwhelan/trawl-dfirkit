// The look-up on the start page: codes in Windows' logs and the records of the field notes (fieldnotes.js), with no case open.
// The words are Joseph Williams', https://jwdfir.com, used with permission: each answer has a link to his page.
// What is typed is looked up here and goes nowhere, unless somebody opens one of those links.
"use strict";

window.TRAWL_LOOKUP = (() => {
  const MOST = 8, EVENT = "Event number";
  // What people call them, beside the words of the list.
  const ALSO = { "Event number": "event id eventid", "Sign-in type": "logon type logontype", "Sign-in error": "logon failure status substatus ntstatus", "Kerberos result": "kerberos failure result code", "Ticket encryption": "ticket encryption type etype" };
  // Words that say nothing by themselves, left out when there are others.
  const EMPTY = new Set(["a", "an", "the", "is", "of", "in", "for", "what", "does", "mean", "windows", "code", "error", "event", "id", "eventid"]);
  // The same code however it is written: 0xC000006A, c000006a, 0x0000006a. A plain 10 is ten, and never 0x10.
  const same = (code, word) => { const hex = (text) => (/^0x0*([0-9a-f]+)$/.exec(text) || /^(c0[0-9a-f]{6})$/.exec(text) || [])[1]; code = code.toLowerCase(); return code === word || (!!hex(word) && hex(code) === hex(word)); };
  const isCode = (word) => /^(?:0x[0-9a-f]+|%%\d+|\d+|c0[0-9a-f]{6})$/.test(word);

  // Every word has to be there, at the start of a word. The best come first: the code itself, then the name, then the rest.
  function find(typed, notes) {
    const all = typed.toLowerCase().split(/[\s,;:"'()]+/).filter(Boolean), some = all.filter((w) => !EMPTY.has(w)), words = some.length ? some : all;
    if (!words.length) return [];
    const out = [];
    const starts = (text, word) => { for (let at = text.indexOf(word); at >= 0; at = text.indexOf(word, at + 1)) if (!at || !/[a-z0-9]/.test(text[at - 1]) || !/[a-z0-9]/.test(word[0])) return true; return false; };
    const rate = (name, rest, code) => {
      let points = 0;
      for (const word of words) {
        // A number is a code or the start of one, never a part of some other text.
        if (code && isCode(word)) {
          if (same(code, word)) points += 100;
          else if (word.length > 2 && code.toLowerCase().startsWith(word)) points += 10;
          else return 0;
        } else if (starts(name, word)) points += name.startsWith(word) ? 40 : 30;
        else if (starts(rest, word) && !/^\d\d?$/.test(word)) points += 5;
        else return 0;
      }
      return points / words.length;
    };
    for (const row of notes.codes) {
      const [kind, code, name, means, log] = row, points = rate(name.toLowerCase(), `${kind} ${ALSO[kind] || ""} ${means} ${log}`.toLowerCase(), code);
      if (points) out.push({ points: points + (kind === EVENT ? 1 : 0), code, name, words: means, from: log ? `${kind}, ${log} log` : kind, href: notes.codesAt + (kind === EVENT ? "?id=" + encodeURIComponent(code) : ""), link: "Open the event reference" });
    }
    for (const row of notes.rows) {
      const platform = notes.platforms[row.in[0].split("/")[0]] || "", points = rate(row.name.toLowerCase(), [row.ask, row.where, platform, ...row.in.map((at) => notes.topics[at] || "")].join(" ").toLowerCase(), "");
      if (points) out.push({ points, code: "", name: row.name, words: row.ask, where: row.where.split("\n"), from: platform, href: `${notes.site}${row.in[0]}/#${row.id}`, link: "Read the note" });
    }
    return out.sort((a, b) => b.points - a.points);
  }

  function show(typed, said, list, el) {
    const found = find(typed, window.TRAWL_NOTES), more = found.length - MOST;
    said.textContent = !typed.trim() ? "" : !found.length ? "Nothing here has all of those words. Try the number alone, or fewer words." : more > 0 ? `The first ${MOST} of ${found.length}. Type more to narrow it down.` : found.length === 1 ? "One answer." : `${found.length} answers.`;
    list.replaceChildren(...found.slice(0, MOST).map((one) => el("li", {},
      el("h3", {}, one.code ? el("code", {}, one.code) : "", one.name), el("small", {}, one.from),
      one.words ? el("p", {}, one.words) : "",
      one.where ? el("p", { className: "lookup-where" }, el("code", {}, one.where[0]), one.where.length > 1 ? ` and ${one.where.length - 1} more` : "") : "",
      el("a", { href: one.href, target: "_blank", rel: "noopener noreferrer", ariaLabel: `${one.link}: ${one.code || one.name}` }, one.link))));
  }

  return { find, show };
})();
