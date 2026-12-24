"use strict";
// The picture on the start page: one made-up break-in ("A pasted command" in sample.js) on the seven
// questions Investigate asks, with nothing to read or wait for. Pressing it opens the real thing.
window.Preview = (() => {
  const { el } = Visuals, HOURS = 72; // from 3 March, 00:00
  // The question's colour, its name, and what was found: the hour, then the words.
  const LANES = [
    [0, "Tools that ran", [[14.04, "A pasted command starts mshta.exe, then ct.exe, a renamed copy of finger.exe"], [33.7, "certutil and bitsadmin fetch more"], [45.2, "whoami, nltest, systeminfo and quser"], [70.5, "rclone.exe runs until 23:40"]]],
    [1, "Left the network", [[70.5, "rclone is put in Users\\Public"], [71.66, "The last of it is sent"]]],
    [2, "Remote access", []],
    [3, "Persistence", [[14.12, "A scheduled task named SoftwareProtection, and a browser extension"]]],
    [4, "Devices and drives", []],
    [5, "Passwords and keys", [[14.15, "The saved passwords of every browser are opened"]]],
    [6, "Logs and traces", [[70.52, "What was typed is still in the PowerShell history"]]],
  ];
  const DAYS = ["Tue 3 Mar", "Wed 4 Mar", "Thu 5 Mar"];
  const clock = (h) => `${DAYS[Math.floor(h / 24)]}, ${String(Math.floor(h % 24)).padStart(2, "0")}:${String(Math.floor((h % 1) * 60)).padStart(2, "0")}`;

  function draw(box, open) {
    const said = el("p", { className: "lanes-said" }), first = "Someone pastes a command from a fake human-check page. Two days later the staff files leave.";
    const lanes = el("div", { className: "lanes" }, el("div", { className: "lane days" }, el("span", {}), el("div", { className: "track" }, ...DAYS.map((d) => el("small", {}, d)))));
    for (const [q, name, marks] of LANES) {
      const track = el("div", { className: "track" });
      for (const [hour, words] of marks) {
        const mark = el("i", { className: "q" + q, onmouseenter: () => { said.textContent = clock(hour) + ". " + words + "."; } });
        mark.style.left = (hour / HOURS) * 100 + "%";
        track.append(mark);
      }
      lanes.append(el("div", { className: "lane" }, el("span", {}, name), track));
    }
    said.textContent = first;
    lanes.onmouseleave = () => { said.textContent = first; };
    box.append(lanes, said, el("button", { type: "button", className: "second-button", onclick: open }, "Open this break-in"));
  }
  return { draw };
})();
