"use strict";
// The example on the start page: one made-up break-in ("A pasted command" in sample.js) in the order it
// happened, each line with the question of Investigate it answers, in that question's colour (``lanes`` has them).
// The button under it opens the real thing.
window.Preview = (() => {
  const { el } = Visuals;
  const QUESTIONS = { 0: "Tools that ran", 1: "Left the network", 3: "Persistence", 5: "Passwords and keys" };
  // The day, then for each line the time, the words and the question's number.
  const DAYS = [
    ["Tuesday 3 March", [["14:02", "A pasted command runs hidden code", 0], ["14:07", "A scheduled task keeps it running", 3], ["14:09", "Saved browser passwords are opened", 5]]],
    ["Wednesday 4 March", [["09:40", "certutil downloads more tools", 0], ["21:10", "Someone looks round with whoami", 0]]],
    ["Thursday 5 March", [["22:30", "rclone copies HR and payroll files out", 1]]],
  ];
  function draw(box) {
    box.append(el("ol", { className: "lanes tale" }, ...DAYS.map(([day, lines]) => el("li", {}, el("h3", {}, day),
      el("ol", {}, ...lines.map(([time, words, q]) => el("li", {}, el("time", {}, time), el("i", { className: "q" + q, ariaHidden: "true" }), el("span", {}, words), el("small", {}, QUESTIONS[q]))))))));
  }
  return { draw };
})();
