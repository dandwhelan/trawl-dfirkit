// The rule packs listed under Your rules, "Find a rule pack". Trawl holds none of their rules and fetches none:
// a person downloads a pack from its own address and adds the file. One entry is one pack. "run" of "of" is how
// many of its Windows rules Trawl could read and run when it was measured; "size" is the download at that time.
// "file" is the name the browser gives the download, which is how a pack that is loaded is told apart.
window.TRAWL_PACKS = (() => {
  const DRL = "Detection Rule License 1.1", CREDIT = "It asks that rule authors are named, which Trawl does.";
  const SIGMAHQ = { by: "SigmaHQ and its rule authors", licence: DRL, asks: CREDIT, page: "https://github.com/SigmaHQ/sigma/releases" };
  const release = (file) => ({ file, url: "https://github.com/SigmaHQ/sigma/releases/latest/download/" + file });
  const branch = (repo) => ({ file: repo.split("/")[1] + "-main.zip", page: "https://github.com/" + repo, url: "https://github.com/" + repo + "/archive/refs/heads/main.zip" });
  const HOW = "Download the zip, then add it with Add rules. There is no need to unzip it.";
  const BUTTON = "Download the zip, then add it with Add rules, not by dropping it on the page. There is no need to unzip it.";
  const measured = "December 2026";
  return [
    { name: "SigmaHQ Core", start: true, ...SIGMAHQ, ...release("sigma_core.zip"), size: "1.4 MB", run: 1138, of: 1138, measured, how: HOW,
      what: "SigmaHQ's established rules of high and critical level: the place to begin.",
      sysmon: "Useful in part. Half its Windows rules are about programs starting, which event 4688 records when command lines are turned on. About 1 in 6 need Sysmon." },
    { name: "SigmaHQ Core++", ...SIGMAHQ, ...release("sigma_core++.zip"), size: "2.7 MB", run: 2233, of: 2240, measured, how: HOW,
      what: "Core with medium level and newer rules added: it finds more, and more of it needs checking.",
      sysmon: "Useful in part, as Core is. About 1 in 6 of its Windows rules need Sysmon." },
    { name: "SigmaHQ Emerging Threats add-on", ...SIGMAHQ, ...release("sigma_emerging_threats_addon.zip"), size: "0.4 MB", run: 314, of: 314, measured, how: HOW,
      what: "Rules for particular campaigns and newly reported flaws, to add beside Core or Core++.",
      sysmon: "Useful in part. About 1 in 5 of its Windows rules need Sysmon." },
    { name: "mdecrevoisier's rules", by: "mdecrevoisier", licence: "CC0 1.0", asks: "It asks nothing of you.", ...branch("mdecrevoisier/SIGMA-detection-rules"), size: "0.4 MB", run: 216, of: 349, measured, how: HOW,
      what: "Sign-ins, accounts, services and other changes that Windows' own logs record.",
      sysmon: "Good without Sysmon. Nearly half its rules read the Security log, and very few need Sysmon." },
    { name: "LOLRMM", by: "The LOLRMM project (magicsword-io)", licence: "Apache License 2.0", asks: "It asks that its licence and notices are kept if you pass the rules on.", ...branch("magicsword-io/LOLRMM"), size: "5.5 MB", run: 702, of: 702, measured, how: BUTTON,
      what: "Remote access programs that intruders install, such as AnyDesk and ngrok.",
      sysmon: "Useful in part. Its program rules can use event 4688 with command lines. Its network rules, a third of them, need Sysmon." },
    { name: "Hayabusa rules", by: "Yamato Security", licence: DRL, asks: CREDIT, ...branch("Yamato-Security/hayabusa-rules"), size: "7.3 MB", run: 4956, of: 5045, measured, how: BUTTON,
      what: "The widest set and the noisiest, with low and informational rules that match much that is ordinary. It overlaps SigmaHQ's, so do not add both.",
      sysmon: "Useful in part. Many of its rules come in two copies, one for Sysmon and one for Windows' own logs." },
  ];
})();
