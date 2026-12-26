#!/usr/bin/env python3
"""Run a model on this computer over the made-up cases, score it, and write one short table.

    python tools/ai_test/run.py --model qwen3-8b                # the unseen cases, then the known ones
    python tools/ai_test/run.py --model qwen3-8b --set unseen   # only one of the two
    python tools/ai_test/run.py --model qwen3-8b --cases sqli,vpn
    python tools/ai_test/run.py --answers <folder>              # score answers pasted from a chat: case-1.txt and so on

Needs Node 20 or later and a model that Trawl can find (Ollama, LM Studio or llama.cpp). It sends nothing off this
computer and asks no paid service. A case that is done is not run again, so it can be stopped and started. The answers
go in tools/ai_test/results/<model>/, and the table in summary.md there: that is the file to read, or to give to Claude.

The score says how many of a case's main facts are named in the claims. It looks for words, so a fact counts when only
part of it is named. HANDOVER.md beside this file says how to go on from there.
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
KNOWN = ROOT / "tests" / "stories.json"
SEEN = HERE / "seen.json"      # cases that were unseen once, and that Trawl has been improved on since
CASES = HERE / "cases"         # the unseen ones, each a file of its own: NEW-CASES.md says how one is written
LONGEST = 3600  # seconds for one case


def cases() -> dict[str, dict]:
    """The case sets, unseen first. What the unseen ones hold is in their own files."""
    unseen = {file.stem: json.loads(file.read_text(encoding="utf-8-sig")) for file in sorted(CASES.glob("*.json"))}
    known = {case: truth for file in (KNOWN, SEEN) for case, truth in json.loads(file.read_text(encoding="utf-8")).items()}
    known |= {file.stem: json.loads(file.read_text(encoding="utf-8-sig")) for file in sorted((CASES / "known").glob("*.json"))}
    return {"unseen": unseen, "known": known}


def claims_of(text: str) -> list[str]:
    """The claims in a review saved as text, without what each says against itself."""
    found = re.search(r"Claims, strongest first(.*?)(?:\nStrong findings it|\nNot answered|\nLook at next|\nQuick look)", text, re.S)
    return [re.sub(r"Against it:.*", "", c).strip() for c in re.split(r"\n- ", found[1]) if c.strip()] if found else []


def score(text: str, truth: dict) -> dict:
    """What a review named of a case's main facts, and what it said besides."""
    claims = claims_of(text)
    body = "\n".join(claims)
    named = [any(re.search(w, body, re.I) for w in fact["words"]) for fact in truth["facts"]]
    seconds = re.search(r"^ended done .*after (\d+) s", text, re.M)
    return {
        "done": bool(seconds), "seconds": int(seconds[1]) if seconds else 0,
        "named": sum(named), "facts": len(named), "claims": len(claims),
        "likely": sum("(Likely)" in c.split("\n")[0] for c in claims),
        "missed": [fact["fact"] for fact, hit in zip(truth["facts"], named) if not hit],
    }


def pasted(folder: Path) -> int:
    """Score what a chat answered to the files of prompts.js, saved under the same names."""
    rows = []
    said = {file.name: file.read_text(encoding="utf-8-sig") for file in sorted(folder.glob("case-*.txt"))}
    for number, (case, truth) in enumerate(cases()["unseen"].items(), 1):
        name = f"case-{number}.txt"
        text = said.get(name, "")
        same = [other for other in said if other != name and text.strip() and said[other] == text]
        if same:
            print(f"{name} is the same as {same[0]}: one was saved under the wrong name, so neither is counted.")
            text = ""
        # A chat may put headings in bold, and number its claims, indent them or put no sign before them.
        text = re.sub(r"^#+ *", "", text.replace("**", "").replace("\r\n", "\n"), flags=re.M)
        text = re.sub(r"^\s*(?:[-*\u2013\u2022]|\d+[.)])?\s*(?=\S.*\((?:Likely|Possible|Unsure)\))", "\n- ", text, flags=re.M)
        rows.append((case, "unseen", {**score(text + "\nNot answered\n", truth), "done": "Claims, strongest first" in text}))
    (folder / "summary.md").write_text(table(folder.name, rows), encoding="utf-8")
    print(table(folder.name, rows))
    return 0


def table(model: str, rows: list[tuple[str, str, dict]]) -> str:
    out = [f"# {model}", "", "Facts are counted by looking for words, so part of a fact is enough.", "",
           "| Case | Set | Facts named | Claims | Likely | Minutes |", "| --- | --- | --- | --- | --- | --- |"]
    for case, group, r in rows:
        out.append(f"| {case} | {group} | {r['named']} of {r['facts']} | {r['claims']} | {r['likely']} | {r['seconds'] / 60:.1f} |" if r["done"]
                   else f"| {case} | {group} | not finished | | | |")
    for group in dict.fromkeys(g for _, g, _ in rows):
        done = [r for _, g, r in rows if g == group and r["done"]]
        out += ["", f"**{group}: {sum(r['named'] for r in done)} of {sum(r['facts'] for r in done)} facts, in {len(done)} finished cases.**"]
    out += ["", "## Missed", ""] + [f"- {case}: {fact}" for case, _, r in rows if r["done"] for fact in r["missed"]]
    out += ["", "In a case with no facts nothing bad happened. Read what it claimed there: likely may only mean that a thing was done, and it is a",
            "false alarm when the claim calls it an attack.", ""]
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--answers", type=Path, help="score the answers in this folder, and ask no model")
    parser.add_argument("--model", help="the model's name, or part of it, as the program that runs it says it")
    parser.add_argument("--set", choices=("all", "known", "unseen"), default="all")
    parser.add_argument("--cases", help="only these, with commas between")
    parser.add_argument("--port", default="8397")
    given = parser.parse_args(argv)
    if given.answers:
        return pasted(given.answers.resolve())
    if not given.model:
        parser.error("say which --model, or where the --answers are")
    want = [(case, name, truth) for name, of in cases().items() if given.set in ("all", name) for case, truth in of.items()]
    if given.cases:
        chosen = given.cases.split(",")
        want = [w for w in want if w[0] in chosen]
        missing = set(chosen) - {w[0] for w in want}
        if missing:
            print("No such case:", ", ".join(sorted(missing)), file=sys.stderr)
            return 2
    node = shutil.which("node")
    if not node:
        print("Node is not installed. Get version 20 or later from https://nodejs.org", file=sys.stderr)
        return 2
    folder = HERE / "results" / re.sub(r"[^\w.-]+", "-", given.model)
    folder.mkdir(parents=True, exist_ok=True)
    rows = []
    for number, (case, group, truth) in enumerate(want, 1):
        file = folder / f"{case}.txt"
        if not (file.is_file() and score(file.read_text(encoding="utf-8"), truth)["done"]):
            print(f"{number} of {len(want)}: {case} ...", flush=True)
            try:
                done = subprocess.run([node, str(HERE / "review.js"), case, given.model, given.port, sys.executable],
                                      stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=LONGEST, check=False)
                text = done.stdout.decode("utf-8", "replace")
            except subprocess.TimeoutExpired as e:
                text = (e.stdout or b"").decode("utf-8", "replace") + f"\nended failed: longer than {LONGEST} s"
            file.write_text(text, encoding="utf-8")
        text = file.read_text(encoding="utf-8")
        rows.append((case, group, score(text, truth)))
        (folder / "summary.md").write_text(table(given.model, rows), encoding="utf-8")
        r = rows[-1][2]
        print(f"   {r['named']} of {r['facts']} facts, {r['claims']} claims, {r['likely']} likely, {r['seconds']} s" if r["done"]
              else "   not finished: " + (text.strip().splitlines() or ["it said nothing"])[-1][:300], flush=True)
        if "No model like" in text or "did not start" in text:
            return 1
    print("\nThe table is in", folder / "summary.md")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
