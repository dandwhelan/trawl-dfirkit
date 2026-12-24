#!/usr/bin/env python3
"""Builds docs/fieldnotes.js, the index of the JWDFIR field notes that the Toolkit's "Field notes" tool searches.

The notes are the work of Joseph Williams, https://jwdfir.com, and are listed here with permission. The index holds
each record's name, the question it answers, where the record lives, and the address of the note itself. What the
record shows, how to check it and where that breaks down stay on the site: every row links to its note.

    python3 tools/field_notes.py <folder of saved pages>

The folder holds the pages as saved from the site: field-notes/<platform>/<topic>/ as
field-notes__<platform>__<topic>.html, and the question pages as field-notes__questions__<question>.html, and
the event reference as tools__windows-event-reference.html. Nothing is fetched from here. Standard library only.
"""
from __future__ import annotations

import html
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SITE = "https://jwdfir.com/field-notes/"
OUTPUT = ROOT / "docs" / "fieldnotes.js"
PLATFORMS = {"windows": "Windows", "linux": "Linux", "macos": "macOS", "m365": "Microsoft 365", "azure": "Azure", "aws": "AWS",
             "gcp": "Google Cloud", "gws": "Google Workspace", "okta": "Okta", "esxi": "VMware ESXi", "edge": "Edge appliances",
             "ios": "iOS", "android": "Android"}


def plain(markup: str) -> str:
    return html.unescape(re.sub(r"<[^>]+>", "", markup)).strip()


def title_of(page: str) -> str:
    return plain(re.search(r"<h1[^>]*>(.*?)</h1>", page, re.S)[1]).split(":")[0].strip()


def questions(folder: Path) -> tuple[dict, dict, dict]:
    """The site's questions: their titles, the records that answer each, and what each record is evidence of."""
    titles, asked, proves = {}, {}, {}
    for path in sorted(folder.glob("field-notes__questions__*.html")):
        slug, page = path.stem.split("__")[2], path.read_text(encoding="utf-8")
        rows = [(m[1], m[2]) for m in re.finditer(r'<tr[^>]*>\s*<t[dh][^>]*><a href="#([^"]+)".*?</t[dh]>\s*<td[^>]*>(.*?)</td>', page, re.S)]
        if not rows:
            continue
        titles[slug] = plain(re.search(r"<h1[^>]*>(.*?)</h1>", page, re.S)[1])
        for note, label in rows:
            asked.setdefault(note, []).append(slug)
            proves[note] = ", ".join(x for x in (plain(p) for p in re.split(r"</span>", label)) if x)
    return titles, asked, proves


# How the reference's tables are named here.
CODES = {"Look up an event ID": "Event number", "Logon types": "Sign-in type", "NTSTATUS codes": "Sign-in error", "Kerberos result codes": "Kerberos result",
         "Ticket encryption types": "Ticket encryption", "Kerberos pre-authentication types": "Kerberos sign-in method", "Insertion strings": "Code inside an event"}


def codes(folder: Path) -> list:
    """The event reference: kind, code, name, what it means and, for an event, its log as Event Viewer names it."""
    page, rows, kind = (folder / "tools__windows-event-reference.html").read_text(encoding="utf-8"), [], ""
    for m in re.finditer(r"<h[23][^>]*>(.*?)</h[23]>|<tr[^>]*>(.*?)</tr>", page, re.S):
        if m[1]:
            kind = CODES.get(plain(m[1]), "")
            continue
        cells = re.findall(r"<td[^>]*>(.*?)</td>|<th scope=\"row\"[^>]*>(.*?)</th>", m[2], re.S)
        cells = [a or b for a, b in cells]
        if not kind or len(cells) < 2:
            continue
        if kind == "Event number":
            code, log, event, why = (plain(c) for c in cells[:4])
            rows.append([kind, code, event, why, re.sub(r" \(.*\)$", "", log)])
        else:
            name, _, rest = cells[1].partition("</span>") if "<span" in cells[1] else ("", "", cells[1])
            name, rest = plain(name), plain(rest)
            rows.append([kind, plain(cells[0]), name or rest, rest if name else "", ""])
    return rows


def notes(folder: Path) -> tuple[dict, dict, list]:
    platforms, topics, rows = {}, {}, {}
    for path in sorted(folder.glob("field-notes__*__*.html")):
        platform, topic = path.stem.split("__")[1:3]
        if platform == "questions":
            continue
        page = path.read_text(encoding="utf-8")
        sections = re.findall(r'<section class="ft-note" id="([^"]+)".*?</section>', page, re.S)
        if not sections:
            continue
        platforms[platform] = PLATFORMS.get(platform, platform)
        topics[f"{platform}/{topic}"] = title_of(page)
        for m in re.finditer(r'<section class="ft-note" id="([^"]+)".*?</section>', page, re.S):
            body, note = m[0], m[1]
            row = rows.setdefault(note, {"id": note, "in": []})
            row["in"].append(f"{platform}/{topic}")
            if "name" in row:
                continue
            row["name"] = plain(re.search(r"<h2[^>]*>(.*?)</h2>", body, re.S)[1])
            row["ask"] = plain(re.search(r'<p class="ft-q">(.*?)</p>', body, re.S)[1])
            where = re.search(r"<h3>[^<]*</h3>\s*<pre[^>]*><code>(.*?)</code>", body, re.S)
            row["where"] = plain(where[1]) if where else ""
    return platforms, topics, list(rows.values())


def build(folder: Path) -> str:
    platforms, topics, rows = notes(folder)
    titles, asked, proves = questions(folder)
    for row in rows:
        if row["id"] in asked:
            row["answers"], row["proves"] = asked[row["id"]], proves[row["id"]]
    lines = ",\n".join("  " + json.dumps(row, ensure_ascii=False) for row in rows)
    return ("// Generated by tools/field_notes.py from the JWDFIR field notes by Joseph Williams, https://jwdfir.com, with permission.\n"
            "// Each row is one record: its name, the question it answers, where it lives and the notes it is in.\n"
            '"use strict";\nwindow.TRAWL_NOTES = { site: ' + json.dumps(SITE) + ",\n platforms: " + json.dumps(platforms, ensure_ascii=False)
            + ",\n topics: " + json.dumps(topics, ensure_ascii=False) + ",\n questions: " + json.dumps(titles, ensure_ascii=False) + ",\n rows: [\n" + lines + "\n],\n codesAt: \"https://jwdfir.com/tools/windows-event-reference/\",\n codes: [\n"
            + ",\n".join("  " + json.dumps(row, ensure_ascii=False) for row in codes(folder)) + "\n] };\n")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    OUTPUT.write_text(build(Path(sys.argv[1])), encoding="utf-8")
    print(f"Wrote {OUTPUT.relative_to(ROOT)}, {OUTPUT.stat().st_size:,} bytes")
