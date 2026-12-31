"""The public lists that can be switched on and off in Settings.

``LISTS`` is what Settings shows: an id, a name and what switching it off does. ``RULES`` says which rules are only
there because of a list, so that those can be left out. Names a list added to a rule that was there before stay with
that rule. What is switched off is worked out when findings are asked for and changes nothing that was read, so
switching a list on again brings everything back. The local app keeps the choice in ``app_settings``, the website in
the browser. ``docs/worker.js`` gets the same tables from ``docs/patterns.js`` as ``lists``.
"""
from __future__ import annotations

import sqlite3

from . import pii, remote

LISTS = (
    ("attack", "MITRE ATT&CK",
     "The technique numbers on each finding, in the report and in the downloads. No finding depends on them."),
    ("signs", "Signs from public threat lists",
     "Findings that came from Sigma, Atomic Red Team and others, such as ransom notes, hidden accounts, commands that "
     "switch off protection, and commands on Linux and ESXi. The tool names those lists added to older findings stay."),
    ("drivers", "Known bad drivers, by hash",
     "On the website, the drivers in Amcache and Sysmon's log are compared with the hashes LOLDrivers lists. Off, a bad "
     "driver is only found by its name."),
    ("holes", "Programs with holes that are known to be used",
     "On the website, the versions of installed programs are held against CISA's catalogue of holes that attackers have "
     "used. Off, nothing is said of an old version. Which versions have each hole is from the National Vulnerability "
     "Database: this product uses the NVD API but is not endorsed or certified by the NVD."),
    ("remote", "Ordinary remote access software",
     f"The quiet findings that name {len(remote.TOOLS)} programs IT teams use, from LOLRMM. The remote tools intruders "
     "are known for are always looked for."),
    ("notes", "JWDFIR field notes",
     "The links to the notes under each \"?\", and the website's two look-up tools in the Toolkit. No finding depends on them."),
)
IDS = tuple(row[0] for row in LISTS)

# The rules in backend/artefacts.py and docs/worker.js that are only there because of a list. No rule is in two.
RULES = {
    "signs": (
        "ransom-note", "encrypted-files", "domain-map", "ticket-file", "double-ending", "borrowed-dll", "mock-windows",
        "ev-attack-service", "ev-attack-pipe", "ev-proxy", "ev-blind-command", "ev-defender-rule", "ev-driver",
        "ev-load-point", "ev-print-monitor", "ev-hidden-account", "ev-plain-passwords", "ev-weakened", "ev-records-off",
        # Linux and VMware ESXi. What docs/evidence/linux.js holds a command against (SIGNS) is from Sigma.
        "nix-tool-attack", "nix-tool-scan", "nix-tunnel", "nix-miner", "nix-rootkit", "esxi-backdoor",
        "ev-nix-reverse", "ev-nix-fetch-run", "ev-nix-coded", "ev-nix-miner", "ev-nix-tool", "ev-nix-wipe",
        "ev-nix-spawn", "ev-nix-tmp-run", "ev-nix-backdated",
        "ev-nix-logs", "ev-nix-history", "ev-nix-guard-off", "ev-nix-root", "ev-nix-account", "ev-nix-key",
        "ev-nix-stay", "ev-nix-module", "ev-nix-suid", "ev-nix-locked", "ev-nix-creds", "ev-nix-tunnel", "ev-nix-sent",
        "ev-esxi-stop", "ev-esxi-encrypt", "ev-esxi-wipe", "ev-esxi-snapshots", "ev-esxi-package",
        "ev-esxi-guard-off", "ev-esxi-open", "ev-esxi-list", "ev-nix-typed",
    ),
    "drivers": ("ev-driver-harmful", "ev-driver-weak"),
    "holes": ("ev-hole-inside", "ev-hole-reach", "ev-hole-open"),
    "remote": ("remote-other", "pf-remote-other", "ev-remote-other"),
}
_KEY = "threat_lists_off"


def table() -> dict:
    """What the website's page and its worker need."""
    return {"names": [list(row) for row in LISTS], "rules": {rule: name for name, rules in RULES.items() for rule in rules}}


def clean(ids: object) -> list[str]:
    """The ids that are lists, once each and in order."""
    wanted = set(x for x in ids if isinstance(x, str)) if isinstance(ids, (list, tuple, set)) else set()
    return [name for name in IDS if name in wanted]


def off(conn: sqlite3.Connection) -> list[str]:
    """The lists that are switched off. All are on until somebody says otherwise."""
    return clean(pii.get_setting(conn, _KEY))


def set_off(conn: sqlite3.Connection, ids: object) -> list[str]:
    pii.save_setting(conn, _KEY, clean(ids))
    return off(conn)


def settings(conn: sqlite3.Connection) -> list[dict]:
    """The rows Settings shows."""
    gone = off(conn)
    return [{"id": name, "name": title, "what": what, "on": name not in gone} for name, title, what in LISTS]


def left_out(gone: list[str]) -> frozenset[str]:
    """The rules that are not shown while ``gone`` are switched off."""
    return frozenset(rule for name in gone for rule in RULES.get(name, ()))


def silent(gone: list[str]) -> list[str]:
    """The names of the lists whose findings are missing, for the page and the report to say so."""
    return [title for name, title, _ in LISTS if name in gone and RULES.get(name)]
