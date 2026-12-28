"""Investigate: files whose name and place say something about what happened.

A listing gives names, sizes and times, never contents. So each rule here is a
file an investigator would want to know is there, with what its times mean and
what it cannot show. Rules are grouped under six questions.

A rule matches on the lower-cased name and folder:

* ``names``: the whole name is one of these, or
* ``starts`` and ``ends``: it starts with one and ends with one (either may be
  left out). A rule with none of the three takes every file in its folders.
* ``where``: folders it must be in. ``under/a/b`` is that folder at any depth
  and everything below it, ``in/a/b`` is files directly in it, ``*`` stands for
  any run of characters in one folder name and ``in/`` is the top of the drive.
* ``outside``: folders, written the same way, that it must not be in.
* ``skip``: names it does not mean. In one with ``?``, each ``?`` is one letter or digit, and only a file of a
  kilobyte or less is meant: a name alone is easy to copy.
* ``places``: for a name too plain to mean anything by itself, the ends of the paths where it does.

A copy of a Windows drive kept inside a user's folder (a collection, a backup, a
lab) has every one of these files too. They say nothing about this machine, so a
rule with ``where`` passes them by and the ``copy`` check reports the copy once.

``calm`` (see ``CALM``) is the reason a finding looks ordinary. It is still a
finding: the page folds it away with the reason beside it.

``tools/build_static.py`` puts ``table()`` in ``docs/patterns.js`` and ``spot``
in ``docs/worker.js`` mirrors ``Spotter``, so change both.
"""
from __future__ import annotations

import calendar
import re
from collections import defaultdict

from . import attack, remote

# The most findings kept for one rule. The newest are kept.
CAP = 200
# How many of the other files in one finding are named with it.
NAMES = 60

QUESTIONS = [
    ("ran", "Tools that ran", "Was anything run or left here that should not have been?"),
    ("left", "Left the network", "Could data have been taken off this machine?"),
    ("remote", "Remote access", "Did someone reach this machine, or leave it, by remote control?"),
    ("persist", "Persistence", "Was anything set up to start again by itself?"),
    ("devices", "Devices and drives", "Were other drives or shares used?"),
    ("creds", "Passwords and keys", "Which passwords, sessions and keys were within reach?"),
    ("traces", "Logs and traces", "What records are left, and was anything cleared?"),
]

_PREFETCH = ("under/windows/prefetch",)
_RUN_TIMES = ("First run", "Last run")
_PROGRAMS = (".exe", ".dll", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta", ".scr", ".com")
_LOGS = ("under/windows/system32/winevt/logs",)
_NOT_RUN = "That it ran, or that the file is what its name says. A renamed tool is not found this way."
_PREFETCH_CANNOT = ("What the program did or who ran it. Windows keeps about 1,024 Prefetch files and drops "
                    "the oldest, and servers usually keep none.")
_PECMD = "Parse the Prefetch folder with PECmd for the run count and the last eight run times."
_HASH = "Collect the file and check its hash. Look for a Prefetch file and an Amcache entry with the same name."
_WHOSE = ("Ask who installed it and when, and whether the account or server it reports to is the company's own. An "
          "intruder likes a tool the company already has, because nobody looks twice at it. One the IT team does not "
          "know comes first.")
_EVTX = "Collect the log and read it with EvtxECmd or Event Viewer."
_CHROMIUM = ("under/google/chrome/user data", "under/microsoft/edge/user data",
             "under/bravesoftware/brave-browser/user data")
_FIREFOX = ("under/mozilla/firefox", "under/.mozilla/firefox")
_OPENED = ("Created", "Last changed")
_PAGES = (".aspx", ".ashx", ".asmx", ".asp", ".php", ".jsp", ".jspx", ".cfm")
_NOT_TAKEN = ("That it was read or copied. Last opened is only the latest time, Windows often does not keep it "
              "up to date, and the browser itself opens the file all day.")


# What a person would open to read. A name that also says it is a set-up program, or has a version, is a program's own.
LURE = (r"\\(?![^\\]*(?:set-?up|install|updat|portable|generat|convert|builder|maker|manager|x64|x86|win(?:32|64)|\d+\.\d+\.\d+))"
        r"(?:[^\\]*[^a-z\\])?(?:e-?)?(?:invit(?:e|es|ation|ations|ee)?|invt|rsvp"
        r"|e-?cards?|payslips?|remittance|statements?|statmts?|invoices?|agreements?|contracts?|resume|voice-?mail|purchase[-_ ]?orders?"
        r"|tax[-_ ]?(?:forms?|returns?|documents?|refund)|reference[-_ ]?letter[a-z_ -]*)(?:[^a-z\\][^\\]*)?\.[a-z]+$")
# A folder named with a short jumble, such as 72q1o6 and a1b2c3d4: letters and digits that take turns at least twice each way.
# Or ten letters and digits of a hexadecimal number, in a profile or a temporary folder, with a program named in small letters.
JUMBLE = (r"(?:^|\\)(?:programdata|program files(?: \(x86\))?|users\\public|appdata\\(?:roaming|local))\\(?![^\\]*(?:x64|x86|win\d|v\d))(?=[a-z0-9]{6,12}\\)(?:(?:\d+[a-z]+){2,}\d+|(?:[a-z]+\d+){3,}[a-z]*|(?:\d+[a-z]+){3,})\\[^\\]+$"
          r"|(?:^|\\)users\\[^\\]+\\(?:appdata\\local\\temp\\)?(?=\d*[a-f])(?=[a-f]*\d)[0-9a-f]{10}\\[a-z]{5,8}\.exe$"
          r"|\\windows\\temp\\(?=\d*[a-f])(?=[a-f]*\d)[0-9a-f]{10}\\[a-z]{5,8}\.exe$")
NOTE = (r"\\(?=[^\\]*(?:read[-_ ]?(?:me|this)|how[-_ ]?to|instructions?|restore|recover))"
        r"(?=[^\\]*(?:!!![^\\]*do[-_ ]?not|hacked|encrypted|decrypt|unlock[-_ ]?(?:my|your|files)|(?:restore|recover)[-_ ]?(?:my|your)?[-_ ]?(?:files|data)|ransom))[^\\]{6,80}$")


# Parts of Linux that a program of an intruder is often named after. The first are parts of the kernel and never files.
_POSED = ("kworker", "ksoftirqd", "kthreadd")
_POSED_WHOLE = ("kswapd0", "kdevtmpfs", "khugepaged", "systemd", "systemd-logind", "systemd-journald", "systemd-udevd", "systemd-resolved",
                "systemd-networkd", "systemd-timesyncd", "dbus-daemon", "sshd", "crond", "cron", "rsyslogd", "syslogd", "agetty", "auditd", "polkitd")
# Endings that say a file is no program, whatever its rights are.
_NOT_RUN = (r"(?:txt|log|conf|cfg|cnf|ini|json|ya?ml|xml|html?|css|md|csv|sql|pem|key|crt|cer|pid|lock|sock|tmp|bak|old|orig|save|sample|example"
            r"|rpm(?:new|save)|dpkg-\w+|t?gz|xz|bz2|zst|zip|tar|rpm|deb|jar|war|iso|jpe?g|png|gif|svg|pdf|docx?|xlsx?)")


# Ransomware adds its ending to a whole name: "plan.docx.lynx". The web browser Lynx has a "keymap.lynx" of its own, so
# when no file has an ending in front of that one, nothing here was encrypted.
_ONLY_LYNX = re.compile(r"^[^.]+\.lynx$")


def _rule(id: str, question: str, title: str, shows: str, cannot: str, next: str, *, names=(), starts=(), ends=(),
          where=(), outside=(), skip=(), skip_max=1025, skip_where=(), min_size=0, check="", like="", weight=1, clock="modified", many=False,
          times=("Created", "Last changed"), system="windows", expect=False, needs_folder=False, pack=0, places=None) -> dict:
    return {"id": id, "question": question, "title": title, "shows": shows, "cannot": cannot, "next": next,
            "names": list(names), "starts": list(starts), "ends": list(ends), "where": list(where),
            "outside": list(outside), "skip": list(skip), "skip_max": skip_max, "skip_where": list(skip_where),
            "min_size": min_size, "check": check, "weight": weight,
            # A regular expression that the whole path has to match as well, in small letters.
            "like": like,
            "clock": clock, "many": many, "times": list(times), "system": system, "expect": expect,
            # A record that gives a name and no folder says nothing for this rule.
            "needs_folder": needs_folder,
            # This many findings under one folder are one finding: something was unpacked there.
            "pack": pack,
            # A plain name in ``names``, and the only places it counts in.
            "places": places or {}}


def _ran(*programs: str) -> list[str]:
    """Prefetch names start with the program's name and a dash."""
    return [p + "-" for p in programs]


# The machine's own folders: straight in the drive, or in a copy of one that has a name of its own ("[root]", "srv01").
_IN_SYSTEM = r"^(?:(?!(?:usr|opt|home|srv|var|mnt|media|root|tmp|snap|lib|proc|sys|run|data)\\)[^\\]{1,60}\\)?"
# Folders that begin with a dot and that packages do put there: links by build number, version control, a package's own checks.
_HONEST_HIDDEN = (r"build-id|dwz|git[\w-]*|svn|hg|bzr|bin|libs|cache|config|local|java|systemprefs|udev|initramfs|static|mount|deps|objs|tmp_versions|pkg|"
                  r"circleci|husky|vscode[\w-]*|idea|npm[\w-]*|yarn[\w-]*|venv|tox|nyc_output|storybook|travis|azure[\w-]*|devcontainer|changeset|nuget|cargo|"
                  r"x11-unix|ice-unix|font-unix|xim-unix|test-unix|snapshots|autorelabel|updated|pwd\.lock|etckeeper|orig|wh\.[^\\]*|gnupg|mozilla|dotnet|store-metadata|installed-tests")

RULES = [
    # ------------------------------------------------------------ tools that ran
    _rule("tool-attack", "ran", "Attack or password-theft tool, by name",
          "A file with the name of a known tool is, or was, on this drive. Created is usually when it arrived.",
          _NOT_RUN, _HASH, weight=3, clock="created",
          names=("mimikatz.exe", "mimilib.dll", "mimidrv.sys", "rubeus.exe", "sharphound.exe", "sharphound.ps1",
                 "lazagne.exe", "nanodump.exe", "pypykatz.exe", "procdump.exe", "procdump64.exe", "adfind.exe",
                 "powerview.ps1", "invoke-mimikatz.ps1", "seatbelt.exe", "winpeas.exe", "winpeasx64.exe",
                 "kerbrute.exe", "secretsdump.exe", "nc.exe", "ncat.exe", "bloodhound.exe", "azurehound.exe",
                 "safetykatz.exe", "bettersafetykatz.exe", "sharpkatz.exe", "sharpdump.exe", "sharpchrome.exe",
                 "sharpdpapi.exe", "snaffler.exe", "certify.exe", "inveigh.exe", "netexec.exe", "nxc.exe",
                 "crackmapexec.exe", "veeam-get-creds.ps1", "veeamhax.exe", "webbrowserpassview.exe", "chromepass.exe",
                 "netpass.exe", "mailpv.exe", "rdpv.exe", "vncpassview.exe", "wirelesskeyview.exe", "passwordfox.exe",
                 "ladon.exe", "gt_net.exe",
                 "adrecon.ps1", "powersploit.psm1",
                 # Seen with ransomware crews and in public intrusion reports (see THREAT-DATA.md).
                 "certipy.exe", "sharpview.exe", "sharpgpoabuse.exe", "manspider.exe", "taskhound.exe",
                 "gosecretsdump.exe", "donpapi.exe", "dumpbrowsersecrets.exe", "sessiongopher.ps1", "keethief.ps1",
                 "sharphound.zip", "kslkatz.exe", "ksldump.exe", "pplblade.exe", "handlekatz.exe", "dumpert.exe",
                 "pwdump.exe", "pwdump7.exe", "pwdump8.exe", "fgdump.exe", "gsecdump.exe", "wce.exe", "cachedump64.exe",
                 "bulletspassview.exe", "dialupass.exe", "extpassword.exe", "iepv.exe", "operapassview.exe",
                 "routerpassview.exe", "sniffpass.exe", "mspass.exe", "pspv.exe", "credentialsfileview.exe",
                 "get-veeamcreds.ps1", "zerologon.exe", "nopac.exe", "petitpotam.exe",
                 "juicypotato.exe", "juicypotatong.exe", "sweetpotato.exe", "printspoofer.exe", "printspoofer64.exe",
                 "godpotato.exe", "godpotato-net4.exe", "sigmapotato.exe", "deadpotato.exe", "badpotato.exe",
                 "roguepotato.exe", "rasmanpotato.exe", "efspotato.exe", "sharpefspotato.exe", "localpotato.exe",
                 "rottenpotato.exe", "rottenpotatong.exe", "hotpotato.exe", "coercedpotato.exe", "genericpotato.exe",
                 "petitpotato.exe", "rustpotato.exe", "multipotato.exe", "printnotifypotato.exe", "fscan.exe", "fscan64.exe", "powercat.ps1", "tinymet.exe", "invoke-kerberoast.ps1",
                 "invoke-sharefinder.ps1", "invoke-smbexec.ps1", "invoke-wmiexec.ps1", "invoke-tater.ps1", "winpwnage.exe", "powerup.ps1",
                 "privesccheck.ps1", "group3r.exe", "krbrelayup.exe", "whisker.exe", "adfsdump.exe")),
    _rule("tool-blind", "traces", "Tool for switching off security software, by name",
          "A tool made to stop, blind or remove virus protection is, or was, on this drive. Ransomware crews run "
          "one of these just before the attack itself.",
          _NOT_RUN + " A few are sold as clean-up tools and used by enthusiasts.", _HASH, weight=3, clock="created",
          names=("dcontrol.exe", "defendercontrol.exe", "defender control.exe", "powertool64.exe", "powertool.exe",
                 "pchunter64.exe", "pchunter32.exe", "gmer.exe", "hrsword.exe", "tdsskiller.exe", "powerrun.exe",
                 "powerrun_x64.exe", "nsudo.exe", "nsudolg.exe", "backstab.exe", "edrsandblast.exe", "ydark.exe",
                 "kdu.exe", "aukill.exe", "terminator.exe", "realblindingedr.exe", "edrstartuphinder.exe", "s4killer.exe",
                 "truesightkiller.exe", "edrsilencer.exe", "edr-freeze.exe", "defendnot.exe", "defendnot-loader.exe",
                 "no-defender-loader.exe", "phantomkiller.exe", "poisonkiller.exe")),
    _rule("driver-abuse", "traces", "Driver that attackers bring with them, by name",
          "A signed driver with a known weakness. Attackers load one to switch off security software from inside "
          "Windows. Many also belong to overclocking and hardware tools.",
          "That it was loaded, or by whom. The name alone does not say which version it is.",
          "Look for a service of the same name in System event 7045, and check the file's hash on loldrivers.io.",
          weight=2, clock="created",
          names=("rtcore64.sys", "rtcore32.sys", "gdrv.sys", "zam64.sys", "zamguard64.sys", "truesight.sys",
                 "rwdrv.sys", "hlpdrv.sys", "throttlestop.sys", "throttleblood.sys", "rentdrv2.sys", "nseckrnl.sys",
                 "dbutil_2_3.sys", "aswarpot.sys", "mhyprot2.sys", "mhyprot3.sys", "kprocesshacker.sys",
                 "wsftprm.sys", "viragt64.sys", "iqvw64e.sys", "winring0x64.sys", "capcom.sys", "gamedriverx64.sys",
                 "stpm_old.sys", "stpm_new.sys", "googleapiutil64.sys",
                 # LOLDrivers' entries that name an attack, 2025 and 2026. Left out: names that real virus protection
                 # uses for a driver it loads every day, such as csagent.sys, cyvrlpc.sys and ksld.sys.
                 "amsdk.sys", "wamsdk.sys", "hwauidoos2ec.sys", "hnos2ec.sys", "monprocessex.sys", "bootrepair.sys",
                 "imfforcedelete.sys", "360netmon.sys", "360netmon_wfp.sys", "ktapi.sys", "iodrv.sys", "xhunter1.sys",
                 "enportv.sys", "tdevflt.sys", "isodrivep64.sys", "poisonx.sys", "gofly64.sys", "bdapiutil.sys",
                 "bdapiutil64.sys", "k7rkscan.sys", "thelper.sys", "rspot.sys", "stprocessmonitor.sys",
                 "processmonitordriver.sys", "pdfwkrnl.sys", "hwrwdrv.sys", "tfsysmon.sys", "tpwsav.sys", "biontdrv.sys",
                 "probmon.sys", "ktgn.sys", "ktes.sys", "msqpq.sys", "burntcigar.sys", "avkiller.sys",
                 "echo_driver.sys", "churchill_driver.sys", "crazyhunter.sys")),
    _rule("tool-scan", "ran", "Network scanning tool, by name",
          "A scanner used to find other machines and open shares is, or was, on this drive.",
          _NOT_RUN + " IT staff use these tools too.", _HASH, weight=3, clock="created",
          names=("advanced_ip_scanner.exe", "advanced_port_scanner.exe", "netscan.exe", "netscan64.exe", "nmap.exe",
                 "masscan.exe", "ipscan.exe", "rustscan.exe", "nbtscan.exe", "sharpshares.exe", "adexplorer.exe",
                 "adexplorer64.exe", "pingcastle.exe"),
          starts=("advanced_ip_scanner_", "advanced_port_scanner_"), ends=(".exe",)),
    _rule("tool-psexec", "ran", "PsExec or a tool like it",
          "PSEXESVC.exe in the Windows folder means PsExec was used against this machine from another one. "
          "PsExec.exe means it was on hand to be run from here.",
          "Which machine it came from or what it ran. IT staff use PsExec too.",
          "Read System event 7045 for the PSEXESVC service and Security event 4624 around the same time.",
          weight=3, clock="created", names=("psexec.exe", "psexec64.exe", "psexesvc.exe", "paexec.exe", "remcomsvc.exe",
                                             "remcom.exe", "csexec.exe", "csexecsvc.exe", "smbexec.exe", "wmiexec.exe",
                                             "atexec.exe", "smbexec.py", "wmiexec.py", "atexec.py", "psexec.py",
                                             "dcomexec.py")),
    _rule("pf-attack", "ran", "A known attack tool ran (Prefetch)",
          "Windows wrote a Prefetch file for a program with a known tool's name, so it ran on this machine.",
          _PREFETCH_CANNOT, _PECMD, weight=3, clock="created", times=_RUN_TIMES, where=_PREFETCH, ends=(".pf",),
          starts=_ran("mimikatz.exe", "rubeus.exe", "sharphound.exe", "lazagne.exe", "procdump.exe", "procdump64.exe",
                      "nanodump.exe", "adfind.exe", "psexec.exe", "psexec64.exe", "psexesvc.exe", "paexec.exe",
                      "advanced_ip_scanner.exe", "advanced_port_scanner.exe", "netscan.exe", "nmap.exe",
                      "masscan.exe", "ipscan.exe", "seatbelt.exe", "winpeas.exe", "kerbrute.exe", "netscan64.exe",
                      "rustscan.exe", "nbtscan.exe", "snaffler.exe", "sharpshares.exe", "azurehound.exe", "nxc.exe",
                      "netexec.exe", "crackmapexec.exe", "dcontrol.exe", "pchunter64.exe", "powertool64.exe",
                      "gmer.exe", "tdsskiller.exe", "backstab.exe", "edrsandblast.exe", "certify.exe", "certipy.exe",
                      "sharpview.exe", "fscan.exe", "gosecretsdump.exe", "printspoofer.exe",
                      "godpotato.exe", "juicypotatong.exe", "edrsilencer.exe", "defendnot-loader.exe", "manspider.exe")),
    _rule("pf-recon", "ran", "Commands used to look around ran (Prefetch)",
          "Built-in commands that show who is signed in, the domain and the machine ran here. "
          "Several first run within minutes of each other is a common early step of an intrusion.",
          _PREFETCH_CANNOT + " Administrators run these too.", _PECMD, weight=2, clock="created", times=_RUN_TIMES,
          where=_PREFETCH, ends=(".pf",),
          starts=_ran("whoami.exe", "nltest.exe", "systeminfo.exe", "quser.exe", "qwinsta.exe", "dsquery.exe",
                      "csvde.exe", "ldifde.exe")),
    _rule("pf-paste", "ran", "Programs that copy-and-paste attacks start (Prefetch)",
          "In a ClickFix or CrashFix attack the user is talked into pasting a command, which starts one of these: "
          "mshta, finger (sometimes copied to ct.exe), wscript, cscript, pythonw, certutil, bitsadmin or regsvr32. "
          "A first run close to the other findings is worth following up.",
          _PREFETCH_CANNOT + " Some of these also run in ordinary use.",
          _PECMD + " The pasted command itself is in RunMRU in the user's NTUSER.DAT.", weight=2, clock="created",
          times=_RUN_TIMES, where=_PREFETCH, ends=(".pf",),
          starts=_ran("mshta.exe", "finger.exe", "ct.exe", "wscript.exe", "cscript.exe", "pythonw.exe",
                      "certutil.exe", "bitsadmin.exe", "regsvr32.exe")),
    _rule("pf-shell", "ran", "Command shells ran (Prefetch)",
          "PowerShell and the command prompt ran. Last run shows the latest use of each.",
          _PREFETCH_CANNOT + " Windows runs these itself, so only the times help.", _PECMD, times=_RUN_TIMES,
          where=_PREFETCH, ends=(".pf",), starts=_ran("powershell.exe", "pwsh.exe", "cmd.exe")),
    _rule("finger-copy", "ran", "ct.exe, a renamed copy of finger.exe",
          "CrashFix copies the Windows finger program to ct.exe in the user's temporary folder and uses it "
          "to fetch the next command.",
          "That this ct.exe is that copy: check its hash against finger.exe.", _HASH, weight=3, clock="created",
          names=("ct.exe",), where=("under/users/*/appdata",)),
    _rule("temp-scripts", "ran", "Script in a user's temporary folder",
          "A script written straight into the temporary folder. Pasted commands often save their next stage here.",
          "That it ran or is harmful. Installers write scripts here too.",
          "Collect it and read it.", weight=2, clock="created", skip=("__psscriptpolicytest_????????.???.ps1", "__psscriptpolicytest_????????.???.psm1"),
          ends=(".ps1", ".hta", ".vbs", ".js", ".bat", ".cmd"), where=("in/users/*/appdata/local/temp",)),
    _rule("portable-python", "ran", "Python kept inside a user's profile",
          "A copy of Python in a user's own folders, not an installed one. CrashFix unpacks a portable Python "
          "to run its remote access tool with pythonw.exe.",
          "That it is harmful: developers and some programs do the same.",
          "Look at what sits beside it, and check Prefetch for PYTHONW.EXE.", weight=2, clock="created",
          names=("pythonw.exe",), where=("under/users/*/appdata", "under/users/*/downloads", "under/users/public"),
          outside=("under/appdata/local/programs/python", "under/microsoft/windowsapps")),
    _rule("prefetch", "ran", "Prefetch files",
          "One file for each program that ran. Created is about the first run and last changed the latest, "
          "so the newest ones show what ran most recently.",
          _PREFETCH_CANNOT, _PECMD, many=True, times=_RUN_TIMES, where=_PREFETCH, ends=(".pf",)),
    _rule("amcache", "ran", "Amcache (programs seen on this machine)",
          "A record of programs that were present or ran, with each one's path, first-seen time and SHA-1 hash.",
          "That a program ran: some entries are only programs Windows noticed. Its own time changes often.",
          "Parse Amcache.hve with AmcacheParser and look up the hashes.", expect=True,
          names=("amcache.hve",), where=("in/windows/appcompat/programs",)),
    _rule("ps-history", "ran", "PowerShell command history",
          "The commands this user typed into PowerShell, oldest first. Last changed is the last command.",
          "When each earlier command ran, or anything run from a script.",
          "Collect the file and read it. Look for downloads, encoded commands and tools started from odd folders.",
          weight=2, names=("consolehost_history.txt",)),
    _rule("ps-logs", "ran", "PowerShell logs",
          "Script text and commands, where logging was on (events 4103 and 4104).",
          "Anything if script block logging was off, which is the default.", _EVTX, many=True, where=_LOGS,
          names=("microsoft-windows-powershell%4operational.evtx", "windows powershell.evtx")),
    _rule("user-hives", "ran", "User registry files",
          "Each user's recently opened files, programs started from the desktop, typed paths and opened folders.",
          "Anything without parsing. Last changed is only the last time Windows wrote to the file.",
          "Collect NTUSER.DAT and UsrClass.dat with their .LOG files and parse with RECmd or Registry Explorer.",
          many=True, names=("ntuser.dat", "usrclass.dat"), where=("under/users", "under/documents and settings")),
    _rule("system-hives", "ran", "System registry files",
          "Services, installed programs, USB devices, network history and the program compatibility cache.",
          "Anything without parsing. Last changed is only the last time Windows wrote to the file.",
          "Collect SYSTEM, SOFTWARE, SAM and SECURITY with their .LOG files and parse with RECmd.",
          many=True, expect=True, names=("system", "software", "sam", "security"), where=("in/windows/system32/config",)),
    _rule("activity", "ran", "Windows activity history",
          "Programs used and files opened by this user over about the last 30 days.",
          "Anything on machines where activity history was switched off.",
          "Parse ActivitiesCache.db with WxTCmd.", names=("activitiescache.db",)),
    _rule("pca", "ran", "Program launch list (Windows 11)",
          "Programs started from the desktop, each with its last run time.",
          "Programs started by services or other programs.", "Collect the file. It is plain text.",
          names=("pcaapplaunchdic.txt", "pcageneraldb0.txt"), where=("in/windows/appcompat/pca",)),
    _rule("sysmon", "ran", "Sysmon log",
          "Sysmon is installed, so every program start, network connection and file creation may be logged.",
          "Anything from before the log's first record.", _EVTX, where=_LOGS,
          names=("microsoft-windows-sysmon%4operational.evtx",)),
    _rule("odd-program", "ran", "Program in a folder programs do not normally run from",
          "A program or script sits in a shared, temporary or data folder. Intruders use these folders "
          "because any account can write to them.",
          "That it is harmful. Installers and updaters leave files in some of these folders too.",
          "Collect the file and check its hash. Compare its created time with the other findings.",
          weight=2, clock="created", ends=_PROGRAMS + (".jar", ".pyw", ".pyz", ".a3x"),
          skip=("__psscriptpolicytest_????????.???.ps1", "__psscriptpolicytest_????????.???.psm1"),
          skip_max=200,
          skip_where=(r"^(?:[a-z]:\\)?(?:windows|users\\[^\\]+\\appdata\\local)\\temp$",),
          where=("under/users/public", "under/perflogs", "in/programdata", "in/windows/temp", "in/windows/tasks",
                 "in/users/*/appdata/roaming", "under/windows/system32/spool/drivers/color", "in/windows/debug", "in/windows/fonts",
                 "in/windows/media", "in/windows/system32/config")),
    _rule("lookalike", "ran", "Program named to look like part of Windows",
          "The name is a near miss of a real Windows program, such as svhost.exe for svchost.exe.",
          "That it ran.", _HASH, weight=3, clock="created",
          names=("svhost.exe", "scvhost.exe", "svch0st.exe", "svchosts.exe", "lsasss.exe", "lsas.exe", "lssas.exe",
                 "csrs.exe", "cssrs.exe", "exp1orer.exe", "explore.exe", "winlogin.exe", "rundl32.exe",
                 "rund1l32.exe", "services32.exe", "taskhosts.exe", "svchost32.exe", "schost.exe", "sihosts.exe",
                 "lsassa.exe", "svvhost.exe", "chost.exe")),
    _rule("misplaced", "ran", "Windows system program outside the Windows folder",
          "A file with the name of a core Windows program is somewhere other than the Windows folder. "
          "The real ones only run from there.",
          "That it is harmful: a copy kept for a legitimate reason looks the same.", _HASH, weight=3, clock="created",
          names=("svchost.exe", "lsass.exe", "csrss.exe", "smss.exe", "winlogon.exe", "services.exe", "spoolsv.exe",
                 "taskhostw.exe", "wininit.exe", "dllhost.exe", "conhost.exe", "rundll32.exe", "consent.exe",
                 "bitsadmin.exe", "osk.exe", "utilman.exe", "sethc.exe", "wmiprvse.exe", "taskhost.exe", "dwm.exe", "sihost.exe",
                 "runtimebroker.exe", "fontdrvhost.exe", "userinit.exe", "logonui.exe", "ctfmon.exe", "searchindexer.exe"),
          outside=("under/windows", "under/*windows*", "under/winnt"), needs_folder=True),
    _rule("misplaced-inside", "ran", "Windows system program in the wrong part of the Windows folder",
          "A file with the name of a core Windows program is in the Windows folder, but not where Windows keeps it. The real "
          "ones are in System32. Intruders put theirs one folder up, where the path still looks right at a glance.",
          "That it is harmful, or that it ran.", _HASH, weight=3, clock="created",
          names=("svchost.exe", "lsass.exe", "csrss.exe", "smss.exe", "winlogon.exe", "services.exe", "spoolsv.exe",
                 "taskhostw.exe", "wininit.exe", "dllhost.exe", "conhost.exe", "rundll32.exe", "consent.exe",
                 "bitsadmin.exe", "osk.exe", "utilman.exe", "sethc.exe", "wmiprvse.exe", "taskhost.exe", "dwm.exe", "sihost.exe",
                 "runtimebroker.exe", "fontdrvhost.exe", "userinit.exe", "logonui.exe", "ctfmon.exe", "searchindexer.exe"),
          where=("in/windows", "in/windows/temp", "in/windows/tasks", "in/windows/debug", "in/windows/fonts", "in/windows/help",
                 "in/windows/inf", "in/windows/system")),
    _rule("guard-misplaced", "ran", "Microsoft Defender's own program outside its folder",
          "A file with the name of a program of Microsoft Defender is somewhere Defender does not keep it. Intruders use "
          "the name because everybody expects to see it, or bring the real one along to load a harmful file beside it.",
          "That it is harmful: a copy kept on purpose looks the same.", _HASH, weight=3, clock="created",
          names=("msmpeng.exe", "nissrv.exe", "mpcmdrun.exe", "mpdefendercoreservice.exe"),
          outside=("under/windows", "under/*windows*", "under/windows defender", "under/microsoft security client",
                   "under/windows defender advanced threat protection"), needs_folder=True),
    _rule("sysvol-program", "persist", "Program in the folder every computer of the domain reads",
          "SYSVOL is copied to every domain controller, and any account in the domain can read it. Ransomware crews put "
          "their program there and have a Group Policy or a task start it on every computer.",
          "That it is harmful. Some administrators keep small programs for sign-in scripts here.",
          "Check the file's hash and who put it there. Look for a policy, a task or a sign-in script that names it.",
          weight=2, clock="created", ends=(".exe", ".dll", ".sys", ".scr", ".msi"),
          where=("under/sysvol/*/scripts", "under/sysvol/*/policies", "under/sysvol/*/*/scripts", "under/sysvol/*/*/policies",
                 "under/sysvol_dfsr/*/scripts", "under/sysvol_dfsr/*/policies")),
    _rule("carried-runtime", "ran", "Node or Python carried into a folder for data",
          "A copy of Node or Python in a folder that every account shares, or in the system account's own profile. "
          "Intruders bring one so that their script runs where nothing is installed.",
          "That it is harmful. A few programs bring their own copy and keep it here.",
          "Look at the scripts beside it, and for a task, a service or a sign-in entry that starts it.",
          weight=2, clock="created", names=("node.exe", "python.exe", "pythonw.exe", "deno.exe", "bun.exe"),
          where=("under/programdata", "under/perflogs", "under/users/public", "under/windows/system32/config/systemprofile",
                 "under/windows/syswow64/config/systemprofile", "under/windows/temp"),
          outside=("under/programdata/anaconda3", "under/programdata/miniconda3", "under/programdata/miniforge3",
                   "under/programdata/mambaforge", "under/programdata/chocolatey", "under/programdata/scoop",
                   "under/programdata/nvm", "under/programdata/package cache")),
    _rule("autoit-kept", "ran", "AutoIt in a folder for data",
          "AutoIt runs scripts that click and type. Lumma, DarkGate and other stealers bring its program, which is honest and "
          "signed, with a harmful script beside it.",
          "What the script does. A few companies hand out small tools made with AutoIt.",
          "Collect the script, which often ends in .a3x or in nothing at all, and look at what started it.",
          weight=2, clock="created", names=("autoit3.exe", "autoit3_x64.exe"), ends=(".a3x",),
          where=("under/users", "under/programdata", "under/perflogs", "under/windows/temp")),
    _rule("netsupport-kept", "remote", "NetSupport kept outside its own folder",
          "NetSupport Manager is honest remote control software for schools and offices, and it installs in Program Files. "
          "Its parts are in a folder for data here, which is how fake updates and copy-and-paste attacks leave it.",
          "That anybody connected.",
          "Read client32.ini: it names the server this computer reports to. Then look for what starts client32.exe.",
          weight=3, clock="created", names=("client32.ini", "client32u.ini", "nsm.lic", "pcicl32.dll", "htctl32.dll"),
          where=("under/users", "under/programdata", "under/perflogs", "under/windows/temp"),
          outside=("under/programdata/netsupport", "under/program files", "under/program files (x86)"), pack=2),
    _rule("memory-copy", "creds", "Program that copies the whole memory of a computer",
          "The memory of a running computer holds passwords and keys. Investigators use these programs, and intruders use "
          "the same ones to take the passwords.",
          "Who used it, or that it ran.",
          "Ask whether an investigation was going on that day. If not, treat every account signed in then as stolen.",
          weight=2, clock="created", names=("dumpit.exe", "ramcapture.exe", "ramcapture64.exe", "magnetramcapture.exe",
                                            "mrcv120.exe", "winpmem.exe"),
          starts=("winpmem_", "winpmem-", "go-winpmem"), ends=(".exe",)),
    _rule("code-tunnel", "remote", "VS Code was set up to be reached from elsewhere",
          "VS Code can open a way into this computer through Microsoft's own servers, for anybody signed in with the right "
          "GitHub or Microsoft account. Intruders use it as remote access that no scanner complains about.",
          "Who used it. Some developers work this way.",
          "Ask the person whose profile it is. The log beside it says when it was on and under which name.",
          weight=2, names=("tunnel-service.log", "code_tunnel.json", "tunnel-stable.lock", "tunnel-insiders.lock"),
          where=("under/.vscode/cli", "under/.vscode-insiders/cli", "under/.vscode-cli")),
    _rule("hidden-vm", "ran", "A virtual machine in an odd place",
          "QEMU runs a second computer inside this one, and nothing here can see into it. Ransomware crews bring a small one "
          "to work from, because the virus scanner only looks at the outside.",
          "What was done inside.",
          "Keep the disk image beside it, which may have any ending. Look for a task or service that starts it.",
          weight=3, clock="created", starts=("qemu-system-x86_64", "qemu-system-i386", "qemu-system-aarch64"), ends=(".exe",),
          where=("under/users/public", "under/programdata", "under/perflogs", "under/windows", "under/users/*/downloads",
                 "under/users/*/appdata"),
          outside=("under/android/sdk", "under/android/android-sdk", "under/programdata/chocolatey", "under/scoop")),
    _rule("made-up-folder", "ran", "Program in a folder with a made-up name",
          "The folder's name is a short jumble of letters and digits. Programs that install themselves without being asked, "
          "such as Amadey, make up a new name like this on every computer.",
          "What it is. A few honest programs number their folders in a way that looks the same.", _HASH, weight=2,
          clock="created", like=JUMBLE, ends=(".exe", ".dll", ".scr"),
          where=("in/programdata/*", "in/users/*/appdata/roaming/*", "in/users/*/appdata/local/*", "in/users/public/*",
                 "in/program files (x86)/*", "in/program files/*", "in/users/*/*", "in/users/*/appdata/local/temp/*",
                 "in/windows/temp/*")),
    _rule("script-in-roaming", "ran", "Script on its own in a program's settings folder",
          "A script with several words in its name, straight in a folder of AppData\\Roaming. GootLoader puts its second "
          "step there under a name made of ordinary words, and has a scheduled task run it.",
          "That it is harmful. A program can keep a script of its own there.",
          "Read it as text, never open it. Look for a scheduled task with a name like it, and for a zip from a web search in "
          "Downloads just before.", weight=2, clock="created", ends=(".js", ".jse", ".wsf", ".vbs"),
          like=r"\\[^\\]+ [^\\]+\.\w+$", where=("in/users/*/appdata/roaming/*",)),
    _rule("odd-cache-file", "ran", "File hidden among Windows' copies of certificates",
          "Windows keeps what it downloads to check signatures in this folder, under names of 32 letters and digits and no "
          "ending. A file with an ending was put there by something else.",
          "What put it there.", "Collect it, and look at what ran at the moment it was made.", weight=2, clock="created",
          like=r"\.[a-z][a-z0-9]{1,4}$", where=("in/cryptneturlcache/content", "in/cryptneturlcache/metadata"),
          skip=("desktop.ini",)),
    _rule("public-list", "left", "List kept where every account can reach it",
          "A table or text file in the shared Music, Pictures or Videos folder. Intruders write what they learn about a "
          "network, its computers and its accounts, to a place like this.",
          "What is in it.", "Read it, and look at what ran when it was made.", weight=2, clock="created",
          ends=(".csv", ".txt", ".log", ".xml", ".json"), where=("in/users/public/music", "in/users/public/pictures", "in/users/public/videos")),
    _rule("screenconnect-sent", "remote", "File sent here through ScreenConnect",
          "ScreenConnect puts what the person at the other end sends into this folder. Created is when it arrived.",
          "Who sent it. A support firm sends its tools in the same way.",
          "Ask whether support was being given at that time. If not, collect the file and look at what it did next.",
          weight=2, clock="created", many=True, where=("under/documents/connectwisecontrol/files", "under/documents/screenconnect/files")),
    _rule("npm-worm", "creds", "Files of a worm that spreads through npm packages",
          "The Shai-Hulud worm goes from one developer to the next through npm packages. It searches the computer for keys and "
          "passwords, and puts what it finds in a public place under the developer's own name.",
          "Which keys were taken.",
          "Treat every key and password on this computer as stolen: npm, GitHub and each cloud. Look through the developer's "
          "GitHub account for repositories and workflows they did not make.", weight=3, clock="created",
          names=("bun_environment.js", "setup_bun.js", "trufflesecrets.json", "actionssecrets.json",
                 "shai-hulud-workflow.yml", "shai-hulud.yaml")),
    _rule("fake-interview", "ran", "Files left by a fake job interview",
          "A stranger offers a job and sends a coding test. The project installs InvisibleFerret, which takes passwords and "
          "wallets and lets its owner in. These folders in a person's profile are the ones it uses.",
          "What was taken.",
          "Ask about a coding test or a call with a recruiter. Then look at the project folder it came with, and treat the "
          "passwords and wallets of this account as stolen.", weight=3, clock="created", many=True,
          names=("pay", "bow", "mlip", "flist", "bow_updater", "python.exe", "any.py", "adc"),
          where=("in/users/*/.n2", "in/users/*/.npl", "in/users/*/.pyp")),
    _rule("lure-name", "ran", "Program named to look like something to read",
          "A download is a program or a script, and its name says invitation, statement, contract or something else a person "
          "would open to read. Remote control software is often sent out this way.",
          "That it was opened, or that it is harmful.",
          "Find the message or page it came from, and check what was installed in the minutes after.", weight=2, clock="created",
          like=LURE, ends=(".exe", ".msi", ".scr", ".vbs", ".js", ".jse", ".wsf", ".hta", ".bat", ".cmd", ".jar", ".iso", ".img"),
          where=("in/users/*/downloads", "in/users/*/downloads/*", "in/users/*/desktop", "in/users/*/appdata/local/temp", "under/users/public",
                 "in/programdata", "in/windows/temp")),
    _rule("ntds-copy", "ran", "Copy of the Active Directory database",
          "ntds.dit holds every account and password hash in the domain. A copy outside its own folder "
          "is how those hashes are stolen.",
          "Whether it left the network.", "Treat every domain password as exposed until this is explained.",
          weight=3, clock="created", names=("ntds.dit",), outside=("under/windows/ntds",)),
    _rule("lsass-dump", "ran", "Memory dump of the sign-in process",
          "A dump of lsass holds the passwords and tickets of everyone signed in at the time.",
          "Who made it. Windows keeps one after a crash only if it was set up to, in a folder named CrashDumps.",
          "Treat the accounts signed in at that time as exposed. Check Defender and Sysmon logs for what made it.",
          weight=3, clock="created", names=("dumpert.dmp", "pplblade.dmp", "notlsass.zip", "livekd.dmp"),
          starts=("lsass",), ends=(".dmp", ".zip", ".rar", ".7z")),
    _rule("hive-copy", "ran", "Saved copy of the password registry files",
          "SAM, SYSTEM and SECURITY saved under another name. Together they give up the local password hashes.",
          "Whether they left the machine.", "Treat local account passwords as exposed.", weight=3, clock="created",
          names=("sam.save", "system.save", "security.save", "sam.hiv", "system.hiv", "security.hiv",
                 "sam.hive", "system.hive", "security.hive", "sam.bak", "system.bak", "security.bak",
                 "sam.export", "sam.sav", "system.sav", "security.sav", "sam.backup", "sam.out",
                 "security.out", "ntds.out")),
    _rule("drive-copy", "ran", "A copy of a Windows drive, or part of one, is kept in a folder here",
          "The registry files, event logs or Prefetch files of a Windows machine are inside a user's or a program's "
          "folder. A backup, a virtual machine or an investigator's collection does this. So does an intruder "
          "who gathers the password files to take away.",
          "Which machine the copy is of, or who made it. Trawl leaves these files out of the other findings, "
          "because they say nothing about this machine.",
          "Ask who made the copy and why. If nobody can say, treat the passwords in its SAM, SYSTEM and SECURITY "
          "files as exposed.", weight=2, clock="created", many=True, check="copy",
          names=("system", "software", "sam", "security", "ntuser.dat", "srudb.dat", "amcache.hve"),
          ends=(".pf", ".evtx"),
          where=("in/windows/system32/config", "in/users/*", "in/windows/system32/sru", "in/windows/prefetch",
                 "in/windows/system32/winevt/logs", "in/windows/appcompat/programs")),

    _rule("ransom-note", "ran", "Ransom note, by name",
          "A file with the name a ransomware crew gives its note. The encrypting program writes one in every folder it "
          "has been through, so the first of them is about when it began and the last about when it stopped.",
          "Which crew it was, or that every file here was reached. Crews change these names, and some use a name as "
          "plain as README.txt, which is not listed.",
          "Keep a copy of the note and one encrypted file: both help to say which program it was. Look at what ran in the "
          "minutes before the first note, and see whether nomoreransom.org has a way to undo it.",
          weight=3, clock="created", many=True, system="", times=("First note", "Last changed"),
          names=("akira_readme.txt", "readme_safepay.txt", "readme-gentlemen.txt", "readme.blacksuit.txt",
                 "!!!read_me_medusa!!!.txt", "criticalbreachdetected.pdf", "criticalbreachdetected.txt", "!__readme__!.txt",
                 "8base_note.txt", "inc-readme.txt", "inc-readme.html", "conti_readme.txt", "clopreadme.txt",
                 "ciopreadme.txt", "readme_c_i_0p.txt", "cactus.readme.txt", "blackbyterestore.txt", "ryukreadme.txt",
                 "recovery_darkbit.txt", "h0lygh0st.html", "_locky_recover_instructions.txt", "@please_read_me@.txt",
                 "#blackhunt_readme.html", "risen_note.txt", "risen_guide.hta", "yanluowang.txt",
                 "!!!-restore-my-files-!!!.txt", "restore-my-files.txt", "help_decrypt.txt", "help_decrypt.html",
                 "decrypt_instruction.txt", "decrypt_instructions.html", "decrypt-files.txt", "readme_to_decrypt.txt",
                 "readme_for_decrypt.txt", "readme_for_unlock.txt", "how_decrypt.txt", "howtodecryptfiles.txt",
                 "!!_files_encrypted_.txt", "#filesencrypted.txt", "files encrypted.txt", "unlock_my_files.txt",
                 "your_files_are_encrypted.html", "your_files_are_encrypted.txt"),
          starts=("how to decrypt", "how_to_decrypt", "how-to-decrypt", "how to recover your files", "how_to_recover_files",
                  "how_to_recovery_files", "how to restore your files", "how_to_restore_your_files", "how_to_back_files",
                  "how to back files", "readme-recover-", "readme_decrypt_"),
          ends=(".txt", ".html", ".hta", ".log")),
    _rule("encrypted-files", "ran", "Files with an ending that ransomware adds",
          "Files here end the way a known ransomware program leaves them, such as .akira or .lockbit. The newest and the "
          "oldest show how long it ran, and the count how far it got.",
          "How many files were encrypted in all. Many crews, Qilin and The Gentlemen among them, make up an ending for each "
          "victim, and those are not listed. An ordinary program can use one of these endings too.",
          "Take the machine off the network if this is new, and leave it switched on: the key may still be in its memory. "
          "Find the oldest of these files and read what ran just before it.",
          weight=3, many=True, system="", times=("Created", "Encrypted"),
          ends=(".akira", ".akiranew", ".powerranges", ".lockbit", ".blacksuit", ".royal_u", ".royal_w", ".basta", ".medusa",
                ".mallox", ".hardbit", ".hardbit2", ".blackbyte", ".blackbytent", ".dragonforce_encrypted", ".elpaco-team",
                ".safepay", ".interlock", ".1nt3rlock", ".rhysida", ".lynx", ".x2anylock", ".8base", ".play", ".flocked",
                ".avos2", ".avoslinux", ".clop", ".cuba", ".babyk", ".ryk", ".ryuk", ".dharma", ".wncry", ".wncryt",
                ".wncrypt", ".wnry", ".sorry")),
    _rule("domain-map", "ran", "Map of the domain, made by a tool",
          "BloodHound writes these: lists of every account, group, computer and right in the domain, used to find the way "
          "to an administrator. The other names are the ones AdFind scripts give the same lists.",
          "Who made it, or whether it left the network. Some security teams run BloodHound on their own domain.",
          "Ask whether anyone was testing on that day. If not, treat the whole layout of the domain as known to them, and "
          "look at what the account that made it did next.",
          weight=3, clock="created", names=("ad_users.txt", "ad_computers.txt", "ad_group.txt", "ad_groups.txt", "ad_ous.txt",
                                             "ad_subnets.txt", "trustdmp.txt"),
          ends=("_bloodhound.zip", "_gpos.json", "_ous.json", "_ntauthstores.json", "_enterprisecas.json",
                "_certtemplates.json", "_rootcas.json", "_aiacas.json"),
          outside=("under/program files/windowsapps",)),
    _rule("ticket-file", "creds", "Kerberos ticket saved as a file",
          "A ticket is what a signed-in account shows to other machines in place of its password. Rubeus and Mimikatz save "
          "them as .kirbi and Impacket as .ccache, so that they can be used from somewhere else.",
          "That it was used, or is still good: a ticket lasts about ten hours, and one that was forged can last ten years.",
          "The name usually says whose ticket it is. Sign that account out everywhere and change its password. For krbtgt, "
          "change it twice.", weight=3, clock="created", ends=(".kirbi", ".ccache"), system=""),
    _rule("double-ending", "ran", "Program named to look like a document",
          "The name ends like a document and then like a program, such as invoice.pdf.exe. Windows hides the last part "
          "unless it is told not to, so a person sees invoice.pdf.",
          "That it was opened.", "Do not open it. Collect it, check its hash, and look for where it came from: a download, an "
          "attachment or an archive made in the same minute.", weight=3, clock="created",
          ends=tuple(d + p for d in (".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".rtf", ".jpg", ".png")
                     for p in (".exe", ".scr", ".com", ".pif", ".hta", ".vbs", ".vbe", ".bat", ".cmd"))),
    _rule("turned-ending", "ran", "Program whose name is written backwards to hide what it is",
          "The name has a hidden character that makes the rest of it read from right to left, so that a program shows as a "
          "document: what a person sees as invoice_exe.pdf ends in .exe. Nothing ordinary names a program like this.",
          "That it was opened.", "Do not open it. Collect it, check its hash, and look for where it came from: a download, an "
          "attachment or an archive made in the same minute.", weight=3, clock="created", check="turned",
          ends=(".exe", ".scr", ".com", ".pif", ".hta", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".bat", ".cmd", ".ps1", ".lnk",
                ".msi", ".cpl", ".dll")),
    _rule("password-log", "creds", "Passwords written down as people signed in",
          "Mimikatz can put a part of its own into Windows that writes the name and password of everybody who signs in to a "
          "file. This is what it calls that file.",
          "Whose passwords are in it, or that somebody fetched it.",
          "Collect the file without copying it around. Change the password of every account in it, and of everybody who signed "
          "in after it was made.", weight=3, clock="created",
          names=("kiwissp.log", "kiwifilter.log", "kiwinp.log", "kiwisub.log", "kiwidns.log", "mimilsa.log")),
    _rule("borrowed-dll", "persist", "Part of Windows, kept beside a program in a data folder",
          "A program looks for its parts in its own folder first. Intruders put a file with the name of a Windows part beside "
          "an honest, signed program, which then loads theirs (DLL side-loading). Windows keeps the real ones in System32.",
          "That it is harmful. Some games, and programs made to run with nothing installed, bring a copy of their own.",
          "Look at the program beside it: one that has no business in this folder was brought along to do the loading. Check "
          "the signature of both files.", weight=2, clock="created",
          names=("version.dll", "cryptbase.dll", "cryptsp.dll", "wtsapi32.dll", "profapi.dll", "userenv.dll", "secur32.dll",
                 "sspicli.dll", "netutils.dll", "iphlpapi.dll", "mswsock.dll", "dnsapi.dll", "msasn1.dll", "wbemcomn.dll",
                 "wldp.dll", "samcli.dll", "logoncli.dll", "srvcli.dll", "slc.dll", "dui70.dll", "edputil.dll",
                 "propsys.dll", "uxtheme.dll", "dwmapi.dll", "winhttp.dll", "wininet.dll", "urlmon.dll", "amsi.dll", "winmm.dll"),
          where=("under/users/*/appdata", "under/users/*/downloads", "under/users/*/desktop", "under/users/*/documents",
                 "under/users/public", "under/programdata", "under/perflogs", "under/windows/temp"),
          outside=("under/windows/system32", "under/windows/syswow64", "under/windows/winsxs",
                   "under/programdata/microsoft/windows/containers"), pack=3),
    _rule("mock-windows", "persist", "Folder made to pass for the Windows folder",
          "A folder called Windows with a space after its name. Windows drops the space when it checks whether a program may "
          "have administrator rights without asking, so a program kept here gets them.",
          "That it worked, or what ran.", "Nothing honest makes this folder. Collect what is in it, and look at what ran just "
          "after it was made.", weight=3, clock="created", many=True, where=("under/windows ",)),

    # ---------------------------------------------------------- left the network
    _rule("rclone", "left", "rclone, a cloud copying tool",
          "rclone.conf is written when a cloud destination is set up, and names it. "
          "Created is about when that was done.",
          "What was copied or how much.",
          "Collect rclone.conf: it names the cloud service and account, and may hold access tokens the provider "
          "can trace. Use SRUM for how much rclone sent.",
          weight=3, clock="created", names=("rclone.conf", ".rclone.conf", "rclone.exe"), system=""),
    _rule("pf-transfer", "left", "A file transfer tool ran (Prefetch)",
          "A program made for copying files to another service or server ran on this machine.",
          _PREFETCH_CANNOT, _PECMD + " Then use SRUM for how much it sent.", weight=3, clock="created",
          times=_RUN_TIMES, where=_PREFETCH, ends=(".pf",),
          starts=_ran("rclone.exe", "megasync.exe", "megacmdserver.exe", "megaclient.exe", "winscp.exe",
                      "filezilla.exe", "pscp.exe", "psftp.exe", "restic.exe", "freefilesync.exe", "azcopy.exe",
                      "s5cmd.exe", "s3browser-win32.exe", "goodsync.exe", "cyberduck.exe", "megatools.exe",
                      "storageexplorer.exe", "pcloud.exe", "stealbit.exe")),
    _rule("pf-archive", "left", "An archive tool ran (Prefetch)",
          "Packing many files into one archive is a common step before copying them out. "
          "7zG.exe is the right-click menu and 7z.exe the command line.",
          _PREFETCH_CANNOT + " People use these tools every day.", _PECMD, weight=2, clock="created",
          times=_RUN_TIMES, where=_PREFETCH, ends=(".pf",),
          starts=_ran("7z.exe", "7zg.exe", "7za.exe", "winrar.exe", "rar.exe", "makecab.exe")),
    _rule("tool-transfer", "left", "File transfer program, by name",
          "A program made for copying files to a cloud service or another server is on this drive.",
          _NOT_RUN + " These are everyday tools in many offices.", _HASH, weight=2, clock="created",
          names=("megasync.exe", "megacmdserver.exe", "megaclient.exe", "winscp.exe", "filezilla.exe", "pscp.exe",
                 "psftp.exe", "restic.exe", "freefilesync.exe", "azcopy.exe", "s5cmd.exe", "s3browser-win32.exe",
                 "s3browser-con.exe", "goodsync.exe", "cyberduck.exe", "megatools.exe", "pcloud.exe", "stealbit.exe")),
    _rule("transfer-config", "left", "Saved settings of a file transfer program",
          "Which servers the program was pointed at. FileZilla's recentservers.xml and WinSCP.ini name them.",
          "What was sent.", "Collect the file and read the server names.", weight=2,
          names=("winscp.ini", "recentservers.xml", "sitemanager.xml", "megasync.cfg")),
    _rule("staged-archive", "left", "Large archive in a staging folder",
          "An archive of 100 MB or more in a shared or temporary folder. Data is often packed in a place like "
          "this before it is copied out. Created is when packing began and last changed when it ended.",
          "What is inside, or whether it left the machine.",
          "Collect it if it is still there. If the record is deleted, its size is still a measure of what was packed.",
          weight=2, clock="created", min_size=100_000_000, ends=(".7z", ".zip", ".rar", ".tar", ".gz", ".tgz"),
          where=("under/users/public", "under/perflogs", "in/programdata", "under/windows/temp", "in/",
                 "in/users/*/appdata/local/temp", "under/$recycle.bin"), times=("Packing began", "Packing ended")),
    _rule("srum", "left", "SRUM database (network use by program)",
          "Bytes sent and received by each program, hour by hour, for about the last 30 to 60 days. "
          "It is the best record of how much data a tool sent.",
          "Where the data went.", "Parse SRUDB.dat with SrumECmd, with the SOFTWARE registry file beside it.",
          expect=True, names=("srudb.dat",), where=("in/windows/system32/sru",)),
    _rule("browser-chromium", "left", "Chrome, Edge or Brave history",
          "Sites visited and files downloaded, with times. Look for file sharing and web mail sites, "
          "and for tools being downloaded.",
          "Private windows, or history the user cleared.", "Collect the History file and read it with a browser history tool.",
          names=("history",), where=("under/google/chrome/user data", "under/microsoft/edge/user data",
                                     "under/bravesoftware/brave-browser/user data")),
    _rule("browser-firefox", "left", "Firefox history",
          "Sites visited and files downloaded, with times.", "Private windows, or history the user cleared.",
          "Collect places.sqlite and read it with a browser history tool.", names=("places.sqlite",), system=""),
    _rule("bits", "left", "Background transfer (BITS) records",
          "Downloads and uploads handed to Windows to carry out in the background, a way to move files quietly.",
          "Jobs older than the records kept.", "Parse qmgr.db with BitsParser and read the Bits-Client log.",
          many=True, names=("qmgr.db", "qmgr0.dat", "qmgr1.dat", "microsoft-windows-bits-client%4operational.evtx"),
          where=("in/programdata/microsoft/network/downloader",) + _LOGS),
    _rule("firewall-log", "left", "Windows Firewall log",
          "Connections allowed or dropped, with addresses and ports, where logging was switched on.",
          "Anything if logging was off, which is the default. The file is then empty or missing.",
          "Collect it. A size of 0 KB means logging was off.", names=("pfirewall.log", "pfirewall.log.old")),

    # ------------------------------------------------------------- remote access
    _rule("anydesk", "remote", "AnyDesk",
          "ad_svc.trace and connection_trace.txt record sessions coming in, with times and the other side's "
          "AnyDesk number. ad.trace records sessions started from here, and file_transfer_trace.txt names the files that "
          "were sent.",
          "What was done in a session.", "Collect all three files. connection_trace.txt is a plain list of sessions.",
          weight=3, names=("ad.trace", "ad_svc.trace", "connection_trace.txt", "file_transfer_trace.txt", "anydesk.exe")),
    _rule("teamviewer", "remote", "TeamViewer",
          "Connections_incoming.txt lists every session into this machine, with start and end times "
          "and the other side's TeamViewer number.",
          "What was done in a session. Many firms use TeamViewer for support.",
          "Collect Connections_incoming.txt and the TeamViewer log files.", weight=2,
          names=("connections_incoming.txt", "teamviewer.exe", "teamviewer_service.exe"),
          starts=("teamviewer",), ends=("_logfile.log", "_logfile_old.log")),
    _rule("note-like", "ran", "Name like that of a ransom note",
          "The name says to read it, and speaks of files that were hacked, encrypted or can be restored. Every crew has "
          "its own name for the note, and new ones are not in Trawl's list.",
          "That files were encrypted. A guide about encryption can have a name like this.",
          "Open it as text. Then look for many files that were changed or given a new ending in the minutes around it.",
          weight=2, clock="created", many=True, system="", times=("First note", "Last changed"), like=NOTE,
          ends=(".txt", ".hta", ".html", ".htm", ".rtf")),
    _rule("screenconnect", "remote", "ScreenConnect (ConnectWise Control)",
          "The ScreenConnect client is installed, so a remote operator could control this machine.",
          "Who connected or when. Many support firms use it.",
          "Read the Application event log for ScreenConnect entries, and find out who installed it.", weight=2,
          clock="created", names=("screenconnect.clientservice.exe", "screenconnect.windowsclient.exe")),
    _rule("screenconnect-renamed", "remote", "ScreenConnect under another name",
          "The program and its folder are named the way ScreenConnect names them, with a number of its own in brackets, but "
          "the first word is another. Intruders put the name of an update or a security product there.",
          "Who controls it. A support firm can put its own name on ScreenConnect.", _WHOSE, weight=2, clock="created",
          ends=(".clientservice.exe", ".windowsclient.exe"), where=("in/*(*)",),
          skip=("screenconnect.clientservice.exe", "screenconnect.windowsclient.exe")),
    _rule("screenconnect-commands", "remote", "Commands run through ScreenConnect",
          "ScreenConnect writes each command an operator runs to a small script file here first. Created is when "
          "the command was run.",
          "What the command was, unless the file is collected: they are often removed afterwards. A support firm's "
          "own commands land here too.",
          "Collect the files and read them. Match their times against the other findings.", weight=2,
          clock="created", ends=(".ps1", ".cmd", ".bat"),
          where=("under/systemtemp/screenconnect", "under/windows/temp/screenconnect")),
    _rule("remote-tools", "remote", "Other remote control or tunnelling tool, by name",
          "A program for controlling this machine from elsewhere, or for tunnelling into the network, is on this drive.",
          _NOT_RUN + " Some are used for ordinary IT support.", _HASH, weight=2, clock="created",
          names=("rustdesk.exe", "ateraagent.exe", "ngrok.exe", "ngrok.yml", "chisel.exe", "plink.exe", "frpc.exe",
                 "frps.exe", "supremo.exe", "supremoservice.exe", "aa_v3.exe", "tvnserver.exe", "winvnc.exe",
                 "vncserver.exe", "rutserv.exe", "rfusclient.exe", "meshagent.exe", "client32.exe", "srservice.exe",
                 "strwinclt.exe", "action1_agent.exe", "action1_remote.exe", "simplehelpcustomer.exe",
                 "simpleservice.exe", "logmein.exe", "lmiguardiansvc.exe", "level-windows-amd64.exe",
                 "ultraviewer_desktop.exe", "ultraviewer_service.exe", "hoptodesk.exe", "dwagent.exe", "dwagsvc.exe",
                 "zohomeeting.exe", "zohours.exe", "tacticalrmm.exe", "fleetdeck_agent_svc.exe", "syncro.service.exe",
                 "syncrolive.agent.exe", "pcmonitorsrv.exe", "ninjarmmagent.exe", "basupsrvc.exe", "cagservice.exe",
                 "pdq-connect-agent.exe", "remoting_host.exe", "parsecd.exe", "rserver3.exe", "romserver.exe",
                 "nezha-agent.exe", "cloudflared.exe", "cloudflared-windows-amd64.exe", "tailscaled.exe",
                 "zerotier-one_x64.exe", "ligolo-agent.exe", "wstunnel.exe", "revsocks.exe", "loclx.exe", "gost.exe",
                 "netbird.exe", "bomgar-scc.exe", "agentmon.exe", "ehorus_agent.exe", "remotepcservice.exe",
                 "g2svc.exe", "g2comm.exe", "todesk.exe", "awesun.exe", "aeroadmin.exe", "dwrcs.exe",
                 "gotoresolveunattended.exe", "code-tunnel.exe", "code_tunnel.json",
                 # LOLRMM's list and the Ransomware Tool Matrix: seen in intrusions, and not in the list above.
                 "itsmagent.exe", "itsmservice.exe", "superops.exe", "xeoxagent.exe", "rport.exe", "sorillus.exe",
                 "gotohttp.exe", "getscreen.exe", "anyviewer.exe", "sunloginclient.exe", "orayremoteservice.exe",
                 "ltsvc.exe", "ltsvcmon.exe", "lmnoipserver.exe", "nhostsvc.exe", "komari-agent.exe", "remotely_agent.exe",
                 "remotely_desktop.exe", "dcagentservice.exe", "rdpwinst.exe", "rdpconf.exe", "lmi_rescue.exe",
                 "lmi_rescue_srv.exe", "rutview.exe", "pinggy.exe", "bore.exe", "zrok.exe", "iox.exe", "stowaway.exe",
                 "ligolo-ng.exe", "rathole.exe", "velociraptor.exe", "ammyy_admin.exe", "rdp2tcp.exe",
                 # Sold or written to look like an IT team's tool, and not one: LOLRMM lists them as malware.
                 "trustconnectagent.exe", "docconnect.agent.exe", "rodexagent.exe", "remoteagentagent.exe",
                 "lightrmmagentservice.exe")),
    # The rest of them, from the one list in remote.py. Quiet: most are there because IT put them there.
    _rule("remote-other", "remote", "Remote access software of the kind IT teams use, by name",
          "A program for reaching or looking after this machine from elsewhere is on this drive. Most of the time it "
          "is there because the IT team or a support firm put it there.",
          _NOT_RUN + " It does not say who put it there, or whose account it reports to.", _WHOSE, clock="created",
          names=(*remote.NAMES, *remote.PLACES), places=remote.PLACES),
    _rule("pf-remote", "remote", "A remote control tool ran (Prefetch)",
          "A remote control or tunnelling program ran on this machine.",
          _PREFETCH_CANNOT, _PECMD, weight=3, clock="created", times=_RUN_TIMES, where=_PREFETCH, ends=(".pf",),
          starts=_ran("anydesk.exe", "teamviewer.exe", "teamviewer_service.exe", "rustdesk.exe", "ateraagent.exe",
                      "ngrok.exe", "chisel.exe", "plink.exe", "rutserv.exe", "meshagent.exe", "client32.exe",
                      "supremo.exe", "aa_v3.exe", "tvnserver.exe", "winvnc.exe", "srservice.exe", "action1_agent.exe",
                      "simplehelpcustomer.exe", "logmein.exe", "ultraviewer_desktop.exe", "hoptodesk.exe",
                      "dwagent.exe", "zohomeeting.exe", "tacticalrmm.exe", "ninjarmmagent.exe", "rserver3.exe",
                      "cloudflared.exe", "ligolo-agent.exe", "wstunnel.exe", "gotoresolveunattended.exe",
                      "itsmagent.exe", "superops.exe", "xeoxagent.exe", "getscreen.exe", "gotohttp.exe", "rport.exe",
                      "action1_remote.exe", "remotely_agent.exe", "velociraptor.exe",
                      "code-tunnel.exe", "ammyy_admin.exe", "rdp2tcp.exe", "trustconnectagent.exe", "docconnect.agent.exe",
                      "rodexagent.exe", "remoteagentagent.exe", "lightrmmagentservice.exe") + ["screenconnect.", "cloudflared-"]),
    _rule("pf-remote-other", "remote", "Remote access software of the kind IT teams use ran (Prefetch)",
          "Programs for reaching or looking after this machine from elsewhere ran on it, counted together. A small "
          "one that a caller had someone open, and that was deleted afterwards, may be left only here.",
          _PREFETCH_CANNOT + " It does not show who was at the other end.", _WHOSE, many=True, clock="created",
          times=_RUN_TIMES, where=_PREFETCH, ends=(".pf",), starts=_ran(*(name[:29] for name in remote.NAMES))),
    _rule("pf-quick-assist", "remote", "Quick Assist ran (Prefetch)",
          "Quick Assist lets someone else see or control this machine, and is part of Windows. Since 2024 callers "
          "pretending to be the help desk have talked people into opening it.",
          _PREFETCH_CANNOT + " It does not show who was at the other end.",
          _PECMD + " Ask the user who they were speaking to at that time.", weight=2, clock="created",
          times=_RUN_TIMES, where=_PREFETCH, ends=(".pf",), starts=_ran("quickassist.exe")),
    _rule("pf-rdp-out", "remote", "Remote Desktop was started from here (Prefetch)",
          "The Remote Desktop client ran, so someone at this machine connected out to another one.",
          _PREFETCH_CANNOT + " It does not show which machine.", _PECMD, clock="created", times=_RUN_TIMES,
          where=_PREFETCH, ends=(".pf",), starts=_ran("mstsc.exe")),
    _rule("rdp-cache", "remote", "Remote Desktop screen cache",
          "This user connected out to another machine by Remote Desktop. Last changed is about the last session. "
          "Pieces of the remote screen can be rebuilt from these files.",
          "Which machine.", "Rebuild the pictures with bmc-tools.", weight=2, many=True,
          ends=(".bmc", ".bin"), where=("under/microsoft/terminal server client/cache",)),
    _rule("rdp-logs", "remote", "Remote Desktop session logs",
          "Sessions coming in, with user and source address (LocalSessionManager 21, 24 and 25), "
          "and sessions going out (RDPClient 1024 and 1102).",
          "Anything older than each log's first record.", _EVTX, many=True, where=_LOGS,
          names=("microsoft-windows-terminalservices-localsessionmanager%4operational.evtx",
                 "microsoft-windows-terminalservices-remoteconnectionmanager%4operational.evtx",
                 "microsoft-windows-terminalservices-rdpclient%4operational.evtx",
                 "microsoft-windows-remotedesktopservices-rdpcorets%4operational.evtx")),
    _rule("ssh-win", "remote", "OpenSSH server set up on Windows",
          "This machine can accept SSH sign-ins. administrators_authorized_keys lists keys that sign in as an administrator.",
          "Who signed in.", "Collect both files and read the OpenSSH event log.", weight=2,
          names=("sshd_config", "administrators_authorized_keys"), where=("in/programdata/ssh",)),
    _rule("ual", "remote", "User Access Logging (servers)",
          "On Windows Server, which accounts and addresses used this server's services, by day, for up to three years.",
          "What they did.", "Parse the folder with SumECmd.", many=True, ends=(".mdb",),
          where=("in/windows/system32/logfiles/sum",)),
    _rule("iis-logs", "remote", "Web server logs",
          "Each request to a web site hosted here, with the caller's address.",
          "Requests from before the oldest log kept.", "Collect the logs for the days around the other findings.",
          many=True, starts=("u_ex", "u_in", "u_nc"), ends=(".log",), where=("under/inetpub/logs",)),
    _rule("web-logs-win", "remote", "Other web server logs on Windows",
          "Logs of Apache, nginx or Tomcat, or the list of requests Windows itself turned away (HTTPERR). Each line "
          "has the caller's address.",
          "Requests from before the oldest log kept.", "Collect the logs for the days around the other findings.",
          many=True, starts=("access", "error", "httperr", "localhost_access_log", "ssl_request"), ends=(".log", ".txt"),
          where=("under/windows/system32/logfiles/httperr", "under/xampp/apache/logs", "under/apache24/logs",
                 "under/apache2.4/logs", "under/wamp64/logs", "under/nginx/logs", "under/*tomcat*/logs",
                 "under/apache software foundation/*/logs")),
    _rule("web-shell-spot", "remote", "Script page where a web site keeps none",
          "A page that can run code, in aspnet_client or an uploads folder. A site keeps pictures and style files "
          "there, which is why an attacker's web shell is so often found in them.",
          "That it is a web shell. Trawl has not read it, and a few web applications do keep pages in these folders.",
          "Collect the file and read it. Search the web server logs for its name: the first request shows the "
          "address that used it.", weight=3, clock="created", ends=_PAGES,
          where=("under/aspnet_client", "under/inetpub/*/uploads", "under/inetpub/*/*/uploads",
                 "under/inetpub/*/upload", "under/inetpub/*/*/upload")),
    _rule("web-pages", "remote", "Script pages of a web site hosted here",
          "The newest script page under the web server's folders, and how many there are. A web shell is a script "
          "page an attacker adds, so a page newer than the site's last update is where to look.",
          "Whether any page is a web shell. Code can also be added to a page that was already there, which changes "
          "its last changed time and leaves created alone.",
          "List the web folders by created and by last changed, and read the newest pages. Match their times "
          "against the web server logs.", many=True, clock="created", ends=_PAGES, where=("under/inetpub",),
          outside=("under/inetpub/logs",)),
    _rule("aspnet-compiled", "remote", "Pages the web server compiled (ASP.NET)",
          "ASP.NET compiles a page the first time it is asked for and keeps the result here. Created on the newest "
          "file is the last time a new or changed page was first run.",
          "Which page it was: the names are random. The folder is emptied when the site is updated.",
          "Compare the newest times here with the newest script pages and with the web server logs.",
          many=True, clock="created", starts=("app_web_",), ends=(".dll",), where=("under/temporary asp.net files",)),
    _rule("first-signin", "remote", "When each account first signed in here",
          "Windows makes an account's profile the first time it signs in at this machine, at the keyboard or by "
          "Remote Desktop. Created on NTUSER.DAT is that time.",
          "Later sign-ins, or use over the network that makes no profile, such as opening a share.",
          "Check any account whose first sign-in falls in the period you are looking at against the Security log "
          "and the Remote Desktop logs.", clock="created", names=("ntuser.dat",),
          where=("in/users/*", "in/documents and settings/*"),
          outside=("in/users/default", "in/users/default user", "in/users/public")),

    # --------------------------------------------------------------- persistence
    _rule("tasks", "persist", "Scheduled tasks",
          "One file for each scheduled task outside Microsoft's own folder, named after the task. "
          "Created is when the task was registered.",
          "What the task runs: that is inside the file. Most are ordinary updaters.",
          "Open each task file, which is XML, and read its Exec and Author lines.", weight=2, clock="created",
          where=("under/windows/system32/tasks",), outside=("under/windows/system32/tasks/microsoft",),
          times=("Registered", "Last changed")),
    _rule("task-softwareprotection", "persist", "Scheduled task named SoftwareProtection",
          "Some copy-and-paste attack chains register a task with this name to keep their tool running. "
          "The real Windows task lives in Microsoft's own folder under another name.",
          "What it runs, without the file.", "Open the task file and read its Exec line.", weight=3,
          clock="created", names=("softwareprotection",), where=("in/windows/system32/tasks",),
          times=("Registered", "Last changed")),
    _rule("browser-extensions", "persist", "Browser extensions",
          "One manifest for each version of each extension installed in Chrome, Edge or Brave. The newest "
          "created time is the latest install or update. CrashFix arrives as a fake ad blocker extension.",
          "Which extension is which: the folder name is an ID, and the name is inside the manifest.",
          "Collect the Extensions folder and read each manifest.json.", many=True, clock="created",
          times=("Installed or updated", "Last changed"), names=("manifest.json",),
          where=("under/user data/*/extensions",)),
    _rule("job-files", "persist", "Scheduled tasks (old style)",
          "A task set up with the older at or schtasks format.", "What it runs.",
          "Parse the .job file.", weight=2, clock="created", ends=(".job",), where=("in/windows/tasks",)),
    _rule("startup", "persist", "Start-up folder items",
          "Everything in a Start-up folder runs when that user, or any user, signs in.",
          "That it is harmful. Created is when it was put there.",
          "Collect each item. For a shortcut, see what it points to.", weight=2, clock="created",
          where=("under/start menu/programs/startup",), skip=("desktop.ini",)),
    _rule("gp-scripts", "persist", "Start-up, shut-down or sign-in scripts",
          "Scripts Windows runs at start-up, shut-down, sign-in or sign-out under local Group Policy.",
          "Scripts set by the domain, which are kept on the domain controllers.",
          "Collect the scripts and scripts.ini, which lists what runs.", weight=2, clock="created",
          where=("under/windows/system32/grouppolicy/*/scripts",)),
    _rule("office-startup", "persist", "Files Office opens at start-up",
          "Anything in these folders is loaded each time Word or Excel starts.", "That it is harmful.",
          "Collect the files and check them for macros.", weight=2, clock="created",
          where=("under/microsoft/word/startup", "under/microsoft/excel/xlstart")),
    _rule("wmi-repo", "persist", "WMI repository",
          "Where WMI event subscriptions are kept. A subscription can run a command whenever a chosen event happens.",
          "Whether one exists. Last changed moves for many ordinary reasons.",
          "Parse OBJECTS.DATA with PyWMIPersistenceFinder.", names=("objects.data",),
          where=("in/windows/system32/wbem/repository",)),
    _rule("persist-logs", "persist", "Task Scheduler and WMI logs",
          "Tasks being registered, changed and run (106, 140, 200), and WMI subscriptions being made (5861).",
          "Anything older than each log's first record.", _EVTX, many=True, where=_LOGS,
          names=("microsoft-windows-taskscheduler%4operational.evtx", "microsoft-windows-wmi-activity%4operational.evtx")),

    # -------------------------------------------------------- devices and drives
    _rule("usb-log", "devices", "Device set-up log",
          "The first time each USB drive or other device was plugged in, with its serial number, in local time.",
          "Later uses of the same device, or what was copied to it.",
          "Collect the log and search it for USBSTOR. Match serial numbers to the SYSTEM registry file.",
          expect=True, starts=("setupapi.dev",), ends=(".log",), where=("in/windows/inf",)),
    _rule("recent-lnk", "devices", "Recent files shortcuts",
          "A shortcut for each file or folder this user opened, holding the drive it was on, including USB "
          "and network drives. Created is the first time it was opened and last changed the latest.",
          "Files opened by programs rather than by the user.", "Parse the folder with LECmd.", many=True,
          times=("First opened", "Last opened"), ends=(".lnk",),
          where=("under/microsoft/windows/recent", "under/microsoft/office/recent")),
    _rule("jump-lists", "devices", "Jump lists",
          "The files each program opened most recently for this user, with paths and drive serial numbers.",
          "Files opened by programs rather than by the user.", "Parse the folder with JLECmd.", many=True,
          ends=(".automaticdestinations-ms", ".customdestinations-ms")),
    _rule("device-logs", "devices", "Drive and device logs",
          "Drives being connected and removed, with model and serial number (Partition Diagnostic 1006).",
          "What was copied to a drive.", _EVTX, many=True, where=_LOGS,
          names=("microsoft-windows-partition%4diagnostic.evtx", "microsoft-windows-kernel-pnp%4configuration.evtx",
                 "microsoft-windows-driverframeworks-usermode%4operational.evtx")),
    _rule("share-logs", "devices", "Network share logs",
          "Shares this machine connected to, and connections made to its own shares.",
          "Which files were read.", _EVTX, many=True, where=_LOGS,
          names=("microsoft-windows-smbclient%4connectivity.evtx", "microsoft-windows-smbclient%4security.evtx",
                 "microsoft-windows-smbserver%4security.evtx", "microsoft-windows-smbserver%4operational.evtx")),

    # -------------------------------------------------------- passwords and keys
    _rule("browser-logins", "creds", "Passwords saved in Chrome, Edge or Brave",
          "Login Data holds every password the browser has saved for this user. Password-stealing malware "
          "reads it first.",
          _NOT_TAKEN, "If a stealer ran as this user, change every password saved here.", many=True,
          clock="accessed", names=("login data", "login data for account"), where=_CHROMIUM),
    _rule("browser-cookies", "creds", "Browser cookies (signed-in sessions)",
          "Cookies keep the user signed in to web sites. A stolen cookie lets someone else use the session "
          "without the password or the second sign-in step.",
          _NOT_TAKEN, "If a stealer ran as this user, sign the account out everywhere, not only change the password.",
          many=True, clock="accessed", names=("cookies", "cookies.sqlite"), where=_CHROMIUM + _FIREFOX),
    _rule("browser-key", "creds", "Browser encryption key (Local State)",
          "Local State holds the key that unlocks the saved passwords and cookies. A stealer needs this file "
          "as well as Login Data.",
          _NOT_TAKEN, "Treat it as taken if Login Data or Cookies were.", many=True, clock="accessed",
          names=("local state",), where=_CHROMIUM),
    _rule("browser-webdata", "creds", "Saved cards and form entries",
          "Web Data holds saved payment cards, addresses and what was typed into forms.",
          _NOT_TAKEN, "If a stealer ran as this user, tell the card issuer about any card saved here.", many=True,
          clock="accessed", names=("web data",), where=_CHROMIUM),
    _rule("firefox-logins", "creds", "Passwords saved in Firefox",
          "logins.json holds the saved passwords and key4.db the key that unlocks them.",
          _NOT_TAKEN, "If a stealer ran as this user, change every password saved here.", many=True,
          clock="accessed", system="", names=("logins.json", "key4.db"), where=_FIREFOX),
    _rule("win-creds", "creds", "Windows saved credentials and their keys",
          "Passwords Windows saved for shares, Remote Desktop and programs, and the keys that protect them.",
          "That they were read. Windows opens these files itself.",
          "Change the passwords of accounts whose sign-ins were saved on this machine.", many=True,
          clock="accessed", where=("under/microsoft/credentials", "under/microsoft/vault", "under/microsoft/protect")),
    _rule("cloud-keys", "creds", "Cloud and developer keys",
          "Access keys and tokens for AWS, Azure, Google Cloud, Kubernetes or Git, kept in plain files in the "
          "user's profile.",
          "That they were read or used.", "Revoke and reissue each key, then check the provider's own logs for its use.",
          weight=2, clock="accessed", system="",
          names=("credentials", "accesstokens.json", "msal_token_cache.bin", "msal_token_cache.json", "config",
                 ".git-credentials", ".netrc", "_netrc", "application_default_credentials.json", "credentials.db",
                 "access_tokens.db"),
          where=("in/.aws", "in/.azure", "in/.kube", "in/users/*", "in/home/*", "in/root", "under/gcloud")),
    _rule("ssh-private", "creds", "SSH private keys",
          "A private key signs in to servers as its owner. PuTTY keeps them as .ppk files.",
          "That it was copied.", "Replace the key pair and remove the old public key from every server.",
          weight=2, clock="accessed", system="",
          names=("id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"), ends=(".ppk",)),
    _rule("password-vault", "creds", "Password manager database",
          "A KeePass or Password Safe file holds every password its owner keeps, behind one main password.",
          "That it was copied, or that the main password is known.",
          "If the file could have been copied, change the main password and the important passwords inside.",
          weight=2, clock="accessed", system="", ends=(".kdbx", ".psafe3")),
    _rule("setup-passwords", "creds", "Set-up files that can hold passwords",
          "Unattended set-up files and old Group Policy files can hold administrator passwords in readable form.",
          "That this one does.", "Read the file. Change any password found in it.", weight=2, clock="accessed",
          names=("unattend.xml", "autounattend.xml", "sysprep.inf", "sysprep.xml", "groups.xml")),
    _rule("wallet-file", "creds", "Cryptocurrency wallet file",
          "wallet.dat is the wallet of Bitcoin Core and programs based on it. Password-stealing malware "
          "looks for it by name.",
          "That it was copied.", "If a stealer ran as this user, move the funds to a new wallet.", weight=2,
          clock="accessed", system="", names=("wallet.dat",)),
    _rule("wallet-apps", "creds", "Cryptocurrency wallet programs",
          "The data folders of the Exodus and Electrum wallets and of the MetaMask browser extension.",
          "That they were copied.", "If a stealer ran as this user, move the funds to a new wallet.", weight=2,
          many=True, clock="accessed", system="",
          where=("under/exodus/exodus.wallet", "under/electrum/wallets",
                 "under/local extension settings/nkbihfbeogaeaoehlefnkodbefgpgknn")),

    # ----------------------------------------------------------- logs and traces
    _rule("event-logs", "traces", "Main Windows event logs",
          "Sign-ins (Security 4624 and 4625), new services (System 7045) and a cleared log (Security 1102).",
          "Anything older than the log's first record. A log much smaller or newer than the others may have been cleared.",
          _EVTX, many=True, expect=True, names=("security.evtx", "system.evtx", "application.evtx"), where=_LOGS),
    _rule("pf-cover", "traces", "A tool that can clear traces ran (Prefetch)",
          "wevtutil can clear event logs, vssadmin and wbadmin can delete shadow copies and backups, "
          "SDelete, cipher, Eraser, CCleaner, BleachBit and BCWipe can wipe files and traces, "
          "and fsutil can delete the change journal.",
          _PREFETCH_CANNOT + " Windows and backup software run some of these themselves.", _PECMD, weight=2,
          clock="created", times=_RUN_TIMES, where=_PREFETCH, ends=(".pf",),
          starts=_ran("wevtutil.exe", "vssadmin.exe", "wbadmin.exe", "sdelete.exe", "sdelete64.exe", "cipher.exe",
                      "fsutil.exe", "bcdedit.exe", "eraser.exe", "ccleaner.exe", "ccleaner64.exe", "bleachbit.exe",
                      "bleachbit_console.exe", "bcwipe.exe", "bcwipetm.exe")),
    _rule("backdated", "traces", "Program whose created time may have been set back",
          "The created time is earlier than the time the name was written to this folder, and has no fraction "
          "of a second. Tools that change times leave that pattern.",
          "That it was done on purpose: unpacking an archive or copying a file can leave the same pattern.",
          "Compare the two created times in the details, then check the file itself.", weight=2, clock="born",
          check="backdated", pack=6, ends=(".exe", ".dll", ".sys", ".ps1", ".bat", ".scr"),
          where=("under/users", "under/programdata", "under/windows/temp", "under/perflogs"),
          times=("Created, as shown to users", "Last changed")),
    _rule("recycle", "traces", "Recycle Bin records",
          "One $I file for each deleted file, holding its original path and size. Its created time is when the file was deleted.",
          "Files deleted with Shift held down, or from a command line.", "Parse the folder with RBCmd.", many=True,
          clock="created", times=("Deleted", "Last changed"), starts=("$i",), where=("under/$recycle.bin",)),
    _rule("defender", "traces", "Microsoft Defender logs",
          "What Defender scanned and detected, and protection being switched off (events 5001, 5007, 5010 and 5012).",
          "Anything where another security product was in use.", "Collect the MPLog files and the Defender event log.",
          many=True, starts=("mplog-",), ends=(".log",),
          names=("microsoft-windows-windows defender%4operational.evtx",),
          where=("under/windows defender/support",) + _LOGS),
    _rule("defender-hits", "traces", "Microsoft Defender detections",
          "One file for each threat Defender detected. The file's time is the detection.",
          "What was detected: that is inside the file.", "Parse the DetectionHistory files, or read event 1116.",
          weight=2, many=True, where=("under/windows defender/scans/history/service/detectionhistory",)),
    _rule("memory", "traces", "Memory kept on disk",
          "Parts of memory written to disk. A hibernation file can hold running programs and passwords "
          "from the last time the machine slept.",
          "Anything without the file itself.", "Collect hiberfil.sys and any MEMORY.DMP before the machine is used again.",
          many=True, names=("hiberfil.sys", "pagefile.sys", "swapfile.sys", "memory.dmp"), where=("in/", "in/windows")),

    # ------------------------------------------------------------ from the JWDFIR field notes, https://jwdfir.com/field-notes/
    _rule("psexec-key", "remote", "PsExec left the name of the computer it came from",
          "Newer versions of PsExec leave a small key file in the Windows folder of the machine they were used against. "
          "Its name holds the name of the computer the command came from.",
          "Which account used it, or what was run. IT staff use PsExec too.",
          "Go to the computer the file name gives and collect from it. Read System event 7045 and Security event 4624 "
          "around the created time.", weight=3, clock="created", starts=("psexec-",), ends=(".key",), where=("in/windows",)),
    _rule("exchange-shell", "remote", "Script page where Exchange keeps its sign-in pages",
          "A page in a folder where the well-known Exchange attacks left their web shells. The sign-in pages Exchange "
          "itself puts there are left out.",
          "That it is harmful: an update can add a page. Attackers have also added code to Exchange's own pages, which "
          "this does not list.",
          "Compare the folder with a clean server of the same build. Look for the page's name in the IIS logs.",
          weight=3, clock="created", ends=(*_PAGES, ".aspx.req"),
          where=("under/frontend/httpproxy/owa/auth", "under/frontend/httpproxy/ecp/auth"),
          skip=("logon.aspx", "logoff.aspx", "errorfe.aspx", "expiredpassword.aspx", "frowny.aspx", "outlookcn.aspx",
                "signout.aspx", "redirsuiteserviceproxy.aspx", "svmfeedback.aspx", "timeoutlogoff.aspx")),
    _rule("cert-request-page", "remote", "Certificate request file that ends like a web page",
          "A file ending in .aspx.req. Attackers have made Exchange write a web shell by asking for a certificate and "
          "saving the request in a web folder.",
          "That it was used.", "Open the file as text and read it. Look for its name in the IIS logs.",
          weight=3, clock="created", ends=(".aspx.req", ".ashx.req"), needs_folder=True),
    _rule("exchange-logs", "remote", "Exchange's own logs",
          "Every request to webmail, the admin pages and remote PowerShell, with the account and address, and the "
          "management commands that were run.",
          "Requests from before the oldest log kept. Exchange deletes them after some weeks.",
          "Collect the Logging folder before it rolls over. Read the HttpProxy logs beside the IIS logs.", many=True,
          ends=(".log",), where=("under/logging/httpproxy", "under/logging/ecp", "under/logging/cmdletinfra")),
    _rule("sql-errorlog", "remote", "SQL Server's own log",
          "Failed sign-ins to SQL Server with the address they came from, and settings that were changed, such as "
          "xp_cmdshell being turned on.",
          "Sign-ins that worked, unless that was asked for. Seven files are kept by default, one for each start.",
          "Collect the ERRORLOG files. Trawl reads the failed sign-ins and the changed settings in them.", many=True,
          names=("errorlog", "errorlog.1", "errorlog.2", "errorlog.3", "errorlog.4", "errorlog.5", "errorlog.6"),
          where=("under/microsoft sql server/*/mssql/log",)),
    _rule("gateway-logs", "remote", "Remote Desktop gateway and network policy logs",
          "Who came in through the gateway, from which address and to which machine. The machine behind it only sees "
          "the gateway's own address.",
          "What was done in the session.", "Collect the log. Trawl reads the gateway's event log.", many=True,
          names=("microsoft-windows-terminalservices-gateway%4operational.evtx",), starts=("in",), ends=(".log",),
          where=("under/windows/system32/winevt/logs", "in/windows/system32/logfiles")),
    _rule("dhcp-log", "devices", "DHCP server log",
          "Which computer had which address, and when, for a week. It turns an address in another log into a machine.",
          "Machines with a fixed address. There is one file for each day of the week, and each is written over a week later.",
          "Collect it early. The times are local, not UTC.", many=True, starts=("dhcpsrvlog-", "dhcpv6srvlog-"),
          ends=(".log",), where=("in/windows/system32/dhcp",)),
    _rule("dns-log", "left", "DNS server log",
          "Changes to the names this server answers for, and, where it was turned on, every name each computer asked for.",
          "What was looked up, when only the audit log was on, which is usual.",
          "Collect it. Search for the names and addresses in the other findings.", many=True,
          names=("dns.log", "microsoft-windows-dnsserver%4audit.evtx", "microsoft-windows-dnsserver%4analytical.etl"),
          where=("in/windows/system32/dns", "under/windows/system32/winevt/logs")),
    _rule("sharepoint-shell", "remote", "Page that attackers left on a SharePoint server",
          "A page with a name that the attacks on SharePoint of 2025 used (ToolShell) is where SharePoint keeps its own pages. "
          "Theirs gave out the server's machine keys, and with those anybody can come back after the hole is closed.",
          "Whether the keys were taken. The web server's log shows whether the page was asked for.",
          "Collect the page. Look for its name in the IIS logs, install the updates, and then make new machine keys.",
          weight=3, clock="created", names=("debug_dev.js",), starts=("spinstall",), ends=_PAGES,
          where=("in/web server extensions/*/template/layouts",)),
    _rule("local-policy-script", "persist", "Script that Windows runs at start-up or sign-in by its own policy",
          "A script in this machine's own policy folder. Windows runs it when it starts, or when somebody signs in, and it is in "
          "none of the usual start-up lists. In a company the scripts come from the domain and are not kept here.",
          "That it is harmful, or that the policy still names it.",
          "Read the script, and scripts.ini in the folder above it, which says what is run.", weight=2, clock="created",
          ends=(".vbs", ".vbe", ".js", ".jse", ".wsf", ".ps1", ".bat", ".cmd", ".exe", ".hta"),
          where=tuple(f"under/windows/{s}/grouppolicy/{w}/scripts/{d}" for s in ("system32", "syswow64")
                      for w, d in (("machine", "startup"), ("machine", "shutdown"), ("user", "logon"), ("user", "logoff")))),
    _rule("gpo-tasks", "persist", "Group Policy that makes a scheduled task or runs a script on every computer",
          "A Group Policy on this domain controller makes a task or runs a script on each computer it reaches. "
          "Ransomware crews use one to start their program everywhere at once.",
          "That it is harmful: administrators do this too.",
          "Read the file. Security event 5136 says who changed the policy, and when.", weight=2,
          names=("scheduledtasks.xml", "scripts.ini", "psscripts.ini"),
          where=("under/sysvol/*/policies", "under/sysvol/*/*/policies", "under/sysvol_dfsr/*/policies")),
    _rule("wer", "ran", "Reports of programs that crashed",
          "Windows writes a report when a program crashes or hangs, with its path and often its hash. It is proof that "
          "the program ran.",
          "Programs that ran well. Old reports are deleted.",
          "Collect them. Read AppPath and the hash in each Report.wer.", many=True, names=("report.wer",),
          where=("under/microsoft/windows/wer",)),
    _rule("search-db", "devices", "Windows Search index",
          "The names, and often some of the contents, of files and mail that Windows indexed. It can still have files "
          "that were deleted.",
          "That anyone opened them.", "Collect it and read it with a tool such as SIDR or WinSearchDBAnalyzer.",
          names=("windows.edb", "windows.db", "windows-gather.db"), where=("under/microsoft/search/data/applications/windows",)),
    _rule("thumbcache", "devices", "Small pictures of files that were looked at",
          "File Explorer keeps a small picture of images, videos and documents it showed, even after the file is deleted.",
          "The file's name or folder, in most cases, or that anyone opened it.",
          "Collect the files and read them with Thumbcache Viewer.", many=True, starts=("thumbcache_",), ends=(".db",),
          where=("under/microsoft/windows/explorer",)),
    _rule("outlook-opened", "devices", "Attachments opened from Outlook",
          "When someone opens an attachment in Outlook, a copy is put here first. It is where a bad attachment is first "
          "written on this machine.",
          "That everything opened is still here: Outlook deletes most copies when it closes.",
          "Check the hash of any program, script or archive. Match its created time to the mail it came in.", weight=2,
          clock="created", where=("under/content.outlook",)),
    _rule("notepad-tabs", "devices", "Notes left in Notepad without saving",
          "Windows 11's Notepad keeps each open tab in a file here, saved or not. Intruders and people alike paste "
          "commands, addresses and passwords into it.",
          "Tabs that were closed.", "Collect the files and read them with a TabState parser. They can hold passwords, "
          "so treat them as such.", many=True, ends=(".bin",),
          where=("under/microsoft.windowsnotepad_8wekyb3d8bbwe/localstate/tabstate",)),
    _rule("hosts-file", "traces", "The hosts file",
          "A list that decides where a name leads before DNS is asked. Malware uses it to block updates and security "
          "sites, or to send a bank's name somewhere else.",
          "What is in it, or who changed it. Last changed is usually the day Windows was installed.",
          "Read the file. Any line without a # in front, that nobody can explain, matters.",
          names=("hosts",), where=("in/windows/system32/drivers/etc",)),
    _rule("veeam-logs", "traces", "Veeam backup logs",
          "Every backup and restore, and changes made to jobs. Intruders go for the backup server first: to delete "
          "copies, and to take the passwords stored in it.",
          "All of an attack: at the usual log level some leave nothing.",
          "Collect them. Search Svc.VeeamBackup.log for GetAllCreds, and look for accounts made on this server.",
          many=True, ends=(".log",), where=("under/programdata/veeam/backup",)),
    _rule("linux-inside", "traces", "The disk of a Linux system inside Windows",
          "WSL keeps a whole Linux system in this one file. What was run in it leaves little in Windows' own records.",
          "What is in it, without opening it. Docker Desktop makes one of its own.",
          "Collect it and open it as a disk. The shell history is in the home folders inside.",
          names=("ext4.vhdx",)),
    _rule("ai-agent", "ran", "Transcripts of an AI coding assistant",
          "Claude Code, Gemini CLI and Copilot CLI keep each session here: what the person asked and every command the "
          "assistant ran on this machine.",
          "Sessions that were deleted, or run on another machine. A command in it may have been turned down.",
          "Collect them and read them by time. They can hold passwords and source code, so treat them as such.",
          many=True, system="", ends=(".jsonl",),
          where=("under/.claude/projects", "in/.claude", "under/.gemini/tmp", "under/.copilot/session-state")),
    _rule("ai-connections", "persist", "What an AI assistant is allowed to start and reach",
          "These settings name the helper programs (MCP servers) an AI assistant starts by itself, and commands it runs "
          "at set moments. A line added here runs whenever the assistant does.",
          "That a line is harmful, or who added it.",
          "Read each command and address. Ask the person about any they do not know.", many=True, system="",
          names=("claude_desktop_config.json", ".claude.json", ".mcp.json", "mcp-config.json", "settings.json", "settings.local.json"),
          where=("in/appdata/roaming/claude", "in/users/*", "in/.claude", "in/.gemini", "in/.copilot", "in/home/*", "in/root")),
    _rule("ollama", "ran", "A language model run on this machine",
          "Ollama runs AI models here without the internet. Its log has each start and the addresses it listened on.",
          "What was asked of it, at the usual log level.",
          "Read server.log for the address it listened on. 0.0.0.0 means the network could use it.", many=True, system="",
          starts=("server",), ends=(".log",), where=("in/appdata/local/ollama",)),
    # ----------------------------------------------------------------- Linux, NAS
    _rule("sh-history", "ran", "Shell command history",
          "The commands this account typed, oldest first. Last changed is usually the end of its last session.",
          "When each command ran. A user can switch history off or empty the file.",
          "Collect the file and read it.", weight=2, system="linux",
          names=(".bash_history", ".zsh_history", ".ash_history", ".sh_history")),
    _rule("shm", "ran", "Files in shared memory",
          "Files in /dev/shm live only in memory. Intruders use it so that tools vanish at restart.",
          "That it is harmful: some programs use it for ordinary work.",
          "Collect the files before the machine restarts.", weight=2, system="linux", where=("under/dev/shm",)),
    _rule("tmp-programs", "ran", "Scripts or programs in a temporary folder",
          "Any account can write to these folders, so intruders drop and run tools from them.",
          "That it ran.", "Collect the file and check its hash.", weight=2, system="linux",
          ends=(".sh", ".py", ".pl", ".elf", ".so", ".bin"), where=("in/tmp", "in/var/tmp", "in/run/lock", "in/var/lock")),
    _rule("ssh-keys", "persist", "SSH keys allowed to sign in",
          "Each line is a key that can sign in as this account without a password. "
          "Last changed is the last time a key was added or removed.",
          "Who holds each key.", "Collect the file and ask the account's owner to account for every line.",
          weight=2, system="", names=("authorized_keys", "authorized_keys2")),
    _rule("ssh-known", "remote", "SSH servers this account connected to",
          "A line for each server this account has signed in to over SSH.",
          "When, unless there is only one. Names are often stored scrambled.", "Collect the file.",
          system="", names=("known_hosts",)),
    _rule("nix-auth", "remote", "Sign-in logs",
          "Sign-ins and failed attempts, including SSH, with the source address.",
          "Anything older than the oldest log kept.",
          "Collect the logs. The programs last and lastb show what is in wtmp and btmp.", many=True, system="linux",
          starts=("auth.log", "secure", "wtmp", "btmp", "lastlog"), where=("in/var/log",)),
    _rule("web-logs", "remote", "Web server logs",
          "Each request to a web site hosted here, with the caller's address.",
          "Requests from before the oldest log kept.", "Collect the logs for the days around the other findings.",
          many=True, system="linux", starts=("access.log", "access_log"),
          where=("under/var/log/nginx", "under/var/log/apache2", "under/var/log/httpd")),
    _rule("cron", "persist", "Scheduled jobs (cron)",
          "Commands set to run on a schedule, for the system or for one account.",
          "That a job is harmful. Read what it runs.", "Collect the files and read each line.", weight=2,
          # No cron runs a file whose name begins with a dot, such as Debian's own .placeholder.
          system="linux", where=("under/var/spool/cron", "in/etc/cron.d"), like=r"\\[^.\\][^\\]*$"),
    _rule("nix-startup", "persist", "System start-up and schedule files",
          "crontab and rc.local run commands on a schedule or at start-up. Last changed is the last edit.",
          "What was added, without the file.", "Collect the files and compare them with a clean copy.",
          weight=2, system="linux", names=("crontab", "rc.local"), where=("in/etc", "in/etc/rc.d")),
    _rule("preload", "persist", "Library forced into every program",
          "ld.so.preload makes every program load the libraries it lists. Most systems do not have the file, "
          "and rootkits use it to hide.",
          "That it is harmful, without reading it.", "Collect it and every library it names.", weight=3,
          system="linux", clock="created", names=("ld.so.preload",), where=("in/etc",)),
    _rule("systemd", "persist", "Services and timers added by an administrator",
          "Units in this folder were put there by hand or by an installer, and start with the system.",
          "That one is harmful.", "Read the ExecStart line of each one you do not recognise.", many=True,
          system="linux", ends=(".service", ".timer"), where=("in/etc/systemd/system",)),
    _rule("nix-accounts", "persist", "Account and sudo files",
          "Last changed is the last time an account, a password or a sudo rule changed.",
          "What changed, without the file.", "Collect the files and look for accounts nobody can explain.",
          many=True, system="linux", names=("passwd", "shadow", "group", "sudoers", "doas.conf"), where=("in/etc",)),
    _rule("rsync", "left", "rsync server settings",
          "This machine can serve or receive files over rsync. The settings name the shared folders.",
          "What was copied.", "Collect the files and the rsync log.", system="linux",
          names=("rsyncd.conf", "rsyncd.secrets"), where=("in/etc",)),
    _rule("nix-logs", "traces", "System logs",
          "Services starting and stopping, and messages from the system.",
          "Anything older than the oldest log kept.", "Collect the logs for the days around the other findings.",
          many=True, system="linux", starts=("syslog", "messages"), where=("in/var/log",)),
    _rule("other-history", "traces", "Other history files",
          "Files viewed, edited or fetched, and commands typed into Python or a database client.",
          "Times for each line.", "Collect the files and read them.", many=True, system="linux",
          names=(".viminfo", ".lesshst", ".python_history", ".mysql_history", ".psql_history", ".wget-hsts")),
    # ------------------------------------------------------------ Linux: tools, miners and ways to stay
    _rule("nix-tool-attack", "ran", "Linux attack tool, by name",
          "A file with the name of a known tool is, or was, on this drive: one that looks for a way to become root, takes "
          "passwords, or lets somebody control the machine from outside.",
          "That it ran, or who put it there. A security team testing this machine brings the same tools.",
          "Collect the file and check its hash. Look for its name in the shell histories and the audit log.",
          weight=3, clock="created", system="linux",
          names=("linpeas.sh", "linpeas_fat.sh", "linpeas_small.sh", "linpeas_linux_amd64", "linpeas_linux_386",
                 "linpeas_linux_arm64", "linpeas_linux_arm", "linenum.sh", "linux-exploit-suggester.sh",
                 "linux-exploit-suggester-2.pl", "lse.sh", "pspy32", "pspy64", "pspy32s", "pspy64s", "pwnkit", "pwnkit.c",
                 "dirtypipe", "dirtypipe.c", "traitor-amd64", "mimipenguin", "mimipenguin.sh", "mimipenguin.py", "deepce.sh",
                 "bloodhound-python", "nxc-ubuntu-latest", "evil-winrm", "msfvenom", "msfconsole", "merlin-agent",
                 "merlinagent-linux-x64", "merlinserver-linux-x64", "sliver-client", "sliver-server", "teamserver",
                 "villain.py", "hoaxshell.py", "ps-empire", "gs-netcat", "fscan", "fscan_amd64", "bpfdos", "ebpfkit",
                 "pidhide"),
          outside=("under/usr/share/bash-completion",)),
    _rule("nix-tool-scan", "ran", "Scanning or password guessing tool, by name",
          "A program for finding other machines, open services or weak passwords is on this drive.",
          "That it ran. Administrators use some of these every day.",
          "Ask who installed it, and see whether it arrived in the days of the break-in.", clock="created", system="linux",
          names=("nmap", "masscan", "zmap", "pnscan", "rustscan", "naabu", "nuclei", "hydra", "medusa", "ncrack", "hashcat",
                 "sqlmap", "sqlmap.py", "nikto", "wpscan", "gobuster", "feroxbuster", "ffuf", "netdiscover", "autorecon",
                 "crackmapexec", "netexec", "nxc"),
          where=("in/usr/bin", "in/usr/local/bin", "in/usr/sbin", "in/opt", "in/opt/*", "under/tmp", "under/var/tmp", "in/root",
                 "in/home/*", "in/usr/local/sbin")),
    _rule("nix-tunnel", "remote", "Linux tunnelling tool, by name",
          "A program that joins this machine to one outside, so that somebody can reach the network through it.",
          "That it ran, or where it led. Developers use some of these too.",
          "Collect the file and any settings beside it: they name the machine at the other end.",
          clock="created", system="linux",
          names=("chisel", "chisel_linux_amd64", "chisel_linux_arm64", "frpc", "frps", "frpc.ini", "frpc.toml", "frps.ini",
                 "frps.toml", "ngrok", "ngrok.yml", "gost", "gost-linux-amd64", "iox", "revsocks", "rathole", "ligolo-agent",
                 "ligolo-ng", "localtonet", "wstunnel", "stowaway", "linux_x64_agent",
                 # a connection inside questions to a name server
                 "iodine", "iodined", "dnscat2", "dnscat2.rb", "dns2tcpc", "dns2tcpd", "dnstt-client", "dnstt-server"),
          outside=("under/usr/share",)),
    _rule("nix-miner", "ran", "Program that mines cryptocurrency, by name",
          "A miner, or a file of a family of malware that brings one, is on this drive. Intruders install them on servers "
          "they have broken into, and a miner is often the first sign that others got in the same way.",
          "That it ran, or how it got here. Somebody may mine on purpose.",
          "Collect it with its settings, which hold the address it pays to. Look at the cron jobs and services made in the "
          "same minutes.", weight=3, clock="created", system="linux",
          names=("xmrig", "xmrig-notls", "xmr-stak", "xmr-stak-rx", "xmrig-proxy", "cpuminer", "minerd", "ccminer", "nbminer",
                 "cryptonight", "kinsing", "kdevtmpfsi", "kthreaddk")),
    # Kinsing writes itself to a temporary folder again and again, each time under its name and eight letters, and its
    # miner under its name and a number. One server had 177 of them. The plain names are in the rule above.
    _rule("nix-miner-copies", "ran", "Copies of a mining program, each with a random ending",
          "The malware family Kinsing brings a miner and writes both to a temporary folder over and over, under its own "
          "name and a few random letters or numbers. A copy for nearly every day means that whoever sent it could come "
          "back each time.",
          "That each one ran. Something may have stopped them.",
          "Close the hole they came in by first, or they are back within the day. Compare the times of the copies with the "
          "web server's log and the cron jobs.", weight=3, clock="created", many=True, system="linux",
          where=("under/tmp", "under/var/tmp", "under/dev/shm", "under/run"), starts=("kinsing_", "kdevtmpfsi"),
          like=r"\\(?:kinsing_[a-z0-9]{6,12}|kdevtmpfsi\d{4,20})$"),
    _rule("nix-rootkit", "traces", "Rootkit or hidden backdoor, by name",
          "A file with the name of a known rootkit, or one that a known backdoor leaves behind. These hide files, programs "
          "and connections from the people looking for them.",
          "That it was loaded. A name can be a coincidence.",
          "Do not trust what this machine says about itself. Collect its drive from outside, or its memory, and compare.",
          weight=3, clock="created", system="linux",
          names=("diamorphine.ko", "reptile.ko", "suterusu.ko", "adore-ng.ko", "rootkit.ko", "puma.ko", "libprocesshider.so",
                 "processhider.c", "ebpfbackdoor", "triplecross", "haldrund.pid", "kdevrund.pid",
                 # PeerBlight, https://www.huntress.com/blog/peerblight-linux-backdoor-exploits-react2shell
                 "systemd-daemon", "systemd-agent.service", "sshd-agent")),
    _rule("nix-loose-module", "persist", "Kernel module in a folder anyone can write to",
          "A .ko file is loaded into the heart of the system. Real ones live under /lib/modules.",
          "That it was loaded. Somebody building a driver may have left it.",
          "Collect the file and look for insmod or modprobe in the shell histories.", weight=2, clock="created", system="linux",
          ends=(".ko",), where=("under/tmp", "under/var/tmp", "under/dev/shm", "under/run/lock", "under/var/lock", "in/root")),
    _rule("nix-tmp-runs", "ran", "Program in a temporary folder",
          "A file straight in /tmp or /var/tmp that somebody may run. Any account can write there, so intruders put their tools there, "
          "often with a short name and no ending.",
          "That it ran, or that it is harmful. Installers and administrators leave a program there too.",
          "Collect the file and check its hash, then look for its name in the shell histories.", weight=2, clock="created",
          system="linux", check="runs", where=("in/tmp", "in/var/tmp", "in/run/lock", "in/var/lock"),
          like=r"\\(?!(?:" + "|".join(_POSED) + r")|(?:" + "|".join(_POSED_WHOLE) + r")$)(?![^\\]*\.(?:sh|py|pl|elf|so|bin|" + _NOT_RUN + r")$)[^\\]+$"),
    _rule("nix-posing", "ran", "Named like a part of Linux, where that part never is",
          "The kernel's own workers, such as kworker, are not files at all, and services such as sshd or systemd-logind are only in the "
          "system's own folders. A program with such a name in a temporary folder or an account's home is made to be overlooked.",
          "That it ran. Somebody building the real program from its source could have one.",
          "Collect the file and check its hash. Look for its name among the running programs and in the shell histories.", weight=3,
          clock="created", system="linux", names=_POSED_WHOLE, starts=_POSED,
          where=("under/tmp", "under/var/tmp", "under/dev/shm", "in/run/lock", "in/var/lock", "in/home/*", "in/root"),
          outside=("under/usr", "under/sbin", "under/bin", "under/lib", "under/lib64", "under/etc", "under/pam.d", "under/init.d", "under/share", "under/src", "under/proc", "under/sys")),
    _rule("nix-odd-place", "ran", "Program straight in a system folder that holds none",
          "Programs are in folders such as /usr/bin. A file that may be run and lies straight in /etc, /usr, /var or /dev was put there by hand.",
          "Who put it there. An administrator can have.",
          "Collect the file and check its hash. Then look for what starts it: a scheduled job, a service or rc.local.", weight=2, clock="created",
          system="linux", check="runs", where=("in/etc", "in/usr", "in/var", "in/dev"),
          # Straight in the machine's own folder, or in that of a copy: "[root]", "srv01".
          like=r"^(?:(?!(?:usr|opt|home|srv|var|mnt|media|root|tmp|snap|lib|proc|sys|run|data)\\)[^\\]{1,60}\\)?(?!etc\\[^\\]+\.sh$)(?:etc|usr|var|dev)\\"
               r"(?!(?:rc|rc\.(?:local|sysinit|boot|shutdown|firewall)|qemu-if(?:up|down)|profile|bash\.\w+|bashrc|zshrc|environment|hosts|fstab|crontab|passwd|group|sudoers)$)"
               r"(?![^\\]*\." + _NOT_RUN + r"$)[^\\]+$"),
    _rule("nix-hidden-program", "ran", "Program with a hidden name",
          "A file that may be run and whose name begins with a dot, which an ordinary listing leaves out.",
          "That it is harmful. A few honest programs hide a helper.",
          "Collect the file and check its hash. Then look for what starts it.", weight=2, clock="created", system="linux", check="runs",
          starts=(".",), where=("in/home/*", "in/root", "under/.config", "in/usr/bin", "in/usr/sbin", "in/bin", "in/sbin", "in/usr/lib", "in/usr/local/bin", "in/opt"),
          # Settings that some account made runnable by mistake.
          like=r"\\\.(?!(?:x(?:initrc|session|profile|resources|clients)|(?:bash_|z)?(?:profile|login|logout|env|aliases|history)|[^\\]*(?:rc|_history|ignore|\.hmac|\.sw[op])|[^\\]*\." + _NOT_RUN + r")$)[^\\]+$"),
    _rule("nix-hidden-place", "ran", "Program in a hidden folder among Linux's own files",
          "A folder whose name begins with a dot, or is made of dots or spaces, with programs in it, lies in one of the folders the system itself "
          "fills, such as /usr/lib, /usr/share/man or /dev. An ordinary listing leaves it out, and nobody looks for programs there. Rootkits and "
          "the tools that come with them are kept in such places.",
          "That the programs ran, or who put them there. Somebody who packs software can have left a folder of their own in it.",
          "Collect the whole folder before anything else. Read the scripts in it, check the programs' hashes, and look for its path in the shell "
          "histories and among what starts by itself.", weight=3, clock="created", many=True, system="linux", check="runs",
          where=("under/usr", "under/dev", "under/etc", "under/lib", "under/lib64", "under/bin", "under/sbin"),
          like=_IN_SYSTEM + r"(?:(?:usr\\(?:s?bin|games|lib(?:32|64|x32|exec)?|include|share|man|doc|info)|s?bin|lib(?:32|64|x32)?|etc|dev)\\)(?!python|node_modules\\|jvm\\|debug\\)(?:(?!node_modules\\|site-packages\\|dist-packages\\)[^\\]+\\){0,2}"
               r"(?:\.(?!(?:" + _HONEST_HIDDEN + r")\\)[^\\]+|\s+)\\"),
    _rule("nix-dev-file", "traces", "Ordinary file among the devices",
          "/dev has devices and links, and no ordinary files with something in them. Old and new rootkits keep their settings there, under the name "
          "of a device that does not exist.",
          "What it is for. A command that was meant to write to a device that was missing leaves a file of that name, often a very large one.",
          "Collect the file and read it: a short list of names, addresses or ports is what a rootkit was told to hide.", weight=3, clock="created",
          system="linux", check="plain", where=("in/dev",), min_size=1,
          like=_IN_SYSTEM + r"dev\\(?!(?:makedev(?:\.\w+)?|null|core|nul|\.[^\\]+|sd[a-z]\d*|nvme[^\\]*|st\d|nst\d)$)[^\\]+$"),
    _rule("nix-no-history", "traces", "Shell history that is thrown away as it is written",
          "The file a shell writes its commands to is a link to /dev/null, so nothing that was typed was ever kept. Rootkits set this up for "
          "every account they can reach.",
          "Who did it. A few administrators do this to their own account.",
          "Ask the account's owner. When the link was made is when somebody did not want to be read any more, so look at what else changed then.",
          weight=2, clock="created", system="linux", check="void", names=(".bash_history", ".sh_history", ".zsh_history", ".ash_history", ".ksh_history", ".history")),
    _rule("nix-hidden-start", "persist", "Hidden file among the things that start by themselves",
          "A service or a scheduled job whose name begins with a dot, which an ordinary listing leaves out. Nothing honest hides one.",
          "That it was switched on, or ran.", "Read the file and collect what it starts. Then look for who signed in just before it was made.",
          weight=3, clock="created", system="linux", starts=(".",),
          where=("in/etc/systemd/system", "in/usr/lib/systemd/system", "in/lib/systemd/system", "in/.config/systemd/user", "in/etc/cron.d", "in/etc/cron.hourly",
                 "in/etc/cron.daily", "in/etc/cron.weekly", "in/etc/cron.monthly", "in/etc/init.d", "in/var/spool/cron", "in/var/spool/cron/crontabs"),
          like=r"\\\.(?!(?:placeholder|depend\.\w+|legacy-bootordering|git\w+|keep[^\\]*|cron\.\w+|[^\\]*\.sw[opx])$)[^\\]+$"),
    _rule("nix-hidden-tmp", "ran", "Files in a hidden folder inside a temporary one",
          "A folder whose name starts with a dot is not shown by an ordinary listing. Miners and intruders keep their tools in one.",
          "That they are harmful. A few programs make one for themselves.",
          "Collect the folder and check each program in it.", weight=2, clock="created", many=True, system="linux",
          where=("under/tmp/.*", "under/var/tmp/.*", "under/run/lock/.*", "under/var/lock/.*"),
          outside=("under/home", "under/users", "under/usr", "under/opt", "under/srv", "under/www", "under/var/lib", "under/tmp/.x11-unix", "under/tmp/.ice-unix", "under/tmp/.font-unix", "under/tmp/.xim-unix",
                   "under/tmp/.test-unix", "under/tmp/.dotnet", "under/tmp/.mount_*", "under/tmp/.org.chromium.*",
                   "under/tmp/.com.google.*")),
    _rule("nix-shadow-copy", "creds", "Copy of the password file",
          "A copy of passwd or shadow outside /etc. With shadow in hand, passwords can be guessed on another machine.",
          "That it left this machine, or that a password was found. A backup can leave one too.",
          "See whether it holds password hashes. If it does, change every password in it.", weight=3, clock="created",
          system="linux", names=("shadow", "passwd", "shadow.txt", "passwd.txt", "shadow.bak", "unshadowed.txt", "unshadow.txt"),
          where=("under/tmp", "under/var/tmp", "under/dev/shm", "in/home/*", "in/root", "under/var/www"),
          outside=("in/etc",)),  # a system unpacked in a folder
    _rule("nix-upload-code", "remote", "Program in a web site's upload folder",
          "Folders for uploads should hold pictures and documents. A page of code there can be a web shell.",
          "That it is harmful. Some add-ons keep code in their upload folder.",
          "Read the file, and look for its name in the web server's logs.", weight=2, clock="created", system="linux",
          ends=(".php", ".php5", ".phtml", ".phar", ".jsp", ".jspx", ".cgi", ".pl"), skip=("index.php",),
          where=("under/wp-content/uploads", "under/var/www/html/uploads", "under/html/images", "under/var/www/html/upload")),
    _rule("nix-ssh-rc", "persist", "Commands run at each SSH sign-in",
          "sshrc, or a file called rc in an account's .ssh folder, runs at every SSH sign-in. Most machines have neither.",
          "What it does, without the file.", "Read it, and ask the owner of the account.", weight=2, system="linux",
          names=("rc", "environment", "sshrc"), where=("in/.ssh", "in/etc/ssh")),
    _rule("nix-all-shells", "persist", "Files every account's shell runs",
          "A line added to one of these runs whenever anyone opens a shell or signs in.",
          "What was added. Updates change them too.", "Compare them with a clean machine of the same version.", many=True,
          system="linux", names=("profile", "bash.bashrc", "bashrc", "bash.bash_logout", "environment", "zshrc", "zshenv", "zprofile"),
          where=("in/etc", "in/etc/zsh")),
    _rule("nix-init", "persist", "Old-style start-up scripts",
          "Scripts here start with the machine. Newer systems still run them.",
          "That one is harmful. Packages put most of them here.", "Read any that no package put there.", many=True, system="linux",
          where=("in/etc/init.d", "in/etc/rc.d/init.d", "in/etc/init")),
    _rule("nix-cron-daily", "persist", "Scripts run every hour, day, week or month",
          "Every script in these folders runs as root on that schedule.",
          "That one is harmful. Packages put some here.", "Read any that no package put there.", many=True, system="linux",
          where=("in/etc/cron.hourly", "in/etc/cron.daily", "in/etc/cron.weekly", "in/etc/cron.monthly", "in/etc/crontabs",
                 "in/etc/periodic/*")),
    _rule("nix-generators", "persist", "Programs run before any service starts",
          "systemd runs the programs in these folders first of all, as root. An ordinary system has none here: its own are in "
          "/usr/lib.", "That one is harmful.", "Collect each one and check that a package owns it.", weight=2, system="linux",
          where=("in/etc/systemd/system-generators", "in/usr/local/lib/systemd/system-generators",
                 "in/etc/systemd/user-generators", "in/run/systemd/system-generators")),
    _rule("nix-drop-ins", "persist", "Changes made to a service",
          "A file here changes how an existing service starts. One line can make a trusted service run something else.",
          "That it is harmful. Administrators set limits this way.", "Look for ExecStart, ExecStartPre and ExecStartPost.",
          many=True, system="linux", ends=(".conf",), where=("in/etc/systemd/system/*.service.d",)),
    _rule("nix-package-hooks", "persist", "Commands run by the package manager",
          "Settings here can run a command each time something is installed or updated.",
          "That one is harmful. Most systems have a few.", "Look for Pre-Invoke and Post-Invoke, and for plug-ins nobody can explain.",
          many=True, system="linux", where=("in/etc/apt/apt.conf.d", "in/etc/dnf/plugins", "in/etc/yum/pluginconf.d")),
    _rule("nix-network-hooks", "persist", "Scripts run when the network comes up",
          "Scripts here run as root when a network connects.", "That one is harmful. Packages put some here.",
          "Read any that no package put there.", many=True, system="linux",
          where=("under/etc/networkmanager/dispatcher.d", "in/etc/network/if-up.d", "in/etc/network/if-pre-up.d",
                 "under/etc/networkd-dispatcher")),
    _rule("nix-git-hooks", "persist", "Commands run by git",
          "A hook runs by itself when somebody commits, merges or fetches in that folder.",
          "That it is harmful. Development teams use hooks to check their work.",
          "Read each one. Look at who changed it last.", many=True, system="linux",
          names=("pre-commit", "post-commit", "commit-msg", "prepare-commit-msg", "pre-push", "post-checkout", "post-merge",
                 "post-rewrite", "pre-rebase", "pre-receive", "post-receive", "post-update", "applypatch-msg", "pre-applypatch"),
          where=("in/.git/hooks",)),
    # ------------------------------------------------------------ VMware ESXi
    _rule("esxi-shell", "ran", "Commands typed on the ESXi host",
          "Every command typed into the ESXi shell, with the time and the account. Ransomware crews stop the machines and "
          "start their program from here.",
          "Commands sent another way, such as from vCenter. The log is lost when the host restarts, unless it is kept on a disk.",
          "Collect the log and its older copies. Match the number after the word shell with auth.log to see where the sign-in "
          "came from.", many=True, system="esxi", starts=("shell.",),
          where=("in/var/log", "in/var/run/log", "in/scratch/log", "in/vmfs/volumes/*/log")),
    _rule("esxi-logs", "traces", "The ESXi host's own logs",
          "hostd has sign-ins and what was done to each machine, vobd has SSH and the shell being switched on, and vmkernel "
          "has the disks and drivers.",
          "Anything older than the oldest log kept. Many hosts keep only a few days, or lose them at a restart.",
          "Collect them all, with the older copies, before the host is restarted. Ask for the copy on the log server too.",
          many=True, system="esxi",
          starts=("hostd.", "vobd.", "vmkernel.", "vpxa.", "esxupdate.", "vmauthd.", "vmkwarning.", "vmksummary.", "rhttpproxy."),
          where=("in/var/log", "in/var/run/log", "in/scratch/log", "in/vmfs/volumes/*/log")),
    _rule("esxi-auth", "remote", "ESXi sign-in log",
          "Sign-ins to the host itself over SSH and at its screen, and the failed ones, with the source address.",
          "Sign-ins to the web page, which are in hostd.log.", "Collect it with its older copies.", many=True, system="esxi",
          starts=("auth.",), where=("in/var/run/log", "in/scratch/log", "in/vmfs/volumes/*/log")),
    _rule("esxi-startup", "persist", "Script the ESXi host runs at start-up",
          "local.sh is one of the few files on a host that stays after a restart, and it runs at every start. Every host has one, "
          "and a new one holds only comments.",
          "What was added, without the file.", "Read it. Any line that is not a comment needs an explanation.", many=True,
          system="esxi", where=("in/etc/rc.local.d",)),
    _rule("esxi-backdoor", "persist", "Backdoor made for ESXi, by name and place",
          "A known backdoor for ESXi keeps itself at this path, with a name chosen to look like a part of VMware. Another "
          "file it changes is hostd-probe.sh.",
          "That it is that backdoor, without reading it.",
          "Collect it, and read /etc/rc.local.d/local.sh and /etc/vmware/rhttpproxy/endpoints.conf.", weight=3, clock="created",
          system="esxi", names=("vmtools.py", "hostd-probe.sh.1"), where=("in/store/packages", "in/packages", "in/bin")),
    _rule("esxi-config", "traces", "ESXi settings",
          "The host's settings: its accounts and rights, firewall, SSH, the list of machines, and what its web address passes on.",
          "What changed, without an older copy.",
          "Compare with a backup. In endpoints.conf look for an address nobody can explain.", many=True, system="esxi",
          names=("esx.conf", "vminventory.xml", "authorization.xml", "endpoints.conf", "vmsyslog.conf"),
          where=("in/etc/vmware", "in/etc/vmware/hostd", "in/etc/vmware/rhttpproxy", "in/etc")),
    _rule("esxi-packages", "persist", "What is installed on the ESXi host",
          "One file for each package (VIB) on the host, with its maker, how far it is trusted and the day it was installed.",
          "Programs put there without a package.",
          "Look for one marked CommunitySupported, or from a maker nobody knows, and check with esxcli software vib signature verify.",
          many=True, system="esxi", ends=(".xml",), where=("in/var/db/esximg/vibs", "in/var/db/payload")),
    _rule("esxi-package-file", "persist", "Package for ESXi",
          "A .vib file adds a program or a driver to an ESXi host. Intruders have used one to stay on a host.",
          "That it was installed, or that it is harmful. Makers of hardware send their drivers this way.",
          "Ask who brought it here and check who signed it.", clock="created", system="esxi", ends=(".vib",)),
    _rule("esxi-datastore-program", "ran", "Script or program among the machines' disks",
          "Storage for virtual machines holds their disks and settings. Intruders put their programs here because there is room "
          "and it stays after a restart.",
          "That it ran, or that it is harmful. Some administrators keep a backup script here.",
          "Collect it and look for its name in shell.log.", weight=2, clock="created", system="esxi",
          ends=(".sh", ".py", ".pl", ".elf", ".out"), where=("in/vmfs/volumes", "in/vmfs/volumes/*", "in/vmfs/volumes/*/*"),
          outside=("in/vmfs/volumes/*/packages", "in/vmfs/volumes/*/locker", "in/vmfs/volumes/*/vmtools", "in/vmfs/volumes/*/store")),
    _rule("esxi-encryptor", "ran", "Program that encrypts virtual machines, by name",
          "A name that ransomware for ESXi has been given, in a folder such crews copy it to.",
          "That it ran. The name alone proves nothing.",
          "Keep a copy: it can hold the crew's name and how it was started. Look for it in shell.log.", weight=3, clock="created",
          system="esxi", names=("encrypt", "encrypt.sh", "encryptor", "esxi_encrypt", "esxi_encryptor", "esxi_locker", "esxi.elf",
                                "encryptor.elf", "encrypt.elf", "locker.elf"),
          where=("in/tmp", "in/var/tmp", "in/scratch", "in/root", "in/vmfs/volumes", "in/vmfs/volumes/*", "in/vmfs/volumes/*/*")),
    _rule("esxi-disk-renamed", "ran", "Virtual machines' files with another ending added",
          "A machine's disk or settings with something after its own ending, such as server.vmdk.k3x9q. Ransomware for ESXi "
          "leaves them like this, and many crews make up a new ending for each victim. The count shows how far it got.",
          "That they are encrypted. Somebody may have renamed one by hand, though usually not many at once.",
          "Do not restart or delete anything on this storage. Look at the start of one of the files, and find the oldest.",
          weight=3, many=True, system="esxi", times=("Created", "Encrypted"), check="after-disk", where=("under/vmfs/volumes",)),
    _rule("esxi-welcome", "traces", "Text and pages the ESXi host shows",
          "The welcome text and the first page of the host's web address. Some ransomware puts its note here.",
          "What changed, without the file.", "Read them. A date near the other findings is worth a look.", many=True,
          system="esxi", names=("welcome", "index.html"), where=("in/etc/vmware", "in/usr/lib/vmware/hostd/docroot",
                                                                  "in/usr/lib/vmware/hostd/docroot/ui")),
    # ------------------------------------------------------------ Linux, from the JWDFIR field notes
    _rule("nix-shell-start", "persist", "Files a shell runs when it starts",
          "A line added to one of these runs each time that account opens a shell or signs in. Intruders add a command, "
          "or turn the history off.",
          "What was added, or that it ran. Last changed is the last edit, whoever made it.",
          "Collect them and compare with /etc/skel or a clean machine.", many=True, system="linux",
          names=(".bashrc", ".bash_profile", ".bash_login", ".profile", ".bash_logout", ".zshrc", ".zprofile", ".zshenv")),
    _rule("nix-profile-d", "persist", "Scripts run at every sign-in",
          "Scripts here run for every account that signs in.", "That one is harmful. Packages put some here.",
          "Read any that no package put there.", many=True, system="linux", ends=(".sh",), where=("in/etc/profile.d",)),
    _rule("nix-at", "persist", "Jobs waiting to run once",
          "A job set with at runs once and is then deleted. One here has not run yet.",
          "Jobs that already ran.", "Read the end of the file, where the commands are.", weight=2, system="linux",
          # at keeps the number of its last job in .SEQ. A job's name is a letter and thirteen signs.
          where=("under/var/spool/at", "under/var/spool/cron/atjobs"), like=r"\\(?!\.seq$)[^\\]+$"),
    _rule("nix-user-units", "persist", "Services set up for one account",
          "Units in an account's own folder start when it signs in, and need no administrator to add.",
          "That one is harmful or was turned on.", "Read the ExecStart line of each.", weight=2, system="linux",
          ends=(".service", ".timer"), where=("under/.config/systemd/user",)),
    _rule("nix-udev", "persist", "Rules run when a device appears",
          "A udev rule can run a program when a device appears, which some do at every start.",
          "That one is harmful. Packages for hardware add rules here.", "Look for RUN+= in each file.", many=True,
          system="linux", ends=(".rules",), where=("in/etc/udev/rules.d",)),
    _rule("nix-motd", "persist", "Scripts run when somebody signs in over SSH",
          "The scripts that make the welcome text run as root at each sign-in.",
          "That one was changed by an intruder.", "Compare them with a clean machine of the same version.", many=True,
          system="linux", where=("in/etc/update-motd.d",)),
    _rule("nix-pam", "persist", "The rules for checking passwords (PAM)",
          "These files decide how a password is checked. One changed line can let in anyone who knows a word.",
          "What changed, without the file. Updates change them too.",
          "Compare them with the package's own, and check the modules with dpkg --verify or rpm -Va.", many=True,
          system="linux", where=("in/etc/pam.d",)),
    _rule("nix-modules-load", "persist", "Kernel modules loaded at start-up",
          "Names of modules the kernel loads at start-up. Rootkits come back this way.",
          "That one is harmful.", "Check that a package owns each module it names.", many=True, system="linux",
          ends=(".conf",), where=("in/etc/modules-load.d",)),
    _rule("nix-autostart", "persist", "Programs started with the desktop",
          "Each file here starts a program when the account signs in to the desktop.",
          "That one is harmful.", "Read the Exec line of each.", system="linux", many=True, ends=(".desktop",),
          where=("under/.config/autostart", "in/etc/xdg/autostart")),
    _rule("nix-sudo-rules", "persist", "Extra rules for who may act as root",
          "A file here can let an account run anything as root without a password.",
          "What it says, without the file.", "Look for NOPASSWD and for accounts nobody can explain.", many=True,
          system="linux", where=("in/etc/sudoers.d",)),
    _rule("nix-sshd", "remote", "SSH server settings",
          "Who may sign in over SSH, how, and which files hold the keys that are allowed.",
          "What changed, without the file.",
          "Check PermitRootLogin, PasswordAuthentication, AuthorizedKeysFile and any Match lines.", many=True, system="linux",
          names=("sshd_config",), ends=(".conf",), where=("in/etc/ssh/sshd_config.d", "in/etc/ssh")),
    _rule("nix-journal", "traces", "The systemd journal",
          "What services and the kernel said, sign-ins and sudo included, with exact times.",
          "Anything from before its oldest file.", "Collect the folder and read it with journalctl --file.", many=True,
          system="linux", ends=(".journal",), where=("under/var/log/journal",)),
    _rule("nix-audit", "traces", "The audit log",
          "Programs started, files opened and sign-ins, as far as the rules in /etc/audit ask for them.",
          "Anything no rule asked for.", "Read it with ausearch and aureport.", many=True, system="linux",
          starts=("audit.log",), where=("in/var/log/audit",)),
    _rule("nix-packages", "ran", "What was installed, and when",
          "Every package installed, updated or removed, with the time and often the command.",
          "Programs put there without the package manager.",
          "Look for compilers, scanners and tunnels installed in the days of the break-in.", many=True, system="linux",
          starts=("dpkg.log", "history.log", "term.log", "dnf.log", "dnf5.log", "yum.log"), where=("in/var/log", "in/var/log/apt")),
    _rule("nix-last", "remote", "Last sign-in of each account",
          "When each account last signed in and from where, in the newer kind of file.",
          "Earlier sign-ins, in lastlog2.db.", "Collect it and read it with lastlog2 or wtmpdb.", system="linux",
          names=("lastlog2.db", "wtmp.db"), where=("in/var/lib/lastlog", "in/var/lib/wtmpdb", "in/var/log")),
    _rule("nix-containers", "ran", "What containers wrote out",
          "Everything a container printed, with the time, and how it was set up.",
          "What was done inside a container that was deleted: its files go with it.",
          "Collect the folder. Look in config.v2.json for a container given the whole machine (Privileged, or / mounted).",
          many=True, system="linux", names=("config.v2.json",), ends=("-json.log",),
          where=("under/var/lib/docker/containers",)),
    _rule("nix-trash", "traces", "Files put in the desktop's trash",
          "Each .trashinfo file has where a file was and when it was thrown away.",
          "Files deleted from the command line.", "Read them, and look for the files beside them.", many=True, system="linux",
          ends=(".trashinfo",), where=("under/.local/share/trash/info",)),
    _rule("nix-recent", "devices", "Files opened on the desktop",
          "A list of files opened from desktop programs, with times and the program.",
          "Files opened from the command line.", "Collect it and read it as text.", system="linux",
          names=("recently-used.xbel",)),
]

# A drive inside a drive: a system folder below a user's, ProgramData's or the temporary folder. The first group is
# the folder that holds it. Windows.old is this machine's own past, and is not one. A folder with the right name is
# not enough by itself, since anyone can make one: ``findings`` asks for a copied registry file, event log or
# Prefetch file under the same folder before it leaves the others out.
NESTED = (r"^((?:[a-z]:\\)?(?:users\\[^\\]+|programdata|windows\\temp|\$recycle\.bin)(?:\\.*?)??)\\(?:"
          r"(?:[a-z]\\)?(?:windows\\(?:system32|prefetch|appcompat|inf|tasks|temp)|users\\[^\\]+|programdata\\microsoft|\$recycle\.bin|inetpub)"
          r"|[a-z]\\(?:program files(?: \(x86\))?|programdata|windows))(?:\\|$)")

# A virtual machine's file with an ending of somebody else's after its own. The endings left out are the ones that
# backups, copies and checks add.
AFTER_DISK = (r"\.(?:vmdk|vmx|vmxf|vmsd|vmsn|vmem|nvram|vswp|vhdx?|vdi|qcow2)\.(?!(?:.*\.)?(?:lck|lock|bak|bck|bkp|backup|old|orig|save|sav"
              r"|disabled|gz|tgz|zip|xz|zst|bz2|7z|rar|tar|tmp|part|filepart|crdownload|md5|sha1|sha256|sig|txt|json|xml|log|copy|new|[\d_-]+)$).{2,80}$")

# Files of a rule marked ``pack`` belong together when each arrived within this many seconds of the one before.
TOGETHER = 300

# Why a finding looks ordinary: for these rules, in a folder like this (or this many files at once).
# Each names what usually puts the file there, by its whole path and not by one folder's name: an intruder can call a
# folder anything. They can still use the real one, which is why the finding is listed. ``copy`` asks for a file
# inside a copy of a drive that was found to be one.
CALM = [
    {"rules": ["portable-python"], "where": r"^(?:[a-z]:\\)?users\\(?!public\\)[^\\]+\\(?:(?!appdata\\|downloads\\)(?:.*\\)?\.?venv\\scripts"
     r"|appdata\\(?:local\\programs\\python\\python\d+(?:-\d+)?|(?:local|roaming)\\uv\\(?:python\\cpython-[^\\]+(?:\\lib\\venv\\scripts\\nt)?|tools\\[^\\]+\\scripts|cache\\.+)"
     r"|local\\pypoetry\\cache\\virtualenvs\\[^\\]+\\scripts)|(?:pipx|\.local\\pipx)\\venvs\\[^\\]+\\scripts"
     r"|\.virtualenvs\\[^\\]+\\scripts|\.pyenv\\pyenv-win\\versions\\[^\\]+|(?:mini|ana)conda\d?(?:\\envs\\[^\\]+)?)$",
     "files": 0, "why": "It is part of a programming environment that a developer's tool set up."},
    {"rules": ["backdated"], "where": r"^(?:[a-z]:\\)?(?:users\\[^\\]+\\appdata\\local\\microsoft|program files)\\winget\\packages\\[^\\]+_microsoft\.winget\.source_8wekyb3d8bbwe(?:\\|$)",
     "files": 0, "why": "Windows' own package manager, winget, unpacked it here."},
    {"rules": ["ssh-private"], "where": r"^(?:[a-z]:\\)?users\\[^\\]+\\\.ollama$", "files": 0, "why": "Ollama makes this key for itself when it is installed."},
    {"rules": ["backdated"], "where": "", "files": 6,
     "why": "Many files under one folder arrived within minutes of each other with this pattern, which is what unpacking an installer or an archive leaves."},
    {"rules": ["driver-abuse"], "where": r"^(?:[a-z]:\\)?program files(?: \(x86\))?\\(?:msi afterburner|msi|rivatuner statistics server|evga|asus|gigabyte|asrock|cpuid|techpowerup|openhardwaremonitor|fancontrol|process hacker 2|systeminformer|dell|hp|lenovo|intel|amd)(?:\\|$)", "files": 0,
     "why": "It sits with an installed program that brings a driver like this. A driver an attacker brings is usually in a user, temporary or Windows folder."},
    {"rules": ["ntds-copy"],
     "where": r"^(?:[a-z]:\\)?windows\\winsxs\\(?:amd64|x86|wow64|arm64)_microsoft-windows-(?:d\.\.rvices|directoryservices)-domain-files_31bf3856ad364e35_\d+\.\d+\.\d+\.\d+_none_[0-9a-f]{16}$",
     "files": 0, "why": "Windows keeps a blank Active Directory template file here in the WinSxS component store when the AD DS role is installed."},
    {"rules": ["ntds-copy"],
     "where": r"^(?:[a-z]:\\)?windows\\system32$",
     "files": 0, "template": True,
     "why": "Windows keeps a blank Active Directory template file here when the AD DS role is installed; it has the same size as the WinSxS template and was made no later than Windows\\NTDS\\ntds.dit."},
    # Nothing is in it, so nothing can run from it. Its name alone would say that a miner was here.
    {"rules": ["nix-miner"], "where": "", "files": 0, "empty": True,
     "why": "The file is empty, so there is no program in it. People put an empty file under this name to keep the miner from being written there. So somebody knew of one on this machine."},
    # Files a rule finds by name alone, inside a copy of another drive.
    {"rules": ["ps-history", "anydesk", "teamviewer", "rclone", "transfer-config", "activity", "ssh-known", "ssh-keys", "ssh-private",
               "firewall-log", "browser-firefox", "screenconnect", "remote-tools", "remote-other", "tool-transfer", "setup-passwords"],
     "where": "", "files": 0, "copy": True, "why": "It is inside a copy of another drive that is kept in a folder here, so it is about that machine and not this one."},
]

_SPECIAL = re.compile(r"[.^$+?()\[\]{}|\\]")
_UNKNOWN_PATH = re.compile(r"^unknown path(?:\\|$)", re.I)
_NTDS_LIVE = re.compile(r"^(?:[a-z]:\\)?windows\\ntds$", re.I)
_NTDS_SYS32 = re.compile(r"^(?:[a-z]:\\)?windows\\system32$", re.I)
_NTDS_WINSXS = re.compile(r"^(?:[a-z]:\\)?windows\\winsxs\\(?:amd64|x86|wow64|arm64)_microsoft-windows-(?:d\.\.rvices|directoryservices)-domain-files_31bf3856ad364e35_\d+\.\d+\.\d+\.\d+_none_[0-9a-f]{16}$", re.I)


def _folders(patterns: list[str]) -> str:
    """The folder patterns as one regular expression, for a lower-cased path."""
    out = []
    for p in patterns:
        kind, _, rest = p.partition("/")
        if not rest:
            out.append(r"^(?:[a-z]:)?$")  # the top of the drive
            continue
        body = r"\\".join(_SPECIAL.sub(lambda m: "\\" + m[0], part).replace("*", r"[^\\]*")
                          for part in rest.split("/"))
        out.append(r"(?:^|\\)" + body + (r"(?:\\|$)" if kind == "under" else "$"))
    return "|".join(out)


def _alike(names: list[str]) -> str:
    """The names with a ``?`` in them, as regex text."""
    return "|".join("^" + "".join("[a-z0-9]" if c == "?" else _SPECIAL.sub(lambda m: "\\" + m[0], c) for c in name) + "$"
                    for name in names if "?" in name)


def table() -> dict:
    """Everything the page and the worker need, with folder patterns as regex text."""
    return {
        "cap": CAP,
        "nested": NESTED,
        "after_disk": AFTER_DISK,
        "together": TOGETHER,
        "names": NAMES,
        "calm": CALM,
        "remote": remote.table(),
        "questions": [{"id": q, "title": title, "ask": ask} for q, title, ask in QUESTIONS],
        "rules": [{**r, "where": _folders(r["where"]), "outside": _folders(r["outside"]), "skip_like": _alike(r["skip"]),
                   "skip_where": "|".join(r["skip_where"])} for r in RULES],
    }


def catalogue(without: frozenset[str] = frozenset(), numbers: bool = True) -> dict:
    """The table without the matching parts: what the page shows. ``without`` are the rules of a list that is switched
    off (``threat_lists``), and ``numbers`` is whether the ATT&CK techniques are wanted."""
    shown = ("id", "question", "title", "shows", "cannot", "next", "weight", "clock", "many", "times", "system", "expect")
    return {"cap": CAP, "questions": table()["questions"],
            "rules": [{**{k: r[k] for k in shown}, "attack": attack.of(r["id"]) if numbers else []}
                      for r in RULES if r["id"] not in without]}


def when(rule: dict, created: str, modified: str, changed: str, born: str, accessed: str = "") -> str:
    """The time a finding sits at: the one its rule goes by, or the next best."""
    order = {"created": (created, modified), "accessed": (accessed, modified, created),
             "born": (born, modified, created)}.get(rule["clock"], (modified, created))
    return next((t for t in (*order, born, changed) if t), "")


_CALM = [(frozenset(c["rules"]), re.compile(c["where"]), c["files"], c.get("copy", False), c.get("template", False), c.get("empty", False), c["why"]) for c in CALM]


def calm(rule: str, folder: str, files: int, flags: str = "") -> str:
    """Why this finding looks ordinary, or nothing."""
    low = folder.lower()
    return next((why for rules, where, least, copy, template, empty, why in _CALM
                 if rule in rules and files >= least and (not copy or "c" in flags) and (not template or "t" in flags) and (not empty or "e" in flags) and where.search(low)), "")


def tools(rule: str, folder: str, name: str, names: list[str]) -> str:
    """The programs a finding of a rule from ``remote.py`` is about, by the names people know them by: a file name
    such as ``konea.exe`` says nothing to most. Mirrored by ``toolsOf`` in the worker."""
    if rule not in ("remote-other", "pf-remote-other"):
        return ""
    return ", ".join(dict.fromkeys(t for t in map(remote.tool_of, [folder + "\\" + name, *names]) if t))


_STAMP = re.compile(r"(\d{4})-(\d\d)-(\d\d)(?:[ T](\d\d):(\d\d)(?::(\d\d))?)?")


def _seconds(text: str) -> int:
    """A time as seconds, or 0. The worker's ``secondsOf``."""
    m = _STAMP.match(text)
    try:
        s = calendar.timegm(tuple(int(x or 0) for x in m.groups())) if m else 0
    except ValueError:
        return 0
    return s if 0 < s < 4294967296 else 0


def _pack_of(folder: str) -> str:
    """The folder that things unpacked together share: the program's own folder, as near as the path shows it."""
    parts = re.sub(r"^[a-z]:\\", "", folder.lower()).split("\\")
    if parts[0] == "programdata":
        return "\\".join(parts[:3 if len(parts) > 1 and parts[1] in ("microsoft", "package cache") else 2])
    return "\\".join(parts[:6 if len(parts) > 4 and parts[4] in ("programs", "temp", "packages", "microsoft") else 5])


class Spotter:
    """Takes every file in a listing and keeps the ones a rule is about."""

    def __init__(self) -> None:
        self.rules = table()["rules"]
        self.by_name: dict[str, list[int]] = defaultdict(list)
        self.by_end: dict[str, list[int]] = defaultdict(list)
        placed: list[int] = []
        for i, r in enumerate(self.rules):
            r["_names"] = frozenset(r["names"])
            r["_skip"] = frozenset(r["skip"])
            r["_skip_like"] = re.compile(r["skip_like"]) if r["skip_like"] else None
            r["_skip_where"] = re.compile(r["skip_where"]) if r["skip_where"] else None
            r["_like"] = re.compile(r["like"]) if r["like"] else None
            r["_starts"], r["_ends"] = tuple(r["starts"]), tuple(r["ends"])
            r["_outside"] = re.compile(r["outside"]) if r["outside"] else None
            if r["where"]:
                r["_where"] = re.compile(r["where"])
                placed.append(i)
                continue
            for name in r["names"]:
                self.by_name[name].append(i)
            if any("." not in end for end in r["ends"]):
                raise ValueError(f"{r['id']}: an ending needs an extension when the rule has no folder")
            for ext in sorted({end[end.rindex("."):] for end in r["ends"]}):
                self.by_end[ext].append(i)
            if not r["names"] and not r["ends"]:
                raise ValueError(f"{r['id']}: a rule with no folder needs names or endings")
        self.placed = placed
        self._any_place = re.compile("|".join(f"(?:{self.rules[i]['where']})" for i in placed))
        self._nested = re.compile(NESTED)
        self._after_disk = re.compile(AFTER_DISK)
        self._here: dict[str, tuple[int, ...]] = {}
        self.found: dict[tuple, list] = {}
        self.examined = self.gone = 0
        self._ntds_live = 0

    def _pattern(self, r: dict, low: str) -> bool:
        if not r["_starts"] and not r["_ends"]:
            return not r["_names"]  # no pattern at all: every file in the rule's folders
        return (not r["_starts"] or low.startswith(r["_starts"])) and (not r["_ends"] or low.endswith(r["_ends"]))

    def see(self, folder: str, name: str, size: int, modified: str, created: str = "", changed: str = "",
            born: str = "", gone: bool = False, zero: bool = False, accessed: str = "", runs: bool = False,
            link: bool = False, empty: bool = False, void: bool = False, plain: bool = False) -> None:
        self.examined += 1
        if gone:
            self.gone += 1
        low = name.lower()
        if low == "ntds.dit" and not gone and _NTDS_LIVE.match(folder.lower()):
            t = _seconds(created or modified or born)
            if t and (not self._ntds_live or t < self._ntds_live):
                self._ntds_live = t
        here = self._here.get(folder)
        if here is None:
            path = folder.lower()
            here = tuple(i for i in self.placed if self.rules[i]["_where"].search(path)
                         and (self.rules[i]["check"] != "copy" or self._nested.search(path))) if self._any_place.search(path) else ()
            self._here[folder] = here
        named = self.by_name.get(low)
        dot = low.rfind(".")
        ended = self.by_end.get(low[dot:]) if dot >= 0 else None
        if not (named or ended or here):
            return  # nearly every file leaves here
        hits = [i for i in named or () if remote.in_place(folder.lower(), low, self.rules[i]["places"])]
        hits += [i for i in ended or () if self._pattern(self.rules[i], low)]
        hits += [i for i in here if low in self.rules[i]["_names"] or self._pattern(self.rules[i], low)]
        if not hits:
            return
        path = folder.lower()
        back = bool(created and born and created < born)
        for i in dict.fromkeys(hits):
            r = self.rules[i]
            if r["id"] == "note-like" and any(self.rules[j]["id"] == "ransom-note" for j in hits):
                continue  # the louder one says it
            if r["id"] in ("misplaced", "guard-misplaced") and _UNKNOWN_PATH.match(path):
                continue
            if (low in r["_skip"] or (r["_skip_like"] and size < r["skip_max"] and (not r["_skip_where"] or r["_skip_where"].search(path)) and r["_skip_like"].search(low)) or size < r["min_size"]
                    or (r["_outside"] and r["_outside"].search(path))):
                continue
            if r["check"] == "backdated" and not (back and zero):
                continue
            if r["check"] == "after-disk" and not self._after_disk.search(low):
                continue
            if r["check"] == "turned" and "\u202e" not in name:
                continue
            if (r["check"] == "runs" and not runs) or (r["check"] == "void" and not void) or (r["check"] == "plain" and not plain):
                continue
            if r["id"] == "encrypted-files" and link:
                continue  # a link holds nothing that could be encrypted
            if r["_like"] and not r["_like"].search(path + "\\" + low):
                continue
            at = when(r, created, modified, changed, born, accessed)
            row = [i, folder, name, size, created, modified, changed, born, int(gone),
                   ("b" if back else "") + ("z" if zero and created else "") + ("e" if empty else ""), at, accessed]
            key = (i, path, low, int(gone))
            old = self.found.get(key)
            if old is None or at >= old[10]:
                self.found[key] = row

    def _root(self, folder: str) -> str:
        """The folder that holds what looks like a drive, for a folder inside one."""
        m = self._nested.search(folder.lower())
        return m[1] if m else ""

    def _kept(self) -> dict[int, list[list]]:
        """What was found, by rule. A copy of a drive is one finding, so its files are left out of the others."""
        roots = {self._root(row[1]) for row in self.found.values() if self.rules[row[0]]["check"] == "copy"}
        by_rule: dict[int, list[list]] = defaultdict(list)
        for row in self.found.values():
            r = self.rules[row[0]]
            if roots and r["check"] != "copy" and self._root(row[1]) in roots:
                if r["where"]:
                    continue
                row = [*row[:9], row[9] + "c", *row[10:]]
            by_rule[row[0]].append(row)
        coded = next(i for i, r in enumerate(self.rules) if r["id"] == "encrypted-files")
        if all(_ONLY_LYNX.match(row[2].lower()) for row in by_rule.get(coded, ())):
            by_rule.pop(coded, None)
        if self._ntds_live:
            ntds_i = next((i for i, r in enumerate(self.rules) if r["id"] == "ntds-copy"), -1)
            if ntds_i in by_rule:
                rows = by_rule[ntds_i]
                winsxs_sizes = {r[3] for r in rows if not r[8] and r[3] > 0 and _NTDS_WINSXS.match(r[1].lower())}
                if winsxs_sizes:
                    by_rule[ntds_i] = [
                        [*r[:9], r[9] + "t", *r[10:]]
                        if (not r[8] and r[3] in winsxs_sizes and _NTDS_SYS32.match(r[1].lower()) and 0 < _seconds(r[10]) <= self._ntds_live)
                        else r
                        for r in rows
                    ]
        return by_rule

    def _groups(self, rule: dict, rows: list[list]) -> list[list[list]]:
        if rule["many"]:
            return [rows]
        if not rule["pack"]:
            return [[r] for r in rows]
        packs: dict[str, list[int]] = {}
        for n, r in enumerate(rows):
            packs.setdefault(_pack_of(r[1]), []).append(n)
        of: dict[int, list[int]] = {}
        for pack in packs.values():
            group, last = [], 0
            for n in sorted(pack, key=lambda n: _seconds(rows[n][7])):
                at = _seconds(rows[n][7])
                if not at or at - last > TOGETHER:
                    group = []
                group.append(n)
                of[n], last = group, at
        out = []
        for n, r in enumerate(rows):
            if len(of[n]) < rule["pack"]:
                out.append([r])
            elif min(of[n]) == n:
                out.append([rows[k] for k in sorted(of[n])])
        return out

    def findings(self) -> list[dict]:
        """One row per finding: the newest ``CAP`` of a rule, or one row for a rule marked ``many``.

        For a rule with ``pack``, that many that arrived together under one folder are one finding too: the newest
        of them, with the names of the others in ``names``.
        """
        by_rule = self._kept()
        out = []
        for i in sorted(by_rule):
            rows = sorted(by_rule[i], key=lambda r: (r[1].lower(), r[2].lower(), r[8]))
            rows.sort(key=lambda r: r[10], reverse=True)  # newest first; the sort is stable
            rule = self.rules[i]
            for group in self._groups(rule, rows)[:CAP]:
                r, dated = group[0], [x[10] for x in group if x[10]]
                out.append({"rule": rule["id"], "folder": r[1], "name": r[2], "size": r[3], "created": r[4],
                            "modified": r[5], "changed": r[6], "born": r[7], "accessed": r[11], "gone": r[8], "flags": r[9],
                            "when": r[10], "files": len(group), "first": min(dated) if len(group) > 1 and dated else "",
                            "names": [x[1] + "\\" + x[2] for x in group[1:NAMES + 1]]})
        return out

    def summary(self) -> dict:
        return {"examined": self.examined, "gone": self.gone,
                "totals": {self.rules[i]["id"]: len(rows) for i, rows in sorted(self._kept().items())}}
