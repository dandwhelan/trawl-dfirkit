<picture>
  <source media="(prefers-color-scheme: dark)" srcset="screenshots/logo-dark.svg">
  <img src="screenshots/logo-light.svg" alt="" width="330">
</picture>

# Trawl DFIR Kit

**Work out what happened on a Windows machine, a Linux server or an ESXi host, in a browser tab.**

Open <https://dandwhelan.github.io/trawl-dfirkit/> and drop in a collection (a zip or folder from Trawl's own collector, KAPE, CyLR or Velociraptor, or a `.tar.gz` from UAC) or a file list such as an `$MFT`. Trawl reads what the machine recorded, puts it on one time line, says what each record shows and what it cannot, and writes the report. Everything is read inside the tab and nothing is uploaded.

![The time line over every finding in the order things happened, with the checklist kept open](screenshots/investigate.jpg)

Every screenshot on this page uses made-up data. To try it without any of your own, press **Open this break-in** on the start page.

Only looking for personal data on a drive or share? [Trawl PII Check](https://github.com/dandwhelan/trawlpiicheck) is the same file browser without the forensic parts.

## What it does

- **Evidence**: reads the change journal, Prefetch, registry, event logs, SRUM, shortcuts, browser history, web server logs, remote tool logs and more; see [Evidence](#evidence-reading-a-collection)
- **Logs by themselves**: drop the log of a firewall, a storage box, a cloud account or any other program, alone or onto an open case; see [Logs of other machines](#logs-of-other-machines)
- **Results of other tools**: what Hayabusa, Chainsaw or THOR found on the same machine, beside Trawl's own findings; see [Results of other tools](#results-of-other-tools)
- **Triage**: a file browser that marks where personal data is likely to be, for when you need to know what somebody could have taken; see [Whole-drive listings](#whole-drive-listings)
- **Investigate**: signs of an intrusion on one time line, with a checklist, dates, and marks for what is relevant and what is not; see [Investigate](#investigate)
- **Your rules**: run your own Sigma rules over a case's Windows event logs, in the browser; see [Your own Sigma rules](#your-own-sigma-rules)
- **Your threat lists**: hold lists of bad addresses, sites and file hashes against everything a case's records name; see [Your own threat lists](#your-own-threat-lists)
- **Toolkit**: each kind of record as a tool of its own, on a shared line of days, with the [JWDFIR field notes](https://jwdfir.com/field-notes/) and an event code look-up beside them
- **Respond**: how far a break-in got, what to do about it, and what to look for on other machines; see [Respond](#respond)
- **Report**: a case report, a time line and the findings, to save from the browser
- **AI export**: the case as plain text, to copy or save and give to an AI assistant, with names swapped for stand-ins; see [AI export](#ai-export)
- **Collector**: a PowerShell script and a small Go program that gather those records from a Windows machine into one zip, and list what is still set to run on it; see [`collector/`](collector/README.md)
- **Local version**: a Python server with a database, for listings of millions of files. It has Triage and Investigate, and does not read evidence yet; see [Quick start](#quick-start)

## Evidence: reading a collection

The browser-only version also takes a collection: a zip, or a dropped folder,
from KAPE, CyLR or Velociraptor, or a `.tar.gz` from UAC. It finds these by their names and reads them
inside the tab, beside the file list:

| Record | Where it is | What it adds |
| ------ | ----------- | ------------ |
| Change journal | `C:\$Extend\$J` | Every file created, renamed or deleted over the last days or weeks, with the time, including files that are gone from the drive |
| Prefetch | `C:\Windows\Prefetch\*.pf` | Which programs ran, how many times, and the last eight times each ran |
| Recycle Bin records | `$I` files in `C:\$Recycle.Bin` | What was deleted, when, how big it was and where it had been |
| Registry hives | `SYSTEM`, `SOFTWARE`, `SAM`, `Amcache.hve`, and `NTUSER.DAT` and `UsrClass.dat` in each profile | Services, USB drives, programs set to start by themselves, which account ran what (UserAssist, BAM, ShimCache, Amcache), Remote Desktop use, folders opened (shellbags), file dialog history, typed addresses, ports passed on to other machines, Office documents whose macros were allowed, the time zone, and saved PuTTY and WinSCP connections |
| SRUM | `C:\Windows\System32\sru\SRUDB.dat` | How much data each program sent and received, hour by hour, and under which account |
| User Access Logging | `C:\Windows\System32\LogFiles\Sum\*.mdb`, on Windows Server only | Each account and address that used the server's roles, such as file sharing, with the first day, the last day and a count, kept for up to two years |
| Event logs | `C:\Windows\System32\winevt\Logs\*.evtx`, or saved under any other name | Sign-ins and failed sign-ins, new accounts, services and tasks, PowerShell scripts, Remote Desktop, Defender finding or being turned off, BITS downloads, logs being cleared, and the signs listed under [Signs from the JWDFIR field notes](#signs-from-the-jwdfir-field-notes) |
| Shortcuts and jump lists | `Recent` in each profile | Files, folders and drives that were opened, including ones on USB drives and network shares |
| Scheduled tasks | `C:\Windows\System32\Tasks` | What is set to run by itself, its command, and who set it up |
| PowerShell history | `ConsoleHost_history.txt` in each profile | The commands each account typed |
| Browser history | `History` in any Chromium browser's profile (Chrome, Edge, Brave, Opera, Vivaldi and others), `places.sqlite` for Firefox and Tor, `WebCacheV01.dat` for Internet Explorer and the old Edge | Downloads and where they came from, pages visited, searches. `WebCacheV01.dat` also has files opened in File Explorer and what programs fetched through Windows |
| Browser extensions | `Secure Preferences` and `Preferences` in a Chromium browser's profile, `extensions.json` for Firefox. Only what they say of extensions is read | Each extension, when it was added, where it came from and what it may do |
| WMI store | `C:\Windows\System32\wbem\Repository\OBJECTS.DATA` | Subscriptions: a command or script that WMI runs whenever something set happens. Whether one was deleted later is not in this file |
| Defender's detection records | `C:\ProgramData\Microsoft\Windows Defender\Scans\History\Service\DetectionHistory` | Each threat Defender named, the file and often its hash, the account, and what was done about it |
| Web server logs | IIS and HTTPERR, Apache, nginx, Tomcat and Exchange, wherever each is installed. Also HAProxy, Traefik, Caddy and Envoy, and what stands in front in the cloud: CloudFront, AWS load balancers, S3, API Gateway and WAF, Azure's gateways, Front Door and App Service, Cloudflare, Google's load balancer and Akamai | Web shells, attacks and whether they were answered, passwords guessed, and large amounts sent out through the site |
| Linux and ESXi logs | `auth.log` or `secure`, `wtmp` and `btmp`, systemd's journal, `audit.log` and shell histories on Linux; `shell.log`, `auth.log`, `syslog.log`, `hostd.log` and `vobd.log` on VMware ESXi; older copies too, also as `.gz`; and what the machine is set to start: `crontab`, `cron.d`, services in `/etc/systemd/system`, `rc.local` and `ld.so.preload`. Also `.viminfo`, OpenVPN's server log, the questions dnsmasq, Pi-hole or BIND wrote down, and the time zone. From a UAC collection also the programs that were running, which of them a web request started, and the network connections that were open. The `log` folder by itself is enough: it need not be in `/var` | Who signed in over SSH and how many wrong tries came first, the commands each account typed, new accounts, logs and protection switched off, virtual machines stopped or encrypted, jobs, services and running programs in a hidden or temporary folder, files opened in vim, sign-ins to the VPN, data sent out in DNS questions, tunnels through DNS, connections with no program behind them, and what a rootkit hides |
| Remote tool logs | AnyDesk, TeamViewer, Splashtop, Supremo, UltraViewer, Remote Utilities, Ammyy, LogMeIn, Action1, Level, Atera, RustDesk, RealVNC, TightVNC, UltraVNC, OpenSSH, ngrok, Cloudflare Tunnel, Tailscale | Who connected and when, files sent, commands run from the tool's console, tunnels opened |
| SQL Server's log | `ERRORLOG` and the older `ERRORLOG.1` to `ERRORLOG.6` in the server's `Log` folder | Failed sign-ins with their address, and `xp_cmdshell` and the like being switched on, for as long as the last seven starts of the server |
| Settings files | `rclone.conf`, ScreenConnect, SimpleHelp, MeshAgent, NetSupport and RustDesk settings, `.rdp` files, SSH `known_hosts` and `authorized_keys`, FileZilla and WinSCP, `hosts` | Where a tool was set up to send to or who controls it, and saved connections |
| Windows' own text logs | `setupapi.dev.log`, the PCA lists in `C:\Windows\appcompat\pca`, Defender's `MPLog`, `pfirewall.log`, crash reports, PowerShell transcripts | USB drives being set up, programs started from the desktop, what Defender checked and found, crashes of programs from odd folders |

**Event logs under any name.** A log may be called `dc01-security.evtx` or anything else: each event says which log and
which computer it is from, and Trawl goes by that. `ForwardedEvents.evtx`, where a Windows event collector keeps what other
computers sent it, can hold the events of many. So can a case with a folder for each computer, such as `DC01\Security.evtx`
and `FS01\Security.evtx`. Findings then say which computer they are about, the map of sign-ins has a part for each, and the
lists of events in the Toolkit can be filtered by computer. An event that is in two files counts once.
Dropped by itself, a log Trawl looks for nothing in is named and not opened.

### Logs of other machines

A log needs no collection around it. Drop one file or many, packed or not, and Trawl tells by what is in them whose
they are. Dropped on an open case, it asks whether they belong to it. If they do, everything is read together on one
time line, and marks and notes stay.

| Kind | Made by | What it adds |
| ---- | ------- | ------------ |
| Firewall logs | pfSense, OPNsense, FortiGate, FortiClient, Palo Alto, Cisco ASA, FTD, IOS and Meraki, SonicWall, Sophos, WatchGuard, Check Point, Juniper SRX, Barracuda, Stormshield, DrayTek, Netgear routers, Connect Secure, F5, Citrix, Arista, MikroTik, UniFi, iptables and Windows Firewall. Also the flow logs of cloud networks: AWS VPC and transit gateway, Azure NSG, VNet and Azure Firewall, and Google VPC and firewall rules | Who was let in to remote control, where data went, scanning from inside, sign-ins to the firewall and its VPN, and changes to it |
| Network device settings and support files | FortiGate, Cisco ASA, FTD, IOS and NX-OS, SonicWall, Sophos, WatchGuard, Palo Alto, Check Point, Juniper, EdgeOS, VyOS, UniFi, Zyxel, pfSense, OPNsense and MikroTik, and Aruba, HPE Comware, Netgear and TP-Link switches | Administrators and VPN accounts that look wrong, rules that let the internet in too far, scripts, and versions that known attacks work on |
| Virus protection logs | Symantec, Sophos, ESET, McAfee and Trellix, Trend Micro, Malwarebytes, ClamAV, Microsoft's removal tool, and exports of CrowdStrike, SentinelOne, Cortex XDR, Carbon Black, Cisco Secure Endpoint, GravityZone, Vision One, Cylance and WithSecure | What was found, on which machines, and what was left there; protection that was switched off, and commands sent from the console |
| Sensors, proxies, name servers, mail gateways and RADIUS servers | Snort, Suricata, Zeek, Squid, ProxySG, Sophos UTM, Zscaler, Forcepoint, Cisco Umbrella, Windows DNS and DHCP, CoreDNS, Infoblox, Amazon's Route 53 Resolver and Network Firewall, Cisco Secure Email, FortiMail, Proofpoint, Mimecast, Barracuda, amavis, rspamd, Exim, Windows NPS, Cisco ISE and FreeRADIUS | Break-ins that worked, machines that called out the way malware does, programs that were fetched, and data carried out in names |
| Storage boxes and backup servers | Synology, QNAP, Netgear ReadyNAS, TrueNAS, NetApp, PowerScale, Pure Storage and Veeam | Sign-ins, files deleted or renamed by the hundred, and snapshots and backups that were deleted |
| Cloud logs | Microsoft 365, Entra ID, Exchange, AWS CloudTrail, Google Workspace, Okta, Duo, Slack, Box, GitHub and others | Sign-ins that do not fit, mailbox rules, forwarding, mail that was read, and rights that were given. A log saved as thousands of small files is read as one |
| Clusters, password vaults and work services | Kubernetes (also EKS, GKE and AKS), 1Password, Bitwarden, LastPass, HashiCorp Vault, CyberArk, Delinea, BeyondInsight, Keycloak, authentik, Auth0, Ping, Teleport, GitLab, Atlassian, Zoom, Salesforce, Zscaler and Cloudflare audit logs | Very many secrets read at once, containers that can reach the machine under them, new keys and rights, and an audit log that was switched off |
| Log servers | One file for many machines, or one folder for each | Each Linux machine's sign-ins and commands under its own name |
| Any other log | Any text with times on its lines | A table to search and sort. Trawl says nothing about what it means, except where it falls silent for unusually long |

Every internet address in them is held against the rest of the case: a finding says when the same address was let through
the firewall, signed in to the cloud or shows in the web log. **Internet addresses** in the Toolkit lists them all.

**Not read** in the Toolkit lists the files of a collection that Trawl left alone. One can be read as a kind you choose, and an archive
among them can be opened. Files that hold passwords are never offered.

Passwords and keys in these files are hidden. The readers were checked against public samples from the makers and from
Elastic's integrations, which are not in this repository. Few logs from real break-ins are public, so what Trawl points at in them
is less tried than on Windows. A maker's newer version can write its lines another way: the
Evidence page then says how many lines were not understood.

### Results of other tools

Did you run one of these on the same machine? Drop what it saved with the collection or onto the open case, and Trawl
shows what its rules matched beside its own findings.

| Tool | What to give | What to know |
| ---- | ------------ | ------------ |
| [Hayabusa](https://github.com/Yamato-Security/hayabusa) | Its timeline as CSV, JSON or JSONL, with any profile: `dfir-timeline`, or `csv-timeline` and `json-timeline` before version 4 | Only the `super-verbose` profile says who wrote a rule |
| [Chainsaw](https://github.com/WithSecureLabs/chainsaw) | What `hunt` saved with `--json`, `--jsonl` or `--csv` | Give the JSON if you have it. The CSV says neither how serious a rule is nor who wrote it. Its `mft.csv` is a list of files and is read as one |
| [THOR](https://www.nextron-systems.com/thor/) and THOR Lite | The log, as text, JSON or CSV, or the list of flagged files (`_files_md5s.csv`) | Only the JSON of version 11, and a text log written with `--rfc3339`, say which time zone their times are in |

- Each rule that matched is one finding, with the tool's name and level, the rule's title and author, how often it
  matched and when. What the tool calls low, informational or a notice is counted and not listed one by one.
- When Trawl has the same event, the finding says so and is no second sign. It is folded away as **Told already** when
  Trawl's own is as strong. A file that both point at says so on both. A result that names another computer is only held
  against that computer's events, when its log is in the case.
- Trawl's own findings do not change. **What other tools found** in the Toolkit lists every result.
- A THOR log or a CSV in which nothing matched is said as well. It does not show that nothing happened.
- Times without a time zone are marked as local and never called UTC. Passwords and keys are hidden.
- The report, the CSV files and the AI export have these findings too, and say whose rule each is.

Trawl comes with none of these tools and none of their rules, and has not checked what they say. The website runs none of
them. The collector can run your own copy of THOR when you ask it to, and puts the result in its zip; see
[With THOR](collector/README.md#with-thor). The layouts are those of Hayabusa 4.7, Chainsaw 2.18 and THOR 10.7 and 11.

### What Trawl does not show

Trawl never reads the `SECURITY` hive or password hashes, and never shows a
password or key from a settings file such as `rclone.conf`: it says one is
there.

![The Evidence page: one question for each kind of record, and what was read](screenshots/evidence.jpg)

The six steps run across the top: **Evidence**, **Triage**, **Investigate**,
**Toolkit**, **Respond** and **Report**. Evidence asks one question for each kind of record ("How much
data each program sent"), says what was read, and marks what is missing as
**Not here** with where to find it. When the file list shows the machine never
had it (an empty Recycle Bin, a server's logs on a laptop) it says **None to
collect**, and why. **Add files** reads what is open again
together with more. It also lists what the registry says about the machine,
and the lists worth reading: typed commands, opened folders, searches, saved
connections.

No collection yet? [`collector/`](collector/README.md) has a PowerShell script
and a small Go program that copy these records from a Windows machine into one
zip: 95 kinds of record, listed in full on that page and under **Everything the
collector picks up** in Trawl. Start either one and it asks what to collect, from
which drives and where to save it; each drive gets a zip of its own. Both need to
run as an administrator. Read that page first: it says what they leave behind and
what has not been tested.
Settings files that can hold a saved password or token
(`rclone.conf`, WinSCP and FileZilla settings, saved `.rdp` files) are left
behind unless asked for, and listed by path so you know to go back for them.
With `-thor` it also runs your own copy of the [THOR](collector/README.md#with-thor)
scanner when everything is saved, and adds what it finds to the zip.

**Still set to run.** At the end the collector lists what is set to start by
itself on the machine and looks out of place: new services, hidden tasks,
startup entries, remote access programs, Defender told to look away. It says why
each stands out and how to turn it off, and never turns anything off itself.
Trawl shows the same list at the top of the Evidence page.

**Refresh and Back.** Back and Forward in the browser move between the places you
have been: a step, a folder, a tool, a file opened in it. After a refresh in
Chrome or Edge, Trawl opens the same files again and returns to where you were.
It keeps the browser's own pointers to the files, on this computer, and never the
files or what is in them. The browser may ask first whether
it can read them again. Firefox and Safari have no such pointers: choose the same
file again there and your place comes back. Made-up data comes back by itself.

**Opened before.** The start page lists the last ten listings and collections you
opened, in any tab, for seven days. Press one to go back to where you left it.
What you ticked and marked comes back too. What you typed, into a search or as a
note, is not kept on the list: Save review keeps your notes.

Your own Sigma rules and threat lists are the only things kept with what is in them, and
only when you tick "Keep these rules in this browser" or "Keep these lists in this browser".

**Clear what Trawl keeps**, in the Help menu and on the start page, shows what is
on this computer and deletes it. In the browser-only version that is the list
above, the place in each and, if you tick it, your settings. A zip is unpacked
inside the browser and leaves nothing behind. The server keeps its listings in a
database until you delete them there, one at a time or all at once: the ticks,
marks and review log go too, and the space is given back to the disk. Neither
deletes the files you opened, a collector's zip or what you downloaded.

**Toolkit** opens each kind of record as a tool of its own: Prefetch, Amcache,
the change journal, sign-ins, browser history, data sent, USB drives, web logs,
everything set to start by itself, and so on. The first page puts them all on
one line of days, so a day when three of them light up together is easy to see.
In a tool you can search, filter by clicking, drag across the dates, sort, open
a row for all it says and save the list as CSV. Any collected file opens too: step
through a registry hive key by key, read an event log whole, open a browser's
own database, or see every file a program loaded. Passwords, keys, cookies and
tokens are shown as "(hidden)", and files that hold nothing else are not opened.

**The search box at the top** looks through the whole case: the findings, every
list in the Toolkit, what was running, and the names in the file list. Type an
address, an account, a program, part of a command or a whole path. The results
are grouped by where they came from, and each group opens its own list with the
same search. It does not look inside documents.

**The map of sign-ins** is a second way to see the Toolkit's "Sign-ins and
accounts": which machines and addresses signed in to this one, with which account,
and where somebody went on to from here. What has a finding to look at first is
red, an account that never got in is a broken line, and what is ordinary or only
knocked is joined, with its number: 640 addresses that tried passwords are one
circle. An account written with its domain and without it is one line, unless two
have that name. Press a machine or a line to see its records under the map. It has
what this machine's records say. Where somebody went after the next machine is in
that machine's records.

![The map of sign-ins: in from the internet as support, and on to two more machines](screenshots/sign-in-map.jpg)

![The Toolkit: every kind of record on the same 42 days](screenshots/toolkit.jpg)

![One tool: every program with a Prefetch file, by when it last ran](screenshots/toolkit-prefetch.jpg)

What they say lands on the Investigate time line. The **Show** buttons pick
which records are on it (file list, journal, Prefetch, registry, event logs,
browser history and the rest), one or several at a time. A finding that has a
usual explanation, such as a driver that came with an installed program, is
folded under **Looks ordinary** with the reason beside it, and still counted.
The reason has to fit the whole path and the program's own name: a file called
`teams.exe` in a public folder is not ordinary.

- A finding gains what the evidence knows about that file: "Ran 14 times", the
  last runs, where it ran from, and when its name was created, renamed and
  deleted. Each run is a mark of its own.
- A name the journal still has, but the file list has lost, is a finding marked
  **Only in the change journal**. A file sent to the Recycle Bin is found at the
  place it was deleted from.
- Many documents of several kinds given the same new ending within minutes is a
  finding, with the minute it began. Ransomware does this, and Trawl need not know
  the ending. A program that gives every file a name of its own is not seen this way.
- Zoomed in to three days or less, the list under the time line shows
  everything in view in the order it happened, not just the findings: each
  file created, renamed or deleted, each program run. It can be filtered by
  name and by where it came from.
- A finding is one joined-up story: figures at the top (ran 14 times, sent
  7.1 GB, seen in 9 kinds of evidence), then **What happened, in order**, with
  each step tagged by the record that says so. Beside it, **What to do next**
  lists the questions an investigator asks (how often did it run, which
  account, how much did it send, where was it set up to send to, who connected
  with it, where did it come from) as **Already looked up for you**, with the
  record that answered it, or **Left for you to do** with the file to go and
  get. Buttons open the same records in the Toolkit.

  ![One finding: figures, what happened in order, and the questions answered or open](screenshots/finding.jpg)
- **Look it up**, under a finding, has links to sites that know more about what it
  names: a file hash or an address, who owns the address and whether it scans
  everybody, how a site looked, what an event number means, how a part of Windows
  is misused, which ransomware it is. Trawl asks nobody by itself. The site you
  open sees what you look up, so leave it when that has to stay secret.
- **Report** shows the case report as it will be saved, beside the
  downloads: the report (one HTML page to keep or print: in short, what was
  read, how far it got, the stronger findings in the order they happened, every
  finding under its question with what it shows, what it cannot show and what to
  do next, then the steps to take and what to look for on other machines), the
  time line as a CSV in the columns Timesketch reads (`datetime`,
  `timestamp_desc`, `message`), the findings with the checklist, and the
  offline copy.

  ![The Report page: the case report as it will be saved, beside the downloads](screenshots/report.jpg)

A small **?** sits beside the name of each kind of record: Prefetch, the change
journal, the Recycle Bin, event logs and the rest. It opens a short card: what
the record is, why it matters, what it cannot tell you, where it lives and how
to look at it yourself. Under a finding, **Check this yourself** names the file
to open and the tool to open it with, so nobody has to take Trawl's word for
it. Each card ends with links: the free tool that reads that record (Eric
Zimmerman's MFTECmd, PECmd, EvtxECmd and the rest), Microsoft's own page where
there is one, and where the file format is written up. The case report ends
with the same, for the records that case used. Both are in the local server's
Investigate page too.

The file list is the collection's `$MFT`. Without one, Triage lists only the
files that were collected, and the journal has names but not the folders they
were in. A `.zip`, a `.7z` and a `.tar`, also packed as `.gz`, `.bz2` or `.xz`, open as they
are. A `.rar`, and anything with a password, has to be unpacked first. The browser keeps the newest 4.9 million journal changes.

A zip whose collection is in another zip inside it opens as it is, and so does
one packed with Deflate64, which Windows and KAPE use. If it holds collections
from more than one machine, Trawl says so and opens none of them, because they
would share one time line.

For a UAC collection of a Linux machine the file list is its bodyfile, so it is
every file on the machine. Trawl also reads its sign-in logs, audit log and shell
histories, an ESXi host's own logs, UAC's lists of the programs that were
running, and what a web server put in the environment of those it started. Nothing
else in an environment is shown, because passwords are kept there. It leaves UAC's other output alone. Files over
8 MB that it does not read are listed but cannot be opened from a `.tar.gz`:
unpack it and drop the folder to open those. A `.tar.gz` that was cut short opens
with what came before the cut, and says so.

The local server does not read evidence yet: this is the browser-only version
only. Each reader is a file in `docs/evidence/`, written for this and with no
library behind it. How far each has been checked:

| Reader | Checked against | Not checked |
| ------ | --------------- | ----------- |
| Change journal, Prefetch, Recycle Bin | Made-up files in the real formats; the Prefetch decompressor against data Windows compressed | A collection from a live machine |
| Registry | Windows' own offline registry library, on hives it wrote and on eight real ones, with their `.LOG` files put back: the same keys, times and values | A real `SAM`; network folders in shellbags |
| Event logs | `Get-WinEvent`, on two real exported logs and on made-up ones, one of them with the events of three computers: the same events | Logs from a break-in |
| SRUM | Windows' own database engine: every row the same, on databases it built. One real `SRUDB.dat` reads without a fault | That real one against another tool; its log files are not read |
| User Access Logging | Windows' own database engine: every row the same, on databases it built with the tables the public write-ups describe | A database from a real server, so the real column types and layout are unconfirmed |
| Shortcuts, jump lists, tasks | Made-up files in the real formats | Files from a live machine |
| Browser history | Python's `sqlite3`: the same rows, on made-up files and two real profiles | Firefox and the less common browsers on a real machine |
| Internet Explorer and opened files (`WebCacheV01.dat`) | Windows' own database engine on a made-up file, and ten files from five public training images. On NIST's, all 13 searches and the six files opened from the share and the CD have the times its answers give | What later versions of Windows write there |
| Web server logs | Made-up logs in each format, and the public test files of Elastic for AWS, Azure, Google and Cloudflare | Exchange's layouts are from its documentation and may differ. Front Door, App Service, Akamai and AWS's older load balancer were tried on made-up lines only |
| Results of Hayabusa, Chainsaw and THOR | Each tool's own source or manual, made-up results in each format, and 20 public result files of Hayabusa and Chainsaw. For THOR, the lines and test events its maker has published | A whole THOR log from a real scan, and THOR's CSV: no public one was found. Chainsaw's matches in a file table, as JSON |
| Remote tool logs and other text logs | Made-up logs in each format; every text file in one real collection opened | A real log from any remote tool. Several layouts come from partial descriptions, so a line may be missed. Logs of ScreenConnect, SimpleHelp, MeshAgent, Tactical RMM, NetSupport, GoTo and Radmin are named and can be opened, but not put on the time line |

A reader that cannot make sense of a file says so on the Evidence page and
reads the rest. Check anything that matters with the tool the **?** card names.

### AI export

**AI export** on the Report page writes the case as one plain text: what the
machine is, which records were read and which are missing, the findings with
what each cannot show, and the time line of the moments that matter. Copy it or
save it as a `.txt`, and give it to whichever AI assistant you use. Trawl makes
the text in the tab and sends it nowhere.

![AI export: the case as plain text, with names hidden, to copy or save](screenshots/ai-export.jpg)

- **Hide names** is on to begin with. Accounts, computers, addresses, AnyDesk numbers, email
  addresses and account numbers become stand-ins such as `ACCOUNT-1`, the same
  one each time. **Who is who** lists them, so you can read the answer back.
  Keep that list to yourself.
- File names, folder names, commands and web pages are **not** hidden, because
  the story is in them. Read the text before you paste it anywhere.
- **Short** keeps the most telling moments and fits most assistants. **Long** and
  **Everything** keep more, and the text says what was left out.

### Signs from the JWDFIR field notes

Joseph Williams' [field notes](https://jwdfir.com/field-notes/) set out which
record answers which question. What they say about Windows is built in, used with
permission:

- **Passwords**: DCSync, copies of `ntds.dit`, reads of LSASS, Kerberoasting,
  certificates asked for in another name
- **Other machines**: administrators' shares, WinRM, the Remote Desktop gateway,
  ports passed on
- **Ways back in**: WMI subscriptions, Group Policy, COM objects, new computer
  accounts, SQL Server and Exchange commands
- **Covering up**: audit policy, the clock, firewall rules, shadow copies and
  backups, commands that clear records, deleted tasks
- **How it started**: commands pasted into the Run box, macros that were allowed

Two tools in the Toolkit work with or without a collection. **Field notes** is an
index of all 425 notes, for the 13 systems the site covers, by the question you
are asking. For a collection it says which of the files a note names you have.
**Look up a code** says what an event number or logon type means. Each row opens
the full note on the site. Trawl reads evidence from Windows, Linux and VMware
ESXi, so for the other systems the notes are for looking up only.

These signs were tested on made-up records, not on logs from a break-in.

### Signs from public threat lists

Trawl's rules were compared with MITRE ATT&CK, Sigma, LOLBAS, LOLRMM, LOLDrivers,
HijackLibs and the Ransomware Tool Matrix in December 2026. It now also finds:

- **Ransomware**: its notes, and the endings it gives to files
- **Attack tools**: about 200 more names, the services and pipes they make, saved
  Kerberos tickets and maps of the domain
- **Ordinary remote access software**: 143 programs that IT teams use, named quietly so
  that you can ask whether each belongs. Malware sold as such a tool is named loudly
- **Parts of Windows put to work**: certutil, mshta, regsvr32 and others told to
  fetch or start something
- **Ways back in**: files that Windows was told to load into its own programs,
  hidden accounts, a borrowed `version.dll`
- **Bad drivers by their hash**: 2,246 that LOLDrivers lists, found in Amcache and in
  Sysmon's log even when somebody renamed them
- **Linux servers and ESXi hosts**: commands that hand out a shell, clear a log, mine
  cryptocurrency, or stop and encrypt virtual machines; a web server's own account
  that becomes somebody else; somebody who was root when nothing says how; data
  sent out in the names a computer asked for; and tunnels through DNS
- **What a Linux rootkit hides**: programs that `ps` leaves out, a library forced into
  every program, and ports and connections that no program is named for; programs in
  hidden folders among the system's own, files among the devices, and shell histories
  that are thrown away
- **Protection and records switched off**: by a command or a setting, by a driver
  Windows objected to, and what Defender stopped by behaviour
- **Programs with known holes**: 37 programs, such as WinRAR, 7-Zip, Veeam, MOVEit and
  ScreenConnect's server, by the version Windows says is installed. The 83 holes are ones
  that CISA says attackers have used

**ATT&CK.** Each finding gives the technique it would be a sign of if an intruder
did it. The case report has a table of them, and the findings CSV a column. A
finding is not proof of a technique.

The Report page also saves an **ATT&CK layer**, a small file that opens in MITRE's
[ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) and colours the
techniques the findings point to. The colour is how strong the strongest finding is,
not how likely it is that an intruder did it. It holds no names from the case, only the
kinds of finding, how many and their days.

**Holes.** An old version does not show that anybody used the hole in it. A server program
that can be reached over the network is worth a look, one that needs somebody to open a file
is only named, and an installer that came with a back door is to look at first. Exchange,
SharePoint and others are not looked at, because Windows shows one version for many patch
levels of them. The list is from 30 December 2026 and only changes with Trawl.

**Settings** switches MITRE ATT&CK off and on, and the other public lists together or
one by one. It is on the start page and at the top of an open case, and on the Settings
page of the local app. A change counts at once. The page and the report say when a list
was off, so that nobody reads it as "nothing found".

[THREAT-DATA.md](THREAT-DATA.md) says what each list is, its licence, what was taken
and left out, and how to go through them again. These signs too were only tested on
made-up records.

## Investigate

The **Triage | Investigate** switch at the top reads the same listing for signs
of an intrusion. It looks for 182 kinds of file that an investigator asks
about, grouped by the question each one helps to answer:

The button beside Settings changes how much of this is shown. **Simple** says
what happened day by day in plain words, and how many smaller signs it leaves
out. **Analyst**, which is how Trawl starts, is the time line described here.
**Expert** puts every finding in one table with its rule and record. The
findings, the report and the downloads are the same in all of them.

**Learn**, the fourth view on the website, teaches what to look for in each kind
of break-in: what it is, what it does, its signs (and how many the open case
has), what only looks like it and what cannot be seen. "Walk me through it"
goes through a made-up break-in on the time line, a step at a time, and "Test
yourself" asks a few questions. It is also in Help and on the start page.

| Question | Examples |
| -------- | -------- |
| Tools that ran | Prefetch files for known attack tools, PowerShell history, programs and scripts in temporary folders, a renamed copy of `finger.exe` |
| Left the network | rclone and its settings, MEGA, WinSCP, large archives in staging folders, SRUM, browser history |
| Remote access | AnyDesk, TeamViewer, ScreenConnect, the RDP picture cache, OpenSSH |
| Persistence | Scheduled tasks, Startup folders, the WMI repository, browser extensions |
| Devices and drives | The USB set-up log, recent shortcuts, jump lists |
| Passwords and keys | Chrome and Edge `Login Data`, `Cookies` and `Local State`, Firefox `logins.json`, Windows Credential Manager, cloud and SSH keys, password vaults |
| Logs and traces | Event logs, Recycle Bin records, Defender detections, programs whose created time may have been set back |

There are rules for Linux, NAS and ESXi too: guessed SSH passwords, commands that
download and run something, miners, rootkits, cron jobs and services, SSH keys, and
virtual machines switched off or encrypted. The ESXi ones were only tested on
made-up logs and one public set. The Linux ones were tried on public sets of
attacked servers as well. Many Linux logs give the machine's own local time. With `/etc/localtime` or
`/etc/timezone` in the collection Trawl turns it into UTC. Without, their findings
can be hours away from the others, and each one says so.

In **Analyst** the time line stays at the top and every finding is under it, day by
day in the order things happened. The list is the only part of the page that
scrolls, and what it has on screen is marked on the time line. Press a finding to
open it and press it again to close it. **Below** and **At the side**, at the top,
choose where it opens: under its own line, or in a panel beside the list, which
**Hide** or Esc puts away. Rest the mouse on either to see a small moving picture
of it. Trawl remembers the choice in this browser. The other
records from in between are folded away as "+3 records". **Fold** makes the time
line one row, **Pin** decides whether it stays while the list scrolls, and the
edge under it can be dragged to size it. When to look first, the filters and the
checklist drop down from the line at the top. **Pin** on the checklist keeps it
open on the right of the findings, on a window at least 1,200 pixels wide.

Findings are drawn on a time line with one row for each question, or as one
cluster for each question (**More**, By question). The time line zooms from years down to a single
minute: scroll over it, double-click, or use **+** and **−**, and drag to move
along it. Dragging along the days underneath picks a stretch too. **Month**,
**Day**, **Hour** and **Minute** jump straight to that much time around the
middle of the view, and the trail above the lanes (All dates, March 2026,
Sat 14 Mar, 01:35 to 02:35) says where you are: click a step to go back out to
it. In Expert the findings in view are also listed in the order they happened when
three days or less are showing.
Each finding gives its times, what it shows, what it cannot show and what to do
next. The checklist has one line for each kind of file found: tick it
once it has been looked at. The server keeps the ticks with the listing's name.

**Dates.** A machine's findings go back to the day it was installed. **Last 7,
30 or 90 days**, or a first and a last date of your own, keep the time line, the
list and **Next** to the days that matter. A finding stays when any record of it
is in those dates, so a tool copied on years ago and run last week is still
there, placed at the time it ran. One with no date at all is kept and counted.
The browser-only version's report covers the same dates and says how many
findings it leaves out.

**Relevant and Not relevant.** Press **Relevant** on a finding that is part of
what happened, with a note if you like. Press **Not relevant** on one you can
explain. It moves to a list of its own, from which it can be put back. The
browser-only version's report lists the relevant ones first, whatever dates are
chosen, and those set aside apart with your reason, so nothing disappears
without a trace. The server keeps the marks with the listing's name, as it does
the ticks. The browser-only version keeps them until the tab is closed, or in a
file:

**Save review.** In the browser-only version this saves what you did by hand as
one small file: folders ticked, kinds checked, findings marked, notes and the
chosen dates. **Load review** puts it all back when the same listing or
collection is open, on this computer or a colleague's. If something else is
open, it says so and asks first. Nothing already marked is lost: where both have
a mark on the same finding, the later one stays, so two people can each take a
part and put them together. The file holds the listing's name and your notes,
and no file names, so keep it with the case.

A `$MFT`, raw or as an MFTECmd CSV, gives the most: created, last changed,
record changed and last opened times, the time the name was written, and
deleted records. Other formats give the times they have. A Chainsaw CSV holds
only the records Chainsaw flagged.

**Last opened.** A file's details show when it was last opened. Under the time
line, **Sensitive files opened** counts the High and Medium files by the day
they were last opened, and **List the files last opened in this period** opens
them in Triage. Windows keeps only the latest time and does not always keep it
up to date, and virus scans and backups move it.

In Triage, a file behind one of the stronger findings carries a badge, and
**Signs to investigate** in the side list counts them.

To see it without a listing of your own, open the browser-only version and
click **Open this break-in**, or one of the cards under it. **Show the other
eight** brings the rest: there are fifteen. On a
made-up Windows drive there are a pasted command (ClickFix),
an ASPX web shell on an IIS web site, Remote Desktop open to the internet, a
stolen VPN password, TeamViewer with a weak password, a fake invoice that
installs ScreenConnect, and a two-week one with everything in it. Five more are
modelled on intrusions reported in 2025 and 2026: a flaw in ASP.NET on IIS
(NemesIIS) followed by ransomware, an admin tool taken from a lookalike site,
"IT support" calling on Teams and taking control with Quick Assist, a poisoned
npm package on a developer's machine, and a VPN sign-in that ends with the
backups deleted and files encrypted. A thirteenth is SQL injection that gets
SQL Server to run programs. Two are not Windows: a Linux blog server that is
made to run commands (Apache Roller), and an ESXi host whose virtual machines
are switched off and encrypted. They are all made up: no real names,
addresses or indicators. Each on the Windows drive loads
5,000 made-up business files and the files that break-in left, with made-up
evidence of the kinds Trawl reads beside them (a change journal, Prefetch,
Recycle Bin records, registry hives, event logs, SRUM, server access logs,
shortcuts, tasks, PowerShell and browser history, remote tool logs, and web
server logs for the web sites), all telling the same story, and opens on the
time line. The Linux one loads a bodyfile with its sign-in, audit and web logs
and a shell history, and the ESXi one a bodyfile and the host's logs. **The story** at the top says what happened, to check against
what was found.

Investigate reads names, sizes and times only. A name is not proof, because
tools are renamed, and a missing name does not prove a tool was never there. A
listing imported before this version has to be imported again. An offline copy
holds the triage results only.

### Your own Sigma rules

The website can run [Sigma](https://sigmahq.io) rules over the Windows event logs of
a case. Press **Your rules** on Investigate or in Settings and add `.yml` files or a zip
of them, or drop them (or a folder of them) on the page. A `.yml` inside a collection is evidence and is never
taken as a rule. Nothing is sent anywhere.

**Add rules** takes every Sigma rule in a zip and leaves the other files, so a repository's zip can be added as it
was downloaded. A zip dropped on the page is only taken as rules when it holds nothing that could be evidence.

- Each rule that matches makes one finding, which says it is from your rules and names the
  rule's author. It shows in all three views, the report, the CSV files and the AI export.
  Trawl's own findings do not change.
- Every rule is accounted for: matched, found nothing, could not see everything (some events
  lack a field it asks about), no log that could answer, or could not be read or run. No match
  from the last three does not mean nothing happened.
- Rules are kept in the tab, unless you tick "Keep these rules in this browser".
- Only Windows event logs, whatever their files are called. Rules that count events, watch a span of time, link rules together
  or need your own values are not run. An offline copy and the local app do not have this.

**Find a rule pack**, beside Add rules, lists these. Trawl comes with none of them and downloads none: you
download a zip and add it. They are other people's work, and Trawl has not checked them for false alarms. A case
answers only the rules it has the logs for. Measured in December 2026:

| Pack | Licence | Download | Windows rules Trawl can run |
| ---- | ------- | -------- | --------------------------- |
| [SigmaHQ Core](https://github.com/SigmaHQ/sigma/releases) (start here) | DRL 1.1 | 1.4 MB | 1,138 of 1,138 |
| [SigmaHQ Core++](https://github.com/SigmaHQ/sigma/releases), which holds Core | DRL 1.1 | 2.7 MB | 2,233 of 2,240 |
| [SigmaHQ Emerging Threats add-on](https://github.com/SigmaHQ/sigma/releases) | DRL 1.1 | 0.4 MB | 314 of 314 |
| [mdecrevoisier's rules](https://github.com/mdecrevoisier/SIGMA-detection-rules), good without Sysmon | CC0 1.0 | 0.4 MB | 216 of 349 |
| [LOLRMM](https://github.com/magicsword-io/LOLRMM), remote access programs | Apache 2.0 | 5.5 MB | 702 of 702 |
| [Hayabusa rules](https://github.com/Yamato-Security/hayabusa-rules), widest and noisiest, overlaps SigmaHQ | DRL 1.1 | 7.3 MB | 4,956 of 5,045 |

The Detection Rule License (DRL) 1.1 asks that rule authors are named, which Trawl does.

### Your own threat lists

The website can hold lists of bad addresses, sites, web addresses, email addresses and file
hashes against everything the records of a case name. Press **Your threat lists** in Settings
or on Investigate, where the Analyst view has it under **Filters**, and add text, CSV, STIX or
MISP files, or a zip of them. Add them there and not by dropping them on the page: a file
dropped there is taken for evidence. A list is read inside the tab and sent nowhere.

- Each thing on a list is one finding, which says which list has it and what the list says of
  it. It shows in all three views, the report, the CSV files and the AI export. Trawl's own
  findings do not change.
- A site on a list also finds the names under it, and a range of addresses finds each one in
  it. One page of a site says less than the whole site, so it is told more weakly. Addresses
  that only tried to get in are one weak finding together.
- Microsoft's sites, public name servers and private addresses are passed over, also when a
  list has them.
- Windows keeps few hashes: Amcache has the SHA-1 of programs, and Sysmon and Defender have
  some. So no match says little.
- Lists are kept in the tab, unless you tick "Keep these lists in this browser".

**Find a threat list**, beside Add a list, says where to get one: the report on the ransomware
or group you are dealing with first, then Unit 42, Cisco Talos, ESET, Sophos, Zscaler,
Volexity, signature-base, abuse.ch, Spamhaus, IPsum and Tor's exits, each with its licence and
what it is good for. Trawl comes with none of them and downloads none.

## Respond

The fifth step, on the website only, turns the findings into what to do. It is worked out from
the findings that stand: one you mark **Not relevant** stops counting, and one you mark
**Relevant** counts as one to look at first.

![The Respond page: how far it got, what to do in order, and who and what is involved](screenshots/respond.jpg)

**How far it got** puts the findings in the order MITRE's ATT&CK has the stages of a break-in,
from getting in to doing damage, with the first day of each. A filled circle has a finding to
look at first. Press one to see its findings on Investigate. "Nothing found" does not show that
nothing happened there.

**What to do about it** has up to 20 steps in the order they usually go: first and fast, keep
what shows it, find out how far it went, clean up, get going again, and tell who has to know. A
step is there when findings call for it. It says which, names the accounts, machines, addresses
and start-up entries it is about, and links to guidance by CISA, the NCSC, Microsoft, NIST and
others. Tick a step when it is done. The ticks stay with the case, go in **Save review** and show
in the report.

The steps are picked by rule and not by somebody who knows your network, so leave out what does
not fit. IT support leaves the same records as somebody who should not be there. When remote
control programs are all there is to look at first, the page asks whose they were instead of
telling you to take the machine off the network.

**Share what to look for** gives the addresses, sites and file hashes that the stronger findings
name, to look for on other machines or to block: as text to paste, a spreadsheet, STIX 2.1, a
MISP event, or a hunting query for Microsoft Defender and Sentinel, with a
[Traffic Light Protocol](https://www.first.org/tlp/) mark where the format has a place for one.
What very many machines have, such as Microsoft's sites, is left out and counted, and so are
your organisation's own names and the mail addresses of its accounts. Private addresses and
addresses that only tried to get in are never in it.
The spreadsheet, STIX and MISP also say when each was seen, in UTC. Where a log does not say its
time zone they say so, because its times can be hours out.
Look each one up before you block it: many sites can share an address. The MISP and hunting files
follow those products' own descriptions and have not been tried in them.

**Addresses, sites and hashes** in the Toolkit lists all of them, the ordinary ones too, with the
strongest finding that names each.

## AI review

An optional second pair of eyes on an open case. An AI reads the records through tools that only read, and writes what
it thinks happened, with the records behind every claim. It is not a finding of Trawl's and it can be wrong. It cannot
change a finding, a mark or a file.

It can be either of these:

| | Claude, made by Anthropic | A model on your own computer |
| --- | --- | --- |
| You need | Your own Anthropic key | [Ollama](https://ollama.com), [LM Studio](https://lmstudio.ai) or [llama.cpp](https://github.com/ggml-org/llama.cpp)'s server, with a model |
| What leaves the computer | Trawl's findings and lines from the records | Nothing that Trawl sends |
| Cost | Paid by you to Anthropic, up to a limit you set | None |
| How good it is | Better | Misses more and makes more up. Slow without a good graphics card |

Both need the copy of Trawl on your own computer. The public website has no way to do it: its security policy refuses
every network request from its scripts, and it sends nothing.

### A model on your own computer, with one file

This gets Trawl, [Ollama](https://ollama.com) and a model that fits your computer, and opens the AI review. Download
the file, read it if you like (it is short), then run it. On Windows, in PowerShell:

```powershell
Invoke-WebRequest https://raw.githubusercontent.com/dandwhelan/trawl-dfirkit/main/Install-TrawlAI.ps1 -OutFile Install-TrawlAI.ps1 -UseBasicParsing
powershell -NoProfile -ExecutionPolicy RemoteSigned -File .\Install-TrawlAI.ps1
```

On Linux and macOS:

```bash
curl -fsSLO https://raw.githubusercontent.com/dandwhelan/trawl-dfirkit/main/install-trawl-ai.sh
sh install-trawl-ai.sh
```

It looks at your computer first. If a model that Trawl can use is already there, it uses it and downloads none.
Otherwise it shows everything it would install and download, how large it is and where it goes, and asks once.
Ollama comes from `winget` on Windows, Homebrew on macOS and [Ollama's own install script](https://ollama.com/install.sh)
on Linux, which asks for your password. Without those, it sends you to Ollama's download page. The models it chooses
from are in `backend/local_models.json`, from 2.5 GB to 19 GB. We have tried the two smallest: Qwen3 4B, which
you get without a graphics card, and Qwen3.5 9B, which you get with an NVIDIA card of 8 GB. Run the same file again to start Trawl.

Trawl is put in `%LOCALAPPDATA%\Trawl-DFIR-Kit`, or `~/.local/share/trawl-dfir-kit`. Python 3.9 or later is needed:
on Windows it offers to install it. From a copy of this repository, `python3 setup_ai.py` does the same.

| Option | What it does |
| ------ | ------------ |
| `--check` | Say what is there and what would be done, and change nothing |
| `--model qwen3.5:9b` | Use this model of Ollama's library. With too little memory for it you are warned and asked, not stopped |
| `--yes` | Do not ask |
| `--no-start` | Set up, and do not open Trawl |
| `--remove` | Take off the models it downloaded or set up, and say how to take off Ollama |
| `--port 9000`, `--no-browser` | As for `analyst.py`, below |
| `-Update` (Windows), `--update` (Linux, macOS) | Download Trawl again. The copy from before is kept beside it |

### Starting it yourself

You need Python 3.9 or later and this repository on your computer. In its folder:

```bash
python3 analyst.py        # on Windows: py analyst.py
```

The first time, it asks for your Anthropic API key, which you make at <https://platform.claude.com>. It does not ask
when it finds a model on this computer: add a key later with `--set-key` if you want both. Then it opens Trawl in your
browser. The address ends in a start key, new each time, and only the tab that opened it can ask for a
review. So use the address it prints. Leave the window open while you work, and press Ctrl+C to close it. If other
people are signed in to the same computer, use `--no-browser` and paste the address yourself: they could read it in the
list of running programs.

| Option | What it does |
| ------ | ------------ |
| `--set-key` | Put in a key, or another one |
| `--forget-key` | Take the key out of the settings file |
| `--limit 5` | The most it may spend, in dollars, until it is closed. It is $10 if you say nothing |
| `--local http://127.0.0.1:9000` | Where Ollama, LM Studio or llama.cpp's server listens, if not where it usually does |
| `--port 9000` | Another port than 8377 |
| `--no-browser` | Print the address and do not open it |

**Your key** is kept in `~/.config/trawl-dfir/ai.json` (on Windows `%APPDATA%\trawl-dfir\ai.json`), apart from this
repository and from every setting you can share. On Linux and macOS only your account can read it. With no key in the
file, `ANTHROPIC_API_KEY` is used. The page never gets the key, and only the program sends it, only to Anthropic.

**A model you set up yourself.** Start Ollama, LM Studio or llama.cpp's server (`llama-server`, with `--jinja`), then
open the AI review: the models it finds are in the list, under "On this computer". Only an address on this computer is
ever asked, never through a proxy, and your key does not go with it.

- *It has to be able to read enough at once.* That is the program's context length: at least 8,000 tokens for a quick
  look and 32,000 for the others. Many programs start with less. In Ollama it is in the settings, or
  `OLLAMA_CONTEXT_LENGTH=32768`. In LM Studio you set it when you load the model, and for llama.cpp it is `-c 32768`.
  Trawl asks the program how much it is, and says so if it is too little. When a review grows too long for it, what it
  looked at first is taken out and the result says so.
- *A quick look is made for small models.* Trawl picks the strongest findings and what is set to stay, sorts them into
  up to six questions, and asks them one at a time. The answer is held to a form, so that it can always be read, and the
  time of a claim comes from its records and not from the model. A claim is only "likely" with a strong record behind
  it. What is strong and in none of its claims is asked about once more. The result says how many findings the model was
  shown, and lists the strong ones it still said nothing about. When remote access is the only strong sign, it is also
  asked what was new on the machine around the latest sessions. The other two sizes leave the model to choose what to
  look at, which takes a larger one that can use tools.
- *What Trawl cannot see to.* Trawl leaves out the models that Ollama runs in its cloud. It cannot see whether the
  program keeps a log, or whether LM Studio passes the work on to another of your computers (LM Link). Look at the
  program's own settings if the evidence has to stay on this computer.
- *How good is a small one?* We gave the quick look to Qwen3 4B Instruct 2507 (4 billion parameters, 2.5 GB) on our 15
  made-up break-ins, with no graphics card, on 4 processor cores. Its claims named 89 of the 102 main facts at least in
  part, and a case took 6 to 32 minutes. On a machine where nothing had happened it called nothing likely. That is
  counted by a script that looks for words, and we improved Trawl on these same cases, so expect less on a real one. It
  did worst, 4 of 6, on two cases where somebody came in through an ordinary remote help program. It also gets things
  wrong, such as what a tool is for or whether a date is odd. In the longest case 31 of the 69 strongest findings were
  in none of its claims. Trawl lists those under the result, so read that list too.
- *Is a larger one better?* Qwen3.5 9B (6.6 GB) took under a minute a case on an NVIDIA RTX 3070 Ti with 8 GB, where the
  4B took minutes with no graphics card. We gave both, and a large Claude model, three new break-ins that Trawl had never been
  improved on. Each named 15 of the 22 main facts, and only 16 were in the records that Trawl showed them, so the count
  cannot tell them apart. Their claims can: Claude joined records into one story and called a busy but harmless day
  ordinary, where the 9B listed ten things that were done and did not say that they looked ordinary, and the 4B got more
  details wrong. Use the 9B if your graphics card can hold it, and read what it says against the records.
- *Smaller still does not work.* A model with 0.6 billion parameters, asked for an in-depth review, opened no records at
  all. Use the largest one your computer runs well. We have not tried any above 9 billion.
  `tools/ai_test/run.py` tests one on our made-up cases, and `tools/ai_test/HANDOVER.md` says how.
- *Names* are given to it as they are unless you tick "Swap names for stand-ins".

**The money.** Before each question the program works out the most it could cost, and does not send one that could go
past what you allowed. Because of that a review can end a little before the amount is used up. An answer that you stop,
or that is cut off, is counted as the most it can have cost, as nobody can see how far it had got. The prices are in
`backend/ai_models.json` and can go out of date, so set a limit in your Anthropic account as well.

**If Claude declines.** Its safety filter can refuse records of an attack. Another Claude model then takes over where
Anthropic allows it, and the result says so. If none does, the review ends and keeps what it had.

**Using it.** Open a case, then press "AI review" on Investigate or on the Report page. Choose how far to go:

| Size | What it does |
| ---- | ------------ |
| Quick look | Is anything set to stay on the machine, and a first idea of what happened |
| In depth | Follows leads: how somebody got in, what they ran and took, whether they can come back |
| Everything | Goes through every kind of record the case has, and says which it did |

With Claude, each shows an estimate of its cost, and you set the most it may spend. Claims appear as they are made. You can use
the rest of Trawl meanwhile, and stop it at any time. A review that ended early says so at the top.

**What is sent to Anthropic.** Nothing at all when you choose a model on your own computer. With Claude, nothing
before you tick "I may send this" and press Start. Then: what the machine is, which records were read, Trawl's
findings with your marks and notes, and the lines of the records it asks to see. "See exactly what is sent first"
shows the first message. File names, folder names, commands and web addresses are not hidden. Accounts, computers,
domains, email addresses, IP addresses and SIDs are swapped for stand-ins unless you switch that off, and put back on
your screen. That includes names in web addresses, in Base64 and in Windows' short form (`PRIYA~1.NAI`). A name Trawl
did not know to be one can still get through, and so can a password written in a file name, or either of them written
in an unusual way. Anthropic keeps what is sent for up to 30 days. Ask first if the evidence is not yours to send.

**Made-up names.** A file name, an address or a time in a claim that was in nothing the AI was shown is pointed out
beside the claim: "Not in anything it was shown". Trawl looks for these itself. It does not find every mistake.

**In the case report.** Its claims go in the report, in a part of their own called "What an AI said": how sure it was,
what speaks against each, the records it named, and what you did with those findings, such as setting one aside. They
are never counted with Trawl's findings, and the report says at the top that they are there. Untick a claim that does
not hold up, or all of them at once, on the review's page or beside the report. One with no record behind it starts
unticked. The report says how many were left out, and the review's summary is never in it.

**Keeping it.** The result is held in the tab and nowhere else. Refresh or close the tab and it is gone, from the report
too, so download the report first, or use "Save as a page" or "Copy". It is never in the findings CSV or a saved review.

**Records that talk back.** The evidence may have been written by an attacker, who may write instructions into it for
an AI to read. The AI is told they are evidence, and all it can do is read and record claims. Its words can still be
swayed, so open the records before you rely on a claim.

## Browser-only version

`docs/` holds a version with no server at all, which is what
<https://dandwhelan.github.io/trawl-dfirkit/> serves. The file is read inside the browser tab and is not uploaded. It also reads a raw
`$MFT` directly. It keeps nothing on a server, so it has no copied-file status and
no review log. It can save an offline copy, which is the way to keep its
results. Its rules are generated from the Python ones:

```bash
python3 tools/build_static.py
```

It has no Settings page of its own. The countries are chosen on the start page, under
"What it opens, and options", and the public threat lists under **Settings** in the title
bar. Both are remembered in that browser.

**What's new**, at the top right of the start page, lists what has been added, improved
and fixed, with a dot when there is something you have not seen.

![The start page: where to drop a collection, beside a made-up break-in to try](screenshots/start.jpg)

## Keeping Trawl on a computer, to use with no internet

There are three ways. None of them sends anything anywhere.

1. **Keep it from the website.** The foot of the start page offers "Keep it on this computer".
   Say yes and the whole site, about 4 MB, is stored in that browser, so the same
   address opens with no internet. Chrome and Edge also offer to add it as an app.
   Firefox and Safari do not: bookmark the page (in Safari you can also try File,
   Add to Dock). Nothing is stored until you say yes. The start page then shows the
   version, can look for a new one, and can remove it. A new version is only used
   when you press "Use it now" with nothing open, or the next time you open Trawl.
   "Clear what Trawl keeps" does not remove it. A browser may throw stored sites
   away on its own: Safari can after a week or so without a visit.
2. **Open it from a folder.** For a machine that never goes online: on another one,
   download this repository as a ZIP (Code, Download ZIP on GitHub), unpack it and
   open `docs/index.html`.
3. **Run the local version.** `python3 app.py`, which runs on `127.0.0.1` only. It
   does not read collections.

## The tutorial and Help

**How it works**, at the top of the start page, says it in three steps: collect
from the machine, drop it on the page, work through the six steps. **Show me on
a made-up break-in** then goes through Evidence, Triage, Investigate, Toolkit, Respond
and Report, ringing the part to look at and saying what it is for. **Skip** ends it at
any point. The first case somebody opens offers the same tutorial, once per
browser.

**What do you have?** on the start page says what to collect from a Windows
machine, a Linux server, an ESXi host, a firewall, a cloud account or a share.
**Look something up**, below it, explains an event number, a sign-in type, an
error code or a record with no case open, from the
[JWDFIR field notes](https://jwdfir.com/field-notes/). What you type stays in the
tab.

![The tutorial, at the step about reading one finding](screenshots/tutorial.jpg)

The **Help** menu has the same **Tutorial** for whatever is open. **Take the
tour** goes through each part of the file browser, and the page stays usable
underneath so each part can be tried on the spot. **How it works** is in writing: what the five labels mean,
how to use the page, and how a file gets its label. The tour and How it works
are in the server version and every offline copy too, where a small card offers
the tour the first time.

![The tour pointing at the details pane](screenshots/tour.png)

## Light and dark

Trawl opens in Pine, a dark green. The sun or moon button at the top goes between
the last dark and the last light theme you wore. The arrow beside it lists them
all. Eight are dark, none of them black: Pine, Slate, Graphite, Plum, Ocean,
Indigo, Wine and Cocoa. Five are light: Daylight, Paper, Sage, Lilac and High
contrast. It can also follow the device. The choice is remembered in that browser.

![The Toolkit in Slate, with the list of themes open](screenshots/shades.jpg)

## Whole-drive listings

Open <http://127.0.0.1:8000/review.html> to work with a full file server listing.
It is built for millions of files and shows, by folder, what kind of data the
file and folder names point to.

It works like the file browser on your computer: folders on the left, what is
inside in the middle, details on the right. The Folders and Details buttons
close and open the side panels, and Details starts closed on a small screen. The
same folder can be shown as a list, tiles, or one of these:

| View | Shows |
| ---- | ----- |
| Bubbles | Folders inside folders, coloured by sensitivity |
| Blocks | Folders left to right; a taller block holds more |
| Dots | Every dot is a group of files; regroup by sensitivity, type or year |
| Years | When each type of data was last changed |
| Types | Each likely type of data, with counts and sizes |

It reads any of these, zipped or not, and works out which one it has been given:

| Source | How to make it |
| ------ | -------------- |
| `$MFT` parsed by MFTECmd | `MFTECmd.exe -f "C:\evidence\$MFT" --csv "C:\evidence" --csvf mft.csv` |
| `$MFT` records flagged by Chainsaw | the `mft.csv` from a Chainsaw hunt. It lists only the records Chainsaw flagged, not every file, and Trawl says so when it reads one |
| CSV with a path column | `tools/Get-FileListing.ps1 -Path D:\Share -OutFile C:\Temp\listing.csv` |
| `dir /s` output | `dir "D:\Share" /s /a-d /-c > listing.txt` |
| Bodyfile | `bodyfile/bodyfile.txt` in a UAC collection of a Linux machine, or `fls -m` from The Sleuth Kit |
| Text list of paths | `dir "D:\Share" /s /b /a-d > listing.txt` or `find /srv/share -type f` |
| JSON | the export format below, or PowerShell `ConvertTo-Json` |

The import page has these commands with copy buttons. Large
files import faster from the command line:

```bash
python3 import_listing.py mft.csv --name "File server D"
```

To mark files that other evidence shows were copied, add `--status-csv` (a CSV
with `Path` and `Status` columns) or `--status-folder "Share\Finance=Copied"`.
Statuses are `Copied`, `Probably copied` and `Not reached`.

### Choosing folders

Each folder in the tree has a tick box. Untick a folder to
leave it, and everything below it, out of every total, list and download. You
can tick any subfolder back on. The choice is saved with the listing. If some
files are marked as copied, **Only folders with copied files** ticks those for
you.

Uploads through the page are limited to 4 GB (`JEB_MAX_LISTING_MB`, default
4096). There is no set limit on the number of files, and
`import_listing.py` has no size limit.

### Reading the results

Each match says whether it came from the file's own name or only from a folder
above it. Reviewers can record a decision per folder. Decisions are never
overwritten, so the log is an audit trail. Folder, file and review lists
download as CSV.

Search results have one row of filters: sensitivity, group, type of data, last
changed, file type and where the match was found. **Group** takes every rule
of one kind together, so "Government ID" lists passports, driving licences and
national ID numbers in one view. **File type** groups the
extensions (documents, spreadsheets, email, pictures, archives, databases, audio
and video, everything else), so "high sensitivity spreadsheets in HR" is two
choices. The filters combine, and the CSV download follows them.

![Search results filtered to spreadsheets](screenshots/file-type-filter.png)

Every file gets one of five labels. **High**, **Medium** and **Low** mean a
rule matched. **No match** means the file is a kind that can hold personal
records, such as a document or a spreadsheet, but nothing in its name or its
folders points to any. It could still hold some. **System or program** covers
file types that do not hold personal records.

A picked file also gets a **Likely contents** line: a guess at the form of
what is inside, from the file's type, its size and the group its name matched.
A 3 MB Word file that matched a driving licence rule reads "A document with
pictures or scans pasted in. Possibly showing ID documents", while a 40 KB one
reads as text with no pictures. A 30 MB spreadsheet reads as hundreds of
thousands of rows, a 15 KB one as a small sheet or a template. The size bands
are rough working figures, the line never changes a file's label, and it is
left out when the listing has no sizes or the type says nothing.

![A file's details with a Likely contents line](screenshots/likely-contents.png)

A folder's details add the same guess up under **What is likely inside**: one
row for each pairing, such as "Photos and scans showing ID documents" or "Large
sheets about pay or tax details", with the number of files, most sensitive
first. Each sensitivity level has its own row, so ordinary invoices are listed
as Low "Text documents about invoices", apart from the bank and card details in
the same group. The first six rows are shown, with a link to show the rest.
Only files whose name matched a rule are counted, and each counts once.
Click a row to list exactly those files. The **Likely contents** filter above
the results does the same for one kind, such as every mailbox or every zip
bundle in the folder, matched or not.

![A folder's details with What is likely inside](screenshots/likely-contents-folder.png)

Results are based on names, types and sizes only. No file is opened. They are a
guide to what to check and do not prove what a file contains.

### Confidence bar

A match says a word points to a kind of record. Its **confidence** says how good
that evidence is, from 0 to 6 points:

| | Points |
| --- | --- |
| Where the word is | 2 in the file's own name, 1 in the folder the file is in, 0 in a folder further up |
| What the word is | 3 an ID number or email address, 2 a phrase, a code such as P45 or a number plate, 1 one longer word or a person's name, 0 one short word such as "bank" |
| The type of file | 1 for a document, spreadsheet, email or picture |
| Agreement | 1 when a second rule matched too, or the name and a folder say the same |
| Nothing else in the name | 1 when the name is nothing but the word: a folder called HR, not "HR lunch menu" |

5 and 6 are **Strong**, 3 and 4 **Fair**, less than that **Weak**. Three small
bars beside a file's type show which, and the Details panel lists where the
points came from.

The **Confidence** slider above the list sets the fewest points a match needs.
The columns over it show how many matches have each number of points. Matches
below the bar count as no match everywhere: totals, folder badges, charts,
likelihood, filters, CSV downloads and offline copies. Nothing is thrown away.
**left out** beside the slider lists them, each still saying what it matched,
and moving the bar back counts them again. Sensitivity and confidence are
separate: "bank" in a folder five levels up is still a Medium match, but a weak
one. Investigate does not follow the bar.

![The confidence bar at 3 points, with the matches it leaves out](screenshots/confidence-bar.jpg)

A listing imported before this needs **More → Re-apply search terms** once, to
work the points out.

### Offline copy

**Download → Offline copy** saves one HTML file with the file browser and the
results inside it. Whoever receives it double-clicks it. It needs no server, no
install and no internet, and the page is not allowed to make any network
request. It holds the ticked folders only, with every file's label, matching
rule, matched word and confidence, the folder decisions, and the confidence bar
where it stood. The viewer is about 190 KB, and
the made-up 5,000-file example adds about 100 KB.

![An offline copy opened straight from disk](screenshots/offline-copy.png)

An offline copy holds every file name, so treat it like the listing itself. It
is a snapshot: the labels in it do not change when the rules do, and decisions
cannot be added to it.

### Working with confidential data

| Variable | Use |
| -------- | --- |
| `JEB_DATA_DIR`, `JEB_DB_DIR` | Keep imports and the database in a case folder, outside this checkout |
| `JEB_TOKEN` | Require an access key. Loopback does not keep out other users logged on to the same machine |
| `JEB_DISABLE_UPDATES=1` | Turn off the in-app update |

## Tech stack

| Layer    | Technology                                       |
| -------- | ------------------------------------------------ |
| Backend  | Python 3 stdlib (`http.server`, `sqlite3`, `json`) |
| Frontend | React 19, TypeScript, Vite, Tailwind CSS v4       |
| Charts   | Recharts                                          |
| Icons    | Lucide React                                      |
| Database | SQLite (via Python `sqlite3`)                     |
| Storage  | `data/` directory (raw JSON backup) + `db/exports.db` |

## Quick start

```bash
python3 app.py
```

Open: <http://127.0.0.1:8000>

Any `.json` files already in `data/` are automatically imported into the database on startup.

### Network binding

By default the server binds to `127.0.0.1:8000` (loopback only). To listen on
another interface — e.g. to expose it via an Azure NSG allowlist or behind a
reverse proxy — set `JEB_HOST` / `JEB_PORT`:

```bash
# Listen on all interfaces (NSG / firewall does the IP filtering)
JEB_HOST=0.0.0.0 JEB_PORT=8000 python3 app.py

# Or bind to a specific NIC
JEB_HOST=10.0.1.42 python3 app.py
```

Set `JEB_TOKEN` whenever the app is reachable by anyone else. Without it, another
website open in the same browser may be able to send changes to the app.
`JEB_TOKEN` adds a shared access key, but there is no TLS or user accounts. For anything beyond localhost put it behind
an IP allowlist and a TLS-terminating proxy (Azure App Gateway, Front Door,
nginx, Caddy, …) and keep `JEB_HOST=127.0.0.1` so the proxy is the only path
in.

### Features of the local version

- **Dashboard** — grid of import cards with PII score badges, file counts, and sizes; searchable and sortable by name, date, PII score, or size; one-click Print (browser save-as-PDF) and Compare
- **Import** — drag-and-drop or file picker; schema validation rejects non-conforming JSON; overwrite confirmation flow
- **Export detail view** — interactive file tree, stat cards, and PII findings table with filtering, sorting, and JSON/CSV export
- **Compare two exports** — side-by-side diff showing added, removed, and resized paths, with a net-size-delta summary
- **Settings** — edit, disable, or add PII patterns (label, category, severity, weighted score, keyword list) through the UI; "Rescan all" applies new rules to existing imports
- **Countries** — tick the countries whose records could be in the data. Each adds its own terms and ID numbers (P45, Lohnabrechnung, CPF). Twelve countries are built in; see [Countries](#countries)
- **Public threat lists** — switch MITRE ATT&CK and each of the other lists behind Investigate's findings on or off
- **Tunable scoring** — change the weights behind the 0–100 score and the Medium and High thresholds in Settings; "Explain score" shows how likely each type of record (HR, payroll, health) is to be present, and the file browser shows the same for each folder
- **Charts** — donut chart for file type distribution, horizontal bar chart for PII categories by weighted score
- **Whole-drive listings** — import an `$MFT`, CSV, `dir` output or path list with millions of files at `/review.html`; filter the results by sensitivity, type of data, year and file type
- **Expanded PII detection** — keyword-based patterns across 12 categories (legal, government ID, personal identifiers, contact info, tax/payroll, financial, health, employment, education, credentials, IT security) with density-weighted scoring. Patterns live in SQLite and are editable.
- **Startup skip** — `data/*.json` files are hashed on startup; unchanged files are skipped (no reimport), keeping boot fast even with a large `data/` directory
- **SQLite database** — all imported exports stored with full tree and PII signals; enables fast listing, searching, and querying across imports
- **Themes** — eight dark and five light, from the button in the top nav; Pine until something is picked
- **Keyboard shortcuts** — `?` opens a cheatsheet; `g d / g s / g c` navigate to dashboard / settings / compare; `⌘K` or `/` focuses search
- **Error boundary + toasts** — graceful error UI and non-blocking notifications
- **Single-command startup** — `python3 app.py` serves the pre-built React frontend and API

## Development setup

### Single command (recommended)

Start both the backend API and frontend dev server together:

```bash
# Option A: using npm (requires one-time npm install at root)
npm install
npm run dev

# Option B: using Python only (no extra root dependencies)
python3 dev.py
```

Both options start:
- **Backend** at `http://127.0.0.1:8000` (Python API + SQLite)
- **Frontend** at `http://localhost:5173` (Vite dev server with hot reload)

The Vite dev server proxies `/api` requests to the backend automatically.

### Manual (two terminals)

```bash
# Terminal 1: backend
python3 app.py

# Terminal 2: frontend
cd frontend
npm install
npm run dev
```

### Build for production

Compiles the React app into `web/`, which the Python server serves directly:

```bash
npm run build        # from root
# or
cd frontend && npm run build
```

## JSON export schema

Imported files must match this structure:

```json
{
  "company": "string (optional)",
  "folder": "string (optional)",
  "description": "string (optional)",
  "children": [
    {
      "name": "file-or-folder-name",
      "path": "full/path/to/item",
      "is_dir": true,
      "size": 0,
      "children": []
    }
  ]
}
```

### Concrete example

```json
{
  "company": "Acme Corp",
  "folder": "hr-share",
  "description": "Snapshot of the HR team share at 2026-04-01.",
  "children": [
    {
      "name": "employees",
      "path": "employees",
      "is_dir": true,
      "size": 0,
      "children": [
        {
          "name": "offer-letter-jane-doe.pdf",
          "path": "employees/offer-letter-jane-doe.pdf",
          "is_dir": false,
          "size": 184320,
          "children": []
        },
        {
          "name": "w2-2025-jane-doe.pdf",
          "path": "employees/w2-2025-jane-doe.pdf",
          "is_dir": false,
          "size": 98234,
          "children": []
        }
      ]
    },
    {
      "name": "policies",
      "path": "policies",
      "is_dir": true,
      "size": 0,
      "children": [
        {
          "name": "handbook.md",
          "path": "policies/handbook.md",
          "is_dir": false,
          "size": 42100,
          "children": []
        }
      ]
    }
  ]
}
```

Every node — file or directory — must include `name`, `path`, `is_dir`,
`size`, and `children` (use `[]` for files). `path` should be the full path
relative to the export root, with forward slashes. `size` is bytes (`0` is
fine for directories).

Ready-to-import examples live in [`data/examples/`](./data/examples). Copy
any of them into `data/` (or drop them on the dashboard) to see the UI
populated with realistic fixtures.

Files that do not match this schema are rejected with a descriptive error message.

## API endpoints

| Method   | Path                  | Description                                 |
| -------- | --------------------- | ------------------------------------------- |
| `GET`    | `/api/exports`        | List all imports with metadata               |
| `GET`    | `/api/export/<id>`    | Full detail: tree, PII signals, stats        |
| `GET`    | `/api/export/<id>/children` | Lazy tree children (paginated)        |
| `GET`    | `/api/export/<id>/search?q=` | Search names and paths inside an export |
| `GET`    | `/api/search?q=`      | Global search across all imports (names + paths)   |
| `GET`    | `/api/export/<id>/files-by-type?ext=` | All files of an extension    |
| `POST`   | `/api/import`         | Import a JSON file (`filename`, `content`, optional `overwrite`) |
| `DELETE` | `/api/export/<id>`    | Delete an import from DB and `data/`         |
| `GET`    | `/api/diff?a=&b=`     | Diff two exports (added / removed / size changes) |
| `GET`    | `/api/pii-patterns`   | List patterns                                |
| `POST`   | `/api/pii-patterns`   | Create a new pattern                         |
| `PUT`    | `/api/pii-patterns/<id>` | Update (full) or toggle (`{enabled}`)     |
| `DELETE` | `/api/pii-patterns/<id>` | Delete                                    |
| `POST`   | `/api/pii-patterns/reset` | Reset patterns to builtin defaults       |
| `GET`    | `/api/threat-lists`   | The public threat lists, and whether each is on |
| `PUT`    | `/api/threat-lists`   | Set the lists that are off (`{"off": ["attack", "signs"]}`) |
| `GET`    | `/api/regions`        | Countries, whether each is on, and its rule count |
| `PUT`    | `/api/regions`        | Set the countries that are on (`{"enabled": ["GB", "DE"]}`) |
| `GET`    | `/api/label-index`    | Every rule that is on, with its section, level and country |
| `GET`    | `/api/scoring`        | Scoring weights in use, and the defaults     |
| `PUT`    | `/api/scoring`        | Set the scoring weights                      |
| `GET`    | `/api/export/<id>/explain` | Score breakdown and likelihood per type of record |
| `POST`   | `/api/pii-rescan`     | Recompute PII for all imports                |
| `POST`   | `/api/pii-rescan/<id>`| Recompute PII for one import                 |
| `GET`    | `/api/export?file=<name>` | Legacy: load raw JSON by filename        |

## PII detection

Detection is heuristic — it scans file/folder **names and paths only**, not file contents. Keyword patterns are organized into categories:

- Legal agreements (contracts, NDAs, terms of service)
- Government ID (passports, driver licenses, SSN, birth certificates)
- Personal identifiers (date of birth, biometrics, photo ID)
- Contact information (address books, email/phone lists)
- Tax & payroll (tax returns, payslips, salary, compensation)
- Financial accounts (banking, credit cards, invoices, equity)
- Health data (medical records, insurance claims)
- Employment records (reviews, terminations, offer letters)
- Education records (transcripts, student records)
- Sensitive personnel (background checks, screening)
- Credentials & secrets (API keys, passwords, certificates)
- IT security (audit logs, access control)

Matching works on whole words and treats underscores, dashes, dots, capitals and
numbers as word breaks, so `Payslip_JAN2024` matches `payslip`. A keyword that
starts with `-` is an exception: `-bonus credit` stops a rule matching "Bonus
Credit Note".

Accents are ignored, so `nomina` matches `nómina`, and a German umlaut can be
spelt out: `Kuendigung` matches `Kündigung`.

### Countries

General English terms (payslip, grievance, bank statement) are always on. Terms
that belong to one country are grouped into a pack, and a pack only takes part
while its country is ticked in **Settings → Countries**. Only the United Kingdom
is ticked to begin with. A choice you have already saved is kept.

**Help → What counts as High, Medium and Low** lists every section, its level
and the words looked for, for all twelve countries. It can be narrowed to one
country or searched for a word.

![Settings page with the Countries and Scoring cards](screenshots/settings-countries.png)

| Country | Examples of what its pack adds | ID number spotted in a file name |
| ------- | ------------------------------ | -------------------------------- |
| United Kingdom | P45, P60, HMRC, DBS check, V5C | National Insurance number, number plate |
| Ireland | PPSN, PRSI, Garda vetting, medical card | |
| France | bulletin de paie, carte vitale, arrêt maladie, RIB | |
| Germany | Lohnabrechnung, Personalakte, Krankmeldung, Kontoauszug | Sozialversicherungsnummer |
| Italy | busta paga, codice fiscale, certificato medico | Codice fiscale |
| Netherlands | loonstrook, BSN, personeelsdossier, ziekmelding | |
| Spain | nómina, DNI, vida laboral, baja médica | NIE |
| Canada | T4, SIN, record of employment, OHIP | |
| United States | SSN, W-2, 1099, HIPAA, I-9 | Social Security number |
| Brazil | holerite, CPF, carteira de trabalho, atestado | CPF |
| India | Aadhaar, PAN card, Form 16, relieving letter | PAN |
| Australia | TFN, superannuation, Centrelink, WWCC | |

Keep a country off unless its records could be in the data. Short national
codes are ordinary words elsewhere (Canada's SIN, Spain's NIE), so every extra
pack adds false matches. When two ticked countries share a term, such as P45
in the UK and Ireland, a file counts once.

Country rules are ordinary rules: once a country is ticked they appear in the
list in Settings with a country badge and can be edited, disabled or added to.
A new rule can be given a country, or left as "General (always on)". To add a
whole new country, add it to `REGIONS` and `PACKS` in `backend/regions.py`.

Not covered yet: first names outside the UK list, and languages written
without spaces between words (Chinese, Japanese, Thai), which whole-word
matching cannot handle.

### Score and likelihood

The risk score (0–100) of an import uses weighted pattern scores, category breadth, and density bonuses:

```
score = intensity × (rule scores ÷ files) + breadth × types found
        + min(density cap, density × matches ÷ files), up to 100
```

The six numbers (intensity 8, breadth 4, density 40, density cap 20, Medium
from 35, High from 70) can be changed in **Settings → Scoring**.

"Explain score" on an import also shows **how likely each type of record is to
be there**. A rule's score is read as the chance, out of 100, that one match on
it is the real thing. More matches on a rule raise that slowly, and separate
rules in the same category count as independent evidence. To make "HR" matches
count for more or less, change the score of the Employment records rules.

![Score breakdown with a likelihood bar for each type of record](screenshots/score-likelihood.png)

The file browser shows the same likelihood for every folder. Click a folder and
the Details panel lists "How likely each type is here" for that folder and
everything below it, in both the server and the browser-only version. There,
each file counts once, under its main type, and unticked folders are left out.

![A folder's details with a likelihood bar for each type of record](screenshots/folder-likelihood.png)

Click a likelihood row to list the files it counted, whichever rule matched
them. The list is the Group filter, so the other filters and the CSV download
work on it as usual.

![Every Government ID file in a folder, in one list](screenshots/group-filter.png)

Both numbers are for triage. They come from names alone and are not a compliance guarantee.

## Project structure

```
.
├── app.py                    # Thin launcher → backend.server.main
├── backend/                  # Python API package
│   ├── config.py             # Paths, host/port, limits
│   ├── db.py                 # SQLite + migrations
│   ├── pii.py                # Pattern engine (DB-backed), scoring, likelihood
│   ├── confidence.py         # How sure a match is: the points behind the confidence bar
│   ├── regions.py            # Country packs: each country's own terms
│   ├── readers.py            # Listing formats ($MFT CSV, CSV, JSON, dir, text)
│   ├── listings.py           # Whole-drive listings: import, sort, review, export, offline copy
│   ├── artefacts.py          # Investigate: the files an investigator asks about
│   ├── names.py              # People, number plates and national ID numbers in names
│   ├── importer.py           # Schema validation, store_export, startup sync
│   ├── handlers.py           # HTTP handler + route dispatch
│   └── server.py             # Main entry (ThreadingHTTPServer)
├── docs/                     # The website: runs in the browser, readers in evidence/
├── tools/                    # build_static.py, field_notes.py, and offline/ (the offline copy's page)
├── tests/                    # stdlib unittest suite
├── data/                     # Raw JSON files (backup + startup sync source)
├── db/                       # SQLite database (auto-created, gitignored)
├── web/                      # Built React app (served by Python)
├── frontend/                 # React source code
│   ├── src/
│   │   ├── App.tsx           # Router + layout shell
│   │   ├── pages/            # Dashboard, ExportDetail, Settings, Diff
│   │   ├── components/       # TreeView, Charts, PiiTable, ErrorBoundary, ShortcutsModal, etc.
│   │   ├── hooks/            # useToast, useHotkeys
│   │   └── lib/              # API client, utils, theme
│   ├── vite.config.ts
│   └── package.json
├── screenshots/              # Images for this README (made-up data)
├── CLAUDE.md                 # Agent / contributor guide
├── THREAT-DATA.md            # Where the rules come from, and how to refresh them
└── README.md
```

## Testing

```bash
python3 -m unittest discover tests    # unit tests (a few need Node and are skipped without it)
cd frontend && npx tsc -b             # TypeScript type-check
cd frontend && npm run lint           # ESLint
```

## Sources

The names and places Trawl looks for were drawn from public work, checked and
rewritten for this. No list is copied whole, except the driver hashes
([their licence](docs/licences/apache-2.0.txt)). [THREAT-DATA.md](THREAT-DATA.md) says
what was taken from the threat lists and how to go through them again.

| Source | Licence | Used for |
| ------ | ------- | -------- |
| [JWDFIR](https://jwdfir.com) by Joseph Williams: the [field notes](https://jwdfir.com/field-notes/) and the [Windows event reference](https://jwdfir.com/tools/windows-event-reference/) | Used with the author's permission | Which record answers which question: the signs above, the Field notes and Look up a code tools, and the links on the **?** cards |
| [LOLRMM](https://github.com/magicsword-io/LOLRMM) | Apache-2.0 | Remote access programs and where they keep their logs |
| [LOLDrivers](https://github.com/magicsword-io/LOLDrivers) | Apache-2.0 | Drivers that attackers bring with them, by name and by hash |
| [KapeFiles](https://github.com/EricZimmerman/KapeFiles) | MIT | Where records are kept |
| [ForensicArtifacts](https://github.com/ForensicArtifacts/artifacts) | Apache-2.0 | Where records are kept |
| [Ransomware Tool Matrix](https://github.com/BushidoUK/Ransomware-Tool-Matrix) | CC BY 4.0 | Which tools ransomware crews have used |
| [MITRE ATT&CK](https://attack.mitre.org) | © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation | The names and numbers of techniques |
| [Sigma](https://github.com/SigmaHQ/sigma) and its rule authors | DRL 1.1 | Which commands, services, pipes and settings are telling, on Windows, Linux and ESXi. Its Linux rules are by Nasreddine Bencherchali, Florian Roth, oscd.community, Joseliyo Sanchez, Pawel Mazur, Ömer Günal and others |
| [awesome-lists](https://github.com/mthcht/awesome-lists) by mthcht | MIT | Tool names, ransomware notes and endings, Defender's rule numbers |
| [LOLBAS](https://github.com/LOLBAS-Project/LOLBAS) and [HijackLibs](https://github.com/wietze/HijackLibs) | GPL-3.0: read, not copied | Which parts of Windows are misused |
| [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) | MIT | A second source for names |
| [CISA's Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | CC0 1.0 | Which holes attackers have used, since when, and whether ransomware did |
| [National Vulnerability Database](https://nvd.nist.gov) | Free to use. This product uses the NVD API but is not endorsed or certified by the NVD | Which versions of a program have each of those holes |
| [Awesome Incident Response](https://github.com/meirwah/awesome-incident-response) | Apache-2.0: read, not copied | Ideas for the Respond page, which plans and sites to link, and which tools' results to read |
| [Hayabusa](https://github.com/Yamato-Security/hayabusa), [Chainsaw](https://github.com/WithSecureLabs/chainsaw) and THOR's [manual](https://thor-manual.nextron-systems.com) and [log format](https://github.com/NextronSystems/jsonlog) | RPL-1.5, GPL-3.0, and MIT for the log format: read, not copied | How each tool writes its results |
| [CISA advisories](https://www.cisa.gov/news-events/cybersecurity-advisories) and [The DFIR Report](https://thedfirreport.com) | Read, not copied | Which tools were seen in real cases |
| Incident reports by [Huntress](https://www.huntress.com/blog), Cisco Talos, Google, Rapid7, Microsoft, Group-IB, Unit 42 and Arctic Wolf | Read, not copied | Which commands intruders used. [THREAT-DATA.md](THREAT-DATA.md) has the list |
