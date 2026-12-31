# Trawl collectors

Two small tools that gather evidence from a Windows machine into one zip that
Trawl can read. Use them only on machines you are authorised to examine.

Both read, and write only to the output folder. Nothing is installed and
nothing is uploaded. They make no deliberate changes to the machine, but
running anything on a live machine leaves traces, and a few steps can cause
network traffic: see "Side effects" and "Network traffic" below.

| | `Collect-Trawl.ps1` | `trawl-collect.exe` |
| --- | --- | --- |
| Needs | PowerShell 2.0 or later, no modules | nothing (one file, Go standard library only) |
| Live data (`Live\`) | yes | yes, by running the script, which is built into it |
| File listing | `Live\files.csv` | `$MFT`, which holds every file, and deleted ones |
| Change journal `$J` | no | yes |
| What is still set to run | yes | yes |
| Locked files | shadow copy (`esentutl /vss`), then `reg save` | read from the raw volume |

Use the exe when you can. Use the script where you cannot run a program you
brought with you, or when you are not an administrator and still want a file
listing.

## Which file for which Windows

| Windows | Program | Script |
| --- | --- | --- |
| Server 2016, 2019, 2022, 2025, Windows 10 and 11 | `trawl-collect.exe` | yes |
| Server 2012 and 2012 R2 | `trawl-collect-old-servers.exe` | yes (PowerShell 3.0 and 4.0) |
| Server 2008 R2 | `trawl-collect-old-servers.exe` | yes (PowerShell 2.0). Server Core may not have PowerShell |
| Server 2008 | `trawl-collect-old-servers.exe`, or `-old-servers-386.exe` where it is 32-bit | only if PowerShell 2.0 was added |
| Windows 10 and 11 on ARM, and 32-bit Windows 10 | `trawl-collect-arm64.exe`, `trawl-collect-386.exe` | yes |
| Server 2003 and older | no | no |

The programs do the same. The `old-servers` ones are built with Go 1.20, the last
one that made programs for Windows older than Server 2016. Go itself supports it
from Server 2008 R2 on: that it also starts on Server 2008 is likely, and nobody
has tried. See "What was tested, and what was not".

Both tools ask the machine what it has and take another way when something is not
there. On an older Windows this is different:

- **Connections** come from `netstat.exe`, with no start times. `Live\netstat.txt`
  has what it printed.
- **Scheduled tasks** come from the Task Scheduler itself, **background downloads**
  from `bitsadmin.exe` where there is no module for them, **open files and
  sessions** from the older interfaces, and the **DNS cache** is text.
- **Defender** has no commands before Server 2016, so its state is not in the
  live data, and the list at the end says that it could not be read.
- **Firewall rules** can have the number of a name (`@FirewallAPI.dll,-32757`) and
  not the name.
- **Paths over 259 characters** cannot be read by the script without .NET Framework
  4.6.2. They are missing from its listing, and are counted. The program reads them.
- **The zip** is written by the script itself before .NET Framework 4.5. One file of
  4 GB or more cannot go in it: the collection then stays a folder.
- **Signatures** made in recent years count as missing on a Server 2008 or 2008 R2
  that never got the updates for SHA-2. More entries then stand out.
- **No PowerShell, or 1.0**: the program gets the running programs, the
  connections, who is signed in and the DNS cache by itself, and notes that the
  rest of the live data is missing. The files are collected as always.

Use the 64-bit PowerShell on 64-bit Windows. A 32-bit PowerShell 2.0 is only shown
half of the registry, so the script stops there and says why.

### Safe Mode

Both tools work in Safe Mode and say that the machine is in it: at the start, in
`collection.json` and under the list of what is still set to run. Use the program:
it reads locked files from the raw volume, while the script's shadow copies need a
service that Safe Mode does not start.

Few services and drivers run there, so what is running, connected or signed in is
not what it is in normal use. The files, the registry and what is set to start are
the same. The Task Scheduler is off, so the tasks come from their files, without
when they last ran. A table with nothing in it is noted as a problem, because the
service that knows may not be running. Defender not watching files is normal there
and is not called a sign. For a network share, start Safe Mode with Networking;
otherwise write to a drive.

## How to run

Both are on the [releases page](https://github.com/dandwhelan/trawl-dfirkit/releases),
with their SHA-256 sums. The program is not signed, so Windows SmartScreen may
warn about it.

**Start it and answer the questions.** Right-click `trawl-collect.exe` and choose
"Run as administrator", or start either tool from an administrator prompt:

```
trawl-collect.exe
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Collect-Trawl.ps1
```

It asks what to do, which drives to collect and where to save, and Enter takes the
usual answer:

```
What would you like to do?
  1  The usual collection (recommended)
  2  Everything, password hashes and private content too
  3  A quick look: what is running now, and no files
  4  Choose for yourself
  5  Show what is collected, and stop
Your choice [1]:
```

"Choose for yourself" goes through what is left out, one yes or no at a time, with
what it adds and why it is left out. Before anything is collected you see what is
about to happen, and the same as one line of switches, to use on other machines. Q
stops at any question. Your answers and that line are kept in `collection.json`. Write
the output to a drive other than the one you are collecting from if you can: an external
drive or a network share.

**Give any switch and it asks nothing.** It never asks either when input or output is
redirected, or when it runs as a service or a task in the background: then no switches
means the usual collection of C: into the current folder, as before. `-menu` asks in any
case. (In PowerShell, put `&` before a program's path that has quotes round it.)

```
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Collect-Trawl.ps1 -Out E:\case\host1
trawl-collect.exe -out E:\case\host1
```

Without administrator rights both tools say so and collect what they can read.
That leaves out `$MFT`, `$J`, the registry hives and most other locked files.

Both print what they do, then a short summary by group, then what is still set
to run on the machine (see below), and the path of the zip. Opened with a double
click, the window waits for Enter at the end so that the list can be read.

| Program | Script | |
| --- | --- | --- |
| `-out <folder>` | `-Out <folder>` | where to write; default: the current folder |
| `-drive C` | `-Drive C` | the drive to collect from; several as `C,D`, or `all`: see "Several drives" |
| `-live-only` | `-LiveOnly` | only the live data and what is still set to run: no listing, no file copies |
| `-menu` | `-Menu` | ask, as it does without any switches; goes alone |
| `-list` | `-List` | print what is picked up, in groups, and stop |
| `-secrets` | `-IncludeSecrets` | also the SAM and SECURITY hives |
| `-tool-settings` | `-IncludeToolSettings` | also settings that can hold saved passwords; see "Left out unless you ask" |
| `-screens` | `-IncludeScreens` | also the Remote Desktop picture cache |
| `-content` | `-IncludeContent` | also what people wrote and looked at; see "Left out unless you ask". Can be several GB |
| `-thor` | `-Thor` | when everything is saved, run your own copy of THOR and add what it finds to the zip; see "With THOR". Not in 0.9.0 or older |
| `-strange=false` | `-NoStrange` | no small files from unusual folders |
| `-web-days 60` | `-WebDays 60` | web server logs written in the last 60 days; 0 for all |
| `-web-max-mb 2048` | `-WebMaxMB 2048` | at most this much of them, the newest first; 0 for no limit |
| `-persist=false` | `-NoPersist` | no check of what is still set to run |
| `-quiet` | `-Quiet` | no picture at the start, no waiting for a key at the end |
| `-live=false` | | do not run the script for live data |
| `-max-evtx-mb N` | | skip any one event log larger than N MB; 0 for no limit |
| `-version` | | print the version |
| | `-NoListing` | skip `Live\files.csv`, the slow part |
| | `-NoCloud` | leave cloud folders (OneDrive and the like) out of `Live\files.csv` |
| | `-NoZip` | leave the collection as a folder |

The program exits with 0 when it wrote a collection, even if some files were
missing, 2 when it could collect nothing or was stopped at the questions, and 1 when
a zip could not be written (the unfinished zip is then left, and the program says so).
The script exits with 0 when it wrote a collection, 2 when it was stopped at the
questions, when `-Drive` names a drive that cannot be collected or when a 32-bit
PowerShell 2.0 runs it on 64-bit Windows, and 1 when the output folder could not be used
or a zip could not be written.
In that last case it removes the unfinished zip and leaves the collection as a
folder.
With `-thor` both also exit with 2 when there is no THOR they can run, before anything
is collected, and with 1 when THOR did not finish well. The collection is whole then too.

The script works in a folder next to the zip and removes it once the
zip is written, so allow about twice the size of the collection in free space.

To build the program (Go 1.20 or later, no downloads). For anything older than
Server 2016 it has to be Go 1.20, and the code uses nothing newer:

```
go build -trimpath -o trawl-collect.exe .
```

## Several drives

By default only the drive Windows is on is collected. The questions offer the others,
and so do `-drive all` and a list such as `-drive C,D`.

**Each drive gets a zip of its own**, for example `HOST_20261225-101500Z.zip` for C: and
`HOST_20261225-101500Z_D.zip` for D:. The website reads one list of files at a time, so
two drives in one zip would hide one of them, and a second drive can hold another
Windows, whose registry is not this one's. Open them one at a time: given both, the
website says so and stops.

- The first zip is the drive Windows is on. It alone has the live data and what is still
  set to run, because those are about the computer. It is finished before the next drive
  is started.
- Each other drive has its list of files (`$MFT` and `$J` with the program,
  `Live\files.csv` with the script), its Recycle Bin records and whatever else of the
  list below is on it.
- **All** means the disks in the computer. A disk on USB or a removable one is only
  taken when you name its letter: it is often the one you are saving to.
- Network drives, CDs, letters made with `subst`, volumes without a letter and drives
  Windows cannot read, such as one locked by BitLocker, are left out.
- `collection.json` lists every drive under `drives`, with the zip it went into (`zip`)
  or why it was left (`left`).
- A ReFS or FAT drive has no `$MFT`. The program notes that and goes on; the script can
  list its files.
- Web server logs on D: that the settings on C: point to are in both zips.

## With THOR

[THOR](https://www.nextron-systems.com/thor/) is a scanner made by Nextron Systems. It
looks inside files and logs with thousands of rules for what attackers use, which these
tools do not. With `-thor` the collector runs **your own copy** of it when everything
else is finished and puts what it wrote into the same zip, where Trawl shows it beside
its own findings. It is off unless you ask.

1. Get THOR, or the free THOR Lite, and a licence from
   [its maker](https://www.nextron-systems.com/thor-lite/). It is not part of this
   project, and the collector never downloads it.
2. Unpack it into a folder of its own beside the collector, with the licence file (`.lic`)
   in it: `thor\thor64-lite.exe` beside `trawl-collect.exe`. The folder can have any name.
3. Start the collector as an administrator. When it finds THOR it asks whether to run it
   too, or use the switch:

```
trawl-collect.exe -thor -out E:\case\host1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Collect-Trawl.ps1 -Thor -Out E:\case\host1
```

- **Check that its licence covers you.** Its maker lets you use THOR Lite free of charge
  inside your own organisation, for teaching and research, and as a public authority. On
  somebody else's network, or in paid work, you need the full THOR. THOR Lite may not be
  passed on to anybody.
- **It comes last, and can take from 20 minutes to several hours.** The collection is
  finished and saved by then, and the path of the zip is on the screen. If THOR fails, is
  blocked or is stopped, you still have it. What THOR changes by reading the disk comes
  after the evidence was copied. THOR is not started when a zip could not be written, and
  the script does not take `-Thor` together with `-NoZip`.
- **Stopping it.** In a window THOR has the window: Ctrl+C asks whether to stop, and what it has
  found until then goes into the zip. A click in the window makes it wait until you press Enter.
- **It looks at the machine it runs on**, by default at the drive Windows is on, whatever
  `-drive` says. What it wrote is always in the first zip.
- **Only a THOR that Windows says is signed by Nextron Systems is run**, because it gets the
  same rights as the collector. The other files in its folder are not checked, so keep it
  where only you can write. A machine without internet access may not be able to tell who
  signed it. Run THOR yourself then, and drop its log on the website together with the zip.
- **What it is told**: where to write, to write its times in UTC, and to leave no database of
  its own on the machine (`-e`, and `--utc --rfc3339 --nothordb`, or for version 11
  `--timestamp-utc --no-thordb`). Anything else you want goes into `config\thor.yml` in its folder.
- **What becomes of its files**: it writes into `<zip name>-thor` beside the zip. Its logs (text,
  JSON, CSV and HTML) go into the folder `THOR` of the zip and are then removed from there.
  Anything else, such as a copy of a program's memory, stays there and is named under
  `notCollected`. `notes` in `collection.json` says which THOR ran, its SHA-256, when, and how it
  ended. The zip is written once more for this, so allow room for a second copy of it.
- **Antivirus may object to THOR**: its rules look like what they look for. The collector never
  turns antivirus off and never makes an exception. THOR's own manual advises one for its folder,
  which is for whoever looks after the machine to decide.
- **THOR may report the collector's own files**, such as the zip or the lists beside it, because
  they name what was found on the machine. Look at the path.
- THOR 10 needs Windows 7 or Server 2008 R2, THOR 11 needs Windows 10 or Server 2016. On 64-bit
  Windows only the 64-bit one is run (`thor64.exe`, `thor64-lite.exe`).

## What is still set to run

At the end both tools look at everything that starts by itself on the running
machine. The window shows two things:

- **What is in each place**: each registry key, folder and list that holds
  something, by its real path, with what is there: the name, whether its file is
  signed, gone or turned off, and the command. One that could not be read says so.
  Places with nothing in them are only counted; the text file beside the zip names
  them. `!!` marks what to look at first, `!` what is worth a look.
- **Look at first** and **Worth a look**, at most 12 items: what each is, where it
  is set, why it stands out, when it was set up and how to turn it off by hand.
  They come last, so they are what is on the screen when the tool is done.

```
Start-up entries (3)
  HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run
    !! Updater         not signed   C:\Users\Public\updater.exe
       SecurityHealth  signed       %windir%\system32\SecurityHealthSystray.exe
  HKU\S-1-5-21-...-1001\SOFTWARE\Microsoft\Windows\CurrentVersion\Run   (PC\pat)
       OneDrive        off          "C:\Program Files\Microsoft OneDrive\OneDrive.exe" /background
```

Long lists are cut short in the window: a place shows 15 entries, or more if more
stand out, and Windows' own files are the first to be left out. The lines are as
wide as the window. They have colours on Windows 10 and later, unless `NO_COLOR`
is set. Nothing is cut short in the text file beside the zip.

**It only reads.** Nothing is disabled, stopped or removed, and the tools never
offer to. The command to turn something off is text for you to decide about.
Check with whoever looks after the machine first, and keep the zip: turning
something off changes the evidence.

It looks at services and drivers, scheduled tasks, Run keys, startup folders,
Winlogon, programs put in place of others (`Image File Execution Options`,
`SilentProcessExit`, the accessibility programs), AppInit and AppCert DLLs, LSA
packages, print monitors, netsh helpers, time providers, Active Setup, sign-in
scripts, each person's own COM components, WMI subscriptions, background
downloads, Group Policy scripts, PowerShell profiles and browser add-ons set by
policy. Then remote access programs and tunnels, installed or running, and
settings that matter now: Defender off or told to ignore folders, Remote Desktop
without Network Level Authentication, WDigest, hidden or new administrators, and
SSH keys of administrators.

An entry is judged by several signs together: the folder, the signature, whether
it starts a script or a command in code, how new it is, whether its file is gone,
whether it copies the name of a part of Windows. Something signed, in Program
Files and with nothing else odd is not listed. A remote access program is listed
even when it is signed, because only you know whether it is yours. The signs,
their points and the words are in `persist.json`.

- All of it, the ordinary entries too, is in `Live\persistence.csv`: `Rank`
  (`first`, `look`, `ordinary`), `Kind`, `Name`, `Runs`, `Where`, `Account`,
  `SetUpUtc`, `Signed`, `Running`, `Why`, `TurnOff`. The website reads these names.
- `<zip name>-still-running.txt`, beside the zip, is the same list with every
  entry, every place and whole account numbers. What stands out comes first there.
- `<zip name>-still-running.csv`, beside the zip, is `Live\persistence.csv` again,
  for a spreadsheet or for [the website](https://dandwhelan.github.io/trawl-dfirkit/):
  drop it there by itself and every entry is listed by the place it is set in. A `'`
  is put before anything a spreadsheet would run as a formula.
- Passwords, keys and tokens in a command are replaced with `(hidden)`. That is
  done by pattern, so read the list before you pass it on.
- `SetUpUtc` is when the registry key or task file was last written, or when the
  file was made. A machine that was set up in the last days has only new things on
  it, so what came within two days of that does not count as new.
- **An empty list does not mean the machine is clean.** The text
  file says what was looked in and what could not be read. Without administrator rights that is
  the tasks and registry of other people and what Defender was told to ignore.
- The script cannot see when a registry key was written, or tasks that were hidden
  from Windows' own list. The program sees both, the second only as an administrator.
- The program does the check in a second copy of itself, so that a fault in it
  cannot damage the zip. Signatures are checked without asking the network
  whether a certificate was withdrawn.

## What it picks up

This table is made from `targets.json`, the one list both tools work from. `C:`
stands for the drive you chose, `*` for any name and `**` for everything below.
Most machines have only some of these. The few that every Windows has are
reported when they are missing.

<!-- made from targets.json: start -->

### The machine as it is now

What is running, connected and signed in at this moment?

| What | Where | Why |
| --- | --- | --- |
| System and time zone | `Live\system.csv` | Says which Windows this is, when it last started and which time zone its clock is in. |
| Running programs | `Live\processes.csv` | Shows every program that is running, what started it and the full command it was started with. |
| Network connections | `Live\tcp_connections.csv`<br>`Live\udp_listeners.csv`<br>`Live\netstat.txt` | Shows which addresses the machine is talking to right now, and which program is doing it. |
| People signed in | `Live\sessions.txt` | Shows who is signed in, and whether they are at the machine or connected from elsewhere. |
| Services | `Live\services.csv` | Services start by themselves, so an unwanted program often hides as one. |
| Scheduled tasks | `Live\scheduled_tasks.csv` | Tasks run programs at set times, which is a common way to come back after a restart. |
| Programs that start by themselves | `Live\autoruns.csv` | Lists what starts when the machine does or when somebody signs in. |
| WMI subscriptions | `Live\wmi_subscriptions.csv` | These run a command by themselves when something happens, and the usual lists of start-up items leave them out. |
| Background downloads | `Live\bits_jobs.csv` | Windows can be told to fetch a file in the background and to run a command when it arrives. |
| Accounts and administrators | `Live\local_users.csv`<br>`Live\local_group_members.csv` | Shows accounts that should not exist, and who is an administrator or may use Remote Desktop. |
| Shared folders and who is using them | `Live\smb_shares.csv`<br>`Live\smb_sessions.csv`<br>`Live\smb_open_files.csv` | Shows what this machine shares, and who has files open over the network. |
| Microsoft Defender | `Live\defender_status.csv`<br>`Live\defender_detections.csv`<br>`Live\defender_exclusions.csv` | Shows whether the antivirus was on, what it found and what it was told to ignore. |
| Shadow copies | `Live\shadow_copies.csv` | These are older copies of the drive; ransomware usually deletes them, so none can mean something. |
| Installed software | `Live\installed_software.csv` | Shows programs that were installed, such as a remote access tool nobody asked for. |
| Recent name lookups | `Live\dns_cache.csv`<br>`Live\dns_cache.txt` | Shows internet names this machine looked up a short time ago. |
| Firewall rules | `Live\firewall_rules.csv` | Shows openings that were made to let something in or out. |
| Network adapters | `Live\network_adapters.csv` | Gives the addresses of this machine, to match it with records from others. |
| Mapped drives | `Live\mapped_drives.csv` | Shows which other machines each person had folders open on. |
| USB drives that were plugged in | `Live\usb_storage.csv` | Shows USB drives this machine has seen, one way files leave. |
| Remote Desktop settings | `Live\rdp_settings.csv` | Shows whether Remote Desktop was on, on which port and how well it was protected. |

### Every file on the drive

Which files are here, which were here, and what changed?

| What | Where | Why |
| --- | --- | --- |
| The file table ($MFT) (program only) | `C:\$MFT` | Lists every file on the drive with its times, and many that were deleted. |
| A listing of every file (script only) | `Live\files.csv` | Lists every file with its size and times, for when the file table cannot be read. |
| The change journal ($J) (program only) | `C:\$Extend\$UsnJrnl:$J` | Records files being made, renamed and deleted, often for the last few days or weeks. |
| Recycle Bin records | `C:\$Recycle.Bin\*\$I*` | Says what was put in the Recycle Bin, from where and when; the deleted files themselves are not taken. |

### Programs that ran

Which programs were run, when, and by whom?

| What | Where | Why |
| --- | --- | --- |
| Prefetch | `C:\Windows\Prefetch\*.pf` | Windows keeps one of these for most programs that ran, with the last eight times. |
| Amcache | `C:\Windows\AppCompat\Programs\Amcache.hve`<br>`C:\Windows\AppCompat\Programs\Amcache.hve.LOG1`<br>`C:\Windows\AppCompat\Programs\Amcache.hve.LOG2` | Lists programs that were on this machine with a fingerprint of each, even after they were deleted. |
| SRUM | `C:\Windows\System32\sru\SRUDB.dat` | Counts how much each program sent and received over about the last month, which can show data leaving. |
| Program launch lists | `C:\Windows\appcompat\pca\*.txt` | Windows 11 writes down programs that were started by hand, with the time. |
| .NET program names | `C:\Users\*\AppData\Local\Microsoft\CLR_*\*.log`<br>`C:\Users\*\AppData\Local\Microsoft\CLR_*\UsageLogs\*.log`<br>`C:\Windows\System32\config\systemprofile\AppData\Local\Microsoft\CLR_*\*.log`<br>and 3 more | Each file is named after a .NET program that ran, and many attack tools are .NET programs. |
| Crash reports | `C:\ProgramData\Microsoft\Windows\WER\ReportArchive\*\Report.wer`<br>`C:\ProgramData\Microsoft\Windows\WER\ReportQueue\*\Report.wer`<br>`C:\Users\*\AppData\Local\Microsoft\Windows\WER\ReportArchive\*\Report.wer`<br>`C:\Users\*\AppData\Local\Microsoft\Windows\WER\ReportQueue\*\Report.wer` | When a program crashes Windows notes its path and time, and attack tools crash often. |
| AI models run on this machine | `C:\Users\*\AppData\Local\Ollama\server*.log` | Ollama runs AI models without the internet, and its log has each start and the addresses it listened on. |

### Sign-ins and events

Who signed in, from where, and what did Windows record?

| What | Where | Why |
| --- | --- | --- |
| Event logs | `C:\Windows\System32\winevt\Logs\*.evtx` | The diary Windows keeps: sign-ins, new services, antivirus warnings and much more. |
| User Access Logging (servers) | `C:\Windows\System32\LogFiles\Sum\*.mdb` | A server notes which account used it from which address, for up to three years. |
| Firewall log | `C:\Windows\System32\LogFiles\Firewall\pfirewall*` | Lists connections that were allowed or refused, if somebody had turned this on. |
| DHCP server log (servers) | `C:\Windows\System32\dhcp\DhcpSrvLog-*.log`<br>`C:\Windows\System32\dhcp\DhcpV6SrvLog-*.log` | Says which computer had which address, and each file is written over after a week. |
| DNS server log (servers) | `C:\Windows\System32\dns\dns.log`<br>`C:\Windows\System32\winevt\Logs\Microsoft-Windows-DNSServer%4Analytical.etl` | Every name each computer asked for, if somebody had turned this on. |
| Network policy and VPN sign-ins (servers) | `C:\Windows\System32\LogFiles\IN*.log` | Who was let in through a VPN, Wi-Fi or Remote Desktop gateway that asks this server, and who was refused. |
| SQL Server log (servers) | `C:\Program Files*\Microsoft SQL Server\*\MSSQL\Log\ERRORLOG*` | Failed sign-ins to the database with their address, and settings that were changed, such as one that lets it run commands. |

### The registry

How is Windows set up, and what has each person used?

| What | Where | Why |
| --- | --- | --- |
| System registry | `C:\Windows\System32\config\SYSTEM`<br>`C:\Windows\System32\config\SYSTEM.LOG1`<br>`C:\Windows\System32\config\SYSTEM.LOG2`<br>and 3 more | Holds the settings of the machine, with its services, installed programs and USB drives. |
| Each person's registry | `C:\Users\*\NTUSER.DAT`<br>`C:\Users\*\NTUSER.DAT.LOG1`<br>`C:\Users\*\NTUSER.DAT.LOG2`<br>and 3 more | Shows which folders and programs each person opened, and what starts when they sign in. |
| Registry with password hashes **only with `-secrets` or `-IncludeSecrets`** | `C:\Windows\System32\config\SAM`<br>`C:\Windows\System32\config\SAM.LOG1`<br>`C:\Windows\System32\config\SAM.LOG2`<br>and 3 more | Holds local accounts and their password hashes, so it is only taken when asked for. |

### What people opened and typed

Which files were opened, and which commands were typed?

| What | Where | Why |
| --- | --- | --- |
| Recent files and jump lists | `C:\Users\*\AppData\Roaming\Microsoft\Windows\Recent\**` | Windows makes a shortcut for each file a person opens, and keeps it after the file is gone. |
| PowerShell history | `C:\Users\*\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt` | The commands each person typed into PowerShell, in order. |
| PowerShell transcripts | `C:\Users\*\Documents\PowerShell_transcript*.txt`<br>`C:\Users\*\Documents\20*\PowerShell_transcript*.txt`<br>`C:\Users\*\OneDrive*\Documents\PowerShell_transcript*.txt`<br>and 7 more | Commands together with what they answered, if somebody had turned this on; the folder set by policy is looked in too. |
| Windows Timeline | `C:\Users\*\AppData\Local\ConnectedDevicesPlatform\*\ActivitiesCache.db`<br>`C:\Users\*\AppData\Local\ConnectedDevicesPlatform\*\ActivitiesCache.db-wal` | Lists programs and files each person used, and for how long. |
| Pieces of Remote Desktop screens **only with `-screens` or `-IncludeScreens`** | `C:\Users\*\AppData\Local\Microsoft\Terminal Server Client\Cache\*` | Small pictures of the screens of machines this one connected to, so they are only taken when asked for. |
| Notepad tabs **only with `-content` or `-IncludeContent`** | `C:\Users\*\AppData\Local\Packages\Microsoft.WindowsNotepad_8wekyb3d8bbwe\LocalState\TabState\*.bin` | Windows 11 keeps what is typed in each open Notepad tab, saved or not, so it can hold anything, passwords included. |
| What was asked of AI assistants **only with `-content` or `-IncludeContent`** | `C:\Users\*\.claude\projects\**`<br>`C:\Users\*\.claude\history.jsonl`<br>`C:\Users\*\.gemini\tmp\**`<br>and 3 more | Every request and every command an AI coding assistant ran, often with source code and sometimes with passwords. |
| Small pictures of files **only with `-content` or `-IncludeContent`** | `C:\Users\*\AppData\Local\Microsoft\Windows\Explorer\thumbcache_*.db` | Small copies of pictures, videos and documents that were shown in a folder, even of files that are gone. |
| Windows Search index **only with `-content` or `-IncludeContent`** | `C:\ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.edb`<br>`C:\ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.db`<br>`C:\ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.db-wal`<br>and 2 more | Names and some of the text of files and mail, deleted ones included, in a file that can be several GB. |
| What AI assistants may start **only with `-tool-settings` or `-IncludeToolSettings`** | `C:\Users\*\AppData\Roaming\Claude\claude_desktop_config.json`<br>`C:\Users\*\.claude.json`<br>`C:\Users\*\.claude\settings*.json`<br>and 2 more | Names the helper programs an AI assistant starts by itself, but can hold keys that still work. |

### Web browsers

Which sites were visited, and what was downloaded?

| What | Where | Why |
| --- | --- | --- |
| History of Chrome, Edge and their relatives | `C:\Users\*\AppData\Local\*\User Data\*\History`<br>`C:\Users\*\AppData\Local\*\*\User Data\*\History`<br>`C:\Users\*\AppData\Local\*\*\*\User Data\*\History`<br>and 4 more | Sites and downloads from Chrome, Edge, Brave, Opera, Vivaldi, Arc, Comet and any other browser built the same way. |
| History of Firefox and its relatives | `C:\Users\*\AppData\Roaming\*\Profiles\*\places.sqlite`<br>`C:\Users\*\AppData\Roaming\*\Profiles\*\places.sqlite-wal`<br>`C:\Users\*\AppData\Roaming\*\*\Profiles\*\places.sqlite`<br>and 7 more | Sites, bookmarks and downloads from Firefox, LibreWolf, Waterfox, Zen, Pale Moon and Tor Browser. |
| History of Internet Explorer and File Explorer **only with `-tool-settings` or `-IncludeToolSettings`** | `C:\Users\*\AppData\Local\Microsoft\Windows\WebCache\WebCacheV01.dat` | Lists files opened in File Explorer and what programs fetched, but also holds cookies that can still sign in. |
| Bookmarks | `C:\Users\*\AppData\Local\*\User Data\*\Bookmarks`<br>`C:\Users\*\AppData\Local\*\*\User Data\*\Bookmarks`<br>`C:\Users\*\AppData\Local\*\*\*\User Data\*\Bookmarks`<br>and 4 more | Sites a person saved, which can include a file sharing or web mail account. |
| Browser extensions | `C:\Users\*\AppData\Local\*\User Data\*\Extensions\*\*\manifest.json`<br>`C:\Users\*\AppData\Local\*\*\User Data\*\Extensions\*\*\manifest.json`<br>`C:\Users\*\AppData\Local\*\*\*\User Data\*\Extensions\*\*\manifest.json`<br>and 13 more | Says what each browser add-on is and may do, because a bad one can read every page; the settings files of Chrome and its kind also name the signed-in account. |

### Remote access tools

Who could control this machine from elsewhere, and when did they?

| What | Where | Why |
| --- | --- | --- |
| AnyDesk | `C:\ProgramData\AnyDesk\ad_svc.trace`<br>`C:\ProgramData\AnyDesk\ad.trace`<br>`C:\ProgramData\AnyDesk\connection_trace.txt`<br>and 8 more | Shows who connected with AnyDesk, from which address, and which files were copied. |
| TeamViewer | `C:\Program Files*\TeamViewer\Connections_incoming.txt`<br>`C:\Program Files*\TeamViewer\TeamViewer*_Logfile*.log`<br>`C:\Users\*\AppData\Roaming\TeamViewer\Connections.txt`<br>`C:\Users\*\AppData\Roaming\TeamViewer\TeamViewer*_Logfile*.log` | Shows who connected with TeamViewer, when, and for how long. |
| ScreenConnect | `C:\Program Files*\ScreenConnect\App_Data\Session.db`<br>`C:\Program Files*\ScreenConnect\App_Data\Session.db-wal`<br>`C:\Windows\Temp\ScreenConnect\*\*.ps1`<br>and 3 more | Shows sessions on a ScreenConnect server, and scripts that were sent to this machine through it. |
| Splashtop | `C:\Program Files*\Splashtop\Splashtop Remote\Server\log\*.txt`<br>`C:\Program Files*\Splashtop\Splashtop Remote\Server\log\*.log`<br>`C:\ProgramData\Splashtop\Temp\log\*.txt`<br>`C:\ProgramData\Splashtop\Temp\log\*.log` | Shows who connected with Splashtop, and which files were copied. |
| RustDesk | `C:\Users\*\AppData\Roaming\RustDesk\log\*.log`<br>`C:\Users\*\AppData\Roaming\RustDesk\log\*\*.log`<br>`C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\RustDesk\log\*.log`<br>`C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\RustDesk\log\*\*.log` | Shows when RustDesk was running and connected. |
| HopToDesk | `C:\Users\*\AppData\Roaming\HopToDesk\*.log`<br>`C:\Users\*\AppData\Roaming\HopToDesk\config\*.log`<br>`C:\Users\*\AppData\Roaming\HopToDesk\log\*.log`<br>and 3 more | Shows when HopToDesk was running and connected. |
| Atera | `C:\Program Files*\ATERA Networks\AteraAgent\log.txt`<br>`C:\Program Files*\ATERA Networks\AteraAgent\Packages\*\log.txt` | Shows commands that were sent to this machine through Atera, with their answers. |
| SimpleHelp | `C:\ProgramData\JWrapper-*\*.log`<br>`C:\ProgramData\JWrapper-*\logs\*.log`<br>`C:\Users\*\AppData\Roaming\JWrapper-*\*.log`<br>and 2 more | Shows when SimpleHelp was running, a tool several ransomware groups have used. |
| MeshAgent and Tactical RMM | `C:\Program Files*\Mesh Agent\*.log`<br>`C:\Program Files*\TacticalAgent\*.log`<br>`C:\ProgramData\TacticalRMM\*.txt`<br>`C:\ProgramData\TacticalRMM\*.log` | Shows when these free remote management tools were running. |
| NetSupport Manager | `C:\Program Files*\NetSupport\NetSupport Manager\*.log`<br>`C:\ProgramData\NetSupport\*.log`<br>`C:\ProgramData\NetSupport\*\*.log` | Shows use of NetSupport, a school and office tool that is often misused. |
| LogMeIn and GoTo | `C:\ProgramData\LogMeIn\*.log`<br>`C:\ProgramData\LogMeIn\Logs\*`<br>`C:\Users\*\AppData\Local\Temp\LogMeInLogs\**`<br>and 2 more | Shows who connected with LogMeIn, GoToAssist or GoTo Resolve. |
| Level | `C:\Program Files*\Level\*.log` | Shows when somebody watched the screen or opened a terminal with Level. |
| Action1 | `C:\Windows\Action1\action1_log_*.log` | Shows connections and commands sent through Action1. |
| Zoho Assist | `C:\Program Files*\ZohoMeeting\UnAttended\ZohoMeeting\log\*.log`<br>`C:\Program Files*\ZohoMeeting\UnAttended\ZohoMeeting\log\*.txt`<br>`C:\Program Files*\ZohoMeeting\UnAttended\ZohoMeeting\logs\*.log`<br>and 9 more | Shows when Zoho Assist was running and connected. |
| UltraViewer | `C:\Program Files*\UltraViewer\ConnectionLog.Log`<br>`C:\Program Files*\UltraViewer\UltraViewerService_log.txt`<br>`C:\Users\*\AppData\Roaming\UltraViewer\*.log`<br>`C:\Windows\SysWOW64\config\systemprofile\AppData\Roaming\UltraViewer\*.log` | Shows who connected with UltraViewer, a tool common in fake support calls. |
| DWAgent | `C:\ProgramData\DWAgent*\*.log*`<br>`C:\Program Files*\DWAgent\*.log*` | Shows when DWAgent was running and connected. |
| Remote Utilities and RMS | `C:\Program Files*\Remote Utilities - Host\Logs\rut_log_*.html`<br>`C:\ProgramData\Remote Utilities\Logs\rut_log_*.html`<br>`C:\ProgramData\Remote Utilities\install.log`<br>and 3 more | Shows who connected with Remote Utilities or its Russian twin, and when it was installed. |
| Ammyy Admin | `C:\ProgramData\AMMYY\*.log` | Shows who connected with Ammyy Admin, an old tool still used in fake support calls. |
| Supremo | `C:\ProgramData\SupremoRemoteDesktop\Log\*.log`<br>`C:\Users\*\AppData\Local\Temp\SupremoRemoteDesktop\Log\*.log` | Shows who connected with Supremo, and which files were copied. |
| VNC and Radmin | `C:\ProgramData\RealVNC-Service\vncserver.log*`<br>`C:\Users\*\AppData\Local\RealVNC\vnc*.log*`<br>`C:\ProgramData\TightVNC\Server\Logs\*.log`<br>and 4 more | Shows who connected with RealVNC, TightVNC, UltraVNC or Radmin. |
| Quick Assist | `C:\Users\*\AppData\Local\Temp\QuickAssist\EBWebView\*\History`<br>`C:\Users\*\AppData\Local\Temp\RemoteHelp\EBWebView\*\History` | Shows when somebody was let in with the help tool that comes with Windows. |
| Tunnels | `C:\ProgramData\Tailscale\*.txt`<br>`C:\ProgramData\Tailscale\Logs\*.txt`<br>`C:\ProgramData\Tailscale\Logs\*.log`<br>and 3 more | Tailscale and cloudflared open a private way in past the firewall, and their logs say when. |
| Other remote tools | `C:\Windows\Temp\FleetDeck\*.log`<br>`C:\ProgramData\Syncro\logs\*.log`<br>`C:\ProgramData\GetSupportService*\Logs\*.log`<br>and 15 more | FleetDeck, Syncro, N-able, Datto, Parsec, NinjaOne, ITarian, ISL, Getscreen, Xeox, Kaseya and eHorus. |
| SSH known machines and keys | `C:\Users\*\.ssh\known_hosts`<br>`C:\Users\*\.ssh\authorized_keys`<br>`C:\ProgramData\ssh\administrators_authorized_keys`<br>and 2 more | Shows which machines were reached with SSH and who may sign in to this one; private keys are never taken. |
| Saved Remote Desktop connections **only with `-tool-settings` or `-IncludeToolSettings`** | `C:\Users\*\Documents\*.rdp`<br>`C:\Users\*\Desktop\*.rdp` | Names machines a person connected to, but can hold a saved password. |
| Settings of remote access tools **only with `-tool-settings` or `-IncludeToolSettings`** | `C:\ProgramData\AnyDesk\*.conf`<br>`C:\Users\*\AppData\Roaming\AnyDesk\*.conf`<br>`C:\Program Files*\ScreenConnect Client*\system.config`<br>and 25 more | Often names the server that controlled this machine, but can hold passwords or tokens that still work. |

### Files coming and going

Could files have been copied out or brought in?

| What | Where | Why |
| --- | --- | --- |
| Logs of copying tools | `C:\Users\*\AppData\Local\Mega Limited\MEGAsync\logs\*.log`<br>`C:\Users\*\AppData\Roaming\FreeFileSync\Logs\*.html`<br>`C:\Users\*\AppData\Local\GoodSync\GoodSync-*.log`<br>`C:\Users\*\.azcopy\*.log` | Lists files that MEGA, FreeFileSync, GoodSync or AzCopy copied somewhere. |
| Settings of copying tools **only with `-tool-settings` or `-IncludeToolSettings`** | `C:\Users\*\AppData\Roaming\rclone\rclone.conf`<br>`C:\Users\*\.config\rclone\rclone.conf`<br>`C:\Users\*\AppData\Roaming\WinSCP.ini`<br>and 2 more | Says where rclone, WinSCP or FileZilla could send files, but can hold passwords or tokens that still work. |
| Background downloads | `C:\ProgramData\Microsoft\Network\Downloader\qmgr*`<br>`C:\ProgramData\Microsoft\Network\Downloader\edb*.log` | Windows can download files quietly in the background, and attackers use the same service. |
| Addresses Windows fetched by itself | `C:\Users\*\AppData\LocalLow\Microsoft\CryptnetUrlCache\MetaData\*`<br>`C:\Windows\System32\config\systemprofile\AppData\LocalLow\Microsoft\CryptnetUrlCache\MetaData\*`<br>`C:\Windows\SysWOW64\config\systemprofile\AppData\LocalLow\Microsoft\CryptnetUrlCache\MetaData\*`<br>`C:\Windows\ServiceProfiles\*\AppData\LocalLow\Microsoft\CryptnetUrlCache\MetaData\*` | Holds addresses fetched with certutil, a built-in tool often misused to download programs. |
| Device log | `C:\Windows\INF\setupapi.dev.log`<br>`C:\Windows\INF\setupapi.dev.*.log` | Notes the first time each USB drive or other device was plugged in. |

### Ways to stay on a machine

What was set up to run again, or changed to stay hidden?

| What | Where | Why |
| --- | --- | --- |
| What is still set to run | `Live\persistence.csv` | Lists everything that is set to start by itself, with the few that stand out at the top and how to turn each one off. |
| Scheduled task files | `C:\Windows\System32\Tasks\**` | Each file is one task: what it runs, when, and who made it. |
| Older scheduled tasks | `C:\Windows\Tasks\*.job`<br>`C:\Windows\Tasks\SchedLgU.txt`<br>`C:\Windows\SchedLgU.txt` | Tasks made the old way, and the log of when they ran. |
| Startup folders | `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\*`<br>`C:\Users\*\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\*` | Anything here runs when somebody signs in; programs are named, not copied. |
| WMI repository | `C:\Windows\System32\wbem\Repository\OBJECTS.DATA`<br>`C:\Windows\System32\wbem\Repository\INDEX.BTR`<br>`C:\Windows\System32\wbem\Repository\MAPPING*.MAP` | Windows can be told to run something whenever an event happens, and that is written only here. |
| Group Policy scripts | `C:\Windows\System32\GroupPolicy\Machine\Scripts\**`<br>`C:\Windows\System32\GroupPolicy\User\Scripts\**`<br>`C:\Windows\System32\GroupPolicyUsers\*\User\Scripts\**` | Scripts set to run at start-up or sign-in; programs are named, not copied. |
| Scripts sent to every computer (servers) | `C:\Windows\SYSVOL\domain\Policies\*\Machine\Scripts\**`<br>`C:\Windows\SYSVOL\domain\Policies\*\User\Scripts\**`<br>`C:\Windows\SYSVOL_DFSR\domain\Policies\*\Machine\Scripts\**`<br>and 3 more | On a domain controller, the start-up and sign-in scripts of the whole domain; programs are named, not copied. |
| Tasks sent to every computer (servers) **only with `-tool-settings` or `-IncludeToolSettings`** | `C:\Windows\SYSVOL\domain\Policies\*\Machine\Preferences\ScheduledTasks\ScheduledTasks.xml`<br>`C:\Windows\SYSVOL\domain\Policies\*\User\Preferences\ScheduledTasks\ScheduledTasks.xml`<br>`C:\Windows\SYSVOL_DFSR\domain\Policies\*\Machine\Preferences\ScheduledTasks\ScheduledTasks.xml`<br>`C:\Windows\SYSVOL_DFSR\domain\Policies\*\User\Preferences\ScheduledTasks\ScheduledTasks.xml` | Ransomware is often started everywhere at once this way, but older files of this kind can hold a password. |
| Hosts file | `C:\Windows\System32\drivers\etc\hosts` | Can send a well-known internet name to the wrong place, or block antivirus updates. |

### Antivirus and backups

What did the virus protection see, and were the backups touched?

| What | Where | Why |
| --- | --- | --- |
| Microsoft Defender log | `C:\ProgramData\Microsoft\Windows Defender\Support\MPLog-*.log` | A long record of programs Defender looked at, with their paths, kept for months. |
| Microsoft Defender detections | `C:\ProgramData\Microsoft\Windows Defender\Scans\History\Service\DetectionHistory\**` | One record for each thing Defender caught; the caught files themselves are not taken. |
| Logs of other virus protection | `C:\ProgramData\Symantec\Symantec Endpoint Protection\*\Data\Logs\*.log`<br>`C:\ProgramData\Symantec\Symantec Endpoint Protection\*\Data\Logs\AV\*.log`<br>`C:\ProgramData\Sophos\Sophos Anti-Virus\logs\SAV.txt`<br>and 10 more | What Symantec, Sophos, ESET, McAfee, Malwarebytes, Trend Micro or Microsoft's removal tool found here, and whether it was removed; never what they caught. |
| Veeam backup logs (servers) | `C:\ProgramData\Veeam\Backup\Svc.VeeamBackup*.log`<br>`C:\ProgramData\Veeam\Backup\Audit\*` | Intruders go for the backups first, and this log can show passwords being read out of the backup server. |

### Web servers

Did somebody break in through a website on this machine?

| What | Where | Why |
| --- | --- | --- |
| IIS logs (servers) | `C:\inetpub\logs\LogFiles\*.log`<br>`C:\inetpub\logs\LogFiles\*\*.log`<br>`C:\inetpub\logs\wmsvc\*\*.log`<br>`C:\Windows\System32\LogFiles\W3SVC*\*.log` | Every request to a website on this machine; folders named in the IIS settings are looked in too. |
| Refused web requests (servers) | `C:\Windows\System32\LogFiles\HTTPERR\*.log` | Web requests Windows turned away before they reached a website. |
| Apache logs (servers) | `C:\xampp\apache\logs\*log*`<br>`C:\xampp\php\logs\*log*`<br>`C:\wamp*\logs\*log*`<br>and 4 more | Every request to an Apache website, XAMPP and WAMP included; logs named in httpd.conf are looked for too. |
| nginx logs (servers) | `C:\nginx*\logs\*log*`<br>`C:\Program Files*\nginx*\logs\*log*`<br>`C:\tools\nginx*\logs\*log*` | Every request to an nginx website; logs named in nginx.conf are looked for too. |
| Tomcat logs (servers) | `C:\Tomcat*\logs\*log*`<br>`C:\apache-tomcat*\logs\*log*`<br>`C:\xampp\tomcat\logs\*log*`<br>and 2 more | Requests to and errors from Java websites. |
| Exchange web logs (servers) | `C:\Program Files\Microsoft\Exchange Server\V15\Logging\HttpProxy\*\*.log`<br>`C:\Program Files\Microsoft\Exchange Server\V15\Logging\ECP\Server\*.log`<br>`C:\Program Files\Microsoft\Exchange Server\V15\Logging\ECP\Activity\*.log`<br>and 3 more | Requests to a mail server, where several well-known break-ins started. |
| Commands run on the mail server (servers) | `C:\Program Files\Microsoft\Exchange Server\V15\Logging\CmdletInfra\*\Cmdlet\*.log` | Which management commands were run on Exchange, and by which account. |
| A listing of web pages with code in them (script only) (servers) | `Live\web_pages.csv` | Names, sizes and times of the script pages of each website, because an added one can be a back door. |
| Settings of web servers (servers) **only with `-tool-settings` or `-IncludeToolSettings`** | `C:\Windows\System32\inetsrv\config\applicationHost.config`<br>`C:\xampp\apache\conf\httpd.conf`<br>`C:\wamp*\bin\apache\*\conf\httpd.conf`<br>and 8 more | Says which websites there are and where their logs go, but can hold passwords. |

### Strange places

Were scripts or text files left where they do not belong?

| What | Where | Why |
| --- | --- | --- |
| Small text and script files in unusual folders | `C:\*`<br>`C:\ProgramData\*`<br>`C:\Users\Public\**`<br>and 9 more | Attackers often leave tools, notes and output in these folders; only files up to 1 MB are taken, and deleted files are not. |
| Scripts in temporary folders | `C:\Users\*\AppData\Local\Temp\*` | A script in a temporary folder is often the first thing a bad download ran. |

<!-- made from targets.json: end -->

## What is collected

Live data, one file each under `Live\`, CSV in UTF-8 with times in UTC. The
exceptions are `sessions.txt`, which is what `quser` prints, in local time, and
`scheduled_tasks.csv` on systems too old for `Get-ScheduledTask`.

- `system.csv`: host, Windows version, boot time, time zone
- `processes.csv`: command line, parent, path, start time, owner
- `tcp_connections.csv`, `udp_listeners.csv`: with the owning process
- `sessions.txt`: who is signed in (`quser`)
- `services.csv`, `scheduled_tasks.csv`. A task's `Registered` date is free text
  written by whoever made the task. One with no time zone is taken as local time
  and converted; text that is not a date is left as it is. `LastRunTime` is
  empty for a task that has never run.
- `autoruns.csv`: Run and RunOnce keys for the machine and each loaded user,
  startup folders, Winlogon shell and userinit
- `wmi_subscriptions.csv`, `bits_jobs.csv`: commands that run when something
  happens, and background downloads
- `persistence.csv`: see "What is still set to run"
- `local_users.csv`, `local_group_members.csv` (Administrators and Remote
  Desktop Users)
- `smb_shares.csv`, `smb_sessions.csv`, `smb_open_files.csv`
- `defender_status.csv`, `defender_detections.csv`, `defender_exclusions.csv`
- `shadow_copies.csv`, `installed_software.csv`, `dns_cache.csv`
- `firewall_rules.csv`: the enabled rules, read from the registry
- `network_adapters.csv`, `mapped_drives.csv`, `usb_storage.csv`,
  `rdp_settings.csv`. Mapped drives are the ones set to reconnect, read from the
  registry of each loaded user; one mapped for a single session is not listed.

The script also writes `Live\files.csv` (`Path,Size,Created,Modified,Accessed`):
every file on the drive, files only. Junctions, symbolic links and mount points
are not entered. Cloud folders are, unless you give `-NoCloud`. The `listing`
part of `collection.json` counts every folder that was skipped, by reason, and
every file that could not be described, and names the first 50 of each.

Files keep their original paths under `C\`. With each registry hive come its
`.LOG1` and `.LOG2` files, which hold the newest changes.

### Web server logs

Where the logs are is read from the settings of IIS (`applicationHost.config`),
Apache and nginx, in memory: those files can hold passwords, so they are only
copied when you ask for tool settings. Logs from the last 60 days are taken, the
newest first, up to 2 GB in all. What is left out for age or size is named under
`notCollected`. The script also lists, and does not copy, the pages with code in
them from each site's folder (`Live\web_pages.csv`).

### Unusual folders

Small text and script files (1 MB each, 50 MB in all) directly in `C:\`,
`C:\ProgramData`, `C:\Users\Public`, `C:\Windows\Temp`, `C:\PerfLogs` and the like,
and scripts in each person's temporary folder. Programs, archives and documents
there are never copied: the file listing has their names. A file whose name says
it holds a password or a key is named under `notCollected` and not opened.

### Left out unless you ask

With `-IncludeToolSettings` or `-tool-settings`: the settings of remote access
programs, of copying tools (`rclone.conf`, `WinSCP.ini`, FileZilla), of web
servers and of AI assistants, the tasks a domain controller sends to every
computer (`ScheduledTasks.xml`, which in older domains can hold a password), and `*.rdp` files directly in each person's Documents and Desktop. They
show where files could have been sent and which machines were reached. They are
off by default because they can hold saved passwords or tokens that still work,
for systems you may have no authority over. Take them when you need them and are
allowed to have them.

With `-IncludeScreens` or `-screens`: the Remote Desktop picture cache, small
pieces of the screens of machines this one connected to.

With `-IncludeContent` or `-content`: what people wrote and looked at. That is the
open tabs of Notepad, saved or not; what was asked of Claude Code, Gemini CLI and
Copilot CLI, and the commands they ran; the small pictures File Explorer keeps of
files; and the Windows Search index, which holds text from documents and mail and
can be several GB. All of it can be private, and people paste passwords into
Notepad and AI assistants.

When you do not ask, the tools still look. Each one that is there is named under
`notCollected` in `collection.json`, and the first 20 of each kind on the screen:
the path only, and it is not opened. Without administrator rights other users' folders cannot be looked
in; those are listed under `errors`. Documents and Desktop folders that were
moved, to OneDrive for example, are not looked in for `*.rdp` files.

Only the program collects:

- `C\$MFT`: the whole master file table
- `C\$Extend\$J`: the change journal. The empty space at its start is left
  out, and `collection.json` says how many bytes that was.

## Zip layout

```
<HOST>_<yyyyMMdd-HHmmss>Z.zip
  collection.json
  Live/processes.csv ...
  C/$MFT
  C/$Extend/$J
  C/Windows/Prefetch/...
  C/Users/<name>/NTUSER.DAT ...
  THOR/<HOST>_thor_<date>.txt ...      only with -thor
```

`collection.json` lists the tool and version, the host, start and end in UTC,
whether the run was elevated, the parameters, every file (path in the zip,
original path, size, SHA-256, modified time, how it was read) and everything
that failed. A modified time that is not known is left out. `notCollected` lists
files that were seen and left out on purpose, with the reason. `looked` has one
entry for each item of `targets.json`: `id`, `found`, `copied`, `bytes`,
`unreadable` when a place could not be looked in, and `skipped` with the reason
when it was not looked for. So "not there" and "could not be read" can be told
apart.
How a file was read is one of `copy`, `raw-ntfs`, `esentutl-vss`, `reg-save`
or `generated`. A hive saved with `reg save` is a clean rewrite by the
registry, not the bytes on disk, and has no log files with it.

File times inside the zip are UTC. The zip format cannot hold a date before
1980 or after 2107, so there such a file has the time of the run instead.
`collection.json` has the real one.

## What is not collected

- No documents as files: nothing from Documents, Desktop or Downloads (except
  `*.rdp` files when you ask for tool settings) and no mailboxes. With `-content`,
  the search index can hold text from both.
- **Left for you to fetch**, because the file is private, harmful or very large. The
  file listing names each one, and Investigate says what it means:
  - attachments opened from Outlook (`Content.Outlook`): they are documents, or
    the bad attachment itself;
  - web shells in Exchange's sign-in folders and `.aspx.req` files: antivirus
    would remove the copy, or the whole zip. The script lists pages with code in
    them (`Live\web_pages.csv`);
  - the disk of a Linux system inside Windows (`ext4.vhdx`);
  - `PSEXEC-*.key`: the name is the evidence, and it is in the listing;
  - ransom notes and encrypted files, programs named like documents
    (`invoice.pdf.exe`), a Windows part's name beside a program in a data folder,
    and what is in a folder named `Windows` with a space after it: the names say
    enough to find them, and antivirus would remove the copies;
  - saved Kerberos tickets (`.kirbi`, `.ccache`) and maps of the domain
    (`*_BloodHound.zip`): the first can still be used to sign in, the second
    describes the whole network.
- The programs and logs of some 140 ordinary remote access programs that Investigate
  only names (`backend/remote.py`). Each keeps its log in a place of its own and most
  of those places are not known for certain. The file listing, the registry, the event
  logs and Prefetch say that such a program is there. If one of them does not belong,
  fetch its folder from `Program Files` or `ProgramData` by hand.
- Group Policy files other than scripts and `ScheduledTasks.xml`.
- Veeam's logs of single jobs: only the service's own log and the audit folder.
- No saved sign-ins of AI assistants (`.credentials.json`, `oauth_creds.json`),
  whatever switches you use.
- From browsers, only the history, the bookmarks, what each add-on says about itself
  and, since 0.9.0, the settings files of Chrome, Edge and their kind (`Preferences`
  and `Secure Preferences`), because the list of add-ons is in them. They are copied
  whole, so they also hold the name and email of a signed-in account and sites the
  person used. They hold no cookies and no saved passwords. Chrome also keeps a check
  of its account's password there, encrypted with a key that is in `Local State`.
  Never `Cookies`, `Login Data`, `Web Data`, `Local State`, `key4.db`, `logins.json`
  or the cache, whatever switches you use.
- `WebCacheV01.dat` only with `-tool-settings` or `-IncludeToolSettings`. It is the
  one record of files opened in File Explorer and of what programs fetched from the
  web, but the same database holds the cookies of Internet Explorer, the first Edge
  and Windows' own programs, and some of those can still sign in. Trawl never opens
  that part.
- No SSH private keys as files.
- Nothing from the Recycle Bin as files except the `$I` records. The deleted
  files themselves (`$R`) are never copied.
- **But `$MFT` holds the contents of very small files.** NTFS keeps a file of up
  to roughly 700 bytes inside its `$MFT` record. So `C\$MFT`, which only the
  program collects, contains the full contents of small documents, scripts, keys
  and `$R` files, including some that were deleted. It is left as it was read,
  because blanking it would change the evidence. A small `rclone.conf`, `.rdp`
  file or SSH private key can be in there too, whatever switches you use.
- No memory.
- SAM and SECURITY are left out unless you ask (`-IncludeSecrets`,
  `-secrets`). They hold password hashes. The hives that are collected can hold
  secrets too: if automatic sign-in is set up, its password can be in SOFTWARE.
- The script does not collect `$MFT` or `$J`.
- Compressed and encrypted (EFS) files are not read from the raw volume. The
  manifest says so when one is met.

## Things to know

- **Antivirus.** The program opens the volume (`\\.\C:`) and reads it
  directly. Security products watch for that and may question or block it. The
  script uses `esentutl /vss` and `reg save`, which they may also flag. Neither
  tool tries to hide. When Windows says a file was refused because it is, or
  was, malware (errors 225 and 226), the refusal is recorded and the file is not
  read another way. But a security product can also answer with a plain "access
  denied", which cannot be told from an ordinary one, and the program does read
  the raw volume after an ordinary one. So it can end up reading a file that a
  security product meant to block. Ask whoever runs the product before you use
  the program. With `-thor` there is one more program for it to object to: see "With THOR".
- **The zip is sensitive.** It holds user names, command lines, network
  details, file names, web history and registry hives. Handle it as evidence: keep it
  encrypted, record who has had it, and never commit one to a repository.
- **A live system keeps changing.** The raw read is not a snapshot. A record
  that is caught half-written when a file is looked up is read up to three
  times. If the first record of `$MFT` cannot be used, its copy in `$MFTMirr` is.
  The copy of `$MFT` is left as it was read: half-written records are counted in
  `collection.json`, and records the disk could not give are zeros and counted
  too. Record the SHA-256 of the zip yourself once it is written.
- **Databases that were open.** The browser history files and the User Access
  Logging files are databases, copied as they are on the disk. The newest entries
  can still be in a companion file. Firefox's `places.sqlite-wal` is taken too,
  but it is copied a moment later than the database. So the last few minutes, or
  more, can be missing.
- **Side effects.** Running either tool can add Prefetch and event log entries
  for the tool and the Windows programs it starts, write PowerShell's own cache
  files in your profile, and update last-access times where Windows keeps them.
  The script's `esentutl /vss` step makes shadow copies.
- **Network traffic.** Neither tool uploads anything. Writing to a network share
  is up to you. Turning account numbers (SIDs) into names, and reading group
  members, can query a domain controller. The check at the end never asks about a
  file on a network drive. Listing a cloud folder can make the
  sync program fetch that folder's list of names, but not the contents of the
  files; `-NoCloud` avoids it.
- **The script inside the program.** The program writes the script to a working
  folder inside the output folder and runs it with its own rights. So that nobody
  can swap it first, the program holds it open, with no writing, renaming or
  deleting allowed, checks it is still what was written, and lets go only when
  PowerShell has finished. No special permissions are set on the folder, so
  someone else who can write there could still alter the results: use an output
  folder that only you can write to.
- **The script's shadow copies.** For each locked file, `esentutl /vss` makes a
  temporary shadow copy and removes it again. That writes to the drive, takes a
  few seconds a file, and on a drive that is short of shadow storage Windows may
  drop its oldest existing shadow copy to make room. If the existing shadow
  copies matter to you, use the program: it makes none. A hive and its `.LOG1`
  and `.LOG2` files each come from their own shadow copy, so a log can be newer
  than its hive and may not replay cleanly. The manifest has a note when this
  happened.
- **Another drive.** With `-Drive D` (or `-drive D`) alone the files come from D:,
  but the live data is always about the running system. The script only uses
  `reg save` on the drive Windows is running from.
- **BitLocker.** On an unlocked drive Windows hands the program decrypted
  data, so it should work. This has not been tested.
- NTFS only. ReFS and FAT drives are not supported by the program.
- The program finds files from the `$MFT` records, not from the folder
  indexes. `-max-evtx-mb` applies to each log on its own.

## What was tested, and what was not

Run for real:

- **The program, version 0.1.0, once as an administrator** by its owner on a
  Windows 11 machine: 1,441 files, 318 MB, in 34 seconds, with no errors and
  nothing under `notCollected`. That run read a real `$MFT` and `$J` and locked
  files from the raw volume. Everything added since (the longer list, `looked`
  and the check of what is still set to run) was not part of it.
- Both tools, version 0.2.0, once **without** administrator rights on one Windows
  11 machine. The program took 20 seconds, 2 of them for the check. The script
  took 3 minutes for 2 million files on the drive, about 17 seconds of it for the
  check. Both listed the same 1,062 entries with the same ranks: 2 to look at
  first, 6 worth a look.
- **The program, version 0.3.0, as an administrator on Windows Server 2025**
  (24 December 2026), on a new machine of GitHub's: 562 files, 2 GB, in a minute
  and a half with no problems noted, 40 seconds of it for the check. It read a real
  1.3 GB `$MFT`, `$J` and User Access Logging files, and listed 964 entries: 2 to
  look at first (Defender really was off) and 4 worth a look. `release.yml` does
  this again for every pull request, with the tests of both tools.

Tested with made-up files:

- The NTFS reader (`go test ./...`) against a small made-up NTFS image: boot
  sector, fixups (good and torn), data runs (sparse, negative offsets), resident
  and non-resident data, attribute lists (resident and non-resident), a
  fragmented `$MFT`, an `$MFT` continued through an attribute list, path
  look-up, and a `$J` with a sparse start. Also a torn first record, the
  `$MFTMirr` copy, records that cannot be read, a disk that stops answering, and
  a reparse point whose flag is missing. Random and damaged input is fed to the
  parsers to check that they never panic.
- The collection logic against made-up folder trees and the made-up image,
  including dates the zip format cannot hold and refusals as malware (the
  Windows error codes, not a real antivirus).
- Holding the script open: it cannot be changed, removed or renamed, and
  PowerShell can still run it. On a local NTFS drive only.
- The script's listing, copying, manifest and zip code (`tests\Test-Collect.ps1`),
  in Windows PowerShell 5.1 and PowerShell 7, and in 5.1 once more the way an older
  Windows makes it (`-Old`). That includes a zip that fails part
  way. A junction stands in for a cloud folder, and a made-up function for
  `esentutl`.
- In both tools: browsers, remote access tools, web server logs found through the
  servers' settings, limits by age and size, unusual folders, that secrets beside
  them are left alone, and each switch that takes more.
- The places added in 0.3.0 (servers' own logs, Group Policy on a domain
  controller, AI assistants, Notepad, the search index): in the program's tests and
  in `tests\Test-Collect.ps1`.
- That the script's copy of `targets.json`, `persist.json` and the picture, and
  the table above, are the same as their sources, and that the website knows the
  files it is said to read. After a change, `go test -run TestShared -update`
  writes the copies again.
- The check of what is still set to run: the same made-up entries through both
  tools (`testdata\persist-cases.json`), and a made-up quiet machine and a made-up
  bad one through the program. The list itself, whole and in two widths of window,
  is written by both tools from one made-up machine (`testdata\report.json`) and has
  to be the same line for line. The program was also run from start to end under
  Wine on Linux, as wide as the window and in colour. No real service, task, Run key or shortcut was made
  to test it.

- What an older Windows needs: what `netstat.exe`, `bitsadmin.exe`, WMI and a task's
  file say is made up, and the zip written without .NET 4.5 is read back by .NET and
  by Python. The .NET types and calls the script uses were looked up in a real .NET 2.0 and
  3.5. On one Windows 11 machine the live data was collected the newer and the older
  way at the same moment, without administrator rights: services, tasks, accounts,
  programs, software and connections were the same but for the times and the few
  things named under "Which file for which Windows".
- Safe Mode: from made-up answers of Windows.
- The questions: made-up answers, wrong ones and none at all, on a made-up computer with
  every kind of drive (`testdata\menu.json`). Both tools have to print the same, line for
  line (`testdata\menu.txt`), in 79 columns and without colour.
- Several drives: which are taken, which are left and why, and what goes into each zip.
- `-thor`: with a made-up THOR (`testdata\thor`) that takes the same switches and writes the
  same kinds of file. Which copy is run and which is refused, the ways it can end, Ctrl+C in a
  window and without one, a zip that something else has open, and a zip of over 4 GB, which
  Python read back whole. Both tools find, tell and say the same (`testdata\thor-cases.json`).

On one Windows 11 machine, without administrator rights: the questions of both tools in a
real console window of 80 columns, a quick look from start to end after answering them,
and both tools with `-drive all` on its two NTFS drives.

On one Windows 11 machine, as an administrator: the 64-bit program of 0.8.0 with
`-drive all` on both of its NTFS drives, with live data and the check of what is set to
run. It noted one problem, that the second drive has no change journal. The program of
0.9.0 was run there without those rights: it took the browsers' settings files and the log
of Microsoft's removal tool, and Trawl read them.

Set up in `release.yml`, for every pull request: the tests with Go 1.20, and on
Windows Server 2022 the script, its tests and both `old-servers` programs from start
to end, with a real PowerShell 2.0 on .NET 2.0 for the script. Also the program on three
drives as an administrator, two of them made for it: one NTFS, one FAT32. All of it
passed on 25 December 2026, on the code of 0.5.0 before it had that number. That day the
script, as an administrator and without its file listing, took 524 files, among them the
system registry and SRUM, which Windows keeps locked. It noted three problems, all about
reading Defender's state.

0.6.0, 0.7.0 and 0.8.0 are the same collector with another number, 0.9.0 is that one with
three more places to look in, and 0.10.0 only adds `-thor`. For that, the program is also
run from start to end on Windows Server 2025 with the made-up THOR. No version is
published before all these tests have passed on it.

Not tested:

- **`-thor` with a real THOR.** Its switches and the names of its files are from its manual, for
  THOR 10.7 and 11. Whether antivirus stops it was not tried either.
- **On a real Server 2008, 2008 R2, 2012, 2012 R2, 2016 or 2019.** The parts were
  tested as said above, never the whole on one of these.
- **On a machine that was really in Safe Mode**, or in Directory Services Restore Mode.
- Several drives as an administrator anywhere but in that job and on that one machine,
  and with real USB, ReFS or locked drives.
- Two of the three things 0.9.0 added, on a machine in use: the logs of other makers'
  virus protection, and `WebCacheV01.dat`, which Windows keeps locked while somebody is
  signed in.
- The questions in a real PowerShell 2.0 window.
- How the 0.3.0 list looks in a real `cmd.exe` or Windows PowerShell window (the run
  above had no window), and how long it gets on a machine that has been used for years.
- The script as an administrator on Windows 11, and either tool on a real domain
  controller or a DHCP, DNS, SQL, Veeam or Exchange server. The places come from public
  documentation and the [JWDFIR field notes](https://jwdfir.com/field-notes/).
- The script's file listing as an administrator, and which of its two ways, `esentutl /vss`
  or `reg save`, got each locked file in the run above.
- The SAM and SECURITY hives in either tool.
- Whether a security product objects to either tool. The script holds a list of
  words that bad commands use, and one may react to that.
- A real double click on either tool. The picture was seen in a console window in
  both, and the wait for Enter in the program only.
- Web servers and Windows Servers that have been in use, and the files of nearly all
  the remote access tools. Their places come from public write-ups.
- The listing of a real cloud folder, and an output folder on a network share.
- Windows 10, and Windows in another language.
  The arm64 build is only built, not run. The newer 386 build was only run for the live
  data, on 64-bit Windows 11.
- Drives with 4K sectors, BitLocker, very large `$MFT`s, and a zip of over 4 GB from a
  real machine.

Try it on a test machine before you rely on it in an incident.
