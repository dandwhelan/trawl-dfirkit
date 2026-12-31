// What's new: the list behind the button at the top right of the start page, and the button and the box.
//
// To announce something, add a line of data below, under its date (a new date goes at the top):
//   { kind: "new" | "better" | "fixed", name: "A short name", words: "One plain sentence: what somebody can now do and where." }
// ``collector`` is the version published that day, or a list of them. Text only: it is never read as HTML.
"use strict";

window.TRAWL_NEWS = [
  { date: "2026-12-31", collector: "0.10.0", items: [
    { kind: "new", name: "Collector 0.10.0", words: "Ready to download. It can run the THOR scanner for you when it is done. Without THOR it collects the same as 0.9.0, so there is no need to replace that one." },
    { kind: "new", name: "Event logs under any name", words: "A Windows event log is now read whatever its file is called, such as dc01-security.evtx. A log Trawl looks for nothing in says so when you drop it by itself." },
    { kind: "new", name: "Event logs of several computers", words: "Trawl reads ForwardedEvents, the log of a Windows event collector, and logs in a folder for each computer. Findings say which computer they are about, and the map of sign-ins has a part for each." },
    { kind: "new", name: "Results of Hayabusa, Chainsaw and THOR", words: "Drop what one of these tools found with the collection, and its matches stand beside Trawl's own findings. When Trawl has the same event, it says so and does not count it twice." },
    { kind: "new", name: "THOR with the collector", words: "From version 0.10.0, the collector can run your own copy of the THOR scanner once everything is saved, and add what it finds to the same zip. Only if you ask for it." },
    { kind: "new", name: "A map of sign-ins", words: "Sign-ins and accounts in the Toolkit is now also a map: who came in from where, with which account, and where they went on to. Press a machine or a line to see its records." },
    { kind: "better", name: "More ways on to other machines", words: "Sign-ins and accounts now also lists other people's credentials that were used, and machines that were opened from a Remote Desktop shortcut or jump list." },
    { kind: "fixed", name: "A computer's name in the AI export", words: "With names hidden, the AI export could still show part of the name of another computer that had signed in. It now gets a stand-in like the others." },
    { kind: "fixed", name: "Addresses in several records", words: "In the Toolkit's list of internet addresses, the filter by kind of record now finds an address under every record that has it." },
    { kind: "new", name: "Respond", words: "A new step says how far a break-in got and what to do about it, in order. Each step names the findings it is there for, and what you tick stays with the case." },
    { kind: "new", name: "Share what to look for", words: "Copy or save the addresses, sites and file hashes that findings name, for other machines: as text, a spreadsheet, STIX, a MISP event or a hunting query." },
    { kind: "new", name: "Your threat lists", words: "Add lists of bad addresses, sites or file hashes on Investigate, and Trawl holds them against everything a case's records name. Nothing is sent anywhere." },
    { kind: "new", name: "Programs with known holes", words: "Investigate now names installed programs whose version has a hole that attackers are known to have used, such as an old WinRAR or ScreenConnect server." },
    { kind: "new", name: "Look it up", words: "A finding now links to sites that know more about its address, site, file hash, program or event number. Nothing is sent until you press one." },
    { kind: "new", name: "Every address, site and hash", words: "A new list in the Toolkit has every address, site and file hash the records name, with the strongest finding that names each." },
    { kind: "better", name: "A report that says what to do", words: "The case report now also has how far it got, the steps to take, with the ones you ticked, and what to look for on other machines." },
    { kind: "fixed", name: "What the PowerShell script looked for", words: "Evidence now says what that collector looked for and did not find, as it did for the program. It used to say that a drive had no change journal, which the script cannot read." },
    { kind: "fixed", name: "The AI export box", words: "Its two choices, Hide names and How much, were squeezed into a narrow column. They have room again." },
    { kind: "fixed", name: "Long menus on a small window", words: "The last lines of the Download menu were below the edge of a small window. The menu now scrolls by itself." },
    { kind: "fixed", name: "Times that are not UTC", words: "A list you open or save in the Toolkit no longer says UTC over times from a log that does not say its time zone." },
  ] },
  { date: "2026-12-29", collector: "0.9.0", items: [
    { kind: "new", name: "Collector 0.9.0", words: "It now also picks up the browsers' lists of extensions, the logs of other virus protection and, if you ask for settings too, the history of Internet Explorer and File Explorer." },
    { kind: "better", name: "Large collections open faster", words: "Trawl now checks each file's name in about half the time. A collection with two million files opens in two thirds of the time it took." },
    { kind: "fixed", name: "Firewall logs made to be slow", words: "Lines written to slow down whoever reads a firewall log could hold Trawl up for over a minute in a log of 50 MB. They are now read as fast as any others." },
    { kind: "fixed", name: "Sign-ins over Tailscale", words: "An address that Tailscale gives out was called an internet address. A sign-in from one is now a finding of its own, which says that the other machine can be anywhere." },
    { kind: "better", name: "Built-in groups by name", words: "Windows often writes only the number of a group that was given rights. Trawl now shows Domain Admins, Authenticated Users and the others by name." },
    { kind: "fixed", name: "One finding for a long history", words: "A PowerShell or shell history of more than 200 commands could give two findings, and marking one marked both. It is now one finding, which says how many of the marked commands are older." },
  ] },
  { date: "2026-12-28", items: [
    { kind: "better", name: "Investigate on one screen", words: "The time line stays at the top, with every finding under it in time order. A finding opens below its line or in a panel at the side: rest the mouse on either choice to see how it looks." },
    { kind: "new", name: "Keep the checklist open", words: "Press Pin on the checklist in Investigate and it stays on the right of the findings. Press Pin again and it drops down as before." },
    { kind: "fixed", name: "Tidier findings in Investigate", words: "A finding opened below its line keeps long text on the card, and a Deleted label no longer covers the button for the records in between." },
    { kind: "better", name: "A faster start page", words: "The start page now works as soon as you see it, also on a phone. It loads the little it needs first and the rest of Trawl just after, and it no longer jumps while it loads." },
    { kind: "new", name: "What do you have?", words: "Pick a Windows machine, a Linux server, an ESXi host, a firewall, a cloud account or a share on the start page, and it says what to collect and how." },
    { kind: "new", name: "Look up a code without a case", words: "Type an event number, a sign-in type, an error code or the name of a record on the start page to read what it means and where it is kept." },
    { kind: "better", name: "Break-ins to try, on the start page", words: "Six of the fifteen made-up break-ins now have a card on the start page, and one press shows the others. The pop-up on a first visit is gone." },
    { kind: "new", name: "Logs by themselves", words: "Drop a log with nothing around it, packed or not, and Trawl tells whose it is by reading it. A log it does not know opens as a table to search and sort." },
    { kind: "new", name: "Add files to an open case", words: "Drop more files on an open case, such as the firewall's log, and Trawl reads everything again on one time line. Your marks, notes and dates stay." },
    { kind: "new", name: "Firewall logs", words: "Trawl reads the logs of FortiGate, Palo Alto, Cisco, SonicWall, Sophos, WatchGuard, Check Point, pfSense and more: who was let in, what went out and who changed the rules." },
    { kind: "new", name: "Flow logs of AWS, Azure and Google Cloud", words: "Who came in to a machine in the cloud and where its data went now show from the network's own logs, the same way as from a firewall." },
    { kind: "new", name: "Stolen AWS keys", words: "Machines started by the dozen, keys tried out on everything, secrets read in bulk, roles that others can take and ports opened to the internet now stand out in CloudTrail." },
    { kind: "better", name: "Logs in thousands of small files", words: "AWS, Azure and Google Cloud save a log as a small file every few minutes. Trawl now reads such files as one log, so a slow password attack across them shows." },
    { kind: "new", name: "Settings of firewalls, routers and switches", words: "Drop a settings backup or support file to see odd administrators and VPN accounts, rules open to the internet and versions with known holes. Passwords stay hidden." },
    { kind: "new", name: "Storage boxes", words: "Trawl reads logs and support files of Synology, QNAP, Netgear, TrueNAS, NetApp and others, and of Veeam: sign-ins, files deleted by the hundred and snapshots that were removed." },
    { kind: "new", name: "Virus protection logs", words: "Trawl reads what Sophos, ESET, Symantec, McAfee, Trend Micro, CrowdStrike and others found. What was left on a machine comes first, with the machines it was on." },
    { kind: "new", name: "Mail gateways and VPN sign-in servers", words: "Trawl reads Cisco, Fortinet, Proofpoint, Mimecast and Barracuda mail logs, and RADIUS servers. Mail with malware that was delivered comes before what was stopped." },
    { kind: "new", name: "Sensors, proxies and name servers", words: "Trawl reads Snort, Suricata, Zeek, Squid, Zscaler, Windows DNS and more. It puts alerts that mean a break-in worked first, and ordinary scanning in one weak finding." },
    { kind: "new", name: "Cloud logs", words: "Trawl reads exports from Microsoft 365, Entra ID, AWS, Google Workspace, Okta and others, and tells sign-ins that do not fit, mailbox rules, forwarding and mail that was read." },
    { kind: "new", name: "Kubernetes and password vaults", words: "Audit logs of Kubernetes, 1Password, Bitwarden, HashiCorp Vault, CyberArk, Keycloak, GitLab and others are read. An account that suddenly reads very many secrets is a finding." },
    { kind: "new", name: "Web logs of cloud services", words: "Attacks on a website now also show from the logs of CloudFront, AWS load balancers and WAF, Azure gateways, Cloudflare, Google and Akamai. What was refused in front counts as refused." },
    { kind: "new", name: "One address in several logs", words: "A finding now says when its internet address was also let through the firewall, signed in to the cloud or shows in the web log. The Toolkit lists every address in the case." },
    { kind: "new", name: "Files Trawl left alone", words: "The Toolkit now lists the files of a collection that were not read. You can have one read as a kind you choose, or open an archive that lies inside." },
    { kind: "fixed", name: "A file list with a zip beside it", words: "A list of a drive's files, such as an $MFT saved as CSV, was left out when a zip or another table was dropped with it. It is now always read." },
    { kind: "fixed", name: "A large file list in an archive", words: "A list of files by itself in a .7z or a packed .tar was refused when it was over 8 MB and its name had no usual ending. It now opens whatever it is called." },
    { kind: "better", name: "Two logs with the same name", words: "The same log of two firewalls can be dropped together: both are read and told apart. A file that was given twice counts once, and files past the most that is read are named." },
    { kind: "new", name: "Exports from Splunk, Elastic and Graylog", words: "Lines saved from a log system, as JSON or CSV, are now read as the log they came from: a firewall's lines give the same findings as the firewall's own file." },
    { kind: "new", name: "Log servers", words: "A log server keeps the lines of many machines in one file or folder. Trawl now reads each Linux machine's sign-ins and commands under its own name." },
    { kind: "new", name: "More places a rootkit hides", words: "Programs in hidden folders among Linux's own files, files among the devices, shell histories that are thrown away and files that belong to no account are now findings." },
    { kind: "new", name: "One password used from many places", words: "When an account signs in to Linux by password from many far apart addresses within a month, that is now a strong finding." },
    { kind: "better", name: "7z, xz and bz2 archives", words: "A collection packed as .7z, .tar.xz or .tar.bz2 now opens as it is." },
  ] },
  { date: "2026-12-27", items: [
    { kind: "new", name: "What a Linux rootkit hides", words: "From a UAC collection, Investigate now tells programs that were kept out of the list of what runs, a hidden ld.so.preload, and the library every program was made to load." },
    { kind: "new", name: "Open connections on Linux", words: "Trawl now reads the open ports and connections in a UAC collection, and tells those with no program behind them or with a shell, netcat or a program from a temporary folder." },
    { kind: "new", name: "Tunnels through DNS", words: "Trawl now tells when iodine or dnscat2 carried a hidden connection in questions to a name server, with the addresses that used it. It also tells a name server used to flood somebody else." },
    { kind: "better", name: "A folder of Linux logs by itself", words: "Dropping only a copy of a server's log folder now works. Trawl also reads the system log, syslog or messages." },
    { kind: "new", name: "What a web request started", words: "From a UAC collection of a Linux web server, Trawl now tells which running programs a web request started, from which address and when." },
    { kind: "new", name: "A web server that hands out its shell", words: "A new strong finding when requests climbed out of the web site to the server's own shell and were answered, with how many there were and from how many addresses." },
    { kind: "better", name: "Web attacks that did nothing", words: "An attack that only got the site's home page back, just as large as everybody else gets it, is now a weak finding and no longer a strong one." },
    { kind: "better", name: "Copies of the Kinsing miner", words: "The miner Kinsing leaves copies of itself with random letters after its name. Trawl now knows those too, and a folder full of them is one finding." },
    { kind: "better", name: "ESXi sign-ins in syslog", words: "ESXi writes who signed in over SSH to syslog.log. Trawl now reads that log and its older, packed parts." },
    { kind: "fixed", name: "One unknown file stopped a set of logs", words: "Opening several logs together failed when a note or another file Trawl does not know lay beside them. The others now open, and that one is listed as not read." },
    { kind: "new", name: "Data sent out in DNS questions", words: "Trawl now reads the log of a name server (dnsmasq, Pi-hole or BIND) and tells when a computer sent data out in the names it asked for, with its address and how much." },
    { kind: "new", name: "From the web site to an account", words: "New findings when a web server's own account becomes somebody else, and when an address that attacked the web site also signs in over SSH or the VPN." },
    { kind: "new", name: "OpenVPN and vim on Linux", words: "Trawl now reads who signed in to an OpenVPN server and from where, and which files vim remembers, also when the shell's history was emptied." },
    { kind: "new", name: "A way in left on a Linux server", words: "New findings when a service gives a shell to whoever connects, whatever the program is called, when somebody was root and nothing says how, and when root starts a file another account may change." },
    { kind: "better", name: "New accounts on Linux", words: "A new account's finding now also says how soon it first signed in from another machine, and from which address. A shell history opened in an editor is marked too." },
    { kind: "better", name: "Linux times in UTC", words: "Many Linux logs are in the machine's own time. Trawl now finds its time zone in the collection and turns them into UTC, so they line up with everything else." },
    { kind: "fixed", name: "One finding for one account command on Linux", words: "Making an account in ten groups gave ten findings. It is now one, which names the groups and says which of them give extra rights. A later change is still a finding of its own." },
    { kind: "fixed", name: "Cloud storage taken for a web shell", words: "Files opened or saved through ownCloud, and pages with a list of tasks, are no longer taken for attacks. A script page put on the server still is." },
    { kind: "fixed", name: "Linux files that only looked bad", words: "Names cron and at never run, and the settings file of the web browser Lynx, are no longer findings." },
    { kind: "new", name: "Eight more themes", words: "The arrow beside the light and dark button now also has Ocean, Indigo, Wine and Cocoa, and four light ones: Paper, Sage, Lilac and High contrast." },
    { kind: "new", name: "Internet Explorer and opened files", words: "Trawl now reads the history Windows keeps for Internet Explorer and File Explorer: pages, searches, downloads and the files an account opened, also on USB drives and shares." },
    { kind: "new", name: "Browser extensions", words: "Trawl now lists the extensions of Chrome, Edge, Brave and Firefox with what each may do, and one that did not come from a store is a finding." },
    { kind: "new", name: "Quick Assist sessions", words: "A session of Quick Assist, which fake help desk callers have people open, is now a finding with the times it began and ended." },
    { kind: "new", name: "SQL Server's own log", words: "Trawl now reads SQL Server's ERRORLOG: failed sign-ins with their address, and commands being switched on, also when the Windows log was cleared." },
    { kind: "new", name: "Signs from 28 more incident reports", words: "New findings: accounts made by a command, programs fetched from a bare number, commands sent the way attack tools do, and a way past Windows' administrator question." },
    { kind: "new", name: "What Linux starts by itself", words: "Trawl now reads crontab, services, rc.local and ld.so.preload, and tells a job or service that runs something from a hidden or temporary folder." },
    { kind: "new", name: "What was running on Linux", words: "From a UAC collection, Investigate now tells programs that ran from a temporary or hidden folder, only in memory, or under a name that belongs to the kernel." },
    { kind: "new", name: "Systemd's journal", words: "Current Linux systems often have no auth.log. Trawl now reads systemd's journal instead: sign-ins, wrong passwords, commands run with sudo and changes to accounts." },
    { kind: "new", name: "Linux sign-ins without auth.log", words: "Trawl now reads wtmp and btmp, so who signed in and from where is still known when auth.log was emptied. Sign-ins blanked out of wtmp are a finding." },
    { kind: "new", name: "Programs where Linux has none", words: "With a bodyfile, Investigate now tells programs left in temporary folders or straight in /etc or /usr, hidden services, and programs named like a part of Linux." },
    { kind: "new", name: "What Defender found, without its log", words: "Trawl now reads the small file Microsoft Defender keeps for each threat it finds, so the threat, the file and what was done are still there when the event log was cleared. The Toolkit lists them all." },
    { kind: "new", name: "What WMI is told to run", words: "Trawl now reads the WMI store for commands and scripts set to run whenever something happens, and leaves out the two that come with Windows." },
    { kind: "new", name: "More from this month's incident reports", words: "New findings: programs set up so that they cannot start, remote control given its own password, chosen files packed to be taken, typing history cleared and pages left on SharePoint." },
    { kind: "new", name: "Programs fetched through the web cache", words: "A program or script that something fetched through Windows' own web cache is now a finding with the address it came from, even when no browser was used." },
    { kind: "new", name: "Who opened the ransom note", words: "When a shortcut, a jump list or Windows' web history shows that an account opened a ransom note, that is now a finding of its own with the time." },
    { kind: "new", name: "When to look first", words: "Investigate now starts with up to three times where the strongest and most different findings are close together, and a press takes you there. The case report has the same times." },
    { kind: "new", name: "Traces that were wiped", words: "Prefetch files deleted all at once, a hosts file that blocks virus protection or sends a web address elsewhere, and tasks hidden under Windows' own folder are now findings." },
    { kind: "new", name: "Traces of help desk calls and fake jobs", words: "Investigate now knows files sent through ScreenConnect, programs named like an invitation, tunnels made with VS Code, hidden virtual machines and the folders fake recruiters' malware uses." },
    { kind: "new", name: "Programs that do not belong where they are", words: "Node, Python, AutoIt or NetSupport in a folder for data, programs in the domain's folder for sign-in scripts and parts of virus protection outside their own folder are now findings." },
    { kind: "new", name: "More from the registry", words: "A ransom message shown before sign-in, shares that open for somebody with no account and remote control set to work in Safe Mode are now findings." },
    { kind: "better", name: "Accounts Windows makes for itself", words: "The accounts Windows sets up on the day it is installed are now marked ordinary, and two lines Defender writes for itself are no longer read as something it was told to skip." },
    { kind: "new", name: "Mapping out the network", words: "When one account asks within an hour for the domain's administrators, controllers, trusts and the like, Investigate shows it as one strong finding with every command in order." },
    { kind: "new", name: "Where a file came from", words: "A finding's card now names the web address or the archive a file came from, read from the mark Windows puts on downloads, even when the browser history is gone." },
    { kind: "new", name: "Ransomware by how it is started", words: "Commands that get a machine ready for encryption, and programs started with the switches of known ransomware, are now findings whatever the program is called." },
    { kind: "new", name: "Tunnels under another name", words: "Chisel, Ligolo, Cloudflare and SSH tunnels are now recognised by what they are told to do, so giving the program another name no longer hides them." },
    { kind: "new", name: "Commands that open a machine up", words: "Commands that switch on Remote Desktop, open the firewall for it, share a whole drive or put an account in Domain Admins or ESX Admins now get their own findings." },
    { kind: "new", name: "Commands that make something stay", words: "Tasks, services and sign-in entries made by a command for a file in a folder such as Public, ProgramData or Temp are now findings." },
    { kind: "new", name: "Commands sent with PsExec", words: "What PsExec and tools like it ran on this machine for somebody at another computer is now listed in one finding." },
    { kind: "new", name: "Names made to mislead", words: "Investigate now finds Windows program names in the wrong part of the Windows folder, file names written backwards to look like documents, and ScreenConnect under another name." },
    { kind: "new", name: "A note on an ESXi host's page", words: "A command that writes over the web page of an ESXi host is now a finding, because ransomware crews leave their note there." },
    { kind: "better", name: "More ways to switch protection off", words: "Safe Mode entries, Defender's own recording and early start, and switches flipped through the Settings program are now recognised in commands." },
    { kind: "better", name: "More ways to take passwords", words: "Commands that copy a browser's saved passwords, read the ones in Veeam's database or tell Windows to keep passwords readable are now findings." },
    { kind: "fixed", name: "What Defender did about a threat", words: "A Defender finding now says whether the threat was removed, allowed or left alone, and no longer reads as if nothing was done when the threat was dealt with in the same second." },
  ] },
  { date: "2026-12-26", collector: ["0.7.0", "0.8.0"], items: [
    { kind: "better", name: "Defender threats show the process name", words: "Defender threat findings (events 1116 and 1117) now also show the process that ran or touched the flagged file when a path is present." },
    { kind: "new", name: "Scheduled tasks running PsExec remotely", words: "A scheduled task that runs PsExec or PAExec against other computers now gets its own strong finding, with passwords hidden." },
    { kind: "better", name: "System32 ntds.dit template check", words: "A Windows\\System32\\ntds.dit file is marked ordinary only when it matches the WinSxS template size and predates Windows\\NTDS\\ntds.dit." },
    { kind: "fixed", name: "PowerShell policy probes in Temp", words: "Tiny PowerShell __PSScriptPolicyTest files under 200 bytes directly in Temp folders are no longer flagged as odd programs." },
    { kind: "fixed", name: "Unknown path ignored as misplaced", words: "System program names whose parent folder could not be worked out (Unknown path) are no longer flagged as misplaced outside Windows." },
    { kind: "new", name: "Network sign-ins from the internet", words: "Successful Windows network sign-ins from public internet addresses now get their own finding, note failed tries, and group excess ordinary pairs without losing admin or brute-forced ones." },
    { kind: "new", name: "Search the whole case", words: "The search box at the top now looks in the findings, every list of records and what was running as well as the file names, and groups what it finds by where it was. A whole path works too." },
    { kind: "fixed", name: "Scheduled tasks with a dot in the name", words: "Tasks such as Google's updater, whose names have a version number in them, are now read, so what they run is shown and judged." },
    { kind: "better", name: "The total in Windows' data usage", words: "The nameless number under which Windows adds up what every program sent is now marked ordinary, unless it sent more than the programs with a name did." },
    { kind: "better", name: "Parts of PowerToys, Python and SumatraPDF", words: "COM parts these programs register for one account are now marked ordinary when both the file's path and the part's number are their makers' own." },
    { kind: "better", name: "npm's own start script", words: "PowerShell's record of the script that starts npm is now marked ordinary, but only when its text is word for word what its makers published." },
    { kind: "better", name: "Quiet-case step for small models", words: "When no strong finding stands out, a local AI quick look adds one step of less usual files opened, shares, pages, transfers and off-hours sign-ins, capped at possible." },
    { kind: "new", name: "Sysmon sign-in and SAM registry checks", words: "Sysmon registry events now flag changes to Winlogon Shell or Userinit, redirected Startup folders, unnamed Run values and SAM edits outside lsass.exe." },
    { kind: "new", name: "Sysmon protection-off registry checks", words: "Sysmon registry events now flag turning off UAC, PowerShell script block logging or PowerShell constrained language mode." },
    { kind: "new", name: "Sysmon UAC-bypass registry checks", words: "Sysmon registry events now flag writes to per-user handlers and environment keys used to bypass User Account Control." },
    { kind: "new", name: "Collector 0.8.0", words: "It is the same collector as 0.5.0 to 0.7.0 with a new number, so there is no need to replace it." },
    { kind: "better", name: "Code injection from scripts and IIS", words: "Sysmon remote-thread injection findings now also include PowerShell, script hosts, mshta and IIS worker processes." },
    { kind: "better", name: "Joined command names in PowerShell", words: "PowerShell 4104 scripts that call a command name pieced together from quoted strings with & or . are now flagged." },
    { kind: "new", name: "Shells started by unusual parents", words: "Shells or script hosts started by sign-in, accessibility, Windows Update, FTP, embedded MMC or WMI writing to local ADMIN$ now get their own finding." },
    { kind: "better", name: "More Windows tools used as proxies", words: "Trawl now also flags user-folder mshta files, rundll32 OpenURL and outside .cpl files, explorer /root starting a program, msxsl and shortened netsh port forwards." },
    { kind: "new", name: "Domain restore, SID history and boot checks", words: "The Security log now flags domain restore password changes, SID history additions, lowered boot protections and anonymous computer password changes." },
    { kind: "new", name: "Web installers, exit watches and SQL blocks", words: "The Application log now flags Windows Installer packages loaded from a web address, exit watches on lsass.exe and blocked tries to run xp_cmdshell." },
    { kind: "better", name: "Fewer Windows 7 and domain alarms", words: "Template ntds.dit files in WinSxS, Windows' built-in shell32 Active Setup entry and Windows 7 Defender stops during shutdown are now set aside as ordinary." },
    { kind: "better", name: "Quieter account set-up", words: "Accounts and groups made while setting up a new domain or removing defaultuser0 on install day are marked ordinary. Default None and Users group steps stay with the account's creation." },
    { kind: "better", name: "USB drives and discs opened from", words: "Files opened from CDs, DVDs or drives that Windows Portable Devices lists as USB now show up alongside removable drives and network shares." },
    { kind: "better", name: "File wipers in Prefetch", words: "Prefetch records for Eraser, CCleaner, BleachBit and BCWipe are now listed as tools that can clear traces." },
    { kind: "new", name: "Services moved from user folders", words: "A new service set to start with Windows as SYSTEM gets its own finding when the change journal shows its program was moved out of Downloads, Temp or a user folder." },
    { kind: "better", name: "Fewer false alarms on real machines", words: "Accounts that Windows makes when it is installed, OneDrive tidying up and downloads by Windows and Chrome are now marked as ordinary, or left out." },
    { kind: "new", name: "Learn", words: "Choose Learn in the View menu for what to look for in each kind of break-in, a walk through a made-up one and a few questions." },
    { kind: "new", name: "Three more break-ins", words: "Pick another now has SQL injection on SQL Server, a Linux blog server that runs commands and an attack on an ESXi host." },
    { kind: "new", name: "Linux web servers that run commands", words: "Commands typed by a web server's own account on Linux are a finding, with every one of them listed in order." },
    { kind: "new", name: "Files sent by a command", words: "A Windows command that uploads a file with curl, PowerShell, scp or FTP is a finding, with the whole command." },
    { kind: "new", name: "What's new", words: "The button at the top right of the start page lists what has been added, improved and fixed." },
    { kind: "new", name: "One script for the AI", words: "Install-TrawlAI.ps1 or install-trawl-ai.sh gets Trawl, Ollama and a model that fits your computer. It shows the plan and asks once." },
    { kind: "better", name: "Less false certainty from small models", words: "A model on your computer can only call a claim likely with a strong record behind it. It is asked once more about strong findings it passed over." },
    { kind: "better", name: "More for a small model to go on", words: "A quick look by a model on your computer is also shown unusual records from around each finding, such as a page a file was sent to." },
    { kind: "new", name: "Qwen3.5 9B for graphics cards", words: "The AI installer picks this larger model on an NVIDIA card with 8 GB. It took under a minute a case when we tried it." },
    { kind: "better", name: "What was done in a remote session", words: "With little else to go on, that quick look also asks what was new on the machine around the latest remote sessions." },
    { kind: "new", name: "Five more break-ins to try", words: "Pick another, on the start page, has five more made-up cases, after NemesIIS, Akira, Teams calls and a poisoned npm package." },
    { kind: "new", name: "Encryption nobody has a name for", words: "Investigate says when many documents were given the same new ending within minutes, whatever the ending is." },
    { kind: "new", name: "A web server that runs commands", words: "A shell started by IIS, a database or a similar server is a finding, and so is reading a web site's machine keys." },
    { kind: "better", name: "Event logs put aside when full", words: "The older Security logs that Windows keeps under a name starting Archive are read too, the newest 40 of them." },
    { kind: "better", name: "Which account was made", words: "A finding about an account names the account that was made or changed first, and then who did it." },
    { kind: "better", name: "Names for account numbers", words: "Where the registry does not say whose an account number is, Trawl now takes the name from the event logs." },
    { kind: "fixed", name: "Group members in the AI export", words: "A person's name written the way a directory writes it (CN=…) is now swapped for a stand-in as well." },
    { kind: "fixed", name: "Copies of the sign-in process's memory", words: "Trawl said that Windows makes such a file by itself after a crash. It only does when it was set up to, in a folder named CrashDumps." },
    { kind: "fixed", name: "Dates in the made-up cases", words: "The example break-ins had ordinary files from months after the break-in. None is newer than the case now." },
    { kind: "new", name: "Collector 0.7.0", words: "It is the same collector as 0.5.0 and 0.6.0 with a new number, so there is no need to replace it." },
  ] },
  { date: "2026-12-25", collector: ["0.4.0", "0.5.0", "0.6.0"], items: [
    { kind: "new", name: "Three views of Investigate", words: "Simple tells what happened in plain words, Analyst is the time line and Expert is one table." },
    { kind: "new", name: "AI review", words: "In the copy you run yourself with analyst.py, Claude can read a case and say what it thinks happened, naming its records." },
    { kind: "new", name: "AI on your own computer", words: "The AI review can use a model run by Ollama, LM Studio or llama.cpp, so that Trawl sends nothing out." },
    { kind: "better", name: "Small local models", words: "A quick look by a model on your computer is asked one short question at a time." },
    { kind: "new", name: "AI claims in the report", words: "The case report puts an AI's claims in a part of their own, and you can untick any of them." },
    { kind: "new", name: "Made-up names are pointed out", words: "An AI claim naming a file, address or time that the AI was never shown says so beside it." },
    { kind: "new", name: "Your own Sigma rules", words: "Press Your rules on Investigate or in Settings to run Sigma rules over a case's Windows event logs." },
    { kind: "new", name: "Find a rule pack", words: "Your rules lists six free packs of Sigma rules, with who made each, its licence and where to download it." },
    { kind: "new", name: "Linux and ESXi logs", words: "Sign-ins, shell histories and ESXi's own logs are read and checked for signs of an attack." },
    { kind: "new", name: "MITRE ATT&CK", words: "Each finding gives the technique it would be a sign of, on its card, in the report and in the CSV." },
    { kind: "new", name: "ATT&CK Navigator layer", words: "The Report page saves a small file that colours those techniques in MITRE's ATT&CK Navigator." },
    { kind: "new", name: "More signs from public lists", words: "Investigate knows more ransomware, attack tools, ways back in and switched-off protection." },
    { kind: "new", name: "Remote access programs", words: "143 ordinary remote access programs are named quietly, so you can ask whether each belongs." },
    { kind: "new", name: "Bad drivers by hash", words: "A listed weak or harmful driver is found in Amcache or Sysmon records even if somebody renamed it." },
    { kind: "new", name: "Settings", words: "Switch MITRE ATT&CK and the other public lists off and on, from the start page or an open case." },
    { kind: "new", name: "Works with no internet", words: "Press Keep it on this computer, at the foot of the start page, to open Trawl offline." },
    { kind: "better", name: "A shorter start page", words: "Where to drop a file and the collector are up front, and a page says what happens to your files." },
    { kind: "better", name: "Linux wording and times", words: "Advice on Linux and ESXi names their own records, and local times are no longer called UTC." },
    { kind: "better", name: "Ordinary findings apart", words: "The report and the findings CSV list what looks ordinary apart, with the reason." },
    { kind: "fixed", name: "AI export and hyphens", words: "With names hidden, it no longer stops at an account or computer with a hyphen in its name." },
    { kind: "new", name: "Collector 0.6.0", words: "It is the same collector as 0.5.0 with a new number, so there is no need to replace it." },
    { kind: "new", name: "The collector asks you", words: "Started without switches, it asks what to collect, from which drives and where to save." },
    { kind: "new", name: "Several drives", words: "The collector can take every disk in the computer, or the ones you name, with a zip for each." },
    { kind: "new", name: "Older servers", words: "The collector has programs for Windows Server 2008 to 2012 R2, not yet tried on a real one, and its script runs on PowerShell 2.0." },
    { kind: "new", name: "Still set to run, as a CSV", words: "Beside the zip the collector writes a CSV of everything set to start by itself, and the website opens it." },
    { kind: "better", name: "Safe Mode", words: "The collector works around services that are off in Safe Mode, and notes that the machine was in it." },
    { kind: "fixed", name: "Who was signed in", words: "The 32-bit collector on 64-bit Windows now records who was signed in." },
  ] },
  { date: "2026-12-24", collector: "0.3.0", items: [
    { kind: "new", name: "Trawl DFIR Kit", words: "The forensic tools are a site of their own; Trawl PII Check is the one for personal data only." },
    { kind: "new", name: "The collector is published", words: "Download it from the start page to gather a Windows machine's records into one zip." },
    { kind: "new", name: "Still set to run", words: "The collector and the Evidence page list what starts by itself and looks out of place." },
    { kind: "new", name: "More from servers", words: "The collector also takes DHCP, DNS, SQL Server, Veeam and Exchange command logs, among others." },
    { kind: "new", name: "Server access logs", words: "Windows Server's access logs show which account used the server, from which address." },
    { kind: "new", name: "Web server logs", words: "IIS, Apache, nginx, Tomcat and Exchange logs are read for web shells and attacks." },
    { kind: "new", name: "More remote tool logs", words: "The logs of many more remote control and tunnelling tools are read." },
    { kind: "new", name: "Toolkit", words: "Each kind of record opens as a tool of its own, with search, filters and saving, on a shared line of days." },
    { kind: "new", name: "Open any collected file", words: "In the Toolkit, step through a registry hive, read an event log whole or open a browser database." },
    { kind: "new", name: "Field notes", words: "The Toolkit has Joseph Williams' JWDFIR field notes and a look-up for event codes and logon types." },
    { kind: "new", name: "Signs from the field notes", words: "Investigate looks for stolen passwords, moves to other machines, ways back in and covering up." },
    { kind: "new", name: "AI export", words: "On the Report page, save the case as plain text for an AI assistant, with names hidden." },
    { kind: "new", name: "Archives inside archives", words: "A collection zipped a second time by Windows, and a UAC .tar.gz, open as they are." },
    { kind: "new", name: "Choose the dates", words: "Keep Investigate to the last 7, 30 or 90 days, or to dates of your own." },
    { kind: "new", name: "Relevant and not relevant", words: "Mark a finding either way, with a note; the findings CSV and the website's report follow your marks." },
    { kind: "new", name: "Save review", words: "Save your ticks, marks and notes to a small file, and load it again here or on another computer." },
    { kind: "new", name: "Opened before", words: "The start page lists the last ten things you opened, for seven days." },
    { kind: "new", name: "Clear what Trawl keeps", words: "See and delete what is kept on your computer, from the start page or the Help menu." },
    { kind: "new", name: "First visit tutorial", words: "How it works shows the five steps on a made-up break-in." },
    { kind: "new", name: "Light, dark and shades", words: "A button at the top goes between light and four dark shades." },
    { kind: "new", name: "Home button", words: "Press Home or the logo to get back to the start page without closing what is open." },
    { kind: "better", name: "Large drives", words: "The progress bar keeps moving while names are checked, and the page says how much memory is needed." },
    { kind: "better", name: "Narrow screens", words: "The title bar and the Investigate options take less room on a phone." },
    { kind: "fixed", name: "Offline copies", words: "They open again; a copy that would not open has to be downloaded again." },
    { kind: "fixed", name: "Firewall event log", words: "It was never opened because of its file name, and now it is read." },
  ] },
  { date: "2026-12-23", items: [
    { kind: "new", name: "Investigate", words: "Signs of an intrusion on one time line, with what each does and does not show, and a checklist." },
    { kind: "new", name: "Evidence from a collection", words: "Drop in a zip or folder, and its change journal, Prefetch and Recycle Bin are read." },
    { kind: "new", name: "More kinds of evidence", words: "Registry, event logs, SRUM, shortcuts, tasks, PowerShell and browser history and tool logs are read." },
    { kind: "new", name: "One story for each finding", words: "A finding shows what happened in order, and which questions are still open." },
    { kind: "new", name: "Report", words: "Save a case report, a time line and the findings from the browser." },
    { kind: "new", name: "Explanations", words: "The ? beside a kind of record says what it shows, what it cannot and how to check it yourself." },
    { kind: "new", name: "Made-up break-ins", words: "Try seven of them from the start page, with no files of your own." },
    { kind: "better", name: "Time line zoom", words: "Zoom from years down to a single minute." },
    { kind: "new", name: "Country rules", words: "Tick the countries whose records could be there; twelve are built in, and only the UK is on at first." },
    { kind: "new", name: "Score weights", words: "In the local app, change how the score is worked out and see why it is what it is." },
    { kind: "new", name: "What is likely in a folder", words: "A folder's details show how likely each type of record is, and what its files may hold." },
    { kind: "new", name: "Confidence bar", words: "A slider in Triage leaves out weak matches, and each match says why it scored what it did." },
    { kind: "new", name: "File type and group filters", words: "Narrow search results to one kind of file or one kind of personal data." },
    { kind: "new", name: "What counts as High or Low", words: "The Help menu lists every rule and the words it looks for." },
    { kind: "new", name: "Offline copy", words: "Download a listing's results as one HTML file that opens with no server or internet." },
    { kind: "new", name: "Tour and guide", words: "The Help menu walks you through the page, or explains it in writing." },
    { kind: "better", name: "Folders and side panels", words: "Lists show the whole folder path, and both side panels can be closed." },
    { kind: "better", name: "The name is Trawl", words: "JSON Export Browser was renamed, as it now reads many kinds of list." },
    { kind: "fixed", name: "Chainsaw CSV", words: "A Chainsaw $MFT CSV now lists the files themselves, not many empty rows." },
    { kind: "fixed", name: "Type filter in the local app", words: "A slow reply can no longer show one file type's files under another's heading." },
  ] },
  { date: "2026-12-22", items: [
    { kind: "new", name: "Website", words: "Open a file list or a raw $MFT in the browser; it is read in the tab and not uploaded." },
    { kind: "new", name: "Whole-drive listings", words: "Triage millions of files from MFTECmd, CSV, dir output, a text list or JSON." },
    { kind: "new", name: "File browser", words: "Folders, list and tiles, with Bubbles, Blocks, Dots, Years and Types views." },
    { kind: "new", name: "Choose folders and record decisions", words: "Untick folders to leave them out, download CSVs, and in the local app keep a log of decisions." },
    { kind: "new", name: "UK personal data rules", words: "Payroll, HR, tax, health, motor trade and finance words, and names of people and vehicles." },
    { kind: "new", name: "Listing commands", words: "Copy one command to make a file list without opening any file." },
    { kind: "new", name: "Access key", words: "The local app can ask for a shared key when others can reach it." },
  ] },
  { date: "2026-04-27", items: [
    { kind: "new", name: "Local app", words: "Import JSON file lists, browse them as a tree and see which names point to personal data." },
    { kind: "new", name: "Compare and search", words: "In the local app, compare two imports and search across all of them." },
    { kind: "new", name: "Your own rules for names", words: "In the local app's Settings, add, change or switch off the words it looks for." },
    { kind: "new", name: "Local folder import", words: "Make and import a list of a folder, and all below it, from the local app." },
    { kind: "new", name: "Deep scan", words: "The local app can also look inside small text files and at the names in a zip." },
    { kind: "new", name: "Trash", words: "A deleted import goes to Trash, from where it can be restored." },
    { kind: "new", name: "Updates from Settings", words: "A copy made with git can check for a new version and apply it." },
  ] },
];

// The button and the box. Only the start page has the header they go in.
(() => {
  const KEY = "trawl-dfir-news-seen";
  const NEWS = window.TRAWL_NEWS;
  const MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
  const KINDS = { new: "New", better: "Better", fixed: "Fixed" };
  const newest = `${NEWS[0].date} ${NEWS[0].items.length}`;
  let looked = false; // storage may be off, and then this page still remembers

  // Is there anything newer than the newest entry this browser has seen?
  const fresh = () => {
    if (looked) return false;
    let seen = "";
    try { seen = localStorage.getItem(KEY) || ""; } catch { /* storage is off */ }
    const [date = "", count = "0"] = seen.split(" ");
    return NEWS[0].date > date || (NEWS[0].date === date && NEWS[0].items.length > Number(count));
  };
  const see = () => {
    looked = true;
    try { localStorage.setItem(KEY, newest); } catch { /* storage is off */ }
  };

  const make = (tag, props = {}, ...kids) => {
    const node = Object.assign(document.createElement(tag), props);
    node.append(...kids);
    return node;
  };
  const megaphone = () => {
    const SVG = "http://www.w3.org/2000/svg", icon = document.createElementNS(SVG, "svg"), path = document.createElementNS(SVG, "path");
    icon.setAttribute("viewBox", "0 0 24 24");
    icon.setAttribute("class", "icon");
    icon.setAttribute("aria-hidden", "true");
    path.setAttribute("d", "M4 9.5h3.5L18 4.5v14L7.5 14H4zM7.5 14L9 20h3l-1.5-5M21 9v5");
    icon.append(path);
    return icon;
  };

  const day = (date) => { const [y, m, d] = date.split("-").map(Number); return `${d} ${MONTHS[m - 1]} ${y}`; };
  const collectors = (made) => {
    const list = [].concat(made || []);
    if (!list.length) return "";
    return "Collector " + (list.length > 1 ? list.slice(0, -1).join(", ") + " and " + list.at(-1) : list[0]);
  };
  const lines = (items) => make("ul", {}, ...items.map((item) => make("li", {},
    make("span", { className: "news-kind news-" + item.kind, textContent: KINDS[item.kind] }),
    make("span", {}, make("b", { textContent: item.name }), item.words))));
  const heading = (tag, entry, ...more) => make(tag, {}, make("span", { className: "news-date", textContent: day(entry.date) }),
    ...[collectors(entry.collector)].filter(Boolean).map((words) => make("span", { className: "news-note", textContent: words })), ...more);

  // The newest two dates are open; the older ones are folded away.
  function show(button) {
    const list = make("div", { className: "news-list" }, ...NEWS.map((entry, i) => i < 2
      ? make("section", {}, heading("h3", entry), lines(entry.items))
      : make("details", {}, heading("summary", entry, make("span", { className: "news-note", textContent: `${entry.items.length} changes` })), lines(entry.items))));
    const box = make("dialog", { className: "story news" });
    const close = make("button", { type: "button", className: "main-button", textContent: "Close", onclick: () => box.close() });
    box.setAttribute("aria-label", "What's new");
    box.append(make("h2", { textContent: "What's new" }), list, close);
    box.addEventListener("close", () => { box.remove(); button.focus(); });
    document.body.append(box);
    box.showModal();
  }

  // look.js adds its button when the page has loaded, and was asked first, so this one ends up after it.
  addEventListener("DOMContentLoaded", () => {
    const header = document.querySelector("#start > header");
    if (!header) return;
    const dot = make("span", { className: "news-dot" }, make("span", { className: "sr", textContent: "(something new)" }));
    const button = make("button", { type: "button", id: "news", className: "news-button", title: "What's new" },
      megaphone(), make("span", { className: "news-word", textContent: "What's new" }));
    if (fresh()) button.append(dot);
    button.addEventListener("click", () => { see(); dot.remove(); show(button); });
    header.append(button);
  });
})();
