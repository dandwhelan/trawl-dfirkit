(function (root) {
  "use strict";
  // For each kind of record: plain words for the "?" card, and `more`, places to read about it and the tools that
  // open it, as [label, address]. Every address was opened and checked when it was added, but for KAPE's, whose site
  // turns automated checks away.
  root.TRAWL_LEARN = {
    sigma: {
      name: "Your own rules",
      what: "A Sigma rule is a small text file that says what an event of one kind has to hold. Trawl runs the ones you add over the case's Windows event logs.",
      why: "Rules carry what other people have learnt to look for, far more than Trawl's own checks do.",
      cannot: "A match only says the event fits the rule, which can be wrong or too wide. Finding nothing is not proof: a rule sees only what was logged and is still there, and some rules could not be run.",
      where: "The event logs of the case, C:\\Windows\\System32\\winevt\\Logs\\*.evtx",
      look: "Read the rule, its author's notes on false alarms, and the events it matched. Your rules lists the rules that could not look.",
      more: [["The Sigma format", "https://sigmahq.io/docs/basics/rules.html"], ["SigmaHQ's rules", "https://github.com/SigmaHQ/sigma"]]
    },
    threatlists: {
      name: "Your threat lists",
      what: "Addresses, sites and file hashes that somebody met in a break-in or calls bad. Trawl holds the lists you add against everything the records of the case name.",
      why: "Somebody else may have seen the same intruder. One address that is in a report can tell you who it was, and what they usually do next.",
      cannot: "A match is only as good as the list. Addresses change hands, and one site can hold the pages of thousands of people. No match proves nothing: a list has only what others met.",
      where: "Wherever you downloaded it. Trawl comes with none, and reads yours inside this tab",
      look: "Read what the list says of the entry and the report it is from. Then look at what this machine did at that time.",
      more: [["CISA's advisories, each with a list", "https://www.cisa.gov/news-events/cybersecurity-advisories"], ["What STIX is", "https://oasis-open.github.io/cti-documentation/stix/intro.html"], ["MISP", "https://www.misp-project.org/"]]
    },
    indicators: {
      name: "Addresses, sites and hashes",
      what: "What the records of this case name that can also be looked for on another machine: internet addresses, sites, web and email addresses, and file hashes.",
      why: "If one of them belongs to an intruder, any other machine that has it is a machine to look at.",
      cannot: "That it is bad. Most of what is here is everyday, which is why each says the strongest finding that names it.",
      where: "Every log, history and hive that was read. Private addresses are left out. Names of your own network are listed, and are never in what you share",
      look: "Look one up on the sites its row links to. They see what you look up, so think first if the intruder may be watching.",
      more: [["The Traffic Light Protocol: who may see what you share", "https://www.first.org/tlp/"], ["Hunting in Microsoft Defender", "https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-overview"]]
    },
    holes: {
      name: "Holes that attackers use",
      what: "The version of a program, held against a short list of versions that have a known hole. Each hole on it is in CISA's catalogue of those that attackers have used for real.",
      why: "A program that is reached from the internet and has such a hole is a likely way in.",
      cannot: "That anybody used it here. Some makers mend a hole and leave the version as it was, and a setting can have closed it.",
      where: "The list of installed programs in the SOFTWARE hive",
      look: "Open the CVE's page for the versions it is in, and the maker's page for the one that mends it. Then look for what the program did after the hole became known.",
      more: [["CISA's catalogue", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"], ["The National Vulnerability Database", "https://nvd.nist.gov/"]]
    },
    stages: {
      name: "How far it got",
      what: "The findings, sorted by what each would be if an intruder did it, in the order MITRE's ATT&CK puts the steps of a break-in.",
      why: "It shows at a glance whether somebody only got in, or went on to passwords, other machines and taking data out.",
      cannot: "That there was an intruder: an administrator's work falls in the same places. A gap only means that nothing was found there. Its records may not have been collected, or may have been deleted.",
      where: "Made from the findings marked Look at first or Worth a look, without those that look ordinary. Each kind of finding is at one stage only",
      look: "Press a stage to see its findings in Investigate. For a gap, see on Evidence which records are missing.",
      more: [["ATT&CK's tactics", "https://attack.mitre.org/tactics/enterprise/"]]
    },
    collection: {
      name: "Triage collection",
      what: "A triage collection is a bundle of the most useful files copied from a Windows machine by a tool such as KAPE, CyLR or Velociraptor.",
      why: "It answers what was on the machine at the time of collection, without waiting for a copy of the whole drive. You can start work within minutes.",
      cannot: "It only holds what the tool was told to collect. If something is missing here, it may still be on the machine.",
      where: "Wherever the person collecting saved it, often as a zip file",
      look: "Open the zip and browse the folders yourself, or read the tool's own log. Check the machine name, when the collection ran and whether any files failed to copy.",
      more: [["KAPE", "https://www.kroll.com/en/services/cyber/incident-response-recovery/kroll-artifact-parser-and-extractor-kape"], ["CyLR", "https://github.com/orlikoski/CyLR"], ["Velociraptor", "https://docs.velociraptor.app/"]]
    },
    mft: {
      name: "File list ($MFT)",
      what: "The $MFT is the drive's own list of every file and folder on it, with names, sizes and times.",
      why: "It shows what files exist and where, even when you do not have the files themselves. It can also still describe some deleted files.",
      cannot: "A deleted file's entry can be reused at any time, so its absence proves little. It does not say who created or opened a file.",
      where: "C:\\$MFT",
      look: "Parse it with Eric Zimmerman's MFTECmd and open the result in Timeline Explorer. First filter on the folder and time you care about.",
      more: [["MFTECmd", "https://github.com/EricZimmerman/MFTECmd"], ["Timeline Explorer (on the tools page)", "https://ericzimmerman.github.io/"], ["The NTFS format", "https://github.com/libyal/libfsntfs/blob/main/documentation/New%20Technologies%20File%20System%20(NTFS).asciidoc"]]
    },
    bodyfile: {
      name: "File list (bodyfile)",
      what: "A bodyfile is a text list of every file on a Linux or ESXi machine, one on each line, with its size, owner and times. UAC writes one as it collects.",
      why: "It shows what files exist and where, even when you do not have the files themselves.",
      cannot: "Files that were already deleted are not in it. Anyone who controls the machine can change a file's times, all but the one called changed (ctime).",
      where: "bodyfile/bodyfile.txt in a UAC collection",
      look: "On the machine itself, stat shows the times of one file. From The Sleuth Kit, mactime -b bodyfile.txt -d puts the whole list in time order.",
      more: [["UAC", "https://github.com/tclahr/uac"], ["mactime", "https://wiki.sleuthkit.org/index.php?title=Mactime"]]
    },
    timestamps: {
      name: "File timestamps",
      what: "Each file has a created, modified, accessed and record changed time, and the $MFT usually holds two sets of them.",
      why: "They help you work out when a file arrived and when it changed. Comparing the two sets can expose a time that someone has faked.",
      cannot: "Programs can set the visible set to any value, and a copied file gets a new created time but keeps its old modified time. Accessed times are often not kept up to date.",
      where: "Inside C:\\$MFT, in the $STANDARD_INFORMATION and $FILE_NAME parts of each entry",
      look: "Run MFTECmd and compare the columns ending 0x10 (the set you normally see) with those ending 0x30 (the file name set). First check for a created time that is earlier in 0x10 than in 0x30.",
      more: [["MFTECmd", "https://github.com/EricZimmerman/MFTECmd"], ["The NTFS format", "https://github.com/libyal/libfsntfs/blob/main/documentation/New%20Technologies%20File%20System%20(NTFS).asciidoc"]]
    },
    journal: {
      name: "Change journal ($J)",
      what: "The change journal, called $J, is a running record that Windows keeps of files being created, renamed, changed and deleted.",
      why: "It shows what happened to a file over time, including files that no longer exist. It can reveal a rename or deletion that nothing else recorded.",
      cannot: "It has a size limit, so old entries are thrown away, sometimes within days on a busy machine. It does not record what changed inside a file or who did it.",
      where: "C:\\$Extend\\$UsnJrnl:$J",
      look: "Parse it with MFTECmd and search Timeline Explorer for the file name. Check the oldest entry first, so you know how far back it goes.",
      more: [["MFTECmd", "https://github.com/EricZimmerman/MFTECmd"], ["Change journals, by Microsoft", "https://learn.microsoft.com/en-us/windows/win32/fileio/change-journals"]]
    },
    prefetch: {
      name: "Prefetch",
      what: "Prefetch files are small notes Windows makes to help programs start faster.",
      why: "They show that a program ran, how many times and when it last ran. Windows 8 and later keep up to eight recent run times.",
      cannot: "Prefetch is usually off on Windows Server, and old files are removed to make room. It does not say who ran the program.",
      where: "C:\\Windows\\Prefetch\\*.pf",
      look: "Parse the folder with Eric Zimmerman's PECmd. First check the run times and the folder the program ran from.",
      more: [["PECmd", "https://github.com/EricZimmerman/PECmd"], ["Prefetch, on ForensicsWiki", "https://forensics.wiki/prefetch/"], ["The Prefetch format", "https://github.com/libyal/libscca/blob/main/documentation/Windows%20Prefetch%20File%20(PF)%20format.asciidoc"]]
    },
    bin: {
      name: "Recycle Bin records",
      what: "When a file goes to the Recycle Bin, Windows stores its contents in a $R file and its details in a matching $I file.",
      why: "The $I file gives the original path, size and time of deletion. The folder it sits in shows which account's bin it went to.",
      cannot: "Deleting with Shift and Delete, or from a command line, normally skips the bin. An emptied bin may leave nothing here.",
      where: "C:\\$Recycle.Bin\\<user SID>\\",
      look: "Read the $I files with Eric Zimmerman's RBCmd. First check the original path, then see whether the matching $R file is still there.",
      more: [["RBCmd", "https://github.com/EricZimmerman/RBCmd"]]
    },
    registry: {
      name: "Registry hives",
      what: "The registry is where Windows and programs keep their settings, saved on disk in files called hives.",
      why: "It records how the machine was set up and much of what users did on it. Each key (a kind of folder) also has a time it was last written.",
      cannot: "The last write time covers the whole key, not one value inside it. Recent changes may still sit in separate .LOG files beside the hive.",
      where: "C:\\Windows\\System32\\config\\ and C:\\Users\\<name>\\NTUSER.DAT",
      look: "Open a hive in Eric Zimmerman's Registry Explorer. Say yes to replaying the .LOG files if it asks, so you see the latest changes.",
      more: [["Registry Explorer (on the tools page)", "https://ericzimmerman.github.io/"], ["RECmd", "https://github.com/EricZimmerman/RECmd"], ["The registry, on ForensicsWiki", "https://forensics.wiki/windows_registry/"], ["The registry file format", "https://github.com/libyal/libregf/blob/main/documentation/Windows%20NT%20Registry%20File%20(REGF)%20format.asciidoc"]]
    },
    services: {
      name: "Windows services",
      what: "Services are programs that Windows runs in the background, often with no one signed in, and they are listed in the SYSTEM hive.",
      why: "Intruders add or change services to keep access or to run with high rights. The list shows what each one runs and how it starts.",
      cannot: "It does not prove a service ever ran. The key's last write time may not be when the service was installed.",
      where: "HKLM\\SYSTEM\\CurrentControlSet\\Services (named ControlSet001 or similar in a saved hive)",
      look: "Open the SYSTEM hive in Registry Explorer and go to Services. First check for an ImagePath (the program it runs) in an unusual folder.",
      more: [["Registry Explorer (on the tools page)", "https://ericzimmerman.github.io/"], ["RECmd", "https://github.com/EricZimmerman/RECmd"]]
    },
    autostart: {
      name: "Autostart entries",
      what: "These are settings that make a program start by itself, such as the Run keys and the Startup folders.",
      why: "They show what will come back after a restart or sign-in, which is how many intruders stay on a machine.",
      cannot: "There are many other places to hide an autostart, so a clean Run key does not mean a clean machine. An entry does not prove the program ran.",
      where: "HKLM and HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
      look: "Use Registry Explorer or RECmd to read the Run and RunOnce keys for the machine and each user. First check for programs in AppData, Temp or Public folders.",
      more: [["Registry Explorer (on the tools page)", "https://ericzimmerman.github.io/"], ["RECmd", "https://github.com/EricZimmerman/RECmd"]]
    },
    usb: {
      name: "USB storage history",
      what: "Windows keeps a record in the registry, called USBSTOR, of USB storage devices that have been plugged in.",
      why: "It shows which drives have been connected, often with a serial number you can match to a real device.",
      cannot: "It does not show what was copied to or from the drive. Phones and some newer drives may not appear here.",
      where: "HKLM\\SYSTEM\\CurrentControlSet\\Enum\\USBSTOR",
      look: "Open the SYSTEM hive in Registry Explorer and go to USBSTOR. Note each serial number, then search for it in C:\\Windows\\INF\\setupapi.dev.log to find when it was first set up.",
      more: [["Registry Explorer (on the tools page)", "https://ericzimmerman.github.io/"], ["SetupAPI text logs, by Microsoft", "https://learn.microsoft.com/en-us/windows-hardware/drivers/install/setupapi-text-logs"]]
    },
    userassist: {
      name: "UserAssist",
      what: "UserAssist is a per-user registry record of programs started through the Windows desktop, such as from the Start menu or by double clicking.",
      why: "It ties a program to a particular account, with a run count and last run time.",
      cannot: "It generally misses programs run from a command line, by services or by scheduled tasks. The counts are not always exact.",
      where: "NTUSER.DAT under Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist",
      look: "Open the user's NTUSER.DAT in Registry Explorer, which decodes the scrambled names for you. First sort by last run time.",
      more: [["Registry Explorer (on the tools page)", "https://ericzimmerman.github.io/"]]
    },
    bam: {
      name: "BAM",
      what: "The Background Activity Moderator is a part of Windows 10 and later that notes when each user's programs last ran.",
      why: "It gives a program's full path, the account's ID and a last run time in one place.",
      cannot: "It only keeps recent entries and only the last run of each. It can miss programs run from USB drives or network shares.",
      where: "HKLM\\SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings",
      look: "Open the SYSTEM hive in Registry Explorer and find the bam key. First match each SID (account ID number) to a user name.",
      more: [["Registry Explorer (on the tools page)", "https://ericzimmerman.github.io/"], ["RECmd", "https://github.com/EricZimmerman/RECmd"]]
    },
    shimcache: {
      name: "ShimCache",
      what: "ShimCache, also called AppCompatCache, is a list Windows keeps to check whether programs need help running on this version.",
      why: "It can show that a program file was present at a certain path, even after the file has been deleted.",
      cannot: "It does not prove a program ran, and the time shown is when the file was last modified. New entries are normally saved to disk only at shutdown or restart.",
      where: "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCompatCache",
      look: "Parse the SYSTEM hive with Eric Zimmerman's AppCompatCacheParser. First search for odd folders and file names, and do not read the time as a run time.",
      more: [["AppCompatCacheParser", "https://github.com/EricZimmerman/AppCompatCacheParser"]]
    },
    amcache: {
      name: "Amcache",
      what: "Amcache is a registry file where Windows keeps an inventory of programs and drivers it has come across.",
      why: "It often holds a file's SHA1 hash (a digital fingerprint), so you can identify a program even after it has gone.",
      cannot: "An entry on its own does not prove the program ran. For very large files the hash covers only the first part, so it may not match.",
      where: "C:\\Windows\\AppCompat\\Programs\\Amcache.hve",
      look: "Parse it with Eric Zimmerman's AmcacheParser. First check unfamiliar programs, then search for their hashes in a threat intelligence service.",
      more: [["AmcacheParser", "https://github.com/EricZimmerman/AmcacheParser"]]
    },
    mru: {
      name: "Recent item lists",
      what: "Windows and Office keep lists of things a person recently typed or opened, often called MRU (most recently used) lists.",
      why: "They show what a particular user typed into the Run box or address bar, and which documents they opened.",
      cannot: "Most entries have no time of their own, and the key's last write time usually only helps with the newest one. Lists are short and can be cleared.",
      where: "NTUSER.DAT: RunMRU, TypedPaths and RecentDocs under Explorer, and the Office keys",
      look: "Open the user's NTUSER.DAT in Registry Explorer. First read RunMRU and TypedPaths for commands and network paths.",
      more: [["Registry Explorer (on the tools page)", "https://ericzimmerman.github.io/"], ["RECmd", "https://github.com/EricZimmerman/RECmd"]]
    },
    "rdp-out": {
      name: "Outbound RDP history",
      what: "The Terminal Server Client keys record machines that a user connected to from this one with Remote Desktop.",
      why: "They show where someone went next, which helps you trace movement across a network.",
      cannot: "They only cover the built-in Windows client and do not give a full history of each visit. A user can delete the entries.",
      where: "NTUSER.DAT under Software\\Microsoft\\Terminal Server Client",
      look: "Open each user's NTUSER.DAT in Registry Explorer and read the Servers and Default keys. First check for machines this user has no reason to visit.",
      more: [["Registry Explorer (on the tools page)", "https://ericzimmerman.github.io/"]]
    },
    shares: {
      name: "Network share history",
      what: "The MountPoints2 key records drives and network shares (folders on other computers) that a user has connected to.",
      why: "It shows which shared folders a particular account reached from this machine.",
      cannot: "It does not show which files were opened or copied there. Its times can be updated for reasons other than first use.",
      where: "NTUSER.DAT under Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2",
      look: "Open the user's NTUSER.DAT in Registry Explorer and look for names starting with ##. First check for admin shares such as C$.",
      more: [["Registry Explorer (on the tools page)", "https://ericzimmerman.github.io/"]]
    },
    accounts: {
      name: "Local accounts",
      what: "The SAM hive holds the list of user accounts that exist on this machine itself.",
      why: "It shows accounts that may have been added for later access, with details such as last sign-in and password change times.",
      cannot: "It does not list domain accounts (ones managed by a central server). A deleted account will not appear in the current list.",
      where: "C:\\Windows\\System32\\config\\SAM",
      look: "Open the SAM hive in Registry Explorer and go to the Users key. First check for new or unfamiliar names, then see who is in the Administrators group.",
      more: [["Registry Explorer (on the tools page)", "https://ericzimmerman.github.io/"]]
    },
    logs: {
      name: "Event logs",
      what: "Event logs are Windows' diary of things that happen, such as sign-ins, errors and new services.",
      why: "They give a time and details for each event, often including the account involved.",
      cannot: "Logs have a size limit, so new events push out old ones, and they can be cleared. Many useful events are only recorded if auditing is turned on.",
      where: "C:\\Windows\\System32\\winevt\\Logs\\*.evtx. A log saved under another name is known by what is in it. ForwardedEvents.evtx has the events that other computers sent to this one",
      look: "Open a log in Windows' Event Viewer, or parse the folder with Eric Zimmerman's EvtxECmd. First check the oldest and newest event, so you know the period covered.",
      more: [["EvtxECmd", "https://github.com/EricZimmerman/evtx"], ["Event logs, on ForensicsWiki", "https://forensics.wiki/windows_xml_event_log_%28evtx%29/"], ["The event log format", "https://github.com/libyal/libevtx/blob/main/documentation/Windows%20XML%20Event%20Log%20(EVTX).asciidoc"]]
    },
    logon: {
      name: "Sign-in events",
      what: "Event 4624 records a successful sign-in and 4625 a failed one, each with a type number saying how it happened.",
      why: "They show which account signed in, when, and often from where. Type 2 is at the keyboard, 3 over the network and 10 through Remote Desktop.",
      cannot: "Most are routine activity by Windows itself, so a large count means little on its own. The source address is sometimes blank.",
      where: "C:\\Windows\\System32\\winevt\\Logs\\Security.evtx",
      look: "Filter for 4624 and 4625 in Event Viewer or with EvtxECmd. First check the type, the account and the source address together.",
      more: [["Event 4624, by Microsoft", "https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624"], ["EvtxECmd", "https://github.com/EricZimmerman/evtx"]]
    },
    "rdp-in": {
      name: "Inbound RDP sessions",
      what: "Two Remote Desktop logs record people connecting to this machine from elsewhere.",
      why: "LocalSessionManager events 21 to 25 follow a session from sign-in to sign-off, disconnect and reconnect, usually with the source address.",
      cannot: "Despite its wording, RemoteConnectionManager event 1149 does not by itself prove someone got as far as a desktop. Look for event 21 as well.",
      where: "The TerminalServices-LocalSessionManager and TerminalServices-RemoteConnectionManager Operational logs",
      look: "Open both logs in Event Viewer. First check event 21 for source addresses and accounts you do not expect.",
      more: [["EvtxECmd", "https://github.com/EricZimmerman/evtx"]]
    },
    "log-cleared": {
      name: "Cleared event logs",
      what: "Windows writes event 1102 when the Security log is cleared, and event 104 when the System log or certain other logs are cleared.",
      why: "Clearing logs is unusual and is a common way to hide activity. The event normally names the account that did it.",
      cannot: "It does not tell you what was removed or why. Logs can also be damaged or stopped in ways that leave neither event.",
      where: "Security.evtx for 1102 and System.evtx for 104, in C:\\Windows\\System32\\winevt\\Logs\\",
      look: "Search both logs in Event Viewer for these numbers. First check the account and what else happened just before.",
      more: [["EvtxECmd", "https://github.com/EricZimmerman/evtx"]]
    },
    "service-installed": {
      name: "Service install events",
      what: "Event 7045 in the System log, and 4697 in the Security log, record a new service being installed.",
      why: "They give the time of installation and the program the service runs, which the registry may not.",
      cannot: "Event 4697 only appears if the right auditing is turned on. Many installs are normal software and updates.",
      where: "System.evtx and Security.evtx in C:\\Windows\\System32\\winevt\\Logs\\",
      look: "Filter for 7045 in Event Viewer or with EvtxECmd. First check for random looking names and commands that start cmd or PowerShell.",
      more: [["EvtxECmd", "https://github.com/EricZimmerman/evtx"]]
    },
    process: {
      name: "Process creation events",
      what: "Event 4688, and event 1 from the free Sysmon tool, record each program as it starts.",
      why: "They show what started what, under which account and often with the full command typed.",
      cannot: "Event 4688 is off by default and needs a further setting to include the command. Sysmon records nothing unless someone installed it beforehand.",
      where: "Security.evtx and the Microsoft-Windows-Sysmon Operational log",
      look: "Parse the logs with EvtxECmd and view them in Timeline Explorer. First check the parent program, such as an Office application starting PowerShell.",
      more: [["Sysmon, from Microsoft", "https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon"], ["EvtxECmd", "https://github.com/EricZimmerman/evtx"]]
    },
    powershell: {
      name: "PowerShell history",
      what: "PowerShell, Windows' scripting tool, can log the code it runs as event 4104 and keeps a text file of typed commands.",
      why: "These can show exactly what commands an intruder used.",
      cannot: "Full script logging is off by default, though some suspicious code is logged anyway. The history file has no times and can be edited or deleted.",
      where: "%APPDATA%\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt and the PowerShell Operational log",
      look: "Open the history file in Notepad for each user, then filter for 4104 in Event Viewer. First check for downloads and long scrambled text.",
      more: [["PowerShell logging, by Microsoft", "https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows"], ["EvtxECmd", "https://github.com/EricZimmerman/evtx"]]
    },
    defender: {
      name: "Defender events",
      what: "Microsoft Defender, the antivirus built into Windows, logs what it detects and changes to its settings.",
      why: "It shows threats found, protection being turned off and folders excluded from scanning.",
      cannot: "A detection does not mean the threat was stopped, and silence does not mean the machine is clean. Other antivirus products keep their own records.",
      where: "The Microsoft-Windows-Windows Defender Operational log, and one file for each detection in C:\\ProgramData\\Microsoft\\Windows Defender\\Scans\\History\\Service\\DetectionHistory",
      look: "Open the log in Event Viewer. First check 1116 (detected), 1117 (action taken), 5001 (real-time protection off) and 5007 (setting changed).",
      more: [["Defender event numbers, by Microsoft", "https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus"]]
    },
    srum: {
      name: "SRUM",
      what: "The System Resource Usage Monitor is a database where Windows records what programs used, including how much data each sent and received.",
      why: "It can show how much data a program sent out, hour by hour, for roughly the last 30 to 60 days. This helps when you suspect data was taken.",
      cannot: "It does not say where the data went or which files were in it. The time on a record is when it was written, usually at the end of the hour.",
      where: "C:\\Windows\\System32\\sru\\SRUDB.dat",
      look: "Parse it with Eric Zimmerman's SrumECmd, giving it the SOFTWARE hive too. First sort the network results by bytes sent.",
      more: [["SrumECmd", "https://github.com/EricZimmerman/Srum"], ["The ESE database format", "https://github.com/libyal/libesedb/blob/main/documentation/Extensible%20Storage%20Engine%20(ESE)%20Database%20File%20(EDB)%20format.asciidoc"]]
    },
    links: {
      name: "Shortcuts",
      what: "Windows often creates a small shortcut file, ending in .lnk, when a user opens a document or folder.",
      why: "It can show the path of a file a user opened, even if the file or the drive it was on has gone.",
      cannot: "Not every opening creates one, and a newer file of the same name can overwrite it. Users can delete them.",
      where: "C:\\Users\\<name>\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\",
      look: "Parse the folder with Eric Zimmerman's LECmd. First check for targets on USB drives or network shares.",
      more: [["LECmd", "https://github.com/EricZimmerman/LECmd"], ["Shortcuts, on ForensicsWiki", "https://forensics.wiki/lnk/"], ["The shortcut format", "https://github.com/libyal/liblnk/blob/main/documentation/Windows%20Shortcut%20File%20(LNK)%20format.asciidoc"]]
    },
    jumplists: {
      name: "Jump Lists",
      what: "Jump Lists are the recent file menus you see when you right click a program on the taskbar, saved as files.",
      why: "They link opened files to the program that opened them, often with more history than shortcut files.",
      cannot: "Not every program uses them, and the program is named only by a code. Entries can be cleared.",
      where: "AutomaticDestinations and CustomDestinations inside each user's Windows\\Recent folder",
      look: "Parse them with Eric Zimmerman's JLECmd. First check which program each list belongs to, then read its most recent files.",
      more: [["JLECmd", "https://github.com/EricZimmerman/JLECmd"], ["Jump lists, on ForensicsWiki", "https://forensics.wiki/jump_lists/"], ["The jump list format", "https://github.com/libyal/dtformats/blob/main/documentation/Jump%20lists%20format.asciidoc"]]
    },
    tasks: {
      name: "Scheduled tasks",
      what: "Scheduled tasks are instructions for Windows to run a program at a set time or when something happens.",
      why: "Intruders use them to run code again and again. Each task file shows what runs, when and as which account.",
      cannot: "The file does not prove the task ever ran, and the author and date written inside it can be faked. A deleted task leaves no file here.",
      where: "C:\\Windows\\System32\\Tasks\\",
      look: "The task files are plain XML, so open them in Notepad. First check the command being run, especially for tasks outside the Microsoft folder.",
      more: [["Task Scheduler, by Microsoft", "https://learn.microsoft.com/en-us/windows/win32/taskschd/task-scheduler-start-page"]]
    },
    browser: {
      name: "Browser history",
      what: "Chrome, Edge, Firefox and the browsers built on them (Brave, Opera, Vivaldi, Tor and others) each keep a small database of the pages a person visited and the files they downloaded. Windows keeps one too, WebCacheV01.dat: the history of Internet Explorer and the first Edge, and every file opened in File Explorer. The browser's settings file, Secure Preferences, says which extensions it has and where each came from.",
      why: "It shows where a tool came from: the download, the site it was on and the minute it arrived. It also shows visits to file sharing and paste sites. Windows' own one can name a document that was opened from a drive that is long gone.",
      cannot: "A private window leaves nothing here, and history can be cleared. A visit does not show what was typed or uploaded on the page.",
      where: "C:\\Users\\<name>\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\History (Edge is alike; Firefox keeps places.sqlite), and C:\\Users\\<name>\\AppData\\Local\\Microsoft\\Windows\\WebCache\\WebCacheV01.dat",
      look: "Copy the History file and open it with Eric Zimmerman's SQLECmd, or any SQLite viewer. First read the downloads table, then the visits just before each download. NirSoft's BrowsingHistoryView and ESEDatabaseView open WebCacheV01.dat.",
      more: [["SQLECmd", "https://github.com/EricZimmerman/SQLECmd"], ["ESEDatabaseView", "https://www.nirsoft.net/utils/ese_database_view.html"]]
    },
    extensions: {
      name: "Browser extensions",
      what: "A browser keeps a list of its extensions in its settings file: when each was added, where it came from and what it is allowed to do.",
      why: "An extension starts with the browser and can read the pages, passwords and cookies of whoever is signed in. One that did not come from the browser's store was put there by hand, by a program or by a policy.",
      cannot: "What it has done, or what is in its code. That is in the extension's own folder.",
      where: "C:\\Users\\<name>\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Secure Preferences (Edge and Brave are alike; Firefox keeps extensions.json in its profile)",
      look: "Open a copy of Secure Preferences in a text editor and look for the extension's ID under extensions, settings. On the running machine, chrome://extensions or edge://extensions shows the same list, and Load unpacked beside the ones loaded from a folder."
    },
    cloud: {
      name: "Cloud audit and sign-in logs",
      what: "Microsoft 365, Entra ID, AWS and Google Workspace each keep a record of who signed in, from where, and what was changed, read or downloaded. So do sign-in services (Okta, Auth0, Keycloak), password vaults (1Password, Bitwarden, HashiCorp Vault, CyberArk) and Kubernetes. An administrator exports it as CSV or JSON.",
      why: "A mail break-in leaves nothing on any computer. The sign-in, the mailbox rule, the mail that was read and the forwarding are only here.",
      cannot: "Who was at the keyboard. Only what was switched on is recorded, it is kept for a limited time (often 30 to 180 days), and some kinds need a paid licence.",
      where: "Microsoft Purview, Audit, Export; the Entra admin centre, Sign-in logs and Audit logs, Download; Get-InboxRule and a message trace in Exchange; the S3 bucket of a CloudTrail trail; the Google admin console, Audit and investigation; the file named by --audit-log-path on a Kubernetes control plane, or the cloud's own log of the cluster",
      look: "Sort by time, pick one account and one address, and read everything from the first sign-in that does not fit.",
      more: [["Export audit log records", "https://learn.microsoft.com/en-us/purview/audit-log-export-records"], ["Investigate with MailItemsAccessed", "https://learn.microsoft.com/en-us/purview/audit-log-investigate-accounts"]]
    },
    firewall: {
      name: "Firewall logs",
      what: "A firewall can write a line for each connection it lets through or refuses: the time, both addresses, the port and sometimes how much was sent. It also notes sign-ins to itself and changes to its settings. In the cloud, a flow log is the same thing: one line for each direction of a connection.",
      why: "It sees the network from outside each machine. It can show who came in, where data went and which machine tried to reach the others, even when the machine's own records are gone.",
      cannot: "What was inside a connection, which program or person made it, or anything its rules do not log. Many only log what they refuse.",
      where: "On the firewall, or on the log server it sends to. pfSense: /var/log/filter.log and system.log. Windows: C:\\Windows\\System32\\LogFiles\\Firewall\\pfirewall.log. Linux: kern.log or the journal. AWS: the S3 bucket or CloudWatch group of the flow log. Azure: the storage account of Network Watcher. Google: Logs Explorer",
      look: "Pick one address and read everything it did in time order. Then look for the same address in the web server, VPN and sign-in records.",
      more: [["pfSense log format", "https://docs.netgate.com/pfsense/en/latest/monitoring/logs/raw-filter-format.html"], ["Windows Firewall logging", "https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/configure-logging"]],
    },
    device: {
      name: "Settings of firewalls, routers and switches",
      what: "The settings backup or tech support file of a firewall, router or switch: its administrators, VPN accounts, rules, tunnels, scripts and version, and in some a part of its log.",
      why: "Many intruders now come in through the firewall itself. What they leave is often a new administrator, a new VPN account or a rule that lets them back in.",
      cannot: "It is how the device was set when the file was made. It seldom says who changed what or when, and code that hides in the device's memory does not show in it.",
      where: "Made from the device's own web page or command line: FortiGate, Configuration Backup or execute tac report; Cisco, show tech-support; SonicWall, Export Settings or Tech Support Report; Sophos, Import export or CTR; Palo Alto, tech support file; pfSense, Diagnostics, Backup and Restore; MikroTik, /export.",
      look: "Read the administrators and VPN accounts first and ask somebody who knows the network about each one. Then the rules from the internet. Compare with an older backup if there is one.",
      more: []
    },
    sensor: {
      name: "Sensor, proxy, mail and sign-in logs",
      what: "An intrusion sensor (Snort, Suricata, Zeek) watches the network and notes what matches its rules or every connection it sees. A web proxy notes each request, a name server each name asked for, and a mail gateway each mail it passed or stopped. A RADIUS server is what a VPN or Wi-Fi asks whether to let somebody in.",
      why: "They see the traffic from outside each machine. They can show what called out, what was fetched and where data went, even when the machine's own records are gone.",
      cannot: "Anything that did not pass the sensor, or what was inside encrypted traffic. An alert is a match to a rule and not proof of a break-in.",
      where: "On the sensor, proxy or server itself, or on the log server they send to. Suricata: /var/log/suricata/eve.json. Zeek: /opt/zeek/logs. Squid: /var/log/squid/access.log. Windows DNS: the debug log, when it is switched on. Windows NPS: C:\\Windows\\System32\\LogFiles\\IN*.log. Mail in the cloud: an export from the gateway's console",
      look: "Start with the alerts marked high. Then pick one inside machine and read everything it did around that time.",
      more: [["Suricata's eve.json", "https://docs.suricata.io/en/latest/output/eve/eve-json-format.html"], ["Zeek's logs", "https://docs.zeek.org/en/master/logs/index.html"]],
    },
    hunt: {
      name: "Results of Hayabusa, Chainsaw and THOR",
      what: "Three other tools that look for signs of an intruder with rules that many people wrote. Hayabusa and Chainsaw go through the Windows event logs. THOR also looks at files, running programs, the registry and more. Each writes down which of its rules matched, and Trawl shows what they wrote beside its own findings.",
      why: "They have thousands of rules, so they can see what Trawl does not ask about. THOR looks inside files, and Trawl goes by their names and places. Two tools that find one file in different ways are two signs. Two that read one event are only one, and Trawl says which it is.",
      cannot: "That a rule was right. Many match ordinary work, and how serious a rule is was its writer's guess. A rule that did not match proves nothing. THOR stops writing a rule for event logs down after ten matches, so its counts can be too low, and many of its times are the machine's own local time.",
      where: "Wherever the tool was told to write. Hayabusa: dfir-timeline with -o. Chainsaw: hunt with --csv or --json and --output. THOR: a file named after the machine, with _thor_ and the time in its name, in the folder it was started from",
      look: "Open the event or the file that the result names, and read the rule. Its title and number are on the finding. Then ask whether the same thing happens on a machine that nobody broke in to.",
      more: [["Hayabusa", "https://github.com/Yamato-Security/hayabusa"], ["Chainsaw", "https://github.com/WithSecureLabs/chainsaw"], ["THOR's manual", "https://thor-manual.nextron-systems.com/"]],
    },
    antivirus: {
      name: "Logs of virus protection",
      what: "A program that looks for viruses writes down what it found: the name it gives it, the file, the account, and what it did about it. In a company its console collects this from every machine and can be saved as a table.",
      why: "It often saw the intruder first. A tool that was caught on one machine says which machines to look at next, and when.",
      cannot: "What it did not know. No line about a file is no proof that the file is harmless. The times are often the machine's own local time, and old lines are dropped after some weeks.",
      where: "Symantec: C:\\ProgramData\\Symantec\\Symantec Endpoint Protection\\CurrentVersion\\Data\\Logs. Sophos: C:\\ProgramData\\Sophos. ESET: export from Tools, Log files. Malwarebytes: C:\\ProgramData\\Malwarebytes\\MBAMService. From a console: the page with threats or detections, saved as CSV or JSON.",
      look: "Sort by time and read the names. Look for the first find and for the same name on other machines. Then look for lines that say the protection was stopped or told to skip a folder.",
    },
    nas: {
      name: "Logs of a storage box (NAS or SAN)",
      what: "A storage box keeps its own logs of who signed in, what was changed in its settings and, when switched on, which files were read, written, renamed and deleted. Synology and QNAP keep them in small databases and can export them. Netgear, TrueNAS and NetApp write lines of text. A support file (Synology's debug.dat, QNAP's diagnostic file, ReadyNAS's Download Logs) packs many of them together.",
      why: "Ransomware crews and miners go after these boxes, and delete the backups and snapshots on them. The box's logs may be the only record of it.",
      cannot: "File transfer logging is often off, so no record of a file is no proof it was left alone. The logs are small and old lines are dropped. Whoever is an administrator can clear them. Times can be the box's own local time. Trawl knows the words of these logs only in part, so read the log itself too.",
      where: "Synology: Support Center, Support Services, log generation (debug.dat), or Log Center, Logs, Export. The databases are in /var/log/synolog. QNAP: System Logs or QuLog Center, export; the databases are /etc/logs/event.log and conn.log. ReadyNAS: System, Logs, Download Logs. NetApp: the audit and EMS logs in /mroot/etc/log. TrueNAS: System, Audit, export.",
      look: "Open the databases with sqlite3 or DB Browser for SQLite, on a copy. Search text logs for the account and the address.",
    },
    anylog: {
      name: "Any other log",
      what: "A text file with a time on most of its lines, written by a program Trawl has no words for. Trawl finds the times, the names, the internet addresses and the columns in it, and shows it as a table.",
      why: "The log of one odd program can be the only place that has the address or the minute that matters.",
      cannot: "What its lines mean. Trawl marks nothing in it but a long silence, so read it yourself around the times the other findings give.",
      where: "Anywhere. Ask whoever looks after the program where it writes its log",
      look: "Open it in the Toolkit, filter to the minutes around a finding, and search for the address or account you already have."
    },
    addresses: {
      name: "Internet addresses across the case",
      what: "Every internet address in the records, put together: which logs have it, how often, from when to when, and what a firewall let through or refused.",
      why: "An address that signs in to a server, shows in the web log and was let through the firewall ties three records to one visitor.",
      cannot: "Who used it. One address can be shared by a whole company, a mobile network or a VPN, and one person can use many. Logs in local time can be hours apart from those in UTC.",
      where: "Made by Trawl from the web server, firewall, cloud, storage box and other logs in the case, and the sign-ins",
      look: "Look up who the address belongs to with a whois service, on a computer that is not part of the case. Then read everything it did, in time order."
    },
    weblog: {
      name: "Web server logs",
      what: "A web server writes a line for every request: the time, the page, the address it came from and whether it worked. IIS, Apache, nginx and Tomcat each do this, and so do the services in front of a website: load balancers, Cloudflare, CloudFront and firewalls for web pages.",
      why: "When a break-in comes through a website, it starts here: the search for a way in, the page that was attacked, and each visit to a web shell left behind.",
      cannot: "What was sent to a page, in most cases, or who sat at the other address. A proxy or load balancer in front can put its own address on every line.",
      where: "C:\\inetpub\\logs\\LogFiles\\W3SVC1 for IIS, in UTC; the logs folder of Apache, nginx or Tomcat, often in local time. In the cloud: the storage the service writes its logs to, once somebody has switched them on",
      look: "Open the log in Notepad++ or load it into Excel. Pick out one address and read everything it did in order, then look for pages only that address ever asked for.",
      more: [["IIS log fields", "https://learn.microsoft.com/en-us/windows/win32/http/w3c-logging"], ["Web shells (NSA and ASD)", "https://github.com/nsacyber/Mitigating-Web-Shells"]]
    },
    "remote-tools": {
      name: "Remote control tool logs",
      what: "AnyDesk, TeamViewer and most other remote control tools write plain text logs of the sessions that came in to this machine and went out from it.",
      why: "They give the time of each session and a number or name for the other side, which the tool's maker can sometimes tie to an account.",
      cannot: "What was done in the session. The other side's number is not a person, and the logs are plain text that an intruder can delete or edit.",
      where: "C:\\ProgramData\\AnyDesk\\connection_trace.txt and ad_svc.trace; C:\\Program Files\\TeamViewer\\Connections_incoming.txt",
      look: "Open the files in Notepad. First match each session's time to the sign-ins and the files made in the minutes after it.",
      more: []
    },
    rclone: {
      name: "rclone settings",
      what: "rclone is a free tool that copies files to cloud storage. It keeps the places it was set up to copy to in a small text file, rclone.conf.",
      why: "It names where the data went: the kind of storage and often the account. Intruders use rclone a great deal to take files.",
      cannot: "What was copied, or whether a copy finished. The file also holds the passwords or keys for that storage, which Trawl never shows.",
      where: "C:\\Users\\<name>\\AppData\\Roaming\\rclone\\rclone.conf, or beside rclone.exe",
      look: "Open rclone.conf in Notepad and read each name in square brackets and its type line. Treat the file as a secret: it can open that storage.",
      more: []
    },
    ssh: {
      name: "SSH keys and known hosts",
      what: "OpenSSH keeps a list of the servers an account has connected to (known_hosts) and a list of keys allowed to sign in to this machine (authorized_keys).",
      why: "A key added to authorized_keys lets its holder back in without a password. known_hosts shows where an account went next.",
      cannot: "When a key was used. Host names in known_hosts can be stored scrambled, and then only the count is known.",
      where: "C:\\Users\\<name>\\.ssh\\ and C:\\ProgramData\\ssh\\administrators_authorized_keys",
      look: "Open the files in Notepad. First check each key's comment at the end of its line against the keys your own staff use.",
      more: []
    },
    shellbags: {
      name: "Shellbags",
      what: "Windows remembers how each folder window looked, and to do that it keeps a record of every folder a person opened in File Explorer.",
      why: "It shows folders a person browsed, including ones on network shares and USB drives, and folders that have since been deleted.",
      cannot: "Which files were opened, or that anything was copied. A folder's time is when its entry was last written, not each visit.",
      where: "UsrClass.dat under Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU",
      look: "Open the user's UsrClass.dat with Eric Zimmerman's ShellBags Explorer or SBECmd. First check for folders on other machines and removable drives.",
      more: [["SBECmd and ShellBags Explorer (on the tools page)", "https://ericzimmerman.github.io/"]]
    },
    ual: {
      name: "User Access Logging",
      what: "Windows Server keeps a database of which accounts and which addresses used its services, such as file sharing, day by day.",
      why: "It can go back two or three years, far longer than the event logs, and gives the client's address and the first and last day it was seen.",
      cannot: "What was done, or the time of day of each visit. A File Server row does not mean a file was opened: remote administration tools use the same sharing service. It exists on Windows Server only, not on desktop Windows, and is written about once a day, so the last day can be missing.",
      where: "C:\\Windows\\System32\\LogFiles\\Sum\\*.mdb",
      look: "Parse the folder with Eric Zimmerman's SumECmd. First check for addresses outside your network and accounts seen from new addresses.",
      more: [["User Access Logging, by Microsoft", "https://learn.microsoft.com/en-us/windows-server/administration/user-access-logging/get-started-with-user-access-logging"]]
    },
    directory: {
      name: "Active Directory changes",
      what: "A domain controller holds every account in the organisation. Its Security log can record each change to that directory, and each request to copy password data out of it.",
      why: "It shows an account being given more rights, a Group Policy being changed, or somebody asking for every password at once, which only another domain controller should do.",
      cannot: "Anything on a computer that is not a domain controller, or a change that auditing was not set to record. Most of it is off by default.",
      where: "Security.evtx on each domain controller: events 4662, 5136, 5137 and 4741",
      look: "Find the account that made the change, then its sign-in just before it. Ask whether that person made it."
    },
    lsass: {
      name: "Access to LSASS",
      what: "LSASS is the Windows program that checks passwords, and it keeps them, or something as good, in memory while people are signed in.",
      why: "A program that reads its memory can take the password of everyone signed in to the machine.",
      cannot: "That a password was taken. Security products and Windows itself open LSASS all day.",
      where: "Sysmon event 10, and .dmp files in the file list",
      look: "Check the program that opened it: its folder, its maker and what started it. Then treat every account signed in at the time as known to the intruder."
    },
    kerberos: {
      name: "Kerberos tickets",
      what: "In a domain, an account shows a ticket instead of its password. Domain controllers record each ticket they give out.",
      why: "One account asking for many tickets in the old RC4 kind within minutes is how passwords of service accounts are stolen, to be guessed elsewhere.",
      cannot: "That a password was guessed. Older services still use RC4 tickets for ordinary work.",
      where: "Security.evtx on each domain controller: events 4768, 4769 and 4771",
      look: "Look at which services were asked for and from which address. Change the passwords of those service accounts, and make them long."
    },
    certificates: {
      name: "Certificate services",
      what: "A Windows certificate server gives out certificates, and some of them can be used to sign in in place of a password.",
      why: "An intruder who gets one in an administrator's name keeps that access after the password is changed.",
      cannot: "What the certificate was used for. The server only records requests when its auditing is turned on.",
      where: "Security.evtx on the certificate server: events 4886 to 4900, and its settings in the registry",
      look: "Compare who asked with whose name is on the certificate. Revoke any that do not match."
    },
    "group-policy": {
      name: "Group Policy",
      what: "Group Policy sends settings, scripts and scheduled tasks from a domain controller to many computers.",
      why: "Whoever can change one policy can run a program on every computer it reaches. Ransomware is often started this way.",
      cannot: "That the computers ran it. Each keeps its own record of that.",
      where: "\\\\domain\\SYSVOL\\domain\\Policies, and events 5136 and 5137 on the domain controllers",
      look: "List what changed under Policies in the days before, and read any ScheduledTasks.xml or script."
    },
    wmi: {
      name: "WMI subscriptions",
      what: "WMI can be told to run something each time a set thing happens, such as at start-up. Such an order is called a subscription.",
      why: "It starts again after a restart and is in none of the usual start-up lists, so intruders use it to stay.",
      cannot: "That it is harmful: some makers' management tools use one too.",
      where: "Microsoft-Windows-WMI-Activity/Operational event 5861, Sysmon 19 to 21, and System32\\wbem\\Repository\\OBJECTS.DATA",
      look: "Read the command or script in it. SCM Event Log Consumer is Windows' own."
    },
    "load-points": {
      name: "Files Windows loads into itself",
      what: "Windows has settings that name extra files to load into its own programs: at start-up, as someone signs in, or whenever a program starts.",
      why: "What is loaded this way runs inside a trusted program, comes back after every restart, and is in none of the usual start-up lists.",
      cannot: "That the file is harmful, or when it was added. The time is the key's, and every setting in the key shares it.",
      where: "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa, Session Manager and Print\\Monitors, and AppInit_DLLs, Active Setup and NetSh in HKLM\\SOFTWARE",
      look: "Autoruns shows most of these, on its LSA Providers, Print Monitors, AppInit and Logon tabs. Check who signed each file that is not Microsoft's.",
      more: [["Autoruns, from Microsoft", "https://learn.microsoft.com/en-us/sysinternals/downloads/autoruns"]]
    },
    "driver-check": {
      name: "Driver checks (Code Integrity)",
      what: "Windows checks the signature of every driver before it loads it, and writes down the ones it objects to.",
      why: "Attackers bring a signed driver with a known weakness to switch off security software. This log says when one was stopped, or let through.",
      cannot: "A weak driver that is on no list loads with no record here.",
      where: "Microsoft-Windows-CodeIntegrity/Operational, events 3021 to 3023 and 3077",
      look: "Look the file's hash up on loldrivers.io. Then look for the service that was made for it: System event 7045.",
      more: [["LOLDrivers", "https://www.loldrivers.io/"]]
    },
    "driver-hash": {
      name: "Drivers known by their hash",
      what: "A SHA-1 is a fingerprint of a file's contents. Trawl compares the ones Windows wrote down for its drivers with the LOLDrivers list of drivers that attackers use.",
      why: "Renaming a file does not change its fingerprint, and changing a signed driver would break its signature. So a weak driver is found whatever it is called.",
      cannot: "That it was loaded, or misused: many on the list came with an honest program. One that is not on the list, or that no record has a fingerprint of, is not found.",
      where: "Amcache.hve, Root\\InventoryDriverBinary, and Sysmon events 1, 6, 23, 26 and 29 if it takes SHA-1",
      look: "AmcacheParser writes the drivers to a file of their own. Search for the SHA-1 on loldrivers.io, then look for the driver's service in System event 7045.",
      more: [["LOLDrivers", "https://www.loldrivers.io/"], ["AmcacheParser", "https://github.com/EricZimmerman/AmcacheParser"]]
    },
    "port-forward": {
      name: "Port forwards",
      what: "Windows can pass anything that arrives on one of its ports to another computer. The netsh command sets it up.",
      why: "An intruder uses it to reach machines that cannot be reached from outside, through this one.",
      cannot: "That it was used, or who set it up.",
      where: "HKLM\\SYSTEM\\CurrentControlSet\\Services\\PortProxy, and netsh in the process log",
      look: "Ask whether anyone knows why it is there. Look at the computer it leads to next."
    },
    winrm: {
      name: "Remote PowerShell",
      what: "WinRM lets one computer run commands on another. Remote PowerShell uses it.",
      why: "It shows which computer commands were sent to, or that a remote shell was opened on this one.",
      cannot: "What was run. The PowerShell and process logs have that.",
      where: "Microsoft-Windows-WinRM/Operational: event 6 on the computer that connects, 91 on the one it reaches",
      look: "Find the sign-in at the same minute for the account and address, then read the PowerShell log."
    },
    gateway: {
      name: "Remote Desktop gateway and network policy",
      what: "A gateway lets people reach computers inside from the internet. Network Policy Server decides who may come in by VPN or Wi-Fi.",
      why: "It has the address someone really came from. The computer they reached only sees the gateway.",
      cannot: "What was done once inside.",
      where: "Microsoft-Windows-TerminalServices-Gateway/Operational, and Security events 6272 and 6273",
      look: "Look for an address or a country the account does not usually come from, and for many refusals before one success."
    },
    backup: {
      name: "Backups and shadow copies",
      what: "Windows keeps earlier copies of files (shadow copies) and may have its own backups. A few commands delete them all.",
      why: "Ransomware deletes them just before it starts, so it is a warning and a time to work from.",
      cannot: "That there were copies to delete, or that backups kept elsewhere were touched.",
      where: "The process and PowerShell logs, and event 524 in the Application log",
      look: "Check the backups that are not on this machine now, before anything else."
    },
    "audit-policy": {
      name: "Audit settings",
      what: "These settings decide what Windows writes in its Security log.",
      why: "Turning one off hides what comes after, without clearing a log.",
      cannot: "What was not written down. Group Policy changes these settings too.",
      where: "Security.evtx event 4719",
      look: "See who changed it. Then treat a quiet log after that time as a gap, not as proof of calm."
    },
    firewall: {
      name: "Firewall rules",
      what: "Windows Firewall decides which programs and ports other machines can reach. Each change to a rule is recorded.",
      why: "A rule added by hand can let an intruder in, or let their tool out.",
      cannot: "That the rule was used. Installers add rules all the time.",
      where: "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall.evtx",
      look: "Check the program and the account behind each rule, and take out any that nobody can explain."
    },
    hosts: {
      name: "The hosts file",
      what: "A short list that says which computer a web address leads to. Windows reads it before it asks anybody else.",
      why: "One line can send a well-known address to an intruder's server, or keep a virus scanner from its updates.",
      cannot: "Who wrote a line. The only time is when the file last changed.",
      where: "C:\\Windows\\System32\\drivers\\etc\\hosts",
      look: "Open it in Notepad. Lines that start with # do nothing. Check every other line, and whether the address belongs to whoever owns the name."
    },
    clickfix: {
      name: "Commands pasted by a trick",
      what: "A web page says there is a problem and tells the person to paste a command into the Run box or a terminal to fix it. The page has already put the command on the clipboard.",
      why: "The person runs it themselves, so nothing was broken into and there may be no download to find.",
      cannot: "Which page it came from. The browser history may say.",
      where: "The Run box list in each account's NTUSER.DAT, the process log and the PowerShell log",
      look: "Decode the command, note the address it reaches, and read the browser history for the minutes before."
    },
    sql: {
      name: "SQL Server",
      what: "SQL Server can run Windows commands when one setting, xp_cmdshell, is turned on. It is off unless somebody turns it on.",
      why: "An intruder who can sign in to the database turns it on to run commands on the machine.",
      cannot: "Which commands. The process log has those, started by sqlservr.exe.",
      where: "Application.evtx event 15457, and the ERRORLOG files",
      look: "Look for many failed sign-ins before it (event 18456) and the address they came from."
    },
    exchange: {
      name: "Exchange management commands",
      what: "An Exchange server records each management command, with who ran it and how.",
      why: "It shows mailboxes being exported, mail being forwarded, or a web shell being written by an export.",
      cannot: "What was in the mail.",
      where: "MSExchange Management.evtx events 1 and 6, and Logging\\CmdletInfra",
      look: "Search for New-MailboxExportRequest, New-InboxRule and New-ManagementRoleAssignment, and ask who ran them."
    },
    com: {
      name: "COM servers",
      what: "Programs share parts by number. The registry says which file goes with each number, and an account's own list is read before the machine's.",
      why: "Adding a number to the account's list makes ordinary programs load an intruder's file, with no administrator needed.",
      cannot: "That it was loaded. Many programs, such as OneDrive and Teams, add their own.",
      where: "Each account's UsrClass.dat, under CLSID",
      look: "Check the file it names: its folder, its maker and when it was made."
    },
    macros: {
      name: "Office's trusted documents",
      what: "When someone presses Enable Editing or Enable Content on a document, Office remembers it.",
      why: "It is close to proof that this person opened that document and let its macros run.",
      cannot: "What the macro did.",
      where: "NTUSER.DAT, under Software\\Microsoft\\Office\\...\\Security\\Trusted Documents\\TrustRecords",
      look: "Find where the document came from, in the mail or the browser history, and what ran in the next minute."
    },
    wsl: {
      name: "Linux inside Windows",
      what: "Windows can run a whole Linux system in one file.",
      why: "What is run inside it leaves little in Windows' own records.",
      cannot: "What was run. The history is in the Linux system's own files.",
      where: "NTUSER.DAT under Software\\Microsoft\\Windows\\CurrentVersion\\Lxss, and ext4.vhdx",
      look: "Collect the ext4.vhdx file and read the shell history in it."
    },
    nixlogs: {
      name: "Linux sign-in and audit logs",
      what: "Linux writes each sign-in, each use of sudo and each new account to auth.log (secure on Red Hat and its relatives). wtmp has the sign-ins that worked and btmp the ones that failed, in a form only a program can read. Newer systems may have no auth.log at all and keep the same lines in systemd's journal. Where the audit log is on, it also has the programs that were started. What runs by itself is in small files beside them: crontab for jobs, .service files for services. An OpenVPN server writes down who signed in, and a name server (dnsmasq, Pi-hole, BIND) can write down every name it was asked for. A collection made with UAC also has what was running and which connections were open. It asks for some of that in two ways, and when the answers differ, something on the machine hides it.",
      why: "They show who came in over SSH, from which address, how many tries it took, and what was then run as root.",
      cannot: "Whoever is root can edit or delete them. Older lines leave out the year and use the machine's own clock. With /etc/localtime or /etc/timezone in the collection Trawl turns them into UTC; without, they can be hours away from other records. What the audit log has depends on its rules. What UAC saw is only that one moment, and a rootkit can keep things from it.",
      where: "/var/log/auth.log or /var/log/secure, /var/log/wtmp and btmp, /var/log/journal, /var/log/audit/audit.log, and older copies ending in .1 or .gz. Jobs are in /etc/crontab, /etc/cron.d and /var/spool/cron, services in /etc/systemd/system. The VPN and the name server write to /var/log/openvpn.log, /var/log/dnsmasq.log and /var/log/pihole, and BIND also to /var/named/data/named.run. What UAC saw is in live_response/process and live_response/network",
      look: "Look for the words Accepted, Failed and COMMAND= in auth.log with grep. last -f and lastb -f show what is in wtmp and btmp, and journalctl --file what is in a journal. For the audit log, ausearch -i turns the coded parts into words. For a hidden program, compare running_processes_full_paths.txt with ps_auxwww.txt in live_response/process.",
      more: [["ausearch", "https://man7.org/linux/man-pages/man8/ausearch.8.html"]]
    },
    shellhistory: {
      name: "Shell history",
      what: "A shell keeps a list of the commands somebody typed: .bash_history, .zsh_history and others, one for each account.",
      why: "It can be the plainest record there is of what a person did, in their own words and in order.",
      cannot: "When each was typed, in most cases: bash keeps no times unless it is told to. It is only written when the shell closes, it can be switched off or edited, and what a program does is not in it.",
      where: "~/.bash_history and ~/.zsh_history in each home folder, and in /root",
      look: "Open the file in a text editor. A line such as #1773445260 is the time of the command below it: date -u -d @1773445260 turns it into words."
    },
    esxi: {
      name: "VMware ESXi logs",
      what: "An ESXi host keeps its own logs: shell.log has each command typed, auth.log each SSH sign-in, hostd.log what was asked of the host, and vobd.log events such as SSH being switched on.",
      why: "Ransomware crews go straight for the host, because every virtual machine on it can be switched off and encrypted at once. These logs show how.",
      cannot: "What happened before a restart, if the host was never told to keep its logs on a disk. A program put on the host writes nothing to them about what it does.",
      where: "/var/log on the host, or /scratch/log on its storage. vm-support puts them all in one file",
      look: "Read shell.log beside auth.log. Both have a number after the word shell, the same for one visit, so commands can be tied to a sign-in."
    },
    timeline: {
      name: "Time line",
      what: "A time line puts events from many sources into one list in time order.",
      why: "It shows how events connect, such as a sign-in followed by a new file and then a program running. The order often matters more than any one time.",
      cannot: "A gap does not prove nothing happened, because records may be missing or removed. Events close together are not always connected.",
      where: "Built from the evidence above, with every time shown in UTC (the world's standard reference time)",
      look: "Load your results into Timeline Explorer and sort by time. First check the minutes before and after the earliest thing you know was bad.",
      more: [["Timeline Explorer (on the tools page)", "https://ericzimmerman.github.io/"], ["Timesketch", "https://timesketch.org/"], ["SANS Windows forensics poster", "https://www.sans.org/posters/windows-forensic-analysis"]]
    }
  };
  // The page of the JWDFIR field notes about each, by Joseph Williams.
  const NOTES = {
    mft: "file-and-folder-access/#a-win-mft",
    journal: "file-and-folder-access/#a-win-usnjrnl",
    prefetch: "execution/#a-win-prefetch",
    bin: "file-and-folder-access/#a-win-recycle-bin",
    services: "persistence/#a-win-services-key",
    autostart: "persistence/#a-win-run-keys",
    usb: "data-exfiltration/#a-win-usb-devices",
    userassist: "badusb/#a-userassist",
    bam: "execution/#a-win-bam",
    shimcache: "execution/#a-win-shimcache",
    amcache: "ai-enabled-attacks/#a-win-amcache",
    mru: "badusb/#a-runmru",
    "rdp-out": "lateral-movement/#a-win-rdp-outbound",
    shares: "data-exfiltration/#a-win-shares",
    accounts: "account-misuse/#a-win-account-created",
    logon: "account-misuse/#a-4624",
    "rdp-in": "lateral-movement/#a-win-rdp-lsm",
    "log-cleared": "backup-tampering/#a-win-log-cleared",
    "service-installed": "persistence/#a-win-service-install",
    process: "ai-enabled-attacks/#a-4688",
    powershell: "badusb/#a-4104",
    defender: "defence-evasion/#a-win-defender-config",
    srum: "data-exfiltration/#a-win-srum",
    links: "file-and-folder-access/#a-win-lnk",
    jumplists: "file-and-folder-access/#a-win-jumplists",
    tasks: "persistence/#a-win-task-files",
    browser: "ai-enabled-attacks/#a-win-browser-history",
    weblog: "exchange-server/#a-iis",
    "remote-tools": "lateral-movement/#a-win-anydesk",
    rclone: "data-exfiltration/#a-win-rclone",
    shellbags: "file-and-folder-access/#a-win-shellbags",
    ual: "active-directory/#a-win-ual",
    directory: "account-misuse/#a-win-5136",
    lsass: "credential-access/#a-win-lsass-access",
    kerberos: "active-directory/#a-win-kerberos",
    certificates: "active-directory/#a-win-adcs-ca-events",
    "group-policy": "active-directory/#a-win-gpo-sysvol",
    wmi: "persistence/#a-win-wmi-subscription",
    "port-forward": "lateral-movement/#a-win-portproxy",
    winrm: "lateral-movement/#a-win-winrm",
    gateway: "lateral-movement/#a-win-rdgw-events",
    backup: "backup-tampering/#a-win-shadow-deletion",
    "audit-policy": "defence-evasion/",
    firewall: "data-exfiltration/#a-win-firewall-log",
    clickfix: "clickfix/",
    sql: "execution/#a-win-sql-xpcmdshell",
    exchange: "exchange-server/#a-win-exch-cmdlet-audit",
    com: "persistence/#a-win-com-hijack",
    macros: "phishing/#a-win-office-trust",
    wsl: "data-exfiltration/#a-win-wsl",
    nixlogs: "linux/ssh-access/#a-linux-auth-log",
    shellhistory: "linux/user-activity/#a-linux-bash-history",
    esxi: "esxi/ransomware/#a-esxi-shell-log"
  };
  for (const [id, page] of Object.entries(NOTES)) root.TRAWL_LEARN[id].more = [...(root.TRAWL_LEARN[id].more || []), ["JWDFIR field notes", "https://jwdfir.com/field-notes/" + (/^(?:linux|esxi)\//.test(page) ? "" : "windows/") + page]];
})(typeof window !== "undefined" ? window : globalThis);
