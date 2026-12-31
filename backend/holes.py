"""Programs with a hole that attackers are known to have used, and how to know one by what Windows says is installed.

``PROGRAMS`` is picked by hand. A program is here when its installed name and version say enough to tell a version with
the hole from one without. So Exchange, SharePoint, Ivanti, Citrix and ManageEngine are not: Windows shows one version
for many patch levels of them. A program that is not here was not looked at, and the finding says so.

What each hole does is in our own words. Which versions have it, when it was made public and since when it is known to be
used are in ``docs/holes.js``, which ``tools/threat_data.py holes`` writes from CISA's catalogue of holes known to be used
and from the National Vulnerability Database. Never write a date or a version number there by hand.

A row of ``holes`` is (CVE, what it does) or (CVE, what it does, versions). The versions are only given where the
database's own do not fit what Windows shows: (from, before) or (from, last, True) when the last one has it too.
"""
from __future__ import annotations

# How a hole is used: over the network, when somebody opens a file or takes an update, or not at all, because the maker's own
# download had something bad in it.
HOW = ("reach", "open", "inside")

# (id, name, how, the name Windows shows, the database's name for it, holes)
PROGRAMS = (
    ("winrar", "WinRAR", "open", r"^WinRAR\b", ("winrar",), (
        ("CVE-2018-20250", "an archive could put a file where Windows starts it"),
        ("CVE-2023-38831", "opening a picture or a text in an archive could start a program hidden beside it"),
        ("CVE-2025-6218", "an archive could put files outside the folder it was unpacked to"),
        ("CVE-2025-8088", "an archive could put a file where Windows starts it"))),
    ("7zip", "7-Zip", "open", r"^7-Zip\b", ("7-zip",), (
        ("CVE-2025-0411", "files unpacked with it lost the note that they came from the internet, so Windows gave no warning"),)),
    ("notepadpp", "Notepad++", "open", r"^Notepad\+\+", (r"notepad\+\+",), (
        ("CVE-2025-15556", "its updater could be led to fetch and start somebody else's program"),)),
    ("acrobat", "Adobe Acrobat or Reader", "open", r"^Adobe (?:Acrobat|Reader)(?: Reader)?(?: DC)?(?: \(64-bit\))?(?: - [\w ]+| MUI)?$", ("acrobat_dc", "acrobat_reader_dc"), (
        ("CVE-2023-21608", "opening a PDF could run a program"),
        ("CVE-2023-26369", "opening a PDF could run a program"))),
    ("wps", "WPS Office", "open", r"^WPS Office\b", ("wps_office",), (
        ("CVE-2024-7262", "a click in a document could load and run a program from elsewhere"),)),
    ("daemontools", "DAEMON Tools Lite", "inside", r"^DAEMON Tools Lite\b", (), (
        ("CVE-2026-8398", "the maker's own installer had a back door in it in April and May 2026", (("12.5.0.2421", "12.5.0.2434", True),)),)),
    ("javs", "JAVS Viewer", "inside", r"^JAVS Viewer\b", (), (
        ("CVE-2024-4978", "the maker's own installer had a back door in it", (("8.3.7.250", "8.3.7.250", True),)),)),
    ("screenconnect", "ScreenConnect server", "reach", r"^(?:ConnectWise )?ScreenConnect$|^ConnectWise Control$", ("screenconnect",), (
        ("CVE-2024-1709", "anybody could make themselves its administrator, and from there reach every machine it looks after"),
        ("CVE-2024-1708", "files could be put outside its own folder"),
        ("CVE-2025-3935", "somebody with the server's keys could run programs on it"),
        ("CVE-2026-84869", "files could be sent and run in a session without the other side agreeing"))),
    ("forticlientems", "FortiClient EMS", "reach", r"^FortiClient (?:Endpoint Management Server|EMS)\b", ("forticlient_enterprise_management_server",), (
        ("CVE-2023-48788", "anybody could run commands on it through its database"),)),
    ("veeam", "Veeam Backup & Replication", "reach", r"^Veeam Backup (?:&|and) Replication(?: Server)?$", (r"veeam_backup_\&_replication",), (
        ("CVE-2022-26500", "somebody with an account could run programs on it", (("9.5", "10.0.1.4854"), ("11.0", "11.0.1.1261"))),
        ("CVE-2022-26501", "anybody could run programs on it", (("9.5", "10.0.1.4854"), ("11.0", "11.0.1.1261"))),
        ("CVE-2023-27532", "anybody could read the passwords it keeps", (("", "11.0.1.1261"),)),
        ("CVE-2024-40711", "anybody could run programs on it"))),
    ("veeamconsole", "Veeam Service Provider Console", "reach", r"^Veeam Service Provider Console(?: Server)?$", ("veeam_service_provider_console",), (
        ("CVE-2026-58072", "files could be put anywhere on it"),
        ("CVE-2026-58073", "anybody could pass for one of its agents and get that agent's password"))),
    ("backupexec", "Backup Exec", "reach", r"^(?:Veritas |Symantec |Arctera )?Backup Exec\b", ("backup_exec",), (
        ("CVE-2021-27876", "files on the machine could be read through the agent"),
        ("CVE-2021-27877", "anybody could sign in to the agent"),
        ("CVE-2021-27878", "commands could be run through the agent"))),
    ("nakivo", "NAKIVO Backup & Replication", "reach", r"^NAKIVO Backup (?:&|and) Replication\b", (r"backup_\&_replication_director",), (
        ("CVE-2024-48248", "anybody could read any file on it, its saved passwords too"),)),
    ("papercut", "PaperCut", "reach", r"^PaperCut (?:MF|NG)\b(?!.*\b(?:client|agent|deploy|provider|direct)\b)", ("papercut_mf", "papercut_ng"), (
        ("CVE-2023-27350", "anybody could run programs on it with the highest rights"),
        ("CVE-2023-27351", "anybody could get past its sign-in"),
        ("CVE-2023-2533", "an administrator led to a prepared page could have its settings changed"),
        ("CVE-2026-81578", "anybody could change some of its settings"),
        ("CVE-2026-82078", "somebody who could change its settings could run programs on it"),
        ("CVE-2026-94182", "anybody could get past the sign-in of its release stations"),
        ("CVE-2026-160616", "an ordinary account could change its security settings"),
        ("CVE-2026-160618", "an administrator of it could write files on the server"),
        ("CVE-2026-160619", "a prepared file could run a program on it"))),
    ("moveit", "MOVEit Transfer", "reach", r"^(?:Progress |Ipswitch )?MOVEit (?:Transfer|DMZ)\b", (), (
        ("CVE-2023-34362", "anybody could read its files and its database", (
            ("", "13.0.6"), ("13.1", "13.1.4"), ("14.0", "14.0.4"), ("14.1", "14.1.5"), ("15.0", "15.0.1"),
            ("2016", "2021.0.6"), ("2021.1", "2021.1.4"), ("2022.0", "2022.0.4"), ("2022.1", "2022.1.5"), ("2023.0", "2023.0.1"))),)),
    ("wsftp", "WS_FTP Server", "reach", r"^(?:Progress |Ipswitch )?WS_FTP Server\b", ("ws_ftp_server",), (
        ("CVE-2023-40044", "anybody could run commands on it"),)),
    ("whatsup", "WhatsUp Gold", "reach", r"^(?:Progress |Ipswitch )?WhatsUp Gold\b", ("whatsup_gold",), (
        ("CVE-2024-4885", "anybody could run programs on it"),
        ("CVE-2024-6670", "anybody could get the password of its only user"))),
    ("reportserver", "Telerik Report Server", "reach", r"Telerik\W{0,3} Report Server\b", ("report_server_2024",), (
        ("CVE-2024-4358", "anybody could make themselves its administrator"),)),
    ("wingftp", "Wing FTP Server", "reach", r"^Wing FTP Server\b", ("wing_ftp_server",), (
        ("CVE-2025-47812", "anybody could run commands on it with the highest rights"),
        ("CVE-2025-47813", "it told where on the disk it is"))),
    ("servu", "Serv-U", "reach", r"^(?:SolarWinds )?Serv-U\b", ("serv-u",), (
        ("CVE-2021-35211", "anybody could run programs on it", (("", "15.2.3"),)),
        ("CVE-2021-35247", "its sign-in page passed on words it should have refused"),
        ("CVE-2024-28995", "anybody could read any file on it", (("", "15.4.2"),)),
        ("CVE-2026-28318", "anybody could make it stop working", (("", "15.5.4"),)))),
    ("webhelpdesk", "SolarWinds Web Help Desk", "reach", r"^(?:SolarWinds )?Web Help Desk\b", ("web_help_desk",), (
        ("CVE-2024-28986", "commands could be run on it", (("", "12.8.3"),)),
        ("CVE-2024-28987", "it had a password built in that was the same everywhere", (("", "12.8.3"),)),
        ("CVE-2025-26399", "anybody could run commands on it", (("", "12.8.7"),)),
        ("CVE-2025-40536", "anybody could reach parts of it that need a sign-in"),
        ("CVE-2025-40551", "anybody could run commands on it"))),
    ("smartermail", "SmarterMail", "reach", r"^SmarterMail\b", ("smartermail",), (
        ("CVE-2025-52691", "anybody could put files anywhere on it"),
        ("CVE-2026-23760", "anybody could set a new password for its administrator"),
        ("CVE-2026-24423", "anybody could have it fetch and run a command"))),
    ("mdaemon", "MDaemon Email Server", "reach", r"^MDaemon\b(?!.*\bconnector\b)", ("mdaemon",), (
        ("CVE-2024-11182", "a prepared mail could take over the webmail of who read it"),)),
    ("sysaid", "SysAid Server", "reach", r"^SysAid Server\b", ("sysaid",), (
        ("CVE-2023-47246", "anybody could put a web shell on it"),
        ("CVE-2025-2775", "anybody could read files on it"),
        ("CVE-2025-2776", "anybody could read files on it"))),
    ("prtg", "PRTG Network Monitor", "reach", r"^PRTG Network Monitor\b", ("prtg_network_monitor",), (
        ("CVE-2018-9276", "an administrator of it could run commands on the server"),
        ("CVE-2018-19410", "anybody could make themselves its administrator"))),
    ("netwrix", "Netwrix Auditor", "reach", r"^Netwrix Auditor\b", ("auditor",), (
        ("CVE-2022-31199", "anybody who reached its port 9004 could run programs with the highest rights"),)),
    ("splunk", "Splunk Enterprise", "reach", r"^Splunk Enterprise\b", ("splunk",), (
        ("CVE-2026-20253", "anybody could make or empty files on it"),)),
    ("tomcat", "Apache Tomcat", "reach", r"^Apache Tomcat\b", ("tomcat",), (
        ("CVE-2020-1938", "files could be read, and perhaps run, through its AJP port, which was open unless somebody closed it"),
        ("CVE-2025-24813", "files could be put on it and run, where writing had been allowed",
         (("8.5", "9.0.99"), ("10.1", "10.1.35"), ("11.0", "11.0.3"))))),
    ("confluence", "Confluence", "reach", r"^(?:Atlassian )?Confluence\b", ("confluence_server", "confluence_data_center"), (
        ("CVE-2019-3396", "anybody could read files on it or run programs"),
        ("CVE-2021-26084", "anybody could run programs on it"),
        ("CVE-2022-26134", "anybody could run programs on it"),
        ("CVE-2023-22515", "anybody could make themselves its administrator"),
        ("CVE-2023-22518", "anybody could reset it and make themselves its administrator"),
        ("CVE-2023-22527", "anybody could run programs on it"))),
    ("jira", "Jira", "reach", r"^(?:Atlassian )?Jira\b", ("jira_server", "jira_data_center"), (
        ("CVE-2019-11581", "programs could be run on it through its contact form, where that was on"),
        ("CVE-2021-26086", "anybody could read some of its own files"))),
    ("mongodb", "MongoDB", "reach", r"^MongoDB \d", ("mongodb",), (
        ("CVE-2025-14847", "anybody who reached it could read pieces of its memory, passwords among them"),)),
    ("plex", "Plex Media Server", "reach", r"^Plex Media Server\b", ("media_server",), (
        ("CVE-2020-5741", "somebody with its administrator's token could run programs on it"),
        ("CVE-2026-96652", "it could be made to call an address of somebody's choice"),
        ("CVE-2026-96654", "parts of it could be called that should not have been"),
        ("CVE-2026-96656", "an administrator of it could write files that it then runs"))),
    ("goanywhere", "GoAnywhere MFT", "reach", r"^(?:Fortra |HelpSystems |Linoma )?GoAnywhere\b(?!.*\bagent\b)", ("goanywhere_managed_file_transfer",), (
        ("CVE-2023-0669", "anybody who reached its administration page could run programs on it"),
        ("CVE-2025-10035", "commands could be run on it with a forged licence"))),
    ("mirth", "Mirth Connect", "reach", r"^(?:NextGen )?Mirth Connect\b|^NextGen Connect\b", ("mirth_connect",), (
        ("CVE-2023-43208", "anybody could run programs on it"),)),
    ("openfire", "Openfire", "reach", r"^Openfire\b", ("openfire",), (
        ("CVE-2023-32315", "anybody could reach its administration pages and add themselves"),)),
    ("filemaker", "FileMaker Server", "reach", r"^(?:Claris )?FileMaker Server\b", ("filemaker_server",), (
        ("CVE-2026-86934", "its data could be asked for over the web although that was switched off"),)),
    ("xampp", "XAMPP", "reach", r"^XAMPP\b", ("php",), (
        ("CVE-2024-4577", "anybody could run programs through its PHP, on a Windows set to Chinese or Japanese and on others where php-cgi is reachable"),)),
)


def used() -> list[str]:
    """Every CVE number in the table, once each and in order."""
    return sorted({hole[0] for program in PROGRAMS for hole in program[5]}, key=lambda n: tuple(int(x) for x in n.split("-")[1:]))
