# Threat data: where Trawl's rules come from

Trawl knows an attacker's tool, trick or setting because somebody wrote it down in
public first. This page says which public lists were read, what was taken from each,
what was left out and why, and how to go through them again.

Nothing here is fetched while Trawl runs. The website makes no network requests and
the server has none to make: everything below ends up as rules in the source.

## The lists

Read on 25 December 2026, and CISA's catalogue and the NVD on 31 December. "Last change" is each list's own newest
commit on that day.

| List | What it has | Licence | Last change | What Trawl uses it for |
| ---- | ----------- | ------- | ----------- | ---------------------- |
| [MITRE ATT&CK](https://github.com/mitre-attack/attack-stix-data) 20.2 | Names and numbers for what intruders do | [MITRE's terms](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/): free to use with its notice | 2026-12-23 | The technique on each finding, in the report, the CSV and the AI export |
| [Sigma](https://github.com/SigmaHQ/sigma) | Rules for event logs | DRL 1.1: name the authors when a rule is shared | 2026-12-22 | Which commands, service names, pipe names and settings are telling |
| [LOLBAS](https://github.com/LOLBAS-Project/LOLBAS) | Parts of Windows that can be misused | GPL-3.0 | 2026-12-23 | Read only: which programs `ev-proxy` looks at |
| [LOLRMM](https://github.com/magicsword-io/LOLRMM) | Remote access programs | Apache-2.0 | 2026-12-20 | Names in `remote-tools` and `pf-remote`; the ordinary ones in `backend/remote.py` |
| [LOLDrivers](https://github.com/magicsword-io/LOLDrivers) | Weak and harmful drivers | Apache-2.0 | 2026-12-18 | Names in `driver-abuse`, hashes in `docs/hashes.js` |
| [HijackLibs](https://github.com/wietze/HijackLibs) | Files that programs can be tricked into loading | GPL-3.0 | 2026-12-06 | Read only: which names `borrowed-dll` looks for |
| [Ransomware Tool Matrix](https://github.com/BushidoUK/Ransomware-Tool-Matrix) | Which crew used which tool | CC BY 4.0 | 2026-08-29 | Names in the tool rules |
| [awesome-lists](https://github.com/mthcht/awesome-lists) by mthcht | Tool names, pipes, services, ransom notes and endings, Defender's rule numbers | MIT | 2026-12-25 | Pipe names, notes and endings, and a second source for names |
| [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) | A small test for each technique | MIT | 2026-11-06 | A second source for names |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) 2026.12.30 | Weaknesses known to be used in attacks | [CC0 1.0](https://www.cisa.gov/sites/default/files/licenses/kev/license.txt) | 2026-12-30 | Which holes `docs/holes.js` has, since when each is used, and whether by ransomware |
| [National Vulnerability Database](https://nvd.nist.gov) | What each weakness is, and which versions have it | [Free to use](https://nvd.nist.gov/developers/terms-of-use) with its notice, below | 2026-12-31 | Which versions of a program have each of those holes |
| [LOLC2](https://github.com/lolc2/lolc2.github.io) | Ordinary web services used to control malware | None given | 2026-07-22 | Nothing: with no licence it was only looked at |

This product uses the NVD API but is not endorsed or certified by the NVD.

People can also bring their own Sigma rules to the website (**Your rules**; see the
README). Those are not part of this list: Trawl ships none of them, and each finding from
one names the rule's author, as DRL 1.1 asks. The same goes for lists of addresses, sites and file
hashes (**Your threat lists**): `docs/lists.js` says where to get one and what its licence is,
and none is in this repository. The website also reads what Hayabusa, Chainsaw and THOR found. Their results name the rules
of those tools and often who wrote them, and Trawl shows both. No rule of theirs is in this repository.

Reports read for what is new in 2026: CISA's advisories on
[Medusa](https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-071a),
[Rhysida](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-319a) and
[Akira](https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-109a),
[The DFIR Report on The Gentlemen](https://thedfirreport.com/2026/05/11/flash-alert-etherrat-and-tuktuk-c2-end-in-the-gentleman-ransomware/),
[Huntress on SafePay](https://huntress.com/blog/its-not-safe-to-pay-safepay),
[Check Point's ransomware quarter](https://research.checkpoint.com/2026/the-state-of-ransomware-q2-2026/) and
[The Hacker News on tools that switch off security software](https://thehackernews.com/2026/03/54-edr-killers-use-byovd-to-exploit-34.html).
Some of these were read as search extracts, because their sites could not be opened
from where the work was done.

In December 2026 the commands and file names in these reports were tried on Trawl one by
one, and what it missed became the rules under "Signs from incident reports" below:
Huntress on [Akira and Safe Mode](https://www.huntress.com/blog/akira-hits-safe-mode-ransomware-rebooting-around-edr),
[The Gentlemen](https://www.huntress.com/blog/the-gentlemen-ransomware-defense-evasion-ttps),
[ClickFix](https://www.huntress.com/blog/the-evolving-tradecraft-of-clickfix),
[a run of remote support tools](https://www.huntress.com/blog/series-of-unfortunate-rmm-events) and
[ScreenConnect under other names](https://www.huntress.com/blog/sckit-worm-rogue-screenconnect);
twelve cases of [The DFIR Report](https://thedfirreport.com) from 2025 and 2026; CISA on
[Akira](https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-109a),
[Interlock](https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-203a),
[Medusa](https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-071a) and
[Play](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-352a); and Talos, Google, Rapid7,
Microsoft, Group-IB, Unit 42 and Arctic Wolf on Qilin, Akira, Kyber, vSphere and Linux. Only
facts were taken: which command was used and what for. The words and the patterns are
Trawl's own. The same was done with reports on malware that takes passwords, on help desk calls and on attacks on
developers. The rules "Files from incident reports" below come from Check Point on
[The Gentlemen](https://research.checkpoint.com/2026/dfir-report-the-gentlemen/); Google on
[ransomware](https://cloud.google.com/blog/topics/threat-intelligence/ransomware-ttps-shifting-threat-landscape); Sophos on
[Interlock](https://www.sophos.com/en-us/blog/2608-volatility-interlock) and
[3AM](https://www.sophos.com/en-us/blog/a-familiar-playbook-with-a-twist-3am-ransomware-actors-dropped-virtual-machine-with-vishing-and-quick-assist);
Rapid7 on [BlackSuit](https://www.rapid7.com/blog/post/2025/06/10/blacksuit-continues-social-engineering-attacks-in-wake-of-black-bastas-internal-conflict);
Talos on [Kraken](https://blog.talosintelligence.com/kraken-ransomware-group/); Microsoft on
[counterfeit installers](https://www.microsoft.com/en-us/security/blog/2026/09/01/counterfeit-installers-system-compromise-tracking-deceptive-software-download-campaign/),
[StealC and Amadey](https://www.microsoft.com/en-us/security/blog/2026/06/24/stealc-and-amadey-breaking-down-infostealers-and-the-cybercrime-services-that-deliver-them/) and
[Shai-Hulud 2.0](https://www.microsoft.com/en-us/security/blog/2025/12/09/shai-hulud-2-0-guidance-for-detecting-investigating-and-defending-against-the-supply-chain-attack/);
Huntress on [GootLoader](https://www.huntress.com/blog/gootloader-threat-detection-woff2-obfuscation); eSentire on
[InvisibleFerret](https://www.esentire.com/blog/bored-beavertail-invisibleferret-yacht-club-a-lazarus-lure-pt-2); Forescout on
[e-card lures](https://www.forescout.com/blog/seasonalinvite-new-phishing-campaign-abuses-ecards-and-rmm/); JFrog on
[Miasma](https://research.jfrog.com/post/miasma-worm-returns-to-npm/); and the
[RULER project](https://ruler-project.github.io/RULER/) for the folder ScreenConnect keeps files in.
How a session of Quick Assist looks in its own browser history is from
[a write-up by Hack Upon The Gale](https://hackuponthegale.github.io/blog/dfir/QuickAssist1).

The Linux side was tried the same way: 74 commands, files and jobs from 12 reports on Linux and ESXi break-ins, collected
through a tool that sums pages up, so their wording may not be exact. Before anything was changed for them Trawl told 21.
With the rules made from them (programs in `/tmp` or straight in `/etc`, hidden services, names like `systemd-logind` in the
wrong place, and PeerBlight's own names) it is 29. The reports: Huntress on
[Codex, part two](https://www.huntress.com/blog/codex-part-two),
[PeerBlight](https://www.huntress.com/blog/peerblight-linux-backdoor-exploits-react2shell) and
[a Drupal web shell](https://www.huntress.com/blog/drupal-webshell-attack); Sysdig on
[an AI agent](https://www.sysdig.com/blog/ai-agent-at-the-wheel-how-an-attacker-used-llms-to-move-from-a-cve-to-an-internal-database-in-4-pivots) and
[a container escape](https://sysdig.com/blog/agentic-threat-actor-hits-the-orchestration-plane-ai-agent-driven-container-escape); Rapid7 on
[Kyber](https://rapid7.com/blog/post/tr-kyber-ransomware-double-trouble-windows-esxi-attacks-explained); ZenthraCore on
[BrainyCP](https://zenthracore.github.io/incidents/kernel-compromise-brainycp-2026.html); Mandiant on
[OVERSTEP](https://cloud.google.com/blog/topics/threat-intelligence/sonicwall-secure-mobile-access-exploitation-overstep-backdoor); XLab on
[Mr_Rot13](https://blog.xlab.qianxin.com/mr_rot13-the-elusive-6-year-hacker-group-weaponizing-critical-cpanel-flaws-for-backdoor-deployment/); Gambit on
[Aurora](https://gambit.security/blog-posts/aurora-ransomware-targets-esxi-abuses-cursor-agent-for-exploitation); Synacktiv on
[Hunters International](https://www.synacktiv.com/en/publications/case-study-how-hunters-international-and-friends-target-your-hypervisors); and Volexity on
[VerdantBamboo](https://www.volexity.com/blog/2026/06/04/verdantbamboo-just-another-brickstorm-in-the-firewall/).

Then Trawl was tried on reports nobody had tuned it on: 155 commands, files, tasks and settings from 28 reports of 2024 to
2026. The version from before this work told 54 of them and the one with the rules above 64, both counted before anything
was changed for these reports. With the rules made from them it is 85, which says less, because they were made for these.
Most of the rest are commands that anybody in IT types, such as `ipconfig`, and those stay quiet by themselves.
The reports: Talos on [Qilin](https://blog.talosintelligence.com/uncovering-qilin-attack-methods-exposed-through-multiple-cases/) and
[Velociraptor](https://blog.talosintelligence.com/velociraptor-leveraged-in-ransomware-attacks/); Trend Micro on
[Crypto24](https://www.trendaisecurity.com/en-us/resources-insights/trendai-security-blog/crypto24-ransomware-stealth-attacks) and
[a web shell](https://www.trendmicro.com/en_us/research/25/a/investigating-a-web-shell-intrusion-with-trend-micro--managed-xd.html); Bitdefender on
[3AM](https://www.bitdefender.com/en-us/blog/businessinsights/3am-ransomware-hybrid-ai-attack),
[CACTUS](https://www.bitdefender.com/en-us/blog/businessinsights/cactus-analyzing-a-coordinated-ransomware-attack-on-corporate-networks) and
[Curly COMrades](https://www.bitdefender.com/en-us/blog/businessinsights/curly-comrades-new-threat-actor-targeting-geopolitical-hotbeds); ASEC on
[Trigona](https://asec.ahnlab.com/en/90793/) and [GotoHTTP](https://asec.ahnlab.com/en/94685/); Kudelski on
[MuddyWater](https://kudelskisecurity.com/research/inside-a-muddywater-intrusion-exploitation-of-sharepoint-and-living-off-the-land-tactics);
[Fox-IT](https://www.fox-it.com/be-en/research/weak-passwords-led-to-safepay-ransomware-yet-again/) and
[Sygnia](https://www.sygnia.co/blog/safepay-onedrive-exfiltration-technique/) on SafePay; Rapid7 on
[Chaos](https://www.rapid7.com/blog/post/tr-muddying-tracks-state-sponsored-shadow-behind-chaos-ransomware/) and
[ModeloRAT](https://www.rapid7.com/blog/post/tr-it-support-dissecting-modelorat-campaign-microsoft-teams-compromise/);
[Varonis](https://www.varonis.com/blog/seo-poisoning) on poisoned searches; S-RM on
[Weaxor](https://www.s-rminform.com/latest-thinking/react2shell-used-as-initial-access-vector-for-weaxor-ransomware-deployment); Mandiant on
[UNC1549](https://cloud.google.com/blog/topics/threat-intelligence/analysis-of-unc1549-ttps-targeting-aerospace-defense);
[Kaspersky](https://securelist.com/soc-files-web-shell-chase/115714) on a web shell; Unit 42 on
[leaked machine keys](https://unit42.paloaltonetworks.com/initial-access-broker-exploits-leaked-machine-keys/),
[Spring Ring](https://unit42.paloaltonetworks.com/spring-ring-voice-phishing-campaigns/) and
[TinyRCT](https://unit42.paloaltonetworks.com/cl-sta-1062-tinyrct-backdoor/);
[Fortinet](https://www.fortinet.com/blog/threat-research/t-sql-being-abused-to-deliver-malware-on-compromised-ms-sql-servers) on SQL Server;
[JPCERT](https://blogs.jpcert.or.jp/en/2025/11/APT-C-60_update.html) on APT-C-60;
[Elastic](https://www.elastic.co/security-labs/fake-installers-to-monero) on fake installers;
[eSentire](https://www.esentire.com/blog/romulus-clickfix-to-legionloader-and-warden-stealer-breaking-down-a-multi-stage-malware-intrusion) on ROMULUS;
[ReliaQuest](https://reliaquest.com/blog/threat-spotlight-help-desk-lures-drop-kongtukes-evolved-modelorat/) on KongTuke; and
[Blackpoint](https://blackpointcyber.com/blog/ikonrat-a-poisoned-update-in-the-supply-chain/) on IkonRAT.

The pages were read through a tool that sums them up, so a switch or a file
name can differ from the report in small ways. The DFIR Report's own rule repositories are GPL-3.0 and were not read.

### Two rules about licences

- **GPL lists are read, never copied.** That a file called `version.dll` can be
  borrowed is a fact anyone may use. Their files, wording and layout stay out.
- **No list is copied whole**, whatever its licence. A name goes in when it is
  telling. Most of what these lists hold is not: LOLRMM has programs that IT
  staff use every day, and HijackLibs has hundreds of ordinary Windows names.
  The driver hashes are the one exception: a hash only helps if every one is there.
  For each driver, only the first 16 characters of the hash, its name and whether it is
  harmful or weak are taken. The licence is in `docs/licences/apache-2.0.txt`.

## What was added

### Files (`backend/artefacts.py`)

About 200 names went into rules that were there before: attack tools, tools that
switch off security software, drivers, remote access and transfer tools, and names
given to stolen password files. Seven rules are new, with about 240 names and
endings between them:

| Rule | Looks for |
| ---- | --------- |
| `ransom-note` | The names ransomware crews give their notes |
| `encrypted-files` | Endings that ransomware adds, such as `.akira` |
| `domain-map` | What BloodHound and AdFind scripts write |
| `ticket-file` | Kerberos tickets saved as `.kirbi` or `.ccache` |
| `double-ending` | `invoice.pdf.exe` |
| `borrowed-dll` | A Windows part's name beside a program in a data folder |
| `mock-windows` | A folder named `Windows` with a space after it |

### Event logs and the registry (`docs/worker.js` and `docs/evidence/`)

| Rule | From | Looks for |
| ---- | ---- | --------- |
| `ev-attack-service` | System 7045 | A service with the name, or the way of starting, that an attack tool uses |
| `ev-attack-pipe` | Sysmon 17 and 18 | A named pipe that an attack tool uses |
| `ev-proxy` | Any log with commands | certutil, mshta, regsvr32 and other parts of Windows told to fetch or start something |
| `ev-blind-command` | Any log with commands | Defender, the firewall or other protection switched off, or a restart into Safe Mode |
| `ev-defender-rule` | Defender 1121 and 1122 | What Defender stopped, or would have, because of what it did |
| `ev-driver` | CodeIntegrity 3021 to 3023 and 3077 | A driver Windows objected to |
| `ev-driver-harmful`, `ev-driver-weak` | Amcache's drivers, Sysmon's SHA-1 | A driver LOLDrivers lists, whatever it is called |
| `ev-load-point` | Registry | Files Windows loads into itself: LSA packages, AppInit, AppCertDLLs, Active Setup, time and network providers, netsh helpers, sign-in scripts |
| `ev-print-monitor` | Registry | Print monitors that did not come with Windows |
| `ev-hidden-account` | Registry | An account kept off the sign-in screen |
| `ev-plain-passwords` | Registry | WDigest told to keep passwords in plain text |
| `ev-weakened` | Registry | Settings that make the machine easier to get into |
| `ev-records-off` | Registry | Event logs, PowerShell's log or AMSI switched off |

#### Programs with a hole that is known to be used

`backend/holes.py` has 37 programs, picked by hand, and 83 holes from CISA's catalogue. A program is only there when
its name and version, as Windows shows them, tell a version with the hole from one without. So Exchange, SharePoint,
Ivanti, Citrix and ManageEngine are not. What each hole does is in Trawl's own words. The versions and dates come from
the two lists above, by `tools/threat_data.py holes`, and never by hand; for a few the database's versions do not fit what
Windows shows, and those are in `backend/holes.py` with the hole.

| Rule | Looks for |
| ---- | --------- |
| `ev-hole-inside` | A version whose own installer had a back door in it: to look at first |
| `ev-hole-reach` | A server program with a hole that can be used over the network: worth a look |
| `ev-hole-open` | A program with a hole that needs somebody to open a file or take an update: only named |

#### Signs from incident reports

These stand by themselves: switching a list off in Settings leaves them on. Each only
looks at a command that no older rule has, so a mark on an older finding still fits.
`tests/report_commands.json` has a command for each with its ordinary use beside it.

| Rule | Looks for |
| ---- | --------- |
| `ev-mapped` | One account that asks for several different things about the domain within an hour |
| `ev-encrypt-prep` | Links to other machines followed, the most requests at a time, every virtual machine switched off by force |
| `ev-encryptor` | The switches of Akira, Qilin, The Gentlemen, Lynx and SafePay, whatever the program is called |
| `ev-tunnel-command` | Chisel, Ligolo, Cloudflare's tunnel and SSH, by what they are told to do |
| `ev-loosened-command` | Remote Desktop switched on, the firewall opened for it, a whole drive shared |
| `ev-group-command` | An account put in Domain Admins, ESX Admins and the like |
| `ev-account-command` | An account made, an administrator made, or the password of a computer's own account set, by a command |
| `ev-guess-command` | A program given one file of names and one of passwords |
| `ev-remote-output` | A command whose answer goes where Impacket and NetExec pick it up |
| `ev-uac-handler` | An account's own answer to what a trusted part of Windows starts |
| `ev-stay-command` | A task, service or sign-in entry for a file where programs do not normally live |
| `ev-sent-here` | What PsExec's service, or one like it, started here, and loose scripts that WMI started |
| `ev-esxi-note` | An ESXi host's web page written over |
| `misplaced-inside`, `turned-ending` | Windows' own names in the wrong part of its folder, and names written backwards |
| `password-log`, `screenconnect-renamed` | The files Mimikatz writes passwords to, and ScreenConnect under another name |
| `ev-prefetch-wiped`, `ev-task-hidden` | Prefetch files deleted all at once, and a task hidden under Windows' own folder |
| `ev-hosts-blocked`, `ev-hosts-sent` | Virus protection's addresses blocked in the hosts file, and a web address sent elsewhere |
| `ev-ransom-message`, `ev-safe-remote` | A ransom message before sign-in, and remote control set to work in Safe Mode |
| `ev-loaded-command`, `ev-forget-command` | A library run by rundll32 or regsvr32 from a folder for data, and the list of what was typed emptied |
| `ev-remote-command`, `ev-hidden-remote` | AnyDesk or RustDesk set up for use with nobody there, and a remote control program kept off the list of installed programs |
| `ev-gather-command` | An archive of only the newer files, or of only some kinds of document |
| `ev-cannot-start` | A program the registry makes fail each time it is started |
| `sharepoint-shell`, `local-policy-script` | ToolShell's pages on SharePoint, and a script in the machine's own policy folder |

The last five rows, and the addresses used against Triofox, CentreStack and GoAnywhere in web server logs, are from
reports of 2025 and 2026 by [Huntress](https://www.huntress.com/blog), [Microsoft](https://www.microsoft.com/en-us/security/blog/),
[Sophos](https://www.sophos.com/en-us/blog), [Arctic Wolf](https://arcticwolf.com/resources/blog/), [Google](https://cloud.google.com/blog/topics/threat-intelligence/),
[Kaspersky](https://securelist.com/) and [The DFIR Report](https://thedfirreport.com/). Facts only, no text.

#### Files from incident reports

`tests/test_hidden_traces.py` has a file for each with the ordinary look-alikes beside it.

| Rules | Looks for |
| ----- | --------- |
| `guard-misplaced`, `sysvol-program`, `carried-runtime`, `autoit-kept`, `made-up-folder` | Honest or unknown programs where they do not belong |
| `netsupport-kept`, `screenconnect-sent`, `code-tunnel`, `hidden-vm` | Ways in, by the files they keep |
| `lure-name`, `script-in-roaming`, `odd-cache-file` | Downloads named like something to read, GootLoader's script and a file among Windows' certificates |
| `memory-copy`, `public-list`, `note-like` | Copies of memory, lists about the network and names like a ransom note's |
| `npm-worm`, `fake-interview` | What Shai-Hulud and InvisibleFerret leave on a developer's computer |

The rules for commands that take passwords, delete recovery copies or stop records
know more ways of doing it, and more file sharing sites and tunnels are recognised.

### Linux and VMware ESXi

| Rules | From | Looks for |
| ----- | ---- | --------- |
| `nix-tool-attack`, `nix-tool-scan`, `nix-tunnel`, `nix-miner`, `nix-rootkit` | File names | Attack tools, scanners, tunnels, miners and rootkits |
| `esxi-backdoor` | File names | A backdoor for ESXi that Juniper Threat Labs described |
| `ev-nix-*`, `ev-esxi-*` | Shell histories, `auth.log`, `audit.log`, ESXi's logs | Commands, by what they do. They are Sigma's Linux rules and Atomic Red Team, rewritten as the table `SIGNS` in `docs/evidence/linux.js` |

The other `nix-*`, `esxi-*` and `ev-ssh-*` rules are about where these systems keep
things and who signed in, and do not come from a list.

### ATT&CK

`backend/attack.py` has a row for every rule, with the techniques it would be a sign
of **if an intruder did it**. A record that only helps to answer questions, such as
Prefetch, has none. The names come from `backend/attack.json`, which holds only the
techniques in use. A finding is not proof of a technique, and the pages say so.

The Report page can save the techniques as a layer for MITRE's ATT&CK Navigator, in
its format 4.5. Navigator 5.3.2 opened one. After a refresh, check that the newest
Navigator knows the same ATT&CK version, because it asks before it opens a layer made
for another one.

### Switching a list off

**Settings** switches each list on and off: MITRE ATT&CK by itself, and the others
together or one by one. `backend/threat_lists.py` has the switches and says which rules
are there only because of a list. A rule that was there before and got more names from a
list is not switched off with it. Nothing that was read is thrown away, so switching a
list on again brings its findings back with the marks they had. The Investigate page,
the report, the AI export and the layer all say when a list was off.

## Going through the lists again

Every few months is enough. The clones are only needed while you work.

```bash
mkdir /tmp/lists && cd /tmp/lists
for r in magicsword-io/LOLRMM magicsword-io/LOLDrivers BushidoUK/Ransomware-Tool-Matrix \
         wietze/HijackLibs SigmaHQ/sigma mthcht/awesome-lists; do
  git clone --depth 1 "https://github.com/$r"
done
curl -fLO https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json
cd <this repository>

# 1. File names those lists have and Trawl does not, the most often named first.
python3 -I tools/threat_data.py gaps /tmp/lists

# 2. The names of the ATT&CK techniques. That file is always the newest version.
python3 -I tools/threat_data.py attack /tmp/lists/enterprise-attack.json

# 3. The hashes of the drivers. It stops at a category it does not know.
python3 -I tools/threat_data.py hashes /tmp/lists

# 4. The programs with holes. The first line says which records of the database are needed: get each from
#    https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=<number>, a few a minute, and save it as <number>.json.
curl -fLO https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
python3 -I tools/threat_data.py holes /tmp/lists/known_exploited_vulnerabilities.json /tmp/lists/nvd --list
python3 -I tools/threat_data.py holes /tmp/lists/known_exploited_vulnerabilities.json /tmp/lists/nvd

# 5. Put the rules into the website, and test.
python3 tools/build_static.py
python3 -m unittest discover tests
```

`gaps` changes nothing: it is a list for a person to pick from. `attack` stops when
MITRE has withdrawn a technique, and says which number replaced it. ATT&CK 19 split
"Defense Evasion" into "Stealth" and "Defense Impairment" and moved many numbers, so
expect that after a big release.

The lists are other people's text. Read them as data: do not run anything from them,
and ignore anything in them that reads like an instruction.

### Before a name goes in

1. **Would an ordinary machine have it?** If so, leave it out, or tie it to a folder.
   `csagent.sys`, `cyvrlpc.sys` and `ksld.sys` are in LOLDrivers and are also drivers
   that real virus protection loads every day.
2. **Is it short, or a plain word?** `nps.exe` and `bore` mean other things too.
3. **Is there a second source?** Names that no other list or report had were dropped.
4. **Can the rule say what it does not show?** Every rule has to.
5. **Test it both ways**: a telling record and an ordinary one beside it, in
   `tests/test_artefacts.py` (files) or `tests/worker_signs.js` (events).

## What was not checked

- Everything was tested on made-up records, never on logs from a break-in.
- How often the new rules fire on ordinary machines is not known. The likeliest to
  give a false alarm are `borrowed-dll`, `ev-load-point`, `ev-print-monitor` and
  `ev-weakened`. The words of each say what ordinary thing leaves the same mark.
- 81 samples in LOLDrivers have no SHA-1, so they cannot be found by it. Seven more
  were left out, because the list also gives them as another kind of hash that no whole
  file has. It calls WinDivert harmful; here it is weak, as honest network tools use it.
- No log from a real Linux machine or ESXi host was tried. Newer ESXi hosts may write
  their lines a little differently.
- Passwords in Linux commands are shown as "(hidden)" where Trawl knows the place. Not
  caught: one typed by itself on a line, one in a variable whose name says nothing
  (`P=x`), a short token as the user in a web address, and one given to a program Trawl
  does not know. Read a report before it leaves your hands.
- No Amcache or Sysmon log from a real machine was tried with the driver hashes.
- `.sorry`, the web server that starts a shell (`ev-server-command`), the machine keys
  (`ev-machine-key`), MSBuild on a project file in ProgramData and `consent.exe` outside
  the Windows folder come from public reports of NemesIIS (CVE-2026-142748), Bumblebee
  and Akira in 2025 and 2026, read as search summaries and not word for word. They were
  tried on made-up records only. The same goes for `ev-renamed-many`, which knows no
  names at all: it counts documents given the same new ending in the change journal.
- How Windows shows the names of most of the server programs in `backend/holes.py` was not seen on a machine that has
  them: they are from what is known of each. A name that is written another way gives no finding. On five real
  Windows collections the list named nothing.
- These endings and notes came from general knowledge, with no list seen to have
  them: `.rhysida`, `.8base`, `.1nt3rlock`, `.akiranew`, `.royal_w`,
  `readme-gentlemen.txt` and `criticalbreachdetected.pdf`.

## Not taken, and could be

- **More of CISA's KEV.** Windows itself, Office, browsers and devices are most of it. Windows' own version says
  too little without its list of updates, which Trawl does not read.
- **More of Linux and ESXi.** Of what UAC writes about the running machine only the
  lists of programs are read, not the connections.
