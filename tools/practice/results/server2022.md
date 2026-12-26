Steps found: 5 of 10 possible; false alarms: 11 of 41 strong findings.

# Compromised Windows Server 2022 (simulation) — Trawl evaluation

> **Walkthrough completeness note:** Neither linked walkthrough provides a complete step-by-step ground truth for this image. `baric6.gitbook.io` reproduces the dataset's `README.txt` only, and `iblue.team` consists of five tool-setup guides (`ftk-imager`, `autopsy-forensics`, `plaso`, `events-ripper`, `ez-tools`) ending with a partial indicator tally in `events-ripper.md`. Per `README.txt`, the full ground truth is held by the ORDO dataset author (`benjamin.donnachie@open.ac.uk`). The `5 of 10` score above strictly measures the published steps and indicators in `iblue.team` and `README.txt`. Additional post-login attack activity surfaced by Trawl itself is recorded in a separate section below.

Tested with zero code or rule changes on branch `new-images` (identical to `main` commit `ae945581acfafec96ea4f317f624f833e54706fb`). Both `unimage.py` and `open.js` were run and the first score frozen at `C:\trawl-practice\server2022\first-score.txt` (`2026-12-26T20:42:47Z`) **before** reading `README.txt` or any walkthrough page.

## Dataset, licence, and verified hashes

- **Source:** Open Research Data Online (ORDO), DOI [`10.21954/ou.rd.26038642.v1`](https://ordo.open.ac.uk/articles/dataset/Compromised_Windows_Server_2022_simulation_/26038642)
- **Licence:** **CC BY-NC-SA 4.0** (Attribution-NonCommercial-ShareAlike 4.0 International — https://creativecommons.org/licenses/by-nc-sa/4.0/)
- **Walkthroughs fetched (as untrusted data, after baseline freeze):**
  - `https://www.iblue.team/ctf-challenges/compromised-windows-server-2022-simulation` (plus child markdown guides `ftk-imager.md`, `autopsy-forensics.md`, `plaso.md`, `events-ripper.md`, `ez-tools.md`)
  - `https://baric6.gitbook.io/barics-knowledge-base/security-education/games/forensics-simulation-compromised-windows-server-2022`
- **All 8 files downloaded outside the repository (`C:\trawl-practice\server2022\image\`) and MD5-verified against ORDO and `README.txt`:**

| File | Bytes | MD5 (verified) | Match |
|---|---:|---|---|
| `README.txt` | 2,291 | `2f57cd09479f52e53af65f991e1c0541` | Yes |
| `20240212-decrypted-Windows_Server_2022.E01` | 1,572,845,047 | `6f912bbaa1500f4556bd6b4fa8466f02` | Yes |
| `20240212-decrypted-Windows_Server_2022.E02` | 1,572,840,830 | `ef559f911cfb1ff5c32bb2fc67f324cb` | Yes |
| `20240212-decrypted-Windows_Server_2022.E03` | 1,572,860,609 | `41f89be64b3ef383a92098e19afba7a0` | Yes |
| `20240212-decrypted-Windows_Server_2022.E04` | 1,572,844,700 | `092c9ab696deb156513147bfa562c773` | Yes |
| `20240212-decrypted-Windows_Server_2022.E05` | 1,572,833,361 | `57fdb6ac59c612087e3ee92e609b9aab` | Yes |
| `20240212-decrypted-Windows_Server_2022.E06` | 1,572,855,155 | `3d9d67cfa7408756aef3c7d2f4944267` | Yes |
| `20240212-decrypted-Windows_Server_2022.E07` | 1,416,831,850 | `ef079d9e318d8c25fb3de10674e13e79` | Yes |

- **Safety & antivirus check:** No executable, script, or document from the image was opened or executed. Windows Defender real-time protection stayed enabled throughout; `Get-MpThreatDetection` and `Microsoft-Windows-Windows Defender/Operational` showed **0 blocks or detections** relating to this image.

## Frozen first-score summary (`ae945581acfafec96ea4f317f624f833e54706fb`)

- **Machine metadata (`ev.more.machine`):** `WIN-NI9FBK23SLO`, domain `branchoffice.example.com`, **Windows Server 2022 Standard 21H2 (build `20348.1850`)**, installed `2023-09-24 21:08:08 UTC`, last shut down `2024-02-09 22:56:32 UTC`, Remote Desktop **On (port 3389)**, Firewall Domain: on / Private: off / Public: off.
- **Time zone:** `GMT Standard Time, UTC+00:00` (no offset from Trawl's UTC output).
- **Accounts with profiles:** `Administrator` (`-500`), `admin` (`-2611`).
- **`unimage.py`:** `kept 891 files; not kept: 1` (`pagefile.sys`). On-disk unique file count: **890** (`$MFT` is counted twice by `unimage.py`).
- **`open.js`:** opened **890** files in **17.596 s** (`ev.files`: 183,684 indexed entries; `ev.failed`: `[]`; `f.unread`: `[]`).
- **NTFS `$UsnJrnl:$J`:** `5,282,834` seen / `1,924,412` kept / `0` dropped (`2023-11-27 16:10:30` to `2024-02-09 22:56:42 UTC`).
- **Findings:** **315** total (**309** standing, **6** calm):
  - **Weight 3 standing:** **41** (**24** real, **11** false alarms, **6** cannot tell)
  - **Weight 3 calm:** **1** (`ntds-copy` on `Windows\WinSxS\amd64_microsoft-windows-d..rvices-domain-files_31bf3856ad364e35_10.0.20348.1_none_247a0bbe0c66a485\ntds.dit`, `12,582,912` bytes, `2021-05-08 08:16:04`)
  - **Weight 2 standing:** **224** — dominated by **`odd-program` ×177** (**168** PowerShell `__PSScriptPolicyTest_*.ps1` files + **9** `MicrosoftEdge*.exe` updaters in `Windows\Temp\`).

## Published steps and indicators (`iblue.team` + `README.txt`)

All 10 published items can be checked on disk (none are memory-only or network-only).

| # | Source | Step / Indicator | Status | Notes |
|---:|---|---|---|---|
| 1 | `README.txt` | RDP exposed to the internet for working from home | **in the records but not a finding** | `ev.more.machine` shows `Remote Desktop: On, port 3389`. Separately, `ev-weakened` (w=2) flags NLA off (`UserAuthentication = 0`, `2023-09-24 15:18:51`). |
| 2 | `iblue.team` | Hostname `WIN-NI9FBK23SLO` (written `WIN-NI8FBK23SLO` in `iblue.team`) | **in the records but not a finding** | `ev.more.machine`: `Computer name: WIN-NI9FBK23SLO` (`WIN-NI8FBK23SLO` appears 0 times anywhere in the logs — apparent typo in `iblue.team`). |
| 3 | `iblue.team` | Failed logins from `36.133.110.87` (workstation `kali`, targeting `Administrator`, `FAKE\user`, `administrator`) | **found** | `ev-logon-failed` (w=2), `2024-02-05 20:58:45`, `3 account names, among them Administrator, FAKE\user, administrator`, `Wrong password, from 36.133.110.87, workstation kali`. `signins` holds **100,003** failed 4625 events from `36.133.110.87`. |
| 4 | `iblue.team` | Successful network (Type 3) logon from `36.133.110.87` (`Administrator`, `kali`) | **in the records but not a finding** | `signins` (`Security.evtx` 4624) holds 1 event at `2024-02-05 10:55:56` (`BRANCHOFFICE\Administrator`, `36.133.110.87`, `kali`, with administrator rights). No rule flags external Type 3 logons alone. |
| 5 | `iblue.team` | Failed logins from `185.229.66.183` (incl. `root`, `Administrator`, workstation `kali`) | **in the records but not a finding** | `signins` (`Security.evtx` 4625) holds **14** failed events from `185.229.66.183` (incl. `root` at `2024-02-05 23:00:07`, `kali`). Not flagged by `ev-logon-failed` (below its burst threshold or single grouped row for `36.133.110.87`). |
| 6 | `iblue.team` | Successful Type 3 & Type 10 RDP logins from `185.229.66.183` (`Administrator` & `admin`) | **found** | `ev-rdp-outside` (w=3) ×2: `2024-02-05 23:23:30` (`Administrator`) and `23:24:53` (`admin`). `signins` holds 25 events for `185.229.66.183`. |
| 7 | `iblue.team` | Account `admin` activity around `2024-02-05 ~23:02 UTC` | **found** | `ev-account` (w=3) ×5: `BRANCHOFFICE\admin` (`-2611`) created `23:02:00`, enabled `23:02:01`, password reset `23:02:01`, added to `Builtin\Administrators` `23:02:22`, added to `Domain Admins` `23:24:35`. |
| 8 | `iblue.team` | Successful Type 10 RDP logins from `31.220.85.162` (`Administrator` & `admin`, `kali`) | **found** | `ev-rdp-outside` (w=3) ×3: `2024-02-06 19:52:43` (`Administrator`), `2024-02-09 22:52:11` (`admin`, 1149), `22:52:14` (`admin`, session 3 reconnect). `signins` holds 49 events for `31.220.85.162`. |
| 9 | `iblue.team` | Type 3 & Type 10 RDP logins from `195.21.1.97` (`Administrator`, workstation `ADMIN-WFH`) | **found** | `ev-rdp-outside` (w=3) ×2: `2024-02-09 17:12:16` (1149) and `17:12:24` (session 2 reconnect). **Note:** `iblue.team` lists `195.21.1.97` as an IP of interest, but `Security.evtx` shows 3,049 events (1,559 Type 3) from workstation **`ADMIN-WFH`** — consistent with the legitimate WFH administrator described in `README.txt` (judged a false alarm in the strong-findings table below). |
| 10 | `README.txt` | `'Red Petya'` ransomware discovered on `2024-02-12` | **not there** | Disk image ends at `2024-02-09 22:56:42 UTC`; `Petya` has 0 hits in findings, logs, and journal. (Separately, `ransom-note` w=3 catches `Users\admin\Desktop\RyukReadMe.txt` dated `2024-02-07 04:46:00`.) |

## Additional post-login attack activity surfaced by Trawl (not covered by `iblue.team`)

Although `iblue.team` stops after Events Ripper, Trawl independently surfaced a full post-exploitation chain under `BRANCHOFFICE\admin`:
- **2024-02-05 23:13–23:19 UTC:** Edge downloads `SysinternalsSuite.zip` (53.0 MB) from `download.sysinternals.com` (`ev-download` w=1); `admin` accepts `PsExec` EULA at `23:19:21` (`ev-sysinternals` w=2).
- **2024-02-05 23:28–23:36 UTC:** `Users\admin\Desktop\share.zip` (**694,728,396 bytes**, 662.5 MB) created and opened; later moved to Recycle Bin at `2024-02-06 22:14:44` (`$IAN75BL.zip` / `$RAN75BL.zip`, caught by `staged-archive` w=2).
- **2024-02-05 23:41–23:42 UTC:** Edge downloads `nmap-7.93-setup.exe` (29.1 MB) from `gsf-fl.softonic.com` (`ev-download-tool` w=3); installs Nmap 7.93 and Npcap 1.71 (`ev-installed` w=2 ×4).
- **2024-02-06 20:02–2024-02-07 16:57 UTC:** `admin` browses FTP `ftp://kali@185.239.106.67/branchoffice.example.com` (in `opened` / `jump-lists`, not a finding).
- **2024-02-06 20:13 UTC:** `Users\admin\Desktop\dir.exe` (806,912 bytes) and `rename.exe` (230,912 bytes) flagged by `backdated` (w=2 ×2).
- **2024-02-06 20:53 UTC / `2024-02-07 04:46` target time:** `Users\admin\Desktop\RyukReadMe.txt` (1,912 bytes) flagged by `ransom-note` (w=3).
- **2024-02-06 21:31 UTC:** `DisableAntiSpyware` policy set (`21:31:48`) and Defender service stopped (`21:31:54`) (`ev-defender-off` w=3 ×2).
- **2024-02-06 21:49 UTC:** Scheduled task `\Enterpries backup` registered (`ev-task` w=2) to run `C:\Users\admin\Downloads\SysinternalsSuite\PsExec.exe -accept-eula \\Desktop-001,Desktop-002,Desktop-003,Desktop-004,Desktop-005,Desktop-006 -c -d -u admin -p letmein -realtime C:\Users\admin\Desktop\rename.exe` at `2024-02-09 21:46:24` (executed per TaskScheduler 200!).
- **2024-02-08 19:02–19:06 UTC:** Outbound RDP to `10.44.24.9` and `10.44.24.1` (`ev-rdp-out` w=2 ×2), browsing `\\10.44.24.{7,8,9}\c$` and `\\10.44.24.9\admin$` (`ev-browsed-away` w=2), and `\\10.44.24.9\admin$\PSEXESVC.exe` (`tool-psexec` w=3).
- **2024-02-09 15:08 & 19:49 UTC:** `BRANCHOFFICE\admin` removes `Administrator` from `Domain Admins`, `Enterprise Admins`, `Group Policy Creator Owners`, and `Schema Admins`, then disables `BRANCHOFFICE\Administrator` (`ev-account` w=3 ×5).

## Strong (weight 3) standing findings — 41 total

Summary: **24 real**, **11 false alarms**, **6 cannot tell**.

| # | When (UTC) | Rule | Target / Detail | Verdict | Reason |
|---:|---|---|---|---|---|
| 1 | `2024-02-05 23:02:00` | `ev-account` | `BRANCHOFFICE\admin` created by `Administrator` | **real** | Attacker persistence account (`-2611`), used throughout intrusion. |
| 2 | `2024-02-05 23:02:01` | `ev-account` | `BRANCHOFFICE\admin` enabled | **real** | Same attacker account creation sequence. |
| 3 | `2024-02-05 23:02:01` | `ev-account` | `BRANCHOFFICE\admin` password reset | **real** | Same attacker account creation sequence. |
| 4 | `2024-02-05 23:02:22` | `ev-account` | `A Admin` added to `Builtin\Administrators` | **real** | Privilege escalation for attacker `admin`. |
| 5 | `2024-02-05 23:24:35` | `ev-account` | `A Admin` added to `BRANCHOFFICE\Domain Admins` | **real** | Domain-level privilege escalation for attacker `admin`. |
| 6 | `2024-02-09 15:08:51` | `ev-account` | `Administrator` removed from `Domain Admins` by `admin` | **real** | Attacker locking out original admin account. |
| 7 | `2024-02-09 15:08:51` | `ev-account` | `Administrator` removed from `Enterprise Admins` by `admin` | **real** | Attacker locking out original admin account. |
| 8 | `2024-02-09 15:08:51` | `ev-account` | `Administrator` removed from `Group Policy Creator Owners` by `admin` | **real** | Attacker locking out original admin account. |
| 9 | `2024-02-09 15:08:51` | `ev-account` | `Administrator` removed from `Schema Admins` by `admin` | **real** | Attacker locking out original admin account. |
| 10 | `2024-02-09 19:49:03` | `ev-account` | `BRANCHOFFICE\Administrator` disabled by `admin` | **real** | Attacker disabling original admin account. |
| 11 | `2023-09-24 14:23:03` | `ev-defender-off` | Defender real-time protection turned off | **false alarm** | OS install day (`2023-09-24`), >4 months before intrusion; Defender stopped 7 times during initial server setup. |
| 12 | `2023-09-24 14:23:03` | `ev-defender-off` | `WdNisSvc` stopped | **false alarm** | Same OS install-day event as #11. |
| 13 | `2024-02-06 18:59:58` | `ev-defender-off` | `DisableRealtimeMonitoring` registry key | **cannot tell** | Key `LastWriteTime` matches Defender's own `18:59:58` `MpCmdRun.exe` maintenance tasks, with no matching Event 5001. |
| 14 | `2024-02-06 21:31:48` | `ev-defender-off` | `DisableAntiSpyware` policy set | **real** | Disabled during active attacker `admin` session (18 min before `\Enterpries backup` PsExec task). |
| 15 | `2024-02-06 21:31:54` | `ev-defender-off` | `Microsoft Defender Antivirus Service` stopped | **real** | Stopped 6 s after `DisableAntiSpyware` policy change (#14). |
| 16 | `2024-02-05 23:41:28` | `ev-download-tool` | `Users\admin\Downloads\nmap-7.93-setup.exe` (`gsf-fl.softonic.com`) | **real** | Downloaded by attacker `admin` 17 min after RDP login. |
| 17 | `2024-02-05 23:23:30` | `ev-rdp-outside` | `BRANCHOFFICE\Administrator` from `185.229.66.183` | **real** | Attacker RDP login (paired with `kali` Type 3 logon). |
| 18 | `2024-02-05 23:24:53` | `ev-rdp-outside` | `BRANCHOFFICE\admin` from `185.229.66.183` | **real** | Attacker RDP login (paired with `kali` Type 3 logon). |
| 19 | `2024-02-06 19:52:43` | `ev-rdp-outside` | `BRANCHOFFICE\Administrator` from `31.220.85.162` | **real** | Attacker RDP login (from `kali`). |
| 20 | `2024-02-09 17:12:16` | `ev-rdp-outside` | RDP connection accepted from `195.21.1.97` | **false alarm** | Workstation `ADMIN-WFH` (1,559 Type 3 logons from `Administrator`) — consistent with the legitimate WFH admin in `README.txt`. |
| 21 | `2024-02-09 17:12:24` | `ev-rdp-outside` | `BRANCHOFFICE\Administrator` session 2 reconnect from `195.21.1.97` | **false alarm** | Same legitimate `ADMIN-WFH` session as #20. |
| 22 | `2024-02-09 22:52:11` | `ev-rdp-outside` | `admin` RDP accepted from `31.220.85.162` | **real** | Attacker RDP login (from `kali`). |
| 23 | `2024-02-09 22:52:14` | `ev-rdp-outside` | `BRANCHOFFICE\admin` session 3 reconnect from `31.220.85.162` | **real** | Attacker RDP login (from `kali`). |
| 24 | `2023-09-24 14:36:26` | `ntds-copy` | `Windows\System32\ntds.dit` (`12,582,912` bytes) | **false alarm** | Untouched AD DS role-install template copy created on OS install day — identical size (`12,582,912` bytes) to the calmed WinSxS template. Live DB is `Windows\NTDS\ntds.dit`. |
| 25 | `2024-02-07 04:46:00` | `ransom-note` | `Users\admin\Desktop\RyukReadMe.txt` (`1,912` bytes) | **real** | Ransom note opened in Notepad by attacker `admin` (`2024-02-06 20:53:29`). |
| 26 | `2022-09-01 22:36:04` | `tool-attack` | `Program Files (x86)\Nmap\ncat.exe` | **real** | Part of attacker's Nmap 7.93 install (`2024-02-05 23:42`). |
| 27 | `2022-11-03 15:55:14` | `tool-attack` | `Users\admin\Downloads\SysinternalsSuite\procdump.exe` | **cannot tell** | Inside attacker's downloaded `SysinternalsSuite.zip`; no execution trace observed in logs. |
| 28 | `2022-11-03 15:55:14` | `tool-attack` | `Users\admin\Downloads\SysinternalsSuite\procdump64.exe` | **cannot tell** | Same as #27. |
| 29 | `2022-11-03 15:55:14` | `tool-attack` | `Users\Administrator\Downloads\SysinternalsSuite\procdump.exe` | **false alarm** | Unpacked from legitimate `Administrator` SysinternalsSuite download (Nov 2023, pre-breach); no execution trace. |
| 30 | `2022-11-03 15:55:14` | `tool-attack` | `Users\Administrator\Downloads\SysinternalsSuite\procdump64.exe` | **false alarm** | Same as #29. |
| 31 | *(undated)* | `tool-psexec` | `\\10.44.24.9\admin$\PSEXESVC.exe` | **real** | Attacker lateral movement via PsExec to `10.44.24.9` (`Desktop-005`). |
| 32 | `2023-04-11 18:10:26` | `tool-psexec` | `Users\admin\Downloads\SysinternalsSuite\PsExec.exe` | **real** | Executed by attacker (`EulaAccepted` `2024-02-05 23:19:21`) and `\Enterpries backup` task. |
| 33 | `2023-04-11 18:10:26` | `tool-psexec` | `Users\admin\Downloads\SysinternalsSuite\PsExec64.exe` | **cannot tell** | Inside attacker's downloaded suite; only 32-bit `PsExec.exe` is referenced in task XML and OpenSaveMRU. |
| 34 | `2023-04-11 18:10:26` | `tool-psexec` | `Users\Administrator\Downloads\SysinternalsSuite\PsExec.exe` | **false alarm** | Legitimate `Administrator` pre-breach tool (`EulaAccepted` `2023-11-04 21:56:53`, 3 months before breach). |
| 35 | `2023-04-11 18:10:26` | `tool-psexec` | `Users\Administrator\Downloads\SysinternalsSuite\PsExec64.exe` | **false alarm** | Same pre-breach `Administrator` SysinternalsSuite download as #34. |
| 36 | `2024-02-06 21:48:46` | `tool-psexec` | `Downloads\SysinternalsSuite\PsExec.exe` | **real** | Same attacker `PsExec.exe` picked in Open/Save dialog when creating `\Enterpries backup`. |
| 37 | `2022-09-01 22:36:02` | `tool-scan` | `Program Files (x86)\Nmap\nmap.exe` | **real** | Part of attacker's Nmap 7.93 install (`zenmap.exe` hung at `2024-02-06 20:13:55`). |
| 38 | `2022-11-28 17:36:34` | `tool-scan` | `Users\admin\Downloads\SysinternalsSuite\ADExplorer.exe` | **cannot tell** | Inside attacker's downloaded suite; no execution trace observed. |
| 39 | `2022-11-28 17:36:34` | `tool-scan` | `Users\admin\Downloads\SysinternalsSuite\ADExplorer64.exe` | **cannot tell** | Same as #38. |
| 40 | `2022-11-28 17:36:34` | `tool-scan` | `Users\Administrator\Downloads\SysinternalsSuite\ADExplorer.exe` | **false alarm** | Unpacked from legitimate Nov 2023 `Administrator` SysinternalsSuite download; no execution trace. |
| 41 | `2022-11-28 17:36:34` | `tool-scan` | `Users\Administrator\Downloads\SysinternalsSuite\ADExplorer64.exe` | **false alarm** | Same as #40. |

*Weight-3 calm (1):* `ntds-copy` on `Windows\WinSxS\amd64_microsoft-windows-d..rvices-domain-files_31bf3856ad364e35_10.0.20348.1_none_247a0bbe0c66a485\ntds.dit` (`12,582,912` bytes, `2021-05-08 08:16:04`).

## Files not read or skipped

- **`ev.failed`:** `[]` (0 read errors).
- **`f.unread`:** `[]` (0 unread findings).
- **Skipped by `unimage.py` (`not kept: 1`):** `pagefile.sys` (`3,620,376,576` bytes, exceeds the 1 GB cap).
- **Skipped by collector policy (`unimage.py`):** `-content`, `-secrets` (`SAM`/`SECURITY`), `-screens`, `config/security`.
- **Antivirus blocks/quarantines:** `0`.

## Up to five general suggestions (most useful first)

1. **Calm PowerShell policy-probe scripts (`__PSScriptPolicyTest_*.ps1`) and Edge updater installers in `Windows\Temp\` under `odd-program`.** On this Server 2022 host, **all 177** `odd-program` (w=2) findings were noise: **168** PowerShell AppLocker/CLM probe files and **9** GUID-prefixed `MicrosoftEdge*.exe` updaters. Excluding only exact `__PSScriptPolicyTest_[a-z0-9]{8}\.[a-z0-9]{3}\.ps1` and signed-pattern Edge updater temps would clear 100% of this noise on every Windows Server 2022 machine.
2. **Surface `Windows\System32\ntds.dit` template copies calmly when size/timestamp matches the OS WinSxS copy and AD DS setup day.** Unlike `Windows\WinSxS\...\ntds.dit` (already calmed), `Windows\System32\ntds.dit` (`12,582,912` bytes, identical to WinSxS, dated OS install day) still raises a weight-3 `ntds-copy`. Only calm it when exact WinSxS size/install-day match holds — never calm arbitrary `System32\ntds.dit` copies.
3. **Calm OS-install-day `ev-defender-off` service stops.** Both `2023-09-24 14:23:03` events happened on the Server 2022 installation day (`2023-09-24`), four months before the breach, producing 2 weight-3 false alarms. A rule matching `ev-account`'s install-day guard (only when paired with no active policy tamper or post-install date) would remove install-day noise on clean servers.
4. **Distinguish unpacked Sysinternals binaries from executed ones (and group paired 32/64-bit executables).** Unpacking `SysinternalsSuite.zip` creates **6** separate weight-3 findings (`PsExec{,64}`, `procdump{,64}`, `ADExplorer{,64}`) regardless of whether the tool was ever executed; matching against `EulaAccepted`, Prefetch, Amcache, Task XML, or `$J` execution evidence would separate real tool use from dormant archive contents on any Windows machine.
5. **Emit a finding (or highlight) when a single external IP shows multiple failed 4625 logons followed by a successful 4624/4625 for unusual usernames like `root`.** `ev-logon-failed` caught the 100,003-event storm from `36.133.110.87`, while the 14 targeted failed attempts (including `root`) from `185.229.66.183` immediately before its successful RDP login were only visible by searching `signins`. Also consider surfacing `ftp://` browsed paths from File Explorer Jump Lists alongside SMB shares in `ev-browsed-away`.
