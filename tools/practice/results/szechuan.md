# Job B: The Stolen Szechuan Sauce (DFIR Madness Case 001)

Sources fetched as untrusted data:
- Case page: `https://dfirmadness.com/the-stolen-szechuan-sauce/`
- Answers page: `https://dfirmadness.com/answers-to-szechuan-case-001/`
- Timing walkthrough: `https://dfirmadness.com/case-001-the-timing-of-it-all/`

Downloaded archives (kept strictly outside the repo in `C:\trawl-practice\szechuan\`):
- `DC01-E01.zip` — 4,836,649,413 bytes, MD5 `E57FC636E833C5F1AB58DFACE873BBDE` (matches case page)
- `DESKTOP-E01.zip` — 6,843,484,923 bytes, MD5 `71C5C3509331F472ABCDF81EB6EFFF07` (matches case page)

Safety note: this case contains real malware inside the disk images. Neither image was mounted or executed; `unimage.py` only copied forensic records. No executables or scripts from the images were opened or run. Windows Defender stayed enabled and reported zero blocks or quarantines (only routine health reports ID 1150/1151).

## Summary

| Field | DC01 (`CITADEL-DC01`) | DESKTOP (`DESKTOP-SDN1RPT`) |
| --- | --- | --- |
| OS / build | Windows Server 2012 R2 Standard Evaluation (6.3 build 9600) | Windows 10 Enterprise Evaluation 2004 (build 19041.264) |
| Domain / IP | `C137.local` / `10.42.85.10` | `C137.local` / `10.42.85.115` |
| Image segments | `20200918_0347_CDrive.E01`–`.E02` | `20200918_0417_DESKTOP-SDN1RPT.E01`–`.E04` |
| `unimage.py` kept / skipped | 326 saves (325 unique files; `$MFT` saved twice) / 1 skipped (`pagefile.sys`, 1,207,959,552 bytes > 1 GB) | 815 saves (814 unique files; `$MFT` saved twice) / 1 skipped (`pagefile.sys`, 1,207,959,552 bytes > 1 GB) |
| AV blocked / quarantined | 0 | 0 |
| Trawl files opened (`ev.files`) | 324 (plus `$MFT` index = 325 unique) | 813 (plus `$MFT` index = 814 unique) |
| Trawl `ev.failed` / `f.unread` | `[]` / `[]` | `[]` / `[]` |
| Journal (`$Extend\$J`) | 82,085 seen / 32,199 kept / 0 dropped (`2020-09-17 15:51:42` to `2020-09-19 04:52:45`) | 43,463 seen / 17,883 kept / 0 dropped (`2020-09-19 01:31:32` to `2020-09-19 05:17:47`) |
| Total findings | 118 | 108 |
| Standing findings (`!calm`) | 117 (1 calm) | 63 (45 calm) |
| Strong standing (weight 3) | **65** (60 false alarms, 5 true positives) | **12** (9 false alarms, 3 true positives) |
| Strong calm (weight 3, `calm`) | 1 (`ev-account`) | 22 (`ev-account`) |
| Machine clock / time zone | `Pacific Standard Time` (UTC-8 / UTC-7 DST). Victim is in Colorado (UTC-6 MDT). Local clock was set correctly to Colorado time, so raw host UTC timestamps are **+1 hour ahead of true UTC**. | `Pacific Standard Time` (UTC-8 / UTC-7 DST). Same **+1 hour** offset vs. true UTC. |

Both `unimage.py` and `open.js` ran cleanly on Windows (Python 3.13.3, Node v26.13.1): DC01 opened in 1.726 s; DESKTOP opened in 1.997 s.

Note on the answers page: the answers write `coreupdate.exe` in prose, whereas the actual binary on both machines is `coreupdater.exe` (and the Run-key value name is `coreupdate`). The timestamps in the table below show true UTC from the answers alongside the raw host UTC (+1 h) shown by Trawl on `2020-09-19` (unless noted).

## Steps from the answers

| Answer time (UTC) | Host time (UTC, +1 h) | Machine | Step | Status | Notes |
| --- | --- | --- | --- | --- | --- |
| 02:19 | ~03:19 | DC01 | Single NMAP probe of TCP 3389 from `194.61.24.102` | **not there** | Network-only (PCAP); no disk record for a single TCP probe. |
| 02:21 | 03:21:25–03:21:46 | DC01 | RDP brute force with Hydra from `194.61.24.102` | **found** | `ev-logon-failed` (w=2): 95 × Security 4625 `Administrator`, wrong password, workstation `kali`. Source IP is not in 4625 workstation field (shows `kali`). |
| 02:21 | 03:21:47–03:21:48 | DC01 | `CITADEL\Administrator` logs in over RDP from `194.61.24.102` | **found** | `ev-rdp-outside` (w=3): Event 1149 (`n=4`, `first` `03:21:47`) and Event 21 (`n=12`, `first` `03:21:48`). Grouped row displays latest time `03:56:04` (second session). |
| 02:24:06 | 03:23:41–03:24:12 | DC01 | IE downloads `coreupdater.exe` from `194.61.24.102` over HTTP | **in the records but not a finding** | `http://194.61.24.102/` in IE `TypedURLs` (`03:23:41`); `coreupdater[1].exe` (`03:24:06`) and `Downloads\coreupdater.exe` (`03:24:12`) in `$J`; `Downloads\coreupdater.exe` in `OpenSavePidlMRU`. Not surfaced as a finding. |
| — | 03:24:50 | DC01 | `coreupdater.exe` moved from `Downloads` to `C:\Windows\System32\` | **in the records but not a finding** | `$J` records `Renamed coreupdater.exe` into `Windows\System32` at `03:24:50`. No finding. |
| — | 03:25:44 | DC01 | Privilege escalation / named-pipe service `outmgo` (`cmd.exe`) | **found** | `ev-attack-service` (w=3): `cmd.exe /c echo outmgo > \\.\pipe\outmgo` (also `mszhao` at `03:44:29` and `pmhrio` at `03:56:55` during second login). |
| 02:27:49 | 03:27:49 | DC01 | Malware installed as auto-start LocalSystem service (`coreupdater`) | **found** (weight 1 rollup) | Buried inside `ev-service-usual` (w=1): "34 services and drivers were installed ... The newest: `coreupdater.exe`. `coreupdater`, runs as LocalSystem, auto start". Not promoted to w=2 or w=3. |
| — | 03:29:35 | DC01 | `spoolsv.exe` crash (Meterpreter migration attempt) | **found** (weight 1) | `wer` (w=1): `AppCrash_spoolsv.exe_...\Report.wer`, code `c0000005`. |
| — | 03:30:01 | DC01 | Registry Run-key persistence (`HKLM\...\Run\coreupdate`) | **found** (weight 2) | `ev-autostart` (w=2): `%COMSPEC% /b /c start /b /min powershell -nop -w hidden -c "sleep 0; iex(...FromBase64String((Get-Item 'HKLM:Software\9sEoCawv').GetValue('45SVAG2o')))"`. |
| — | 03:31:50–03:32:21 | DC01 | Attacker opens `NoJerry.txt`, `PortalGunPlans.txt`, `SECRET_beth.txt`, `Szechuan Sauce.txt` | **found** (weight 2) | `ev-opened-away` (w=2) via LNKs/jump lists on `\\CITADEL-DC01\FileShare\Secret` (`Szechuan Sauce.txt` exact at `03:32:21`, matching answer `02:32:21 UTC`!). |
| @02:30 | 03:32:39 | DC01 | Secrets compressed into `Secret.zip` | **in the records but not a finding** | `$J` shows `FileShare\Secret.zip` created via temp file at `03:32:39`. No finding. |
| @02:31 | 03:34:18 | DC01 | `Secret.zip` exfiltrated then deleted | **in the records but not a finding** | Deletion is in `$J` (`03:34:18 Deleted FileShare\Secret.zip`). Exfiltration itself is not on disk (network/memory only). |
| 02:34 | 03:34:27 | DC01 | `SECRET_beth.txt` deleted (moved to Recycle Bin) | **found** (weight 1) | `recycle` (w=1) for `$IU2L112.txt`; `$J` shows rename to `$RU2L112.txt` from `SECRET_beth.txt`. |
| 02:34 | 03:34:56–03:35:15 | DC01 | Replacement `Beth_Secret.txt` created & opened | **found** (weight 2) | `ev-opened-away` (w=2) at `03:35:07` (0 bytes when opened); `$J` shows rename from `New Text Document.txt` (`03:35:06`) and write (`03:35:15`). |
| 02:35:54 | 03:35:54–03:36:25 | DC01 | Lateral movement via RDP to `DESKTOP-SDN1RPT` (`10.42.85.115`) | **found** (weight 2) | `ev-rdp-out` (w=2, 3 rows): Event 1024 (`03:35:54`), Event 1102 (`03:36:23` to `10.42.85.115`), registry entry (`03:36:25`). |
| 02:35:54 | 03:36:22–03:36:25 | DESKTOP | Incoming RDP from DC01 (`10.42.85.10`) as `C137\Administrator` | **found** (weight 2) | `ev-rdp-in` (w=2): Event 21 session 3 (`first` `03:36:23`, `when` `03:36:25`). |
| @02:38 | 03:38:20 | DC01 | `Beth_Secret.txt` timestomped to match `PortalGunPlans.txt` | **in the records but not a finding** | `$J` shows `Times or attributes changed` at `03:38:20`. In `$MFT` #87111, `$SI` is `2020-09-18 23:33:54`/`23:35:35` (1 h off `PortalGunPlans.txt`'s `22:33:54`/`22:35:35`) while `$FN` is `2020-09-19 03:34:56` (4 h newer). Trawl's `backdated` rule only checks programs, not `.txt` files. |
| — | 03:39:44–03:39:45 | DESKTOP | Defender real-time protection turned off | **found** (weight 3) | `ev-defender-off` (w=3, 2 rows): registry `DisableRealtimeMonitoring` (`03:39:44`) and Defender Event 5001 (`03:39:45`). |
| 02:40 | 03:39:57–03:40:00 | DESKTOP | Edge downloads `coreupdater.exe` from `194.61.24.102` | **in the records but not a finding** | `coreupdater[1].exe` in Edge cache (`03:39:57`) and `Downloads\coreupdater.exe` (`03:40:00`) in `$J` and `OpenSavePidlMRU`. Download URL/IP not collected (no Edge history db in `targets.json` output). |
| — | 03:40:42–03:40:49 | DESKTOP | `coreupdater.exe` moved to `System32` and run | **in the records but not a finding** | `$J` rename (`03:40:42`); Prefetch `COREUPDATER.EXE-157C54BB.pf` and `UserAssist` (`03:40:49`). |
| @02:41 | 03:42:42 | DESKTOP | `coreupdater` auto-start LocalSystem service installed | **found** (weight 1 rollup) | Buried as item #2 inside `ev-service-usual` (w=1): "18 services and drivers were installed ... The newest: `WUDFRd.sys`". |
| — | 03:43:14 | DESKTOP | Named-pipe service `nehgye` (`cmd.exe`) | **found** (weight 3) | `ev-attack-service` (w=3): `cmd.exe /c echo nehgye > \\.\pipe\nehgye`. |
| @02:41 | 03:44:03 | DESKTOP | Registry Run-key persistence (`HKLM\...\Run\coreupdate`) | **found** (weight 2) | `ev-autostart` (w=2): `%COMSPEC% /b /c start /b /min powershell -nop -w hidden -c "sleep 0; iex(...FromBase64String((Get-Item 'HKLM:Software\q9Z1bssi').GetValue('JqxNhWJA')))"`. |
| — | 03:45:34–03:45:54 | DESKTOP | Attacker opens Morty's `My Social Security Number.txt`, `Plans.txt`, `Portal_gun.png` | **in the records but not a finding** | Recorded in LNKs, jump lists, RecentDocs, and `$J` (not flagged as `ev-opened-away` because local disk). |
| @02:46 | 03:46:15–03:46:18 | DESKTOP | `loot.zip` created in `Users\mortysmith\Documents` | **in the records but not a finding** | `$J` shows `My Social Security Number.zip` (`03:46:15`) renamed to `loot.zip` (`03:46:18`), plus LNK/Quick Access/RecentDocs. |
| @02:48 | 03:47:09 | DESKTOP | `loot.zip` exfiltrated and deleted | **in the records but not a finding** | Deletion is in `$J` (`03:47:09 Deleted Users\mortysmith\Documents\loot.zip`). Exfiltration itself is not on disk. |
| — | 03:47:39 | DESKTOP | `Thoughts.txt` opened from `Users\mortysmith\Desktop` | **in the records but not a finding** | Recorded in LNK, jump lists, RecentDocs, and `$J`. |
| @02:52 / 02:56 | 03:52:46–03:57:41 | DC01 | First RDP session ends (`03:52:46`); attacker logs back in (`03:56:04`), restarts `coreupdater.exe` (`03:56:37`), installs `pmhrio` (`03:56:55`), signs out (`03:57:40`) | **found** | Session 2 start/accept in `ev-rdp-outside` (w=3), `pmhrio` in `ev-attack-service` (w=3). `coreupdater.exe` launch (`UserAssist`) and logoff (`03:52:46`, `03:57:40`) are in the records. |
| — | 05:08:40–05:08:44 | DESKTOP | `coreupdate` Run-key persistence fires during `ricksanchez` sign-in for imaging | **found** (weight 2) | `ev-powershell` (w=2, 5 rows): decompressed Gzip/Base64 reflective PowerShell loader (`UnsafeNativeMethods`/`GetProcAddress`). |
| — | 05:08:58–05:13:21 | DESKTOP | Examiner imaging (`Incident_drive` USB + FTK Imager `ad_driver.sys`) | **found** (weight 2) | `ev-usb`, `ev-browsed-away`, `ev-opened-away`, `ev-service`, `ev-service-odd` — collection artifacts (also `ad_driver.sys` on DC01 at `04:39:59`). |
| Q: C2 IP | — | Both | Malware C2 IP `203.78.103.109` | **not there** | Not present in disk artifacts read by Trawl (network/memory only). |
| Q: Logged-on users | — | Both | DC01: `Administrator`; DESKTOP: `Administrator`, `ricksanchez`, `mortysmith`, `Admin` | **found** (weight 1) | `first-signin` (w=1) and `ev.more.machine` profiles match all local profiles on both hosts. |

*Note:* The answers page lists `@0850` / `@0852` (an apparent author typo on that page for ~02:50 / ~02:52 UTC, matching `03:52:46` host logoff above).

## Strong (weight 3) standing findings

### DC01 (65 total: 60 false alarms, 5 true positives)

**False alarms (60):**
- **`ntds-copy` (2):**
  1. `Windows\System32\ntds.dit` (12,599,296 bytes, `2020-09-17 17:51:32`)
  2. `Windows\WinSxS\amd64_microsoft-windows-d..rvices-domain-files_31bf3856ad364e35_6.3.9600.16384_none_8bc96e4517571480\ntds.dit` (12,599,296 bytes, `2020-09-17 17:51:02`)
  *Why:* Both are untouched 12,599,296-byte template copies created during AD DS role installation prior to DC promotion (`17:57:13`); the live database is `Windows\NTDS\ntds.dit` (seen modified in `$J`). `ntds-copy`'s `outside` regex only excludes `windows\ntds`.
- **`ev-account` (58):**
  - 17 events on `2020-09-17 17:57:13` performed by `NT AUTHORITY\ANONYMOUS LOGON` during Active Directory forest creation (`krbtgt` creation, `WIN-E0PO207ERMD$` enabled, default AD group population).
  - 1 machine-account rename (`WIN-E0PO207ERMD$` → `CITADEL-DC01$`, `2020-09-18 22:26:43`).
  - 2 computer-account join events (`DESKTOP-SDN1RPT$` enabled and password reset, `2020-09-18 22:42:14`).
  - 36 lab user provisioning events (`2020-09-18 00:52–04:39`): `jerrysmith` (3), `summersmith` (3), `ricksanchez` (3), `bethsmith` (3), `mortysmith` (5: created/deleted then recreated), `birdman` (19: 8 create/delete pairs plus final create/enable/reset).
  - 2 admin group additions (`Rick Sanchez` added to `C137\Domain Admins` and `Builtin\Administrators`, `2020-09-18 05:13–05:14`).
  *Why:* All 58 occurred during initial DC promotion and lab setup before the breach (`2020-09-19 03:21` host time). The 17 `ANONYMOUS LOGON` DC-promo events are deterministic OS noise; the remaining 41 are normal/lab admin provisioning (legitimate admin activity, not attacker).

**True positives (5):**
- **`ev-attack-service` (3):** `outmgo` (`03:25:44`), `mszhao` (`03:44:29`), `pmhrio` (`03:56:55`) — `cmd.exe /c echo <name> > \\.\pipe\<name>` (Metasploit `getsystem` named-pipe impersonation).
- **`ev-rdp-outside` (2):** Event 1149 (`n=4`, `03:21:47`–`03:56:04`) and Event 21 (`n=12`, `03:21:48`–`03:56:04`), `C137\Administrator` from `194.61.24.102`.

*(The 1 calm weight-3 finding on DC01 is an OS setup password reset by `WORKGROUP\WIN-E0PO207ERMD$`.)*

### DESKTOP (12 total: 9 false alarms, 3 true positives)

**False alarms (9):**
- **`ev-account` (9):**
  - 3 events (`2020-09-18 21:40:37`): `DESKTOP-SDN1RPT\defaultuser0` deleted and removed from `Builtin\Users` and `DESKTOP-SDN1RPT\None` by `DESKTOP-SDN1RPT\Admin`. (Windows OOBE cleanup, missed by Trawl's calm rule because the actor is `Admin` rather than `WORKGROUP\...$`.)
  - 2 events (`2020-09-18 21:42:16`): Domain-join group nesting (`S-1-5-21-...-512` Domain Admins → `Builtin\Administrators`, `-513` Domain Users → `Builtin\Users`) by `DESKTOP-SDN1RPT\Admin`.
  - 4 events (`2020-09-18 22:55:33–34`): `Administrator`, `-512`, `-513`, and `mortysmith` added to `Builtin\Remote Desktop Users` by `C137\ricksanchez` (lab setup prior to attack).
  *Why:* All 9 are OS OOBE, domain-join, or pre-incident lab setup.

**True positives (3):**
- **`ev-defender-off` (2):** `DisableRealtimeMonitoring` registry key (`03:39:44`) and Defender Event 5001 (`03:39:45`).
- **`ev-attack-service` (1):** `nehgye` (`03:43:14`) — `cmd.exe /c echo nehgye > \\.\pipe\nehgye`.

*(Non-weight-3 false-alarm note: `pf-paste` w=2 on DESKTOP flags `WSCRIPT.EXE-3FF4D889.pf` at `01:08:29`, right before the `01:08:36` shutdown during VM setup.)*

## Files not read, skipped, or blocked

- **Antivirus blocks/quarantines:** None on either machine.
- **`ev.failed` / `f.unread`:** Empty (`[]`) on both DC01 and DESKTOP.
- **Skipped by `unimage.py`:**
  - `DC01`: `pagefile.sys` (1,207,959,552 bytes, > 1 GB limit). Policy skips: `-content`, `-secrets` (`SAM`/`SECURITY`), `-screens`.
  - `DESKTOP`: `pagefile.sys` (1,207,959,552 bytes, > 1 GB limit). Policy skips: `-content`, `-secrets` (`SAM`/`SECURITY`), `-screens`.
- **Present in extracted folder but not parsed into records:**
  - `DC01`: `logs` 107 files (13 read; remaining channels not parsed by Trawl), `other` 104 files (0 read — `.LOG1`/`.LOG2` hive transaction logs replayed into hives, extra files). Also `Current.mdb` (UAL) was in dirty shutdown state (0 records read).
  - `DESKTOP`: `prefetch` 197 files (196 read — `VSSVC.EXE-6C8F0C66.pf` is all zero bytes), `logs` 159 files (14 read), `other` 199 files (0 read).
- **Script quirk (non-fatal):** `unimage.py` copies `$MFT` once via `collector/targets.json` and a second time unconditionally at line 94, so its `kept` count is 1 higher than unique files on disk (326 vs. 325; 815 vs. 814).

## Suggested changes (most useful first)

1. **Promote hidden/encoded PowerShell autostart and script-block execution (`ev-autostart`, `ev-powershell`) to weight 3.** On both DC01 (`03:30:01`) and DESKTOP (`03:44:03`), the `coreupdate` Run key uses `%COMSPEC% /b /c start /b /min powershell -nop -w hidden -c "sleep 0; iex([System.Text.Encoding]::Unicode.GetString([System.Convert]::FromBase64String((Get-Item 'HKLM:Software\...').GetValue('...'))))"`, and DESKTOP actually ran a Gzip/Base64 reflective loader (`UnsafeNativeMethods`/`GetProcAddress`) at `05:08:42–05:08:44`. Both sit at weight 2 alongside routine USB/imaging events. Matching the full obfuscated launcher command pattern (not single tokens) warrants weight 3.
2. **Exclude AD DS template copies of `ntds.dit` from `ntds-copy` (weight 3).** On DC01, both strong `ntds-copy` hits are identical 12,599,296-byte template files installed by AD DS (`Windows\WinSxS\amd64_microsoft-windows-d..rvices-domain-files_...\ntds.dit` and `Windows\System32\ntds.dit` created before DC promotion), while `ntds-copy`'s `outside` pattern only excludes `windows\ntds`. Calm the WinSxS component path (and `System32\ntds.dit` only when its size/time matches the AD DS feature template copy, never arbitrary drops).
3. **Extend timestomp (`$SI` < `$FN`) detection beyond executables.** `FileShare\Secret\Beth_Secret.txt` on DC01 has `$SI` created `2020-09-18 23:33:54` vs. `$FN` created `2020-09-19 03:34:56` (4 hours earlier) plus a `$J` `Times or attributes changed` entry at `03:38:20`, yet Trawl emitted no finding because `backdated` only inspects programs. Checking non-program files (at least in user/share folders when `$SI` is significantly older than `$FN` and lacks subsecond precision or matches a `$J` timestamp-change event) would catch document timestomping.
4. **Stop burying new auto-start `LocalSystem` services inside weight-1 `ev-service-usual`.** Both DC01 (`03:27:49`) and DESKTOP (`03:42:42`) installed `coreupdater.exe` as an auto-start `LocalSystem` service in `C:\Windows\System32\`. Both were rolled into a single weight-1 summary (`34 services...` / `18 services...`), and on DESKTOP `coreupdater.exe` was hidden behind the newer `WUDFRd.sys` driver installed when the examiner plugged in the USB drive. Separating auto-start `LocalSystem` user-mode services added after OS install (especially when `$J` shows the exe renamed into `System32` from `Downloads`) would surface the malware service immediately.
5. **Calm deterministic DC promotion and OOBE `defaultuser0` account events in `ev-account` (weight 3).** 58 of DC01's 65 strong findings and 9 of DESKTOP's 12 are `ev-account`. Calming (a) initial AD forest creation events performed by `NT AUTHORITY\ANONYMOUS LOGON` (creating `krbtgt` and populating built-in domain groups) and (b) deletion/group-removal of `defaultuser0` regardless of whether the actor is `WORKGROUP\...$` or the local setup admin removes 20 noisy weight-3 hits across these two images while keeping real backdoor account activity loud.

*(Not done: no Trawl rules, code, or `unimage.py` were edited; PCAP, memory images, pagefiles, and protected-files archives were not downloaded since Job B covers the two `.E01` disk images only.)*
