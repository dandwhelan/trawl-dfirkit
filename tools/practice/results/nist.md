# NIST Data Leakage Case — Trawl evaluation

Tested on Windows 10/11 against the CFReDS 2015 Data Leakage Case PC image (`cfreds_2015_data_leakage_pc.E01`–`.E04`, 7,825,209,454 bytes total, matching PDF §4.2) and answer guide (`leakage-answers.pdf`, July 23, 2018). Email steps are excluded because Trawl does not read email (`.ost`).

## Summary

- **Image extraction (`unimage.py`)**: 18 s, exit code 0. Reported `kept 582 files; not kept: 2` (`hiberfil.sys`, `pagefile.sys` — both over the 1 GB cap). On disk `nist-out` contains **581** files (`$MFT` is listed twice in `collector/targets.json` and saved unconditionally at the end of `unimage.py`, incrementing `kept` twice for the same path). Zero antivirus blocks.
- **Trawl run (`open.js`)**: opened **581** files in **2.255 s** (`ev.files`: 580 evidence files + `$MFT` index). `ev.failed`: `[]` (**0 failed**). Raw NTFS `$MFT` (17,631 folders, 80,101 files) and `$UsnJrnl:$J` (317,137 seen / 136,265 kept, `2015-03-22 15:15:08` to `2015-03-25 15:31:06 UTC`).
- **Findings**: **115** total, **104** standing, **19** strong standing (weight 3). (11 calm: 7 `ev-account` for `informant` created by `WORKGROUP\WIN-D9RGPJQ68G8$` during OS setup, 4 `tasks` for Google/Office.)
- **Time zone**: The PC registry (`SYSTEM\ControlSet001\Control\TimeZoneInformation`) is `Eastern Standard Time` (`UTC-05:00`), with daylight saving active (**EDT = UTC-04:00**) during `2015-03-22` to `2015-03-25`. Trawl displays **UTC**; PDF Section 3 (and Q8, Q11, Q12, Q15, Q16, Q22, Q23, Q30, Q33, Q52) use **EDT (UTC-04:00)** — confirmed by `sync_log.log` (`-0400`) and shutdown time (`2015-03-25 15:31:05 UTC` = `11:31:05 EDT`). (Note: PDF Q6 and Q10 applied UTC-05:00 without DST, shifting those two tables 1 hour early.)
- **Section 3 non-email steps (70 total; 18 email steps excluded)**:
  - **Found**: **13** (3 partial: #3, #35, #60)
  - **In the records but not a finding**: **37**
  - **Not there**: **20**
- **Strong (weight 3) standing findings (19 total)**:
  - **2** clear system false alarms (`ev-defender-off` ×1, `ev-load-point` ×1)
  - **17** `ev-account` hits on normal baseline accounts (`admin11`, `ITechTeam`, `temporary`) created during scenario setup on `2015-03-22` (accurate detections of account creation, not part of the leakage crime; no strong findings cover the actual leakage or last-day anti-forensics)
- **Last-day anti-forensics (2015-03-25)**: Trawl records Eraser and CCleaner extensively in Prefetch, UserAssist, Registry Run (`Eraser.exe /atRestart`), Jump Lists, `ComDlg32`, and `$UsnJrnl` (including Eraser's 7-pass DoD rename/wipe of `\Desktop\temp` into `[QAT` / random names). **However, no finding catches Eraser or running CCleaner.** The only anti-forensics findings are:
  - `tasks` (weight 2): `Windows\System32\Tasks\CCleanerSkipUAC`
  - `pf-cover` (weight 2): `WEVTUTIL.EXE` ×2 at `14:54:07–09 UTC` — **incidental false alarm**, triggered during `.NET Framework 4` installation (Eraser bootstrapper, `14:50:15–14:57:31 UTC`), not log clearing.

## Section 3 steps (non-email)

| # | Local time (EDT) | UTC time | Step | Status | Notes |
|---:|---|---|---|---|---|
| 1 | ~2015-03-22 10:34 | 2015-03-22 14:34:26 | Install OS (Windows 7 Ultimate) | in the records but not a finding | `ev.more.machine` shows Windows 7 Ultimate, build 7601, `InstallDate 2015-03-22 14:34:26 UTC`. `informant` setup `ev-account` events calmed. |
| 2 | ~2015-03-22 | — | Configure timezone (Eastern Time) | in the records but not a finding | `ev.more.machine` shows `Eastern Standard Time, UTC-05:00; UTC-04:00 with daylight saving`. |
| 3 | ~2015-03-22 11:04–11:12 | 2015-03-22 15:04–15:12 | Install Apps (MS Office, IE, Chrome) | found | Partial: `job-files` (w=2) flagged `GoogleUpdateTaskMachineCore/UA.job`. Office/Chrome/IE setup also appear in `ev-service-usual`, `browser`, `starts`, and calmed `tasks`. |
| 4 | ~2015-03-22 | — | Create/download business data | in the records but not a finding | Normal baseline Office documents; no finding expected. |
| 5 | ~2015-03-22 11:51–11:53 | 2015-03-22 15:51:54–15:53:11 | Create accounts (`admin11`, `ITechTeam`, `temporary`) | found | 17 standing `ev-account` (w=3) findings (plus `first-signin` w=1 for `admin11` and `temporary`). Normal setup accounts in this scenario. |
| 6 | 2015-03-23 14:01–14:21 | 2015-03-23 18:01–18:21 | Search leakage methods (Chrome: 12; IE 11: 8) | in the records but not a finding | All Chrome searches and visited pages are in `browser` and `lists`. IE 11 `WebCacheV01.dat` is not collected/read; only 2 Bing/KB URLs survived via IE Jump List (`lists`). |
| 7 | 2015-03-23 14:31 | 2015-03-23 18:31:10–11 | Connect USB `RM#1` (`4C530012450531101593`) | found | 2 `ev-usb` (w=2) findings (`setupapi.dev.log` `18:31:10`, `USBSTOR` registry `18:31:11`). |
| 8 | 2015-03-23 14:36 | 2015-03-23 18:40:17 | Windows Search for keyword `secret` | in the records but not a finding | `lists`: `Searched for in File Explorer | secret | 2015-03-23 18:40:17` (`WordWheelQuery`). |
| 9 | 2015-03-23 14:37 | 2015-03-23 18:37:20–18:38:23 | Open `[secret_project]_proposal.docx` & `[secret_project]_design_concept.ppt` on `RM#1` | in the records but not a finding | Present in `opened` (Jump Lists, `.lnk`, Word/PowerPoint MRU) with `Drive label Authorized USB, serial 5C75-4D3E`. **Missed by `ev-opened-away`** because `links.js` omitted `"removable drive"` when `DRIVES[L.drive]` was unset, and the rule regex requires `/removable drive|network share/i`. |
| 10 | 2015-03-23 14:39 | 2015-03-23 18:39:03–37 | Copy & open files from `RM#1` to `\Desktop\S data` | in the records but not a finding | `$UsnJrnl`: `S data` renamed `18:39:03`, `[secret_project]_design_concept.ppt` created `18:39:35`, `[secret_project]_detailed_proposal.docx` created `18:39:37` (parent `Not known`). |
| 11 | 2015-03-23 14:39 | — | Disconnect USB `RM#1` | not there | No USB disconnect/eject event parsed. |
| 12 | 2015-03-23 14:39 | — | Show file name extensions (`HideFileExt`) | not there | 0 hits in journal; `HideFileExt` registry setting not read. |
| 13 | 2015-03-23 14:41 | 2015-03-23 18:41:40–55 | Rename files to fake extensions (`landscape.png`, `space_and_earth.mp4`) | in the records but not a finding | `$UsnJrnl`: `Renamed away` for `[secret_project]_detailed_proposal.docx` (`18:41:40`) and `[secret_project]_design_concept.ppt` (`18:41:55`). |
| 14 | 2015-03-23 16:00 | 2015-03-23 19:55:09–19:56:30 | Search & download Google Drive and iCloud (Chrome) | found | `ev-download` (w=1): 2 downloads (`googledrivesync.exe` `19:56:30`, `icloudsetup.exe` `19:55:47` in `browser`). |
| 15 | 2015-03-23 16:00 | 2015-03-23 20:00:45–20:02:46 | Install Google Drive & Apple iCloud | in the records but not a finding | `ev-bits` (w=2) shows `gsync.msi` (`20:02:18`); `ev-service-usual` (w=1) includes Bonjour (`20:00:56`); `$UsnJrnl` shows `googledrivesync.exe` created (`20:02:44`); `remembered` has `icloudsetup.exe` / `iCloud.exe`. |
| 16 | 2015-03-23 16:05 | 2015-03-23 20:05:32 | Login to Google Drive (`iaman.informant.personal@gmail.com`) | not there | `$UsnJrnl` shows `Google Drive` folder/shortcut/`sync_log.log` created at `20:05:32`, but `sync_log.log` is not collected/read so the login and account are absent. |
| 17 | 2015-03-23 16:23 | 2015-03-23 20:23:28–20:24:01 | Connect network drive `\\10.11.11.128\secured_drive` | found | `ev-share` (w=1) `20:26:04` (`MountPoints2`), `ev-browsed-away` (w=2) `20:24:01`, `lists` `RunMRU` `20:23:28`. |
| 18 | 2015-03-23 16:24 | 2015-03-23 20:24:01–27 | Traverse network drive directories | found | `ev-browsed-away` (w=2) caught BagMRU traversal of `\\10.11.11.128\secured_drive` subfolders. |
| 19 | 2015-03-23 16:26 | 2015-03-23 20:26:04 | Map network drive `V:` | found | `ev-share` (w=1) `20:26:04` and `ev-browsed-away` (w=2) on `V:` `20:27:29`. |
| 20 | 2015-03-23 16:26 | 2015-03-23 20:26:53–20:27:37 | Open files on network drive (`pricing_decision.xlsx`, `final_meeting.pptx`) | found | 6 `ev-opened-away` (w=2) findings (`.lnk` and Jump Lists). |
| 21 | 2015-03-23 16:28 | 2015-03-23 20:28:26–32 | Copy 2 files from network drive to `\Desktop\S data` | in the records but not a finding | `$UsnJrnl`: created `20:28:26` and `20:28:32` (parent `Not known`). |
| 22 | 2015-03-23 16:29 | — | Disconnect/unmap network drive `V:` | not there | No unmap event parsed. |
| 23 | 2015-03-23 16:30 | 2015-03-23 20:30:44–20:31:02 | Rename files (`happy_holiday.jpg`, `do_u_wanna_build_a_snow_man.mp3`) | in the records but not a finding | `$UsnJrnl`: `Renamed away` at `20:30:44` and `20:31:02`. |
| 24 | 2015-03-23 16:32 | 2015-03-23 20:32:35 | Upload & share files to Google Drive | not there | `sync_log.log` not collected/read; only the later deletion from `Users\informant\Google Drive` appears in `$UsnJrnl`. |
| 25 | 2015-03-23 16:42 | 2015-03-23 20:42:16 | Delete files from Google Drive | in the records but not a finding | `$UsnJrnl`: `Deleted` `happy_holiday.jpg` and `do_u_wanna_build_a_snow_man.mp3` in `Users\informant\Google Drive` at `20:42:16`. |
| 26 | 2015-03-23 16:43 | 2015-03-23 20:43–20:56 | Personal web browsing in IE (~15 min) | not there | `WebCacheV01.dat` not collected/read (only 2 Bing news URLs in IE Jump List). |
| 27 | 2015-03-24 09:38 | 2015-03-24 13:38:31–52 | Connect USB `RM#1` (2nd time) | in the records but not a finding | `ev-usb` records only first connect; 2nd visit appears in `opened` ShellBag (`E:\RM#1\Secret Project Data` `13:38:31`, `design` `13:38:52`). |
| 28 | 2015-03-24 09:40 | 2015-03-24 13:40:09–13 | Copy 5 files from `RM#1` to `\Desktop\S data\Secret Project Data\` | in the records but not a finding | `$UsnJrnl`: created `13:40:09–13`. |
| 29 | 2015-03-24 09:40 | — | Disconnect USB `RM#1` | not there | No USB disconnect/eject event parsed. |
| 30 | 2015-03-24 09:47 | 2015-03-24 13:47:54 | Connect network drive `\\10.11.11.128\secured_drive` | found | `ev-browsed-away` (w=2) `13:47:54`. |
| 31 | 2015-03-24 09:47 | 2015-03-24 13:47:57–58 | Copy 17 files from network drive to `\Desktop\S data\Secret Project Data\` | in the records but not a finding | `$UsnJrnl`: created `13:47:57–58`. |
| 32 | 2015-03-24 09:50–09:56 | 2015-03-24 13:49:51–13:56:20 | Rename 20 files with fake names/extensions | in the records but not a finding | `$UsnJrnl`: all `Renamed away` / `Renamed` entries present across `13:49:51–13:56:20` (parent `Not known`). |
| 33 | 2015-03-24 09:58 | 2015-03-24 13:58:31–33 | Connect USB `RM#2` (`4C530012550531106501`, `IAMAN $_@`) | found | 2 `ev-usb` (w=2) findings (`setupapi.dev.log` `13:58:32`, `USBSTOR` registry `13:58:33`). |
| 34 | 2015-03-24 09:59 | — | Copy `Secret Project Data\` to `RM#2` | not there | Destination is external FAT32 drive `E:`; not tracked by PC `$UsnJrnl`. |
| 35 | 2015-03-24 10:00 | 2015-03-24 14:00:19–14:01:32 | Verify files on `RM#2` & open `winter_whether_advisory.zip` | found | Partial: `ev-browsed-away` (w=2) caught browsing `E:\Secret Project Data`; `winter_whether_advisory.zip` open is in `opened` (`14:01:23–29`, `IAMAN $_@`) but **missed by `ev-opened-away`** for the same label/regex reason as #9. |
| 36 | 2015-03-24 10:02 | — | Disconnect USB `RM#2` | not there | No USB disconnect/eject event parsed. |
| 37 | 2015-03-24 10:07 | 2015-03-24 14:07:09 | Shift+Delete `\Desktop\S data` | in the records but not a finding | `$UsnJrnl`: `Deleted | S data` in `Users\informant\Desktop` and deleted disguised files at `14:07:09`. |
| 38 | 2015-03-24 10:07 | 2015-03-24 14:05–19:01 | Personal web browsing & anti-forensic searches (~4 h) | in the records but not a finding | Chrome Google News visits are in `browser`; IE `WebCacheV01.dat` not collected/read. |
| 39 | 2015-03-24 14:28 | 2015-03-24 18:29:07 | Launch Solitaire | in the records but not a finding | `prefetch`: `SOLITAIRE.EXE` (`18:29:07`); `$UsnJrnl`: `SolitaireSettings.xml` (`18:30:00`). |
| 40 | 2015-03-24 14:31 | 2015-03-24 18:31:51–59 | Launch Sticky Note & write text | in the records but not a finding | `prefetch`: `STIKYNOT.EXE` (`18:31:55`); `$UsnJrnl`: `StickyNotes.snt` (`18:31:51–59`). Note content not collected/read. |
| 41 | 2015-03-24 14:32 | 2015-03-24 18:48:40 | Create `Resignation_Letter_(Iaman_Informant).docx` | in the records but not a finding | `opened` (`18:48:40`), `lists` (`ComDlg32`), and `$UsnJrnl`. |
| 42 | 2015-03-24 15:38 | — | Connect USB `RM#2` (2nd time) | not there | No distinct 2nd-connect event parsed (ShellBag last-accessed on `E:\Secret Project Data\progress` updated at `20:54:07 UTC` during step #51). |
| 43 | 2015-03-24 15:40 | 2015-03-24 19:46–20:11 | Practice CD-R burning & stage `\Desktop\temp` | in the records but not a finding | `$UsnJrnl`: `DAT67383.tmp`/`FIL39751.tmp` (`19:47:47`), `DAT32224.tmp` (`19:56:01`), `DAT67829.tmp` (`20:24:19`); disguised files created `19:46:19–29`; `Burn\Burn` deletes `20:01:21` & `20:11:42`. |
| 44 | 2015-03-24 16:40 | — | Insert CD-R (Type 2: Mastered) | not there | No disc-insert event parsed. |
| 45 | 2015-03-24 16:40 | 2015-03-24 20:40:55–56 | Copy confidential files from `RM#2` to CD-R (`de`/`pd`/`prog`/`prop`/`tr`) | in the records but not a finding | `$UsnJrnl`: disguised files created `20:40:55–56`; `lists` BagMRU shows `D:\de`, `D:\prog`, `D:\prop`. |
| 46 | 2015-03-24 16:41 | 2015-03-24 20:41:21–20:43:10 | Burn confidential files to CD-R (Type 2) | in the records but not a finding | `$UsnJrnl`: `DAT85234.tmp` (`20:41:21`), `POST61821.tmp` (`20:43:10`). `System.evtx` Event ID 113 (`cdrom`) is not extracted by Trawl's log reader. |
| 47 | 2015-03-24 16:44 | 2015-03-24 20:44:13–18 | Verify files on CD-R (`D:\de\winter_whether_advisory.zip`) | found | `ev-browsed-away` (w=2) `20:44:18` on `D:\de\winter_whether_advisory.zip\ppt\slideMasters`. Individual `.lnk`/Jump List opens in `opened` (`20:44:13–18`) are missed by `ev-opened-away` (CD/DVD wording doesn't match regex). |
| 48 | 2015-03-24 16:44 | — | Format CD-R as empty disk | not there | Visible only in `RM#3` image. |
| 49 | 2015-03-24 16:45 | — | Copy & burn meaningless files to CD-R (new session) | not there | Not distinguishable in PC records (`Koala.jpg`/`Tulips.jpg` first opened on `D:` at `20:47:22–30 UTC` in `opened`). |
| 50 | 2015-03-24 16:53 | — | Insert new CD-R (Type 1: Live File System) | not there | `HKCU\...\CD Burning\DefaultToMastered` not read. |
| 51 | 2015-03-24 16:54 | 2015-03-24 20:54:07 | Copy & burn confidential files from `RM#2` to CD-R (Type 1) | in the records but not a finding | Partial: `ev-browsed-away` (w=2) shows `E:\Secret Project Data\progress` last accessed `20:54:07 UTC`. Type 1 burn itself leaves no PC burn-log record. |
| 52 | 2015-03-24 16:55 | — | Rename directories on CD-R | not there | Visible only in `RM#3` image. |
| 53 | 2015-03-24 16:57 | — | Copy `Koala.jpg`, `Penguins.jpg`, `Tulips.jpg` to CD-R | not there | Only subsequent opens on `D:` appear in `opened`. |
| 54 | 2015-03-24 16:58 | — | Delete confidential files from CD-R | not there | Visible only in `RM#3` image. |
| 55 | 2015-03-24 17:01 | 2015-03-24 21:01:10–14 | Verify files on CD-R (`Penguins.jpg`, `Koala.jpg`, `Tulips.jpg`) | in the records but not a finding | `opened`: `.lnk` entries `21:01:10–14` (`On a CD or DVD, label IAMAN CD, serial AE88-F176`). Missed by `ev-opened-away` (regex omits CD/DVD). |
| 56 | 2015-03-24 17:02 | — | Quick format `RM#2` | not there | Visible only in `RM#2` image. |
| 57 | 2015-03-24 17:03 | — | Disconnect USB `RM#2` | not there | No USB disconnect/eject event parsed. |
| 58 | 2015-03-24 17:06 | 2015-03-24 21:06:50 | Chrome search `"security checkpoint cd-r"` | in the records but not a finding | `browser` and `lists`: `security checkpoint cd-r` at `21:06:50 UTC`. |
| 59 | 2015-03-25 10:46 | 2015-03-25 14:46–14:48 | Search & download anti-forensic tools in IE (`anti-forensic tools`, `eraser`, `ccleaner`) | not there | `WebCacheV01.dat` not collected/read; only `http://eraser.heidi.ie/` and `http://www.piriform.com/ccleaner` survive in IE Jump List (`lists`), plus `ccsetup504.exe` download rename in `$UsnJrnl` (`14:48:28`). |
| 60 | 2015-03-25 10:50 | 2015-03-25 14:50:14–14:58:37 | Install Eraser (with .NET Framework 4) & CCleaner | found | Partial: `tasks` (w=2) flagged `CCleanerSkipUAC` (`15:18:36`). **Eraser** (`ERASER 6.2.0.2962.EXE`, `starts`: `Eraser.exe /atRestart` `14:57:31`, `CCSETUP504.EXE`) is **not** a finding. `pf-cover` (w=2) fired incidentally on `WEVTUTIL.EXE` (`14:54:07–09`) during .NET 4 setup. |
| 61 | 2015-03-25 11:13 | 2015-03-25 15:13:30–15:13:49 | Wipe `\Desktop\temp` using Eraser (7-pass DoD) | in the records but not a finding | `prefetch`: `ERASER.EXE` (`15:13:30`, runs=2); `remembered`: `Eraser.exe` (`15:12:28`, 1 min 10 s); `$UsnJrnl`: `Chrysanthemum.jpg`/`Koala.jpg`/`Penguins.jpg`/`Tulips.jpg` renamed away into random DoD pass name `S9(wQm9ff_gd,hZ~c` and parent `[QAT` deleted (`15:13:49`). **No finding.** |
| 62 | 2015-03-25 11:14 | 2015-03-25 15:14:45 | Empty the Recycle Bin | in the records but not a finding | `$UsnJrnl`: deleted entries at `15:14:45` for `landscape.png`, `winter_whether_advisory.zip`, `winter_storm.amr`, `diary_#1d.txt`, etc. `recycle` (w=1) only reflects `$Recycle.Bin` record presence (`$I508CBB.jpg`). |
| 63 | 2015-03-25 11:15 | 2015-03-25 15:15:45 | Shift+Delete installers (`Eraser 6.2.0.2962.exe`, `ccsetup504.exe`) | in the records but not a finding | `$UsnJrnl`: both deleted from `Users\informant\Desktop\Download` at `15:15:45`. |
| 64 | 2015-03-25 11:15 | 2015-03-25 15:15:50 | Launch CCleaner (closed without running) | in the records but not a finding | `prefetch`: `CCLEANER64.EXE` (`15:15:50`, runs=2); `remembered`: `CCleaner64.exe` (`15:15:50`, 23 s); `lists`: CCleaner Jump List flags (`/CLEANER`, `/REGISTRY`, etc.). **No finding.** |
| 65 | 2015-03-25 11:18 | 2015-03-25 15:18:29–15:19:16 | Uninstall CCleaner & iCloud | in the records but not a finding | `prefetch`: `Program Files\CCleaner\UNINST.EXE` (`15:18:29`); `$UsnJrnl`: `CCleaner64.exe`, `CCleanerSkipUAC`, and `iCloudIcon.exe` deleted (`15:18:36–15:19:16`). |
| 66 | 2015-03-25 11:22 | 2015-03-25 15:21:30–15:23:00 | Launch Google Drive & disconnect account | in the records but not a finding | `prefetch`: `GOOGLEDRIVESYNC.EXE` (`15:21:31`); `remembered`: `googledrivesync.exe` (`15:21:30`); `$UsnJrnl`: `sync_config.db` & `snapshot.db` deleted (`15:22:48`), `sync_log.log` changed (`15:23:00`). `"Signing Out"` text inside `sync_log.log` is not read. |
| 67 | 2015-03-25 11:23 | 2015-03-25 15:23:31 | Clean & arrange Windows desktop | in the records but not a finding | `$UsnJrnl`: `Eraser.lnk` (`Users\Public\Desktop`) and `Google Drive.lnk` (`Users\informant\Desktop`) deleted at `15:23:31`. |
| 68 | 2015-03-25 11:24 | 2015-03-25 15:24:48–15:29:08 | Open `Resignation_Letter_(Iaman_Informant).docx` | in the records but not a finding | `prefetch`: `WINWORD.EXE` (`15:24:48`); `opened`: Word MRU (`15:24:49`) & `.lnk` (`15:29:08`). |
| 69 | 2015-03-25 11:28 | 2015-03-25 15:28:33–15:28:47 | Print resignation letter to XPS & review in XPS Viewer | in the records but not a finding | `$UsnJrnl`: `.xps` created (`15:28:33–34`); `prefetch`: `XPSRCHVW.EXE` (`15:28:47`); `opened`: XPS Viewer Jump List (`15:28:47`). |
| 70 | 2015-03-25 11:30 | 2015-03-25 15:30:57–15:31:05 | Shut down PC | in the records but not a finding | `ev.more.machine`: `Last shut down 2015-03-25 15:31:05 UTC` (matches Q8 `11:31:05 EDT`). `Security.evtx` / `System.evtx` shutdown events present. |

*Excluded email steps (18 total in §3)*: Normal Outlook setup; D-2 `13:29`, `14:44`, `15:14`, `15:19`, `15:20`, `15:26`, `15:27`, `16:38`, `16:41`; D-1 `09:26`, `09:30`, `09:33`, `09:35`, `15:32`, `15:34`, `17:05`; D-Day `11:00` (Delete e-mails). Note: `outlook-opened` (w=2) did flag the cached attachment `Content.Outlook\QM73SAPC\space_and_earth.mp4` (`2015-03-23 19:19:22 UTC`).

## Strong (weight 3) standing findings — 19 total

### False alarms (2)

1. **`ev-defender-off` — `2015-03-25 10:18:29 UTC` (`n=8`, first `2010-11-21 03:58:31`)**
   - `Protection service stopped`, `Windows Defender`, from `System.evtx` Event 7036.
   - **Why it is a false alarm**: Routine Windows 7 `WinDefend` service stops during shutdowns, idle cycles, and OS build (`2010-11-21 03:58:31`, `2015-03-22 14:38:16 / 15:19:46 / 15:28:29 / 16:00:10`, `2015-03-23 21:03:12`, `2015-03-24 21:07:27`, `2015-03-25 10:18:29`). The suspect never disabled Defender; `10:18:29 UTC` (`06:18:29 EDT`) is hours before the suspect's D-Day session (`13:05:41 UTC` / `09:05:41 EDT`).
2. **`ev-load-point` — `2010-11-21 03:33:56 UTC` (`n=2`)**
   - `Run once for each account as it signs in`, `SOFTWARE, Wow6432Node\Microsoft\Active Setup\Installed Components\{89820200-ECBD-11cf-8B85-00AA005B4340}, StubPath`, command `regsvr32.exe /s /n /i:U shell32.dll`.
   - **Why it is a false alarm**: Default Windows 7 SP1 built-in Active Setup entry for `shell32.dll` (timestamp `2010-11-21 03:33:56` is the Windows 7 SP1 build date).

### Non-malicious scenario-setup account events (17)

3–19. **`ev-account` ×17 — `2015-03-22 15:51:54–15:53:11 UTC` (`11:51:54–11:53:11 EDT`)**
   - Created/enabled/password-reset/group-added events (`Security.evtx` 4720, 4722, 4724, 4728, 4732) by `informant-PC\informant` for:
     - `admin11` (6 events: created, enabled, password reset, added to `Builtin\Administrators`, `Builtin\Users`, `informant-PC\None`)
     - `ITechTeam` (6 events: same)
     - `temporary` (5 events: created, enabled, password reset, added to `Builtin\Users`, `informant-PC\None`)
   - **Assessment**: These are real local account-creation events (so Trawl is technically accurate — unlike `informant`, which was calmed because `WORKGROUP\WIN-D9RGPJQ68G8$` created it during OOBE). In this scenario they are benign baseline setup (§3 "Normal ~ 2015-03-22"), **not** part of the leakage. Note that emitting `Added to informant-PC\None` and `Added to Builtin\Users` as separate weight-3 findings amplifies each new account into 5–6 strong hits.

### Notable weight-2 false alarms / noise (briefly)

- **`pf-cover` ×2 (`WEVTUTIL.EXE-EF5861C4.pf` & `WEVTUTIL.EXE-400D93E8.pf`, `2015-03-25 14:54:07–09 UTC`)**: Ran in the middle of `.NET Framework 4` installation (Eraser bootstrapper, `14:50:15–14:57:31 UTC`), not manual log clearing.
- **`ev-task` ×17**: All 17 are default Windows 7 `Media Center` and `Tcpip\IpAddressConflict1/2` tasks (`1982–2008` dates).
- **`pf-paste` (`REGSVR32.EXE`, `2015-03-24 15:58:44 UTC`) & `pf-shell` (`CMD.EXE` ×2, `2015-03-24 15:58:44 UTC`)**: Coincide with background maintenance (same second `WEVTUTIL.EXE` prefetch files were cleaned up).

## Files not read / skipped

- **Not copied by `unimage.py` (2, over 1 GB limit)**:
  - `hiberfil.sys` (1,610,211,328 bytes)
  - `pagefile.sys` (2,146,951,168 bytes)
- **Failed in `open.js` (`ev.failed`)**: **None** (`[]`).
- **Copied but not parsed by Trawl readers**:
  - **46 of 54 `.evtx` files** (only 8 core channels were parsed: `Application`, `Bits-Client/Operational`, `TerminalServices-LocalSessionManager/Operational`, `Windows Defender/Operational` [0 events], `Firewall`, `Security`, `System`, `Windows PowerShell` [0 events]). Unread logs include `Internet Explorer.evtx`, `Setup.evtx`, `OAlerts.evtx`, `WindowsUpdateClient`, `Winlogon`, `User Profile Service`, `PrintService/Admin`, `Program-Compatibility-Assistant`, etc.
  - **283 `other` files** (`ev.kinds.other`, e.g., registry `.LOG1`/`.LOG2` transaction logs, `.ini`, `.tmp`, `.json`, `icloudsetupE88.log`).
  - **28 zero-byte files** in `nist-out` (e.g., `$BadClus`, `$Secure`, `$Volume`, `.LOG2` hives, temp/debug stubs).
- **Partial / unread content inside collected files** (from `ev.more.files` notes):
  - `SYSTEM` ShimCache: *"in a layout from before Windows 8, which is not read."*
  - `NTUSER.DAT` BagMRU: 1 of 12 folders could not be named; `UsrClass.dat` BagMRU: 6 of 97 folders could not be named.
  - `secret.lnk`: no target path/address.
  - `ccc0fa1b9f86f7b3.customDestinations-ms`: 1 of 6 shortcuts skipped.
- **Not collected by `collector/targets.json` (key case artifacts)**:
  - IE 11 history database (`Users\informant\AppData\Local\Microsoft\Windows\WebCache\WebCacheV01.dat`)
  - Google Drive sync log/databases (`Users\informant\AppData\Local\Google\Drive\user_default\sync_log.log`, deleted `sync_config.db` / `snapshot.db`)
  - Sticky Notes (`Users\informant\AppData\Roaming\Microsoft\Sticky Notes\StickyNotes.snt`)
  - Windows Search index (`Windows.edb`) & `thumbcache_*.db` (excluded from `unimage.py` by `-content` switch)
  - Outlook OST (`iaman.informant@nist.gov.ost`, intentionally out of scope)

## Suggested changes (most useful first)

1. **Add anti-forensic wiper/cleaner tools to `pf-cover` (and `remembered` / `starts`)**: `pf-cover` only lists `wevtutil`, `vssadmin`, `wbadmin`, `sdelete`/`sdelete64`, `cipher`, `fsutil`, and `bcdedit`. Add `eraser.exe-`, `ccleaner.exe-`, `ccleaner64.exe-` (and common equivalents like `bleachbit`, `bcwipe`), so Eraser/CCleaner execution surfaces as a finding instead of only `CCleanerSkipUAC`.
2. **Fix `ev-opened-away` to catch removable USB drives and optical discs with volume labels**: `links.js` writes `Drive label ..., serial ...` when `DRIVES[L.drive]` is falsy and `On a CD or DVD (...)` for `L.drive === 5`, neither of which matches `ev-opened-away`'s `/removable drive|network share/i` check. Carry a structured flag (or include `removable`/`CD or DVD` in the match) so opening `[secret_project]_proposal.docx` on `RM#1`, `winter_whether_advisory.zip` on `RM#2`, and files on `RM#3` all fire.
3. **Calm routine Windows 7 `ev-defender-off` and built-in `ev-load-point` false alarms**:
   - In `ev-defender-off`, treat `System.evtx` Event 7036 `WinDefend` stops tied to shutdown/boot (or without a policy/Tamper/exclusion change) separately from deliberate Defender disablement.
   - In `ev-load-point`, calm the exact default Windows Active Setup command `Wow6432Node\Microsoft\Active Setup\Installed Components\{89820200-ECBD-11cf-8B85-00AA005B4340}` running `regsvr32.exe /s /n /i:U shell32.dll` (and verify a lookalike with a different DLL or path stays a finding).
4. **Collect and read IE 11 `WebCacheV01.dat` and Google Drive `sync_log.log`**: Those two files contain all IE 11 searches/downloads (including `anti-forensic tools`, `eraser`, `ccleaner`) and the Google Drive account login, uploads, deletions, and sign-out (`iaman.informant.personal@gmail.com`).
5. **Group `ev-account` noise per account creation and read Windows 7 ShimCache**: Emit `Added to informant-PC\None` and `Added to Builtin\Users` at lower weight (or folded into the `4720` finding), keeping `Administrators` and `4720`/`4724` strong; and add the pre-Windows 8 ShimCache layout parser so Windows 7 execution evidence isn't skipped.
