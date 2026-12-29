Steps found: 4 of 10 possible; false alarms: 15 of 19 strong findings.

# The SysInternals Case: Trawl evaluation

A person downloads what they take for the SysInternals tools and opens it. Nothing seems to happen, and the machine misbehaves from then on.
One Windows 10 disk, Ali Hadi's Digital Forensics Challenge #7.

Scored with no change to any rule, on `main` commit `066a2ea`. The findings were written to `first.json` on 27 December 2026 at 10:11:54 UTC, before any
write-up was read. Its SHA-256 is `62302109ff48bde1efbb9737abda05bd56e11920da34a0ba96d5f081dddf592e`. What the rules make of the image since then
is at the end, apart, and does not change the score.

## The image, its licence and its hash

- **From:** [archive.org/details/sysinternals-case](https://archive.org/details/sysinternals-case), listed on [ashemery.com/dfir.html](https://www.ashemery.com/dfir.html).
- **Licence:** free for training and research, with credit to Ali Hadi.
- **`SysInternalsCase.E01`:** MD5 `bb0c8aa0efebb2a8da8047e4737d4407`, as published.
- **Write-ups, read afterwards:** [aisha-x](https://aisha-x.github.io/posts/Sysinternals), [missbc](https://hackmd.io/@missbc/ryyFFGfzC), [0xmedhat](https://0xmedhat.gitbook.io/whoami/writesup/sysinternals-cyberdefenders).
- Nothing in the image was opened or run. Defender stayed on.

## First score, frozen

- 469 files opened in 2.6 seconds, none unread. The page file was not kept.
- 87 findings: 72 standing, 15 folded away as ordinary.
- 19 strong findings standing: 13 `ev-account`, 6 `ev-defender-off`.

| # | What happened (15 November 2022, UTC) | First score | Where it is |
|---:|---|---|---|
| 1 | 21:17 Defender is told to skip the whole drive, and its real-time protection is turned off | **found** | `ev-defender-off` (strong), `ev-typed` |
| 2 | 21:17 Windows Update is switched off | in the records, no finding | PowerShell history |
| 3 | 21:17 `www.malware430.com` and `www.sysinternals.com` are sent to `192.168.15.10` | in the records, no finding | The hosts file and the PowerShell history. Only the plain "there is a hosts file" |
| 4 | 21:18:51 `SysInternals.exe` is saved in `C:\Users\Public\Downloads` | **found** | `odd-program` (medium) |
| 5 | 21:18:40 It is fetched by the old Edge, from the address of step 3 | not collected | The old Edge keeps its history in `WebCacheV01.dat`, which is neither collected nor read. The journal only has Edge at work |
| 6 | 21:19:00 It is run | in the records, no finding | UserAssist, Amcache |
| 7 | 21:19:17 It puts down `C:\Windows\vmtoolsIO.exe` | **found** | `ev-service` (medium) names the file |
| 8 | 21:19:22 It installs that as the service "VMWare IO Helper Service", with full rights | **found** | `ev-service` (medium) |
| 9 | 21:19:23 Every Prefetch file is deleted, 201 in one second | in the records, no finding | The change journal |
| 10 | 21:20:58 `SysInternals.exe` is deleted | in the records, no finding | The change journal |

The write-ups cover steps 4, 6, 7 and 8, the address of step 3 and the SHA-1 of the program, which Trawl shows from Amcache. They leave the question about what was deleted
unanswered: steps 9 and 10 are what the journal says about it. Steps 1 and 2 are from the machine's own PowerShell history, and no write-up has them.

## The 19 strong findings

| Findings | Verdict | Why |
|---|---|---|
| 4 `ev-defender-off`: the exclusion, the protection switched off, and what the registry and the logs say of both | **real** | Step 1 |
| 2 `ev-defender-off`: "BEGIN: Starting to generate RTP exclusion list" and "END: …" | false alarm | Two lines Defender writes for itself, read as if they were something it was told to skip |
| 10 `ev-account`: `defaultuser0`, `IEUser` and `Administrator` on 19 March 2019 | false alarm | Windows' own set-up, minutes after it gave the machine its name |
| 3 `ev-account`: `sshd` on the same day | false alarm | Whoever built the image installed OpenSSH |

## What it showed

1. The real findings were there, but 13 set-up findings from three years before stood above them.
2. Hiding is a trace of its own. The wiped Prefetch files and the changed hosts file say more than most of what is a finding, and neither was one.
3. A log's own remarks can look like a setting.
4. `WebCacheV01.dat`, the history of Internet Explorer and the old Edge, is a record Trawl does not read yet.

## Since then

The rules changed after this score was written down, and this image was one of the reasons. So this part says what the
change did here, and nothing about how Trawl does on a machine it has not seen.

- 87 findings: 62 standing, 25 folded away. 8 strong findings standing in place of 19: five real, and the three about `sshd`.
- Steps 3 and 9 are findings now, so 6 of the 10 steps are found.
- "When to look first" puts 15 November 2022, 21:17 to 21:19 first, which is the attack up to the wiped Prefetch files. It puts the day the
  image was built, in 2019, second.
- Step 5 is a finding too since Trawl reads `WebCacheV01.dat`: the program that was fetched, from which address, at 21:19:17. The
  collector only takes that file with `-tool-settings`. With it 7 of the 10 steps are found, without it 6.
- Still no finding: steps 2, 6 and 10.
