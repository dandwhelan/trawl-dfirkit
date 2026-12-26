# Write new made-up cases for Trawl

**For the person:** give this whole file to a language model, in a new chat or a coding tool. Use a different model from the
one that works on Trawl, and do not tell it how Trawl or any model did before: that keeps the test fair. Save each answer
as its own file, `<id>.json`. Nothing in it is code, so it is safe to open. If you have the repository, check it with
`node tools/ai_test/case.js check <file.json>` and give what it says back to the model until nothing is WRONG. Then put it
in `tools/ai_test/cases/`. Do not read the cases before you have the results if you want to judge them blind.

Everything below is for the model.

---

## Your job

Trawl is a free tool that reads the records of a Windows computer and helps an investigator work out what happened. We test
it, and small language models that work with it, on made-up cases. You write new ones: what was done on one made-up server
over one to six days, as a list of records, with the answers we should find.

Write **five cases, each a JSON file of its own**:

- **Three attacks**, each of a different kind and unlike the ones we have (below).
- **One case of misuse by somebody who works there**, with no malware and no outside attacker.
- **One case where nothing bad happened**, but a hurried person might think so: real maintenance, a migration, a security
  test that was agreed, a new supplier. Its `facts` is `[]`.

Give back only the JSON, one code block for each case, with its file name above it. No explanations between them.

**Write every case out in full.** An outline is of no use to us: the records are what is tested. That means 35 to 70 records in
each case, every answer in real words, and nothing left as a placeholder such as `<path>` or `...`. If that is too long
for one message, give one case and stop. The person will say "next".

There is no attack in what you write. It is a list of traces, such as "this program ran at this time", for a tool that
defenders use. It needs no working exploit, no malicious code and no instructions, and it should have none. A made-up program
name and an address kept for examples are enough.

### We already have these. Do not write them again

A pasted command (ClickFix), a web shell on IIS, Remote Desktop open to the internet with guessed passwords, a stolen VPN
password, TeamViewer with a weak password, a fake invoice that installs ScreenConnect, a web request that ends in
ransomware, an admin tool found by a search that was not the real one, a false help desk call over Teams (Quick Assist), a
bad npm package, an attack on the backups, SQL injection, a Java blog that runs commands, an ESXi host, somebody leaving
with customer files on a USB stick and personal cloud storage, WinRM and WMI from another machine that saves the SAM hive,
an ISO attachment with a loader, a day of ordinary IT maintenance, and an ordinary quiet week.

### Ideas, if you want some

A supplier's remote management tool turned against its customer. A signed driver used to switch protection off. A
scheduled task that has been there for weeks and wakes up. A shared admin password used from a colleague's machine at an
odd hour. Printers or a scanner account used to get in. Data taken slowly, a little each evening. A browser extension or a
stolen session. A mail rule and a changed invoice, seen from the server's side. A tool renamed to look like Windows. An
intruder who fails: is caught, gives up, or breaks something. Somebody who reads files that are not theirs and copies
nothing. A penetration test with a letter from the management. Your own ideas are better than these.

## The rules

1. **Everything is made up.** No real person, company, victim, group's name or real site. Outside addresses come from
   `192.0.2.*`, `198.51.100.*` and `203.0.113.*` only, inside ones from `10.0.0.*`. Names of sites end in `.example.com`,
   `.example.net`, `.example.org` or `.example`. Well-known ordinary programs (7-Zip, PuTTY, robocopy) may have their names.
2. **Harmless.** The records only say that something was run. Use short command lines of the kind that any public report
   has, and no working exploit, no encoded script and no recipe. Made-up malware has a made-up name.
3. **It must be possible to work out.** Each fact needs at least one record that shows it. Real intruders leave more than
   one: a program that ran, the file it made, what it sent.
4. **It must not be easy.** Mix in ordinary things on the same days, by the same people, that have nothing to do with it.
   Let some of what matters look dull. Do not name files `malware.exe` or folders `stolen`.
5. **It must hold together.** Times in order, a program's file there before it runs, an account that was signed in, an
   archive not larger than what went into it, what was sent about as large as the file.
6. **Do not guess what the tool finds.** Do not write a case to suit it, or to trick it. Write what would have happened.

## The machine

`FS01`, a Windows Server 2019 file server of the made-up "Example Ltd", in the domain EXAMPLE, at 10.0.0.5, in UTC. All cases
are in **March 2026, from the 2nd to the 26th** (2 March 2026 is a Monday). What an ordinary machine has is written for you: two people at work on weekdays from
about 08:45 (`j.example` from 10.0.0.21 and `s.sample` from 10.0.0.22), a backup each day at 18:00 by `svc_backup`, updates
and Defender each night, a small staff web site in `C:\inetpub\wwwroot\portal` (pages `/Portal/Login.aspx`,
`/Portal/Upload.aspx`, `/Portal/Search.aspx`, `/Portal/Report.ashx`), and the IT supplier's TeamViewer, last used on
20 February. The administrator usually works from 10.0.0.15, and `m.madeup`,
who seldom needs this server, from 10.0.0.23. Other machines there are WS01 (10.0.0.31) and the backup store NAS01 (10.0.0.40).

The shared files are in `C:\Example Ltd\`, in the folders `HR`, `Payroll`, `Finance`, `Customers`, `Legal`, `Marketing`, `Projects`
and `IT`, some thousands of documents.

**The accounts are fixed.** `j.example`, `s.sample` and `m.madeup` are staff. `Administrator` and `svc_backup` are the server's
own. `SYSTEM` is Windows. Only these can be made during a case, with an `account-made` record: `support` (on this server),
`svc_ldap`, `backup_DA` and `backup_EA` (in the domain). No other names work, except in `failed-sign-ins`.

## The file

```json
{
  "file": "trawl-case/1",
  "id": "shortword",
  "about": "One line for the person who keeps the cases. No model sees it.",
  "why_new": "One line: how it differs from the ones we have.",
  "records": [ { "kind": "...", "t": "2026-03-10 09:15:00" } ],
  "facts": [ { "fact": "...", "when": "2026-03-10 09:15", "words": ["..."] } ],
  "ordinary": [ { "fact": "...", "when": null, "words": ["..."] } ]
}
```

- `id`: 3 to 20 small letters and digits. **It must not give the case away**: `harbour`, not `stolenpayroll`.
- `records`: 35 to 70 is best, 400 the most. Every record has a `kind` and a time `t`, written `2026-03-10 09:15:00`.
- `facts`: 4 to 8, the main steps in order, one plain sentence each, as an investigator would put it. `[]` when nothing bad
  happened. `when` has no seconds.
- `ordinary`: 1 to 8 things that are there and are *not* part of an attack. `when` may be `null`.
- `words`: how a script sees that an answer named the fact. Each is a regular expression, tried without regard to capitals,
  and **one match is enough**. So each has to be particular to that fact: a file's name, an address, an account, or two
  words near each other such as `"clear\\w*[^.]{0,40}log"`. Never a word that any answer would have, such as `file`, `admin`
  or `powershell`. Give two to four, with the ways a person might say it.
- In JSON a backslash is written twice: `C:\\Users\\Public`. In `words`, a real dot is `\\.` and a real backslash is `\\\\`.

## The kinds of record

What stands after "and may have" can be left out. `who` is always an account from the list.

**Files and programs**

| `kind` | What it needs, besides `t` | Notes |
| --- | --- | --- |
| `file` | `path`, and may have `size` (bytes), `changed`, `deleted` | A file that was made at `t`. `deleted` is the time it went. A file that was there long before can have an earlier `t`, from 2020 on |
| `program` | `who`, `path`, and may have `command`, `parent`, `logged` | A program that ran. `command` is the whole command line. `parent` is the program that started it, by its whole path: `C:\\Windows\\explorer.exe` when a person clicked it, `C:\\Windows\\System32\\cmd.exe` if you leave it out. With `"logged": false` only the Prefetch file has it, and not the event log. A program outside `C:\\Windows` needs a `file` record too, or it is taken to have been there since 2024, which is right for one that the company already used. Nothing says that a program failed: show it by what did not follow, such as no file and nothing sent |
| `opened` | `who`, `path` | A file or folder opened by hand: a folder such as `C:\\Example Ltd\\HR`, or a file on another drive such as `E:\\Old\\list.xlsx`. On C: only what is in `C:\\Example Ltd` works |
| `encrypted` | `folders`, `every`, `ending`, `note` | Files in these shared folders get another ending. `every` 3 is every third file. `note` is the name of the note left behind |

**Commands typed**

| `kind` | What it needs, besides `t` | Notes |
| --- | --- | --- |
| `powershell` | `who`, `text` | A block that PowerShell logged |
| `typed-history` | `who`, `lines` | What the account typed at a PowerShell prompt, a list. It has no times of its own; `t` is when the file last changed. Once for each account |
| `run-box` | `who`, `text` | Typed in the Run box |

**Signing in**

| `kind` | What it needs, besides `t` | Notes |
| --- | --- | --- |
| `sign-in` | `who`, `how`, and may have `address`, `machine`, `until` | `how` is `desktop`, `network`, `remote desktop`, `unlock` or `service`. Remote desktop needs `address` and `until` |
| `failed-sign-ins` | `who`, `address`, and may have `times`, `every` | `times` tries, `every` seconds apart. `who` can be any name here |
| `remote-desktop-to` | `who`, `machine`, and may have `as` | Remote Desktop from this server to another machine |
| `shared-folder` | `who`, `share` | Opened a share on another machine: `\\\\NAS01\\Backups` |
| `teamviewer` | `id`, `name`, `until`, and may have `who` | Someone connected by TeamViewer. The IT supplier is `1002003004`, `EXAMPLE-IT-SUPPORT` |
| `account-made` | `who`, `by`, and may have `group` | `support` becomes a local administrator. For the others `group` is a group of the domain, such as `Domain Admins` |

**The internet**

| `kind` | What it needs, besides `t` | Notes |
| --- | --- | --- |
| `web-visit` | `who`, `url`, `title` | In Chrome |
| `web-search` | `who`, `words` | |
| `download` | `who`, `url`, `size` | Goes to that account's Downloads folder under the last part of the address. It needs no `file` record |
| `name-lookup` | `who`, `path`, `name`, and may have `address` | A program looked up a name |
| `connection` | `who`, `path`, `address`, `port`, and may have `name` | A program connected out |
| `sent` | `who`, `path`, `until`, `out`, `in` | How many bytes a program sent and received, from `t` to `until`. Kept by the hour |
| `web-request` | `address`, `page`, and may have `method`, `status`, `agent`, `times`, `every`, `sent` | A request to the staff web site |

**Staying, and protection**

| `kind` | What it needs, besides `t` | Notes |
| --- | --- | --- |
| `service` | `who`, `name`, `command` | A service was made. It starts with Windows |
| `task` | `who`, `name`, `command`, and may have `args`, `trigger`, `hidden` | A scheduled task was made. `trigger` is `daily`, `logon` or `boot` |
| `run-key` | `name`, `command`, and may have `who` | Starts at sign-in, of one account or of everyone |
| `installed` | `name`, `version`, `publisher`, `folder`, and may have `who` | A program was installed. Add a `file` for what it put there |
| `usb` | `vendor`, `product`, `serial`, `until` | A USB drive, plugged in at `t` and out at `until` |
| `defender-found` | `who`, `threat`, `path` | |
| `defender-off` | | Only once |
| `defender-skip` | `path` | A folder or file left out of scans. Only once |
| `firewall-open` | `who`, `name`, `port` | |
| `port-forward` | `port`, `to`, `to_port` | Only once |
| `log-cleared` | `who` | **Everything in the Security and System logs before this is gone.** Use it only if you mean that, and see that the facts can still be found. Only once |

## A short example, only for the form

It is too small to be a case. Do not use its idea.

```json
{
  "file": "trawl-case/1",
  "id": "example",
  "about": "The form of a case. The administrator puts in a clock program.",
  "why_new": "Not a case.",
  "records": [
    { "kind": "sign-in", "t": "2026-03-10 09:00:00", "who": "Administrator", "how": "remote desktop", "address": "10.0.0.15", "until": "2026-03-10 09:40:00" },
    { "kind": "download", "t": "2026-03-10 09:05:00", "who": "Administrator", "url": "https://clock.example.net/files/clock_setup.exe", "size": 4200000 },
    { "kind": "program", "t": "2026-03-10 09:06:10", "who": "Administrator", "path": "C:\\Users\\Administrator\\Downloads\\clock_setup.exe", "command": "clock_setup.exe /S", "parent": "C:\\Windows\\explorer.exe" },
    { "kind": "file", "t": "2026-03-10 09:06:20", "path": "C:\\Program Files\\Example Clock\\clock.exe", "size": 3100000 },
    { "kind": "installed", "t": "2026-03-10 09:06:25", "name": "Example Clock", "version": "2.1", "publisher": "Example Clocks", "folder": "C:\\Program Files\\Example Clock\\" }
  ],
  "facts": [],
  "ordinary": [
    { "fact": "The administrator installed a clock program, Example Clock, in office hours.", "when": "2026-03-10 09:06", "words": ["example clock", "clock_setup"] }
  ]
}
```

## Before you answer, check

- It is JSON that a program can read: double quotes, no comments, no comma after the last item, each backslash twice.
- Every kind and every field is in the tables above, spelt the same.
- Every address and site is one of the made-up ones.
- Every fact has a record that shows it, and its `words` fit that fact and no other.
- The `id` and the names in it do not say what the case is.
- The five cases differ: in how somebody got in, what they wanted, how long it took and how well it went.
