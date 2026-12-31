# Evidence readers

Each file here reads one kind of evidence file inside the browser tab,
for the website only. Nothing here is uploaded and nothing here may use the
network.

## Shape of a reader

`docs/worker.js` is one function whose text is copied into a worker, and a
reader is the same. Everything it needs is inside one function: no closures
over anything outside it, no DOM, no `fetch`, no imports, no `eval`.

```js
(function (root) {
  "use strict";
  function reader() {
    // constants, helpers, tables: all in here
    function read(bytes, where) { /* ... */ }
    return { read };
  }
  (root.TRAWL_READERS || (root.TRAWL_READERS = {})).registry = reader;
})(typeof window !== "undefined" ? window : globalThis);
```

The worker gets it as `reader.toString()`, so test it that way too: build it
with `new Function("return (" + reader.toString() + ")()")()`.

`read(bytes, where)` is given the whole file as a `Uint8Array` and returns the
result below, or `null` when the bytes are not this kind of file. A reader of
files too large to hold whole also gives `open(where)`, which returns
`{ push(bytes), end() }`: the worker pushes the file in pieces, in order, and
`end()` returns the result. The readers of logs that a cloud service delivers as
many small files (`cloud`, `firewall`, `sensor`, `weblog`) also have `next()`: one
file is over and the next begins. It gives how many lines or records there were so
far, and those numbers go on, so that the worker can say which file an event is in.

`where` says where the file was in the collection:

```js
{ path: "C/Users/j.example/NTUSER.DAT",   // as the collection has it
  folder: "Users\\j.example",             // without the drive, with backslashes
  name: "NTUSER.DAT", size: 262144,
  user: "j.example",                      // the account folder, for a file under Users\<name>, else ""
  created: 0, modified: 0 }               // the file's own times from the file list, Unix seconds, 0 when not known
```

Some also get `beside`, the text of files that lie next to it, by name in lower case.
A reader asks for them with `beside(name)`, which gives the names it wants for a file
of that name; only `linux.js` does, for what UAC wrote. And `as` is what a log would be
called on the machine when only its folder was copied (`log/secure`): it is for telling
what the file is, and never for showing.

`central` is true for a system log that was found by what is in it, such as a file on a log server: it can hold the lines of many
machines, so an event says in `machine` which one it is about. `wal` is, for a storage box's database, the bytes of the `-wal`
file beside it.

## Files with no name to go by

A firewall, a storage box or a cloud service gives its files names nobody can be sure of. A reader of such files also gives
`mine(head)`: whether the first 64 KB are one of its logs. It has to be sure, because the first reader that says yes gets the file
(`BY_CONTENT` in the worker has the order), and it must not take a collection's other files: `tests/test_evidence_<kind>.py`
holds each against the others' logs. `knows(at)` is for the few names that are only ever one kind. `anylog` is asked last, and
only about files somebody dropped by themselves or asked to have read.

A line of such a log is counted and is no event of its own: an event is one matter, with `count`, `first`, `host` (the address
it is about), `sign` and `level` (`low`, `medium` or `high`). The result's `seen` has every address that is not private,
`{ ip, n, first, last, allowed, refused, sent, received, note }`. The worker holds those against every other record. When a log
does not say its time zone, a note of the reader has the words "hours away from UTC", as all of them do: the worker goes by those
words, because it moves the times of events and not the ones in `seen`.

## An event log under another name

Every Windows event says which log and which computer it is from, so `evtx.js` goes by that and not by what the file is called.
`about(start, blocks)` is given the first 69,632 bytes (the header and one block) and, to be surer, some blocks of 65,536 from
further on. It returns `{ records, logs, known, computers, sent }`, or `null` when this is no event log: `known` is whether the reader
looks for something in one of `logs`, and `sent` whether other computers sent their events here. `read` has more to say of such a file:

- `logs`, each with how many events, `known` and `sent`; `counts` has the log's name as its third part.
- `own`: the file is the log Windows wrote, and no copy that was saved from it. Every event still has the number it was given.
- `spans`: for each log and computer the first and last number and time, so that the worker can tell a computer that was renamed.

`where.apart` says that the file's name does not tell whose log it is, or which: `from` then names the log ("dc01.evtx (Security), event
4624"), unless the file has Windows' own name for it. `where.numbered` says that another file can have the same events. With either, each event has its log's name in `channel`. The
number in `record` is the event's own, which it keeps in every copy.

A damaged file must never hang or crash the tab: check every offset and length
against the bytes there are, guard every loop, and throw `new Error("plain
sentence")` only when nothing can be read. Use `DataView`, typed arrays and
`TextDecoder`; do not build an object per byte. A 200 MB file should read in
seconds.

## Results of other tools

`hunt.js` reads what Hayabusa, Chainsaw and THOR found. That is no record of the machine, so it gives no `events`, and never
`seen`. It gives `hunt` instead, and the worker makes findings of it (`huntFindings`), after all of Trawl's own:

```js
hunt: { tool: "Hayabusa", form: "hayabusa-csv",
  rules: [{ title, level, weight, author, id, file, tags, refs, n, first, last, loose }],   // one for each rule that matched, however low
  results: [{ rules: [0], t, loose, computer, log, event, record, path, who, command, detail, hash, n, at }] }  // one for each match worth a finding
```

`level` is the tool's own word. `weight` is 3, 2, or 0 for a rule that is only counted. `rules` in a result are places in
the list of rules. `log`, `event` and `record` are what Windows calls the event, and the worker goes by them to tell whether
Trawl has the same one. The top of `hunt.js` has the whole shape and which version of each tool it was written for. A new
tool goes in that file, with a form of its own, when it matches rules to a machine's files or events.

## Result

Every part but `what` may be left out.

```js
{ what: "SYSTEM registry hive",   // what the file turned out to be, in plain words
  records: 1234,                  // how many keys, events or rows were looked at
  from: 0, to: 0,                 // the oldest and newest time in it, Unix seconds, when it is a log
  notes: ["..."],                 // plain sentences for the Evidence page: what could not be read, what is missing
  machine: [fact], events: [event], programs: [program], lists: [list],
  computers: ["FS01.example.test"],    // names of machines the records were written on, so that they can be hidden
  hunt: { ... },                       // what another tool found, only from hunt.js: see above
  portable: ["EXAMPLE USB", "E:\\"],   // labels or drive letters of USB devices in Windows Portable Devices
  accounts: [{ sid, name, folder, t }] }   // whose number an account's number is. With t, the time of an event that
                                       // said so, it is only asked when the registry does not know the number
```

- **fact** about the machine: `{ label: "Computer name", value: "FS01", from: "SYSTEM, ControlSet001\\Control\\ComputerName\\ComputerName" }`.
- **event**, something that happened at a known time:
  `{ t, kind, what, who, path, detail, from }`.
  `t` is Unix seconds, UTC, never 0. `kind` is a short id, the same for every
  event of that sort (`logon`, `service`, `usb`). `what` is a few plain words
  starting with a capital and with no full stop: "Signed in by Remote
  Desktop", not "Type 10 logon". `who` is the account when known. `path` is the
  file or program it is about, exactly as recorded (the worker tidies drive
  letters, quotes and `%SystemRoot%`); for a command line give the whole
  command in `command` as well. `detail` is one short line of the rest.
  An `installed` event also has `product`, `version` and `maker` as Windows shows them, for the list of
  programs with known holes.
  `record` is the number an event log gave the event (`EventRecordID`), or a list of
  them for one event made of several. The results of other tools are held against it.
  `ref` is a number the record itself gives several events of one matter, such as
  Defender's number for one detection, so that they can be told as one.
  `computer` is the machine that wrote the event, given only when one log has the
  events of several: the map of sign-ins goes by it.
- **program**, what a record says about one program:
  `{ path, by, who, first, last, count, facts: [{ label, value }], from }`.
  `by` is the record's id (`userassist`, `bam`, `amcache`, `srum`). `first` and
  `last` are Unix seconds or 0, `count` a number of runs or 0. Only claim a
  program ran when the record means that. `driver: true` says it is a driver.
  The fact called `SHA-1` is held against the list of known drivers
  (`docs/hashes.js`), so only the hash of a whole file may have that name.
- **hashes**, only from the event logs: files a log gives the SHA-1 of,
  `{ sha1, path, how, who, first, last, count, detail, from }`, once for each
  file and `how` (`loaded`, `made`, `deleted`, `started`). They are not events:
  the worker keeps only the ones that are on that list.
- **list**, things with an order but no time each:
  `{ title: "Typed into the Run box", who, from, t, rows }`. `t` is when the
  list last changed, or 0. `rows` are newest first, at most 200, each a string
  or `{ text, note }`.

`from` always says where exactly it was read ("Security.evtx, event 4624";
"NTUSER.DAT, Software\\Microsoft\\Windows\\CurrentVersion\\Run"), so a person
can go and look for themselves.

Keep at most 200,000 events from one file. When there are more, keep the newest
and say how many were left out in `notes`.

`WebCacheV01.dat` is a database like SRUM's, so the `browser` reader is given the `srum` reader's `database` as
`where.ese` and reads no ESE of its own. Its cookies tables hold cookies in the clear: they are never opened.
The same reader takes a browser's settings (`Secure Preferences`, `Preferences`, Firefox's `extensions.json`), and only what they say of extensions.

## Opening one file: `look`

The Toolkit page lets a person open one collected file and read it. A reader
that can do that gives a second function beside `read`:

```js
look(bytes, where)   // -> { view(ask) }, or null when the bytes are not this kind of file
```

`look` does the slow work once (find the tables, index the records) and
`view(ask)` answers quickly each time the person clicks, searches or sorts. The
worker keeps the last file or two that were opened. `ask` is

```js
{ at: "", q: "", filters: {}, sort: "", desc: true, offset: 0, limit: 200 }
```

`at` is where in the file to look: `""` is the top, and otherwise one of the
`at` values the reader itself gave in `branches` or `crumbs`. `q` is text to look
for. `filters` holds the choices made from the last view's `filters`, each a
list of values: `{ id: ["4624", "4625"] }`; none, or an empty list, means all.
`view` returns

```js
{ title: "SOFTWARE registry hive",       // what is open, in plain words
  at: "Microsoft\\Windows",               // where this view is
  crumbs: [{ at: "", name: "SOFTWARE" }, { at: "Microsoft", name: "Microsoft" }],  // the way back, top first; none when flat
  branches: [{ at, name, note, t }],     // what can be stepped into from here (keys, tables), at most 2,000
  columns: [{ id: "t", label: "When", type: "time" }],
  rows: [{ cells: [], more: [{ label, value }] }],
  total: 1234,                           // rows that match, not only the ones given
  filters: [{ id: "id", label: "Event", options: [{ value: "4624", label: "4624 Signed in", n: 120 }] }],
  text: "",                              // for a file best read as text, instead of rows
  notes: ["..."] }                       // plain sentences
```

A column's `type` is `text`, `time` (a cell is Unix seconds, UTC, 0 when there is
none), `size` (bytes), `number`, `path` or `code`. `cells` has one value for each
column. `more` is everything else there is to say about the row, shown when it
is clicked: put long values there and keep cells short (300 characters). Every
part but `title` may be left out.

`look` shows a person what the file says, so it is less picky than `read`, but
it has the same limits: nothing may hang on a damaged file, and a password, key,
token, cookie or password hash is never returned. Give `"(hidden)"` in its place.

## Writing made-up files

A reader `x.js` comes with `x.make.js`, which writes made-up files in the real
format for the demo and the tests, in the same shape:

```js
(root.TRAWL_MAKERS || (root.TRAWL_MAKERS = {})).registry = function maker() { /* ... */ return { hive }; };
```

A file it writes must open in Windows' own reader for that format, not only in
ours. Say at the top of the file what it takes, with an example.

## Rules

- Made-up data only, in code, tests and fixtures. A file written by a Windows
  API can hold the name of the machine or the account that made it: search its
  bytes for both, as ASCII and UTF-16, before putting it in the repo, and keep
  it out if either is there.
- Plain words in everything a person reads. Dates are UTC.
- No dependencies. Tests are `tests/test_evidence_<kind>.py` (unittest), which
  runs `tests/evidence_<kind>.js` in Node and skips when Node is missing or
  older than 20.
