//go:build windows

package main

// trawl-collect: a read-only triage collector for Trawl.
//
// It writes one zip: the raw $MFT and change journal of a drive, a fixed set
// of forensic artefacts (Prefetch, Recycle Bin records, event logs, registry
// hives ...), live system state from the embedded PowerShell script, and a
// collection.json that lists and hashes everything. It uploads nothing and
// writes only to the output folder. README.md lists the side effects that
// running any program on a live machine has.

import (
	"bufio"
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

//go:embed Collect-Trawl.ps1
var collectScript []byte

//go:embed banner.txt
var banner string

const (
	liveTimeout     = 30 * time.Minute
	maxJournalBytes = 64 << 30
	checkTimeout    = 3 * time.Minute
)

func main() { os.Exit(run()) }

func logf(format string, args ...interface{}) { fmt.Printf(format+"\n", args...) }

func run() int {
	if len(os.Args) == 2 && os.Args[1] == checkFlag {
		return answerCheck(os.Stdin, os.Stdout)
	}
	outDir := flag.String("out", ".", "folder to write the collection zip into")
	driveFlag := flag.String("drive", "C", "letter of the drive to collect from, several such as C,D, or all for every disk in this computer; each has a zip of its own")
	secrets := flag.Bool("secrets", false, "also collect the SAM and SECURITY hives (they hold password hashes)")
	settings := flag.Bool("tool-settings", false, "also collect the settings of remote access and copying tools and of web servers, and saved Remote Desktop files (they can hold saved passwords or tokens)")
	screens := flag.Bool("screens", false, "also collect the Remote Desktop picture cache: pieces of the screens of machines this one connected to")
	content := flag.Bool("content", false, "also collect what people wrote and looked at: open Notepad tabs, requests to AI assistants, small pictures of files and the search index, which can be several GB")
	strange := flag.Bool("strange", true, "collect small text and script files from folders where they are unusual; -strange=false leaves them out")
	webDays := flag.Int("web-days", defaultWebDays, "take web server logs written in this many days before now (0 = no limit)")
	webMaxMB := flag.Int64("web-max-mb", defaultWebMaxMB, "take at most this many MB of web server logs, the newest first (0 = no limit)")
	list := flag.Bool("list", false, "print what is collected, in groups, and exit without collecting anything")
	persist := flag.Bool("persist", true, "at the end, check what is still set to run on this machine and list what stands out; it changes nothing")
	quiet := flag.Bool("quiet", false, "no picture at the start, and no waiting for a key at the end")
	live := flag.Bool("live", true, "also collect live data (processes, connections ...) by running the built-in PowerShell script")
	liveOnly := flag.Bool("live-only", false, "only the live data and the check of what is still set to run: no $MFT and no files")
	thorFlag := flag.Bool("thor", false, "when everything is saved, run your own copy of the THOR scanner, which lies in a folder beside this program, and add what it finds to the zip; it can take hours")
	menuFlag := flag.Bool("menu", false, "ask what to collect, as it does when it is started without any switches")
	maxEvtxMB := flag.Int64("max-evtx-mb", 0, "skip any single event log larger than this many MB (0 = no limit)")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "%s %s - read-only evidence collector for Trawl.\nRun it from an administrator prompt.\n\n", toolName, toolVersion)
		flag.PrintDefaults()
	}
	flag.Parse()
	if *showVersion {
		fmt.Println(toolName, toolVersion)
		return 0
	}
	if *list {
		writeList(os.Stdout, catalogue())
		return 0
	}
	if flag.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "unexpected argument %q\n", flag.Arg(0))
		flag.Usage()
		return 2
	}
	if *menuFlag && flag.NFlag() > 1 {
		fmt.Fprintln(os.Stderr, "-menu goes alone: the questions take the place of the other switches")
		return 2
	}
	if *liveOnly && !*live {
		fmt.Fprintln(os.Stderr, "-live-only and -live=false together leave nothing to collect")
		return 2
	}
	system, drives := systemDrive(), findDrives()
	letters, err := chooseDrives(*driveFlag, system, drives)
	if err != nil {
		fmt.Fprintln(os.Stderr, "-drive:", err)
		return 2
	}
	if *maxEvtxMB < 0 || *maxEvtxMB > 1<<40 {
		fmt.Fprintln(os.Stderr, "-max-evtx-mb: not a sensible size")
		return 2
	}
	if *webMaxMB < 0 || *webMaxMB > 1<<40 {
		fmt.Fprintln(os.Stderr, "-web-max-mb: not a sensible size")
		return 2
	}
	if *webDays < 0 || *webDays > 36500 {
		fmt.Fprintln(os.Stderr, "-web-days: not a sensible number of days")
		return 2
	}
	var thor *scanner
	if *thorFlag {
		if thor, err = readyThor(); err != nil {
			fmt.Fprintf(os.Stderr, "-thor: %v.\n", err)
			return 2
		}
	}
	if !*quiet && isConsole(os.Stdout) {
		fmt.Print("\n", strings.ReplaceAll(banner, "\r", ""))
		logf("  %s %s   reads only, changes nothing on purpose", toolName, toolVersion)
		if flag.NFlag() > 0 {
			logf("")
		}
	}
	// Opened with a double click, the window goes away when the program ends.
	wait := !*quiet && ownWindow() && isConsole(os.Stdin)
	if wait {
		defer func() {
			if !wait {
				return
			}
			fmt.Print("\nPress Enter to close this window. ")
			bufio.NewReader(os.Stdin).ReadString('\n')
		}()
	}

	defer useColour()()

	start := time.Now().UTC()
	host := hostName()
	elevated := isElevated()
	safe := safeMode()

	// Without a single switch it asks, but never where nobody could answer.
	ask := *menuFlag || flag.NFlag() == 0 && isConsole(os.Stdin) && isConsole(os.Stdout) && someoneThere()
	command := ""
	if ask {
		var noThor error
		thor, noThor = readyThor()
		a := askPerson(host, system, drives, elevated, safe, thor, noThor)
		switch a.Do {
		case askStop:
			wait = false
			return 2
		case askList:
			writeList(os.Stdout, catalogue())
			return 0
		}
		*outDir, *liveOnly = a.Out, a.Opt.LiveOnly
		*secrets, *settings, *screens, *content = a.Opt.Secrets, a.Opt.Settings, a.Opt.Screens, a.Opt.Content
		*webDays, *webMaxMB = int(a.Opt.WebDays), a.Opt.WebMaxMB
		if thor != nil && !a.Opt.Thor {
			thor.held.Close()
			thor = nil
		}
		if letters, err = chooseDrives(a.Drives, system, drives); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		command = thisCommand(a)
		start = time.Now().UTC()
		logf("")
	}
	if *liveOnly {
		letters = letters[:1]
	}
	opt := Options{Secrets: *secrets, Settings: *settings, Screens: *screens, Content: *content, Strange: *strange, Live: *live, Persist: *persist, LiveOnly: *liveOnly,
		MaxEvtx: *maxEvtxMB << 20, WebAge: time.Duration(*webDays) * 24 * time.Hour, WebMax: *webMaxMB << 20}
	several := len(letters) > 1

	if several {
		logf("%s %s: host %s, drives %s, started %s", toolName, toolVersion, host, colons(letters), start.Format(time.RFC3339))
	} else {
		logf("%s %s: host %s, drive %s:, started %s", toolName, toolVersion, host, letters[0], start.Format(time.RFC3339))
	}
	if !elevated {
		logf("Not elevated. Run this from an administrator prompt to collect $MFT, $J and locked files.")
	}
	if safe != "" {
		logf("%s", safeModeNote(safe))
	}
	if isWow64() {
		logf("This is the 32-bit build on 64-bit Windows. It works, but the 64-bit build is the one to use.")
	}

	absOut, err := filepath.Abs(*outDir)
	if err == nil {
		err = os.MkdirAll(absOut, 0o755)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "Cannot use the output folder:", err)
		return 1
	}
	base := fmt.Sprintf("%s_%sZ", host, start.Format("20060102-150405"))
	marked := markDrives(drives, letters, base)

	// One zip for each drive: the website reads one list of files at a time, and
	// another drive can hold another Windows, whose registry is not this one's.
	var done []outcome
	var failed error
	for i, letter := range letters {
		o := opt
		if i > 0 {
			o.Live, o.Persist, o.With = false, false, letters[0]
			logf("")
			logf("Drive %s:", letter)
		}
		man := NewManifest(host, start, elevated)
		man.Drives = marked
		man.Parameters = map[string]interface{}{
			"out": absOut, "drive": letter, "secrets": *secrets, "toolSettings": *settings, "live": o.Live, "maxEvtxMb": *maxEvtxMB,
			"screens": *screens, "content": *content, "strange": *strange, "webDays": *webDays, "webMaxMb": *webMaxMB, "persist": o.Persist,
		}
		if *liveOnly {
			man.Parameters["liveOnly"] = true
		}
		if several {
			man.Parameters["drives"] = strings.Join(letters, ",")
		}
		if ask {
			man.Parameters["menu"], man.Parameters["commandLine"] = true, command
		}
		if thor != nil && i == 0 {
			man.Parameters["thor"] = true
			man.Notes = append(man.Notes, thorLater)
		}
		if (several || ask) && i == 0 {
			man.NotCollected = append(man.NotCollected, drivesLeft(marked)...)
		}
		man.Notes = append(man.Notes, "Not collected as files: documents, Recycle Bin $R contents, memory.")
		if !*liveOnly {
			man.Notes = append(man.Notes, "Raw reads show what is on disk; changes Windows still holds in memory are not in them. Registry hives come with their .LOG1/.LOG2 files for that reason.")
		}
		if !*secrets {
			man.Notes = append(man.Notes, "SAM and SECURITY were not collected (they hold password hashes; use -secrets to include them).")
		}
		if safe != "" {
			man.Notes = append(man.Notes, safeModeNote(safe))
		}
		if i > 0 {
			man.Notes = append(man.Notes, "This is drive "+letter+": only. What is running on the computer, and what is set to run on it, is in "+zipOf(base, letters, 0)+".")
		}
		fs := ""
		if d := findDrive(drives, letter); d != nil {
			fs = d.FileSystem
		}
		got, err := collectInto(filepath.Join(absOut, zipOf(base, letters, i)), man, letter, fs, safe, absOut, o)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			if i == 0 {
				return 1
			}
			failed = fmt.Errorf("not collected, or not whole: %s", colons(letters[i:]))
			break
		}
		done = append(done, got)
	}
	first := done[0]
	man, still := first.man, first.still
	zipPath := first.path

	width := consoleWidth()
	show(heading("What was picked up", width)...)
	show(pickedUp(summary(man.Looked))...)
	for _, d := range done[1:] {
		show(heading("Drive "+d.drive+":", width)...)
		show(pickedUp(foundOnly(summary(d.man.Looked)))...)
	}
	beside, csvBeside, besideErr := "", "", error(nil)
	if len(still.File) > 0 {
		logf("")
		show(still.Screen...)
		beside = strings.TrimSuffix(zipPath, ".zip") + "-still-running.txt"
		besideErr = os.WriteFile(beside, []byte(strings.Join(still.File, "\r\n")+"\r\n"), 0o600)
		table, err := sheet(still.Table)
		if err == nil {
			csvBeside = strings.TrimSuffix(beside, ".txt") + ".csv"
			err = os.WriteFile(csvBeside, table, 0o600)
		}
		if err != nil {
			csvBeside, besideErr = "", errors.Join(besideErr, err)
		}
	}
	files := 0
	for _, d := range done {
		files += len(d.man.Files)
	}
	saved := func(more ...Line) {
		show(heading("Saved", width)...)
		for _, d := range done {
			in := ""
			if several {
				in = d.drive + ": "
			}
			logf("%s%s, %s of evidence, %s noted in collection.json", in, plural(len(d.man.Files), "file"), humanBytes(d.bytes), plural(len(d.man.Errors), "problem"))
		}
		if n := len(man.NotCollected); n > 0 {
			logf("%s left out on purpose: see notCollected in collection.json", plural(n, "thing"))
		}
		show(Line{"Collection       " + done[0].path, tonePlace})
		for _, d := range done[1:] {
			show(Line{"Drive " + d.drive + ":         " + d.path, tonePlace})
		}
		show(more...)
		if besideErr != nil {
			logf("The list of what is still set to run could not be written to a file: %v", besideErr)
		} else if beside != "" {
			show(Line{"Still set to run " + beside, tonePlace})
		}
		if csvBeside != "" {
			show(Line{"The same as CSV  " + csvBeside, tonePlace})
			logf("Drop the zip, or that CSV by itself, on the Trawl website to read it there.")
		}
		if len(done) > 1 {
			logf("Each drive has a zip of its own. Open them on the website one at a time.")
		}
		if !elevated {
			logf("Run this from an administrator prompt to collect $MFT, $J and locked files.")
		}
		logf("The zip holds sensitive data. Handle it as evidence.")
	}
	// Last, so that it is what is still on the screen.
	saved()
	if failed != nil {
		show(Line{failed.Error(), toneFirst})
		if thor != nil {
			logf("THOR was not started, because the collection is not whole.")
		}
		return 1
	}
	if files == 0 {
		logf("Nothing could be collected.")
		return 2
	}
	if thor != nil {
		got, lines, well := thor.scan(done[0], isConsole(os.Stdout), width)
		done[0] = got
		saved(lines...)
		if !well {
			return 1
		}
	}
	return 0
}

// outcome is one finished zip.
type outcome struct {
	drive, path string
	man         *Manifest
	bytes       int64
	still       answer
}

// collectInto writes one zip. The error is one of writing it, in words for the screen.
func collectInto(zipPath string, man *Manifest, drive, fs, safe, outDir string, opt Options) (outcome, error) {
	zf, err := os.OpenFile(zipPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return outcome{}, fmt.Errorf("Cannot create the output zip: %w", err)
	}
	began, _ := time.Parse(time.RFC3339, man.StartedUTC)
	arch := NewArchive(zf, man, began)
	seen := map[string]*Looked{}
	liveFiles := map[string][]byte{}
	err = collect(arch, outDir, drive, fs, opt, seen, liveFiles)
	// Last, so that whatever happens here every record is already in the zip.
	var still answer
	if err == nil && opt.Persist {
		still, err = checkStill(arch, drive, safe, liveFiles)
	}
	fillLooked(man, opt, seen)
	if err == nil {
		err = arch.Close(time.Now())
	}
	if cerr := zf.Close(); err == nil && cerr != nil {
		err = cerr
	}
	if err != nil {
		return outcome{}, fmt.Errorf("The collection could not be written: %w\nThe file %s is incomplete.", err, zipPath)
	}
	return outcome{drive: drive, path: zipPath, man: man, bytes: arch.Bytes, still: still}, nil
}

// askPerson puts the questions to whoever started the program. thor is the copy of
// THOR that can run, or nil, and noThor why the one that is there cannot.
func askPerson(host, system string, drives []Drive, elevated bool, safe string, thor *scanner, noThor error) Asked {
	m := menu{in: bufio.NewReader(os.Stdin), out: os.Stdout, menuFor: menuFor{Host: host, Admin: elevated, System: system, Drives: drives,
		NoAdmin: []string{
			"Missing: $MFT, the change journal, the registry hives and most event logs.",
			`To get them, type Q and use "Run as administrator" on this program.`,
		},
		Folder: usualFolder(), Look: lookAt, Command: thisCommand, NoIndex: noIndex}}
	if safe != "" {
		m.Safe = safeModeNote(safe)
	}
	if thor != nil {
		m.Thor = thor.is.Path
	} else if noThor != nil && !errors.Is(noThor, errNoThor) {
		m.NoThor = noThor.Error()
	}
	return m.run()
}

// noIndex says what this program cannot get from a drive that is not NTFS.
func noIndex(d Drive) string {
	if d.FileSystem == "" || d.FileSystem == "NTFS" {
		return ""
	}
	return d.FileSystem + " has no $MFT, so there will be no list of the files on it."
}

func thisCommand(a Asked) string {
	self, here := os.Args[0], ""
	if full, err := os.Executable(); err == nil {
		self = full
		if here, err = os.Getwd(); err == nil && strings.EqualFold(filepath.Dir(full), here) {
			self = `.\` + filepath.Base(full) // PowerShell does not look in the current folder by itself
		}
	}
	return inCommand(self) + " " + strings.Join(a.commandLine(), " ")
}

// usualFolder is where the zip goes unless somebody says otherwise: the current
// folder. "Run as administrator" starts a program in System32, and a zip has no
// business there; then it is the folder the program is in.
func usualFolder() string {
	here, err := os.Getwd()
	root := os.Getenv("SystemRoot")
	if err == nil && (root == "" || !strings.HasPrefix(strings.ToLower(here)+`\`, strings.ToLower(root)+`\`)) {
		return here
	}
	if self, err := os.Executable(); err == nil {
		return filepath.Dir(self)
	}
	return here
}

// lookAt finds out about a folder somebody wants to save in. It makes nothing.
func lookAt(path string) Folder {
	full, err := filepath.Abs(path)
	if err != nil {
		return Folder{Path: path, Free: -1, Problem: "That is not a folder."}
	}
	f := Folder{Path: full, Free: -1}
	root := filepath.VolumeName(full)
	if strings.ContainsAny(full[len(root):], `<>:"|?*`) {
		f.Problem = "A folder cannot have that name."
		return f
	}
	if len(root) == 2 && root[1] == ':' {
		f.Drive = strings.ToUpper(root[:1])
		if at := standsFor(f.Drive); len(at) > 1 && at[1] == ':' {
			f.Drive = strings.ToUpper(at[:1])
		}
	}
	if _, err := os.Stat(root + `\`); err != nil {
		f.Problem = root + " cannot be reached."
		return f
	}
	at := full
	for {
		st, err := os.Stat(at)
		if err == nil {
			if !st.IsDir() {
				f.Problem = at + " is a file, not a folder."
			}
			break
		}
		up := filepath.Dir(at)
		if up == at {
			break
		}
		at = up
	}
	if _, free, err := diskSpace(at); err == nil {
		f.Free = free
	}
	return f
}

// hostName is the machine name, made safe for a file name.
func hostName() string {
	name := os.Getenv("COMPUTERNAME")
	if name == "" {
		name, _ = os.Hostname()
	}
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "HOST"
	}
	return b.String()
}

// collect runs every step. It returns an error only when the output itself
// cannot be written; everything else is noted in the manifest. seen gets what
// came of each catalogue item.
// liveFiles gets the live files that the check at the end reads.
// fs is the drive's file system, or "" when it is not known.
func collect(arch *Archive, outDir, drive, fs string, opt Options, seen map[string]*Looked, liveFiles map[string][]byte) error {
	man := arch.Man
	if opt.LiveOnly {
		return collectLive(arch, outDir, drive, liveFiles)
	}
	var src Source = &osSource{root: drive + `:\`}
	// Until they have been read, these two have not been looked at.
	seen["mft"], seen["journal"] = &Looked{Unreadable: 1}, &Looked{Unreadable: 1}

	// Step 1: the raw volume. Needs administrator rights.
	volPath := `\\.\` + drive + `:`
	var vol *Volume
	if fs != "" && fs != "NTFS" {
		logf("Drive %s: is %s and not NTFS. There is no $MFT or change journal on it to collect.", drive, fs)
		man.AddError("open-volume", volPath, "it is "+fs+" and not NTFS, so there is no $MFT or change journal to take. Collect-Trawl.ps1 -Drive "+drive+" can list its files")
	} else if vr, err := openVolume(drive); err != nil {
		logf("Raw volume %s: could not be opened (%s). $MFT and $J not collected.", volPath, shortError(err))
		man.AddError("open-volume", volPath, shortError(err)+" (raw volume reads need an administrator prompt)")
	} else {
		defer vr.Close()
		// Until the boot sector says otherwise, read in 4096-byte blocks:
		// that is a whole number of sectors on every disk.
		ar := &alignedReaderAt{r: vr, align: 4096}
		vol, err = OpenVolume(ar)
		if err != nil {
			logf("Raw volume %s: not readable as NTFS (%v). $MFT and $J not collected.", volPath, err)
			man.AddError("open-volume", volPath, err.Error())
			vol = nil
		} else {
			if vol.MirrorUsed != "" {
				logf("MFT record 0 could not be used (%s); its copy in $MFTMirr was used.", vol.MirrorUsed)
				man.AddError("open-volume", drive+`:\$MFT`, "record 0 could not be used ("+vol.MirrorUsed+"), so $MFT was located through its copy in $MFTMirr")
			}
			ar.align = int64(vol.Boot.BytesPerSector)
		}
	}

	if vol != nil {
		ix := NewIndex()
		// Step 2: $MFT, streamed as it is on disk. The same pass builds the
		// index of names used to find other files on the raw volume.
		var mod time.Time
		if f, err := vol.LoadFile(0); err == nil {
			mod = f.Modified()
		}
		mr := vol.MFTReader(ix)
		idx, err := arch.AddFile(drive+"/$MFT", drive+`:\$MFT`, methodRaw, "", mod, 0, mr)
		ix.Finish()
		if err != nil || man.Files[idx].Size < vol.MFTSize() {
			ix.Incomplete = true
		}
		if err != nil {
			if errors.Is(err, errOutput) {
				return err
			}
			man.AddError("mft", drive+`:\$MFT`, err.Error())
		} else {
			e := &man.Files[idx]
			stats := fmt.Sprintf("%d FILE records, %d in use", ix.Records, ix.InUse)
			if ix.Torn > 0 {
				stats += fmt.Sprintf(", %d did not pass their update-sequence check (being written while read)", ix.Torn)
			}
			if mr.Bad > 0 {
				msg := fmt.Sprintf("%d records could not be read from the disk and are zeros in this copy", mr.Bad)
				stats += ", " + msg
				man.AddError("mft", drive+`:\$MFT`, msg)
			}
			if ix.BadNames > 0 {
				stats += fmt.Sprintf(", %d names that Windows could not have made were not used to look up files", ix.BadNames)
			}
			if e.Note != "" {
				stats += "; " + e.Note
			}
			man.Notes = append(man.Notes, drive+"/$MFT holds the contents of very small files (up to roughly 700 bytes), which NTFS keeps inside their $MFT record. That includes documents, Recycle Bin $R files and some deleted files. It is left as it was read.")
			e.Note = stats
			seen["mft"] = &Looked{Found: 1, Copied: 1, Bytes: e.Size}
			logf("%-44s %s, %d records in use", "$MFT:", humanBytes(e.Size), ix.InUse)
		}
		if ix.Full {
			man.AddError("mft", drive+`:\$MFT`, "the volume has more names than the path index holds; some raw reads by path may fail")
		}

		// Step 3: the change journal.
		if err := collectJournal(arch, vol, ix, drive, seen); err != nil {
			return err
		}
		src = &fallbackSource{primary: src, secondary: &rawSource{vol: vol, ix: ix}}
	}

	// Step 4: the file set.
	c := &Collector{Src: src, Arch: arch, Drive: drive, Options: opt, Logf: logf, Seen: seen,
		System: strings.EqualFold(drive+":", os.Getenv("SystemDrive")), Other: otherDrive}
	if c.System {
		c.Transcripts = transcriptFolder()
	}
	targets := Targets(opt)
	if opt.With != "" {
		// Without a Windows on it, none of what every Windows has is missing.
		if _, err := src.ReadDir(`Windows\System32\config`); err != nil {
			for i := range targets {
				for n := range targets[i].Items {
					targets[i].Items[n].Optional = true
				}
			}
		}
	}
	if err := c.Run(targets); err != nil {
		return err
	}
	c.NoteLeftOut(notAskedFor(opt))

	// Step 5: live data.
	if opt.Live {
		if err := collectLive(arch, outDir, drive, liveFiles); err != nil {
			return err
		}
	} else if opt.With == "" {
		logf("%-44s skipped (-live=false)", "Live data:")
	}
	return nil
}

// collectJournal writes $Extend\$UsnJrnl:$J. The journal is a sparse file:
// Windows keeps a window of recent records at the end and frees everything
// before it, so the stream starts with a hole that can be many gigabytes of
// nothing. Only the part after the hole is written.
func collectJournal(arch *Archive, vol *Volume, ix *Index, drive string, seen map[string]*Looked) error {
	man := arch.Man
	source := drive + `:\$Extend\$UsnJrnl:$J`
	fail := func(msg string) error {
		logf("%-44s not collected (%s)", "Change journal $J:", msg)
		man.AddError("journal", source, msg)
		return nil
	}
	rec, isDir, err := ix.Lookup(`$Extend\$UsnJrnl`)
	if err != nil || isDir {
		if ix.complete() {
			seen["journal"] = &Looked{} // looked, and there is none
		}
		return fail(ix.noJournal())
	}
	f, err := vol.LoadFile(rec)
	if err != nil {
		return fail(err.Error())
	}
	st, err := vol.OpenAttr(f, attrData, "$J")
	if err != nil {
		return fail(err.Error())
	}
	skip := st.LeadingSparseBytes()
	length := st.Size() - skip
	if length > maxJournalBytes {
		return fail(fmt.Sprintf("the journal holds %d bytes, larger than this tool will collect", length))
	}
	note := fmt.Sprintf("the first %d bytes of the stream are sparse (no data on disk) and were left out; the journal's full size is %d bytes", skip, st.Size())
	idx, err := arch.AddFile(drive+"/$Extend/$J", source, methodRaw, note, f.Modified(), skip, io.NewSectionReader(st, skip, length))
	if err != nil {
		if errors.Is(err, errOutput) {
			return err
		}
		return fail(err.Error())
	}
	seen["journal"] = &Looked{Found: 1, Copied: 1, Bytes: man.Files[idx].Size}
	logf("%-44s %s (%s of leading sparse space left out)", "Change journal $J:", humanBytes(man.Files[idx].Size), humanBytes(skip))
	return nil
}

// powershellPath finds Windows PowerShell by its fixed system path rather
// than by searching PATH.
func powershellPath() string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	p := redirectPath(filepath.Join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe"))
	if st, err := os.Stat(p); err == nil && !st.IsDir() {
		return p
	}
	return ""
}

// powershellVersion is the version in one of the two places PowerShell notes it, or "".
func powershellVersion(engine string) string {
	k, err := readRegKey(`HKLM\SOFTWARE\Microsoft\PowerShell\` + engine + `\PowerShellEngine`)
	if err != nil {
		return ""
	}
	return k.Text["powershellversion"]
}

// startFolder is where Windows' own programs are started. It is not the working
// folder: others may be able to put files there, and Windows looks for some DLLs in
// the current folder. Nor is it the folder of the program: the 32-bit build has that as
// "Sysnative", a name a 64-bit program does not know, and then nothing that program
// starts by itself will run.
func startFolder() string { return os.Getenv("SystemRoot") }

// runSystem runs one of Windows' own programs from System32. What it says when
// it fails is worth keeping too: quser.exe says that nobody is signed in that way.
func runSystem(exe string, args ...string) (string, error) {
	path := redirectPath(filepath.Join(os.Getenv("SystemRoot"), "System32", exe))
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Dir = startFolder()
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.CombinedOutput()
	return oemText(out), err
}

// scriptManifest is the part of the script's own collection.json used here.
type scriptManifest struct {
	Files  []FileEntry  `json:"files"`
	Errors []ErrorEntry `json:"errors"`
}

// collectLive runs the embedded Collect-Trawl.ps1 for live data and adds what
// it wrote to the zip. Its working folder is made inside the output folder,
// not in the machine's own temp folder, and removed afterwards.
func collectLive(arch *Archive, outDir, drive string, keep map[string][]byte) error {
	man := arch.Man
	const label = "Live data:"
	fail := func(target, msg string) error {
		logf("%-44s not collected (%s)", label, msg)
		man.AddError("live", target, msg)
		return nil
	}
	// Without the script, this program gets the most fleeting part by itself.
	instead := func(target, msg string) error {
		n, err := collectPlain(arch, runningPrograms(), runSystem)
		if n == 0 {
			fail(target, msg)
			return err
		}
		logf("%-44s %d files, without PowerShell (%s)", label, n, msg)
		man.AddError("live", target, msg+". This program got what it can by itself: the running programs and, where Windows answered, the connections, who is signed in and the names looked up. The rest of the live data is missing.")
		return err
	}
	ps := powershellPath()
	if ps == "" {
		return instead("powershell.exe", "Windows PowerShell was not found")
	}
	if tooOld(powershellVersion("1"), powershellVersion("3")) {
		return instead(ps, "this Windows has PowerShell 1.0, and the script needs 2.0")
	}
	tmp, err := os.MkdirTemp(outDir, "trawl-live-")
	if err != nil {
		return fail(outDir, "could not make a working folder: "+err.Error())
	}
	defer func() {
		if err := os.RemoveAll(tmp); err != nil {
			logf("The working folder %s could not be removed: %v. It can hold live data; delete it yourself.", tmp, err)
			man.AddError("live", tmp, "the working folder could not be removed and can hold live data: "+err.Error())
		}
	}()
	// The script is held open until PowerShell has finished, so that nobody who
	// can write to the output folder can swap it before it runs elevated.
	script := filepath.Join(tmp, "Collect-Trawl.ps1")
	held, err := writeHeld(script, collectScript)
	if err != nil {
		return fail(script, "could not write the script and hold it unchanged, so it was not run: "+err.Error())
	}
	defer held.Close() // runs before the folder is removed
	liveOut := filepath.Join(tmp, "out")

	logf("%-44s running Collect-Trawl.ps1 (this can take a few minutes)", label)
	ctx, cancel := context.WithTimeout(context.Background(), liveTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
		"-File", script, "-LiveOnly", "-NoZip", "-NoPersist", "-Quiet", "-Out", liveOut, "-Drive", drive)
	cmd.Dir = startFolder()
	// After the time limit, do not wait for a program the script started that
	// still holds the output open.
	cmd.WaitDelay = 10 * time.Second
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	runErr := cmd.Run()

	// Whatever happened, take the files it did manage to write.
	var liveDir, base string
	if ents, err := os.ReadDir(liveOut); err == nil {
		for _, e := range ents {
			if !e.IsDir() {
				continue
			}
			d := filepath.Join(liveOut, e.Name(), "Live")
			if st, err := os.Stat(d); err == nil && st.IsDir() {
				liveDir, base = d, filepath.Join(liveOut, e.Name())
				break
			}
		}
	}
	if liveDir == "" {
		msg := "PowerShell did not produce any live data (it may be blocked by policy)"
		if runErr != nil {
			msg += ": " + runErr.Error()
		}
		if tail := lastLines(output.String(), 3); tail != "" {
			msg += ": " + tail
		}
		return instead(ps, msg)
	}
	if runErr != nil {
		man.AddError("live", ps, "the script ended early: "+runErr.Error())
	}

	// The script's own manifest says where each file came from and what failed.
	sources := map[string]string{}
	if js, err := os.ReadFile(filepath.Join(base, "collection.json")); err == nil {
		var sm scriptManifest
		if err := json.Unmarshal(bytes.TrimPrefix(js, []byte("\xEF\xBB\xBF")), &sm); err == nil {
			for _, f := range sm.Files {
				sources[strings.ToLower(f.Path)] = f.Source
			}
			for _, e := range sm.Errors {
				man.AddError("live: "+e.Step, e.Target, e.Message)
			}
		} else {
			man.AddError("live", "collection.json", "the script's manifest could not be read: "+err.Error())
		}
	}

	ents, err := os.ReadDir(liveDir)
	if err != nil {
		return fail(liveDir, err.Error())
	}
	sort.Slice(ents, func(i, j int) bool { return ents[i].Name() < ents[j].Name() })
	count := 0
	var size int64
	for _, e := range ents {
		if e.IsDir() {
			continue
		}
		name := "Live/" + e.Name()
		f, err := os.Open(filepath.Join(liveDir, e.Name()))
		if err != nil {
			man.AddError("live", name, err.Error())
			continue
		}
		source := sources[strings.ToLower(name)]
		if source == "" {
			source = "Collect-Trawl.ps1"
		}
		var mod time.Time
		if st, err := f.Stat(); err == nil {
			mod = st.ModTime()
		}
		var r io.Reader = f
		if checkReads[strings.ToLower(e.Name())] {
			b, err := io.ReadAll(io.LimitReader(f, 32<<20))
			if err == nil {
				keep[strings.ToLower(e.Name())] = b
			}
			r = io.MultiReader(bytes.NewReader(b), f)
		}
		idx, err := arch.AddFile(name, source, methodGenerated, "", mod, 0, r)
		f.Close()
		if err != nil {
			if errors.Is(err, errOutput) {
				return err
			}
			man.AddError("live", name, err.Error())
			continue
		}
		count++
		size += man.Files[idx].Size
	}
	logf("%-44s %d files, %s", label, count, humanBytes(size))
	return nil
}

// checkReads are the live files that the check at the end reads.
var checkReads = map[string]bool{"wmi_subscriptions.csv": true, "bits_jobs.csv": true, "defender_status.csv": true, "defender_exclusions.csv": true,
	"local_users.csv": true, "local_group_members.csv": true, "tcp_connections.csv": true}

// checkStill looks at what is still set to run, adds all of it to the zip and
// returns the lists to show and to keep. Only an error writing the zip is returned.
func checkStill(arch *Archive, drive, safe string, live map[string][]byte) (answer, error) {
	const label = "Still set to run:"
	now := time.Now().UTC()
	a, err := askCheck(question{Live: live, Width: consoleWidth()}, checkTimeout)
	if err != nil {
		logf("%-44s not checked (%s)", label, shortError(err))
		arch.Man.AddError(persistID, "", err.Error())
		return answer{}, nil
	}
	if _, err := arch.AddFile("Live/persistence.csv", "services, tasks, start-up entries and the other places programs start from, as they are on the running machine", methodGenerated, "", now, 0, bytes.NewReader(a.Table)); err != nil {
		if errors.Is(err, errOutput) {
			return answer{}, err
		}
		arch.Man.AddError(persistID, "", err.Error())
	}
	note := fmt.Sprintf("What is still set to run: %d to look at first, %d worth a look, %d ordinary. Live/persistence.csv lists them.", a.First, a.Look, a.Entries-a.First-a.Look)
	if len(a.Away) > 0 {
		note += " Could not be read: " + strings.Join(a.Away, ", ") + "."
	}
	arch.Man.Notes = append(arch.Man.Notes, note)
	logf("%-44s %d entries, %d that stand out (%s)", label, a.Entries, a.First+a.Look, time.Since(now).Round(100*time.Millisecond))
	if !strings.EqualFold(drive+":", os.Getenv("SystemDrive")) {
		note := "This is about the machine the tool ran on, not about what is on drive " + drive + ":."
		a.Screen, a.File = append(a.Screen, Line{note, toneLook}), append(a.File, note)
	}
	if safe != "" {
		a.Screen, a.File = append(a.Screen, Line{safeModeNote(safe), toneLook}), append(a.File, safeModeNote(safe))
	}
	return a, nil
}
