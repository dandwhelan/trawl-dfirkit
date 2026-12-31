package main

// thor.go: THOR, a scanner with rules of its own, run with -thor when the
// collection is finished. THOR belongs to somebody else and is not part of this
// tool: whoever wants it puts their own copy, with its licence, in a folder
// beside this program. Collect-Trawl.ps1 does the same.
//
// It runs last, and what it finds goes into the first zip afterwards. It can take
// hours, antivirus can stop it and somebody can close the window, and none of
// that may cost the evidence. No security product is touched or told anything.

import (
	"archive/zip"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	switchThor = "-thor"
	thorFolder = "THOR"            // where its result is in the zip
	thorMaker  = "Nextron Systems" // the start of the name its programs are signed with
	thorLater  = "THOR was asked for too. It starts when everything else is finished, so without a folder THOR in here its result is missing."
)

// errNoThor is that there is none, which is only worth a word to somebody who asked for it.
var errNoThor = errors.New("there is no THOR here")

// thorNames is what THOR's programs are called: the full one, and THOR Lite.
// The 32-bit ones run on a 64-bit Windows too, but their maker says not to.
func thorNames(wide bool) (want, narrow []string) {
	narrow = []string{"thor.exe", "thor-lite.exe"}
	if wide {
		return []string{"thor64.exe", "thor64-lite.exe"}, narrow
	}
	return narrow, nil
}

// findThor looks for THOR in a folder and in the folders in it. One of those that
// holds a single folder and nothing else is what unpacking a zip can give, and
// then it looks in that one too.
func findThor(dir string, wide bool) (string, error) {
	want, narrow := thorNames(wide)
	var found, small []string
	look := func(at string) (folders []string, alone bool) {
		list, _ := os.ReadDir(at)
		for _, e := range list {
			full := filepath.Join(at, e.Name())
			switch {
			case e.IsDir():
				folders = append(folders, full)
			case !e.Type().IsRegular():
			case isOneOf(e.Name(), want):
				found = append(found, full)
			case isOneOf(e.Name(), narrow):
				small = append(small, full)
			}
		}
		return folders, len(list) == 1
	}
	folders, _ := look(dir)
	for _, f := range folders {
		if inner, alone := look(f); alone && len(inner) == 1 {
			look(inner[0])
		}
	}
	names := strings.Join(want, " or ")
	switch {
	case len(found) == 1:
		return found[0], nil
	case len(found) > 1:
		return "", fmt.Errorf("there are several here and it is not clear which to run, so leave only one: %s", strings.Join(found, ", "))
	case len(small) > 0:
		return "", fmt.Errorf("only the 32-bit one is here, %s, and this Windows is 64-bit: that needs %s", small[0], names)
	}
	return "", fmt.Errorf("%w. Unpack your own copy into a folder in %s, so that %s is in it", errNoThor, dir, names)
}

func isOneOf(name string, names []string) bool {
	for _, n := range names {
		if strings.EqualFold(name, n) {
			return true
		}
	}
	return false
}

var (
	colourCode = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)
	thorNumber = regexp.MustCompile(`(?i)\bthor\b[^\d\r\n]{0,20}(\d+(?:\.\d+)+)`)
)

// thorVersion is the number in what THOR says of its version, or "".
func thorVersion(said []byte) string {
	if m := thorNumber.FindSubmatch(colourCode.ReplaceAll(said, nil)); m != nil {
		return string(m[1])
	}
	return ""
}

// thorArgs is what THOR is told: where to write, to write times in UTC with their
// year and zone, and to leave no database of its own behind. Version 11 has other
// names for that, and THOR stops at a name it does not know, so another version is
// only told where to write. The rest is up to config\thor.yml in its own folder.
func thorArgs(version, out string) []string {
	args := []string{"-e", out}
	switch strings.SplitN(version, ".", 2)[0] {
	case "10":
		args = append(args, "--utc", "--rfc3339", "--nothordb")
	case "11":
		args = append(args, "--timestamp-utc", "--no-thordb")
	}
	return args
}

// thorRun is what came of running it.
type thorRun struct {
	Path, Version, SHA256, Signer string
	Args                          []string
	Began, Ended                  time.Time
	Code                          int
	Stopped                       bool   // somebody pressed Ctrl+C while it ran
	Said                          []byte // the end of what it printed, when nobody saw that
	Err                           error  // it did not start
	Elsewhere                     string // the drive collected, when that is not the one Windows runs from
}

// notes says what ran, and how, for collection.json. logs is how many files it wrote.
func (r thorRun) notes(logs int) []string {
	if r.Err != nil {
		return nil
	}
	version := r.Version
	if version == "" {
		version = "version not known"
	}
	what := fmt.Sprintf("After the collection THOR ran: %s (%s), signed by %s, SHA-256 %s.", r.Path, version, r.Signer, r.SHA256)
	told := ""
	if len(r.Args) > 2 {
		told = " with " + strings.Join(r.Args[2:], " ")
	}
	when := fmt.Sprintf("THOR ran from %s to %s%s and ended with code %d.", r.Began.UTC().Format(time.RFC3339), r.Ended.UTC().Format(time.RFC3339), told, r.Code)
	if logs > 0 {
		when += " What it wrote is in the folder " + thorFolder + "."
	}
	if r.Stopped {
		when += " Somebody pressed Ctrl+C while it ran."
	}
	if r.Elsewhere != "" {
		when += " It looked at the machine this ran on, not at drive " + r.Elsewhere + ":."
	}
	return []string{what, when}
}

// trouble says what went wrong, or "".
func (r thorRun) trouble(logs int) string {
	said := tidyText(lastLines(colourCode.ReplaceAllString(string(r.Said), ""), 3))
	if said != "" {
		said = " It said: " + said
	}
	switch {
	case r.Err != nil && refusedAsMalware(r.Err):
		return "THOR did not start: a security product on this machine says it is malware."
	case r.Err != nil:
		return "THOR did not start: " + noDot(r.Err) + "."
	case r.Stopped && logs == 0:
		return "THOR was stopped with Ctrl+C before it wrote anything."
	case r.Stopped && r.Code != 0:
		return "THOR was stopped with Ctrl+C, so its scan is not whole."
	case logs == 0 && r.Code != 0:
		return fmt.Sprintf("THOR ended with code %d and wrote nothing. That is what it does without a valid licence in its folder.%s", r.Code, said)
	case logs == 0:
		return `THOR wrote nothing into the folder it was given. The settings in its own config\thor.yml can send it elsewhere.` + said
	case r.Code != 0:
		return fmt.Sprintf("THOR ended with code %d, so its scan may not be whole.%s", r.Code, said)
	}
	return ""
}

// isThorLog reports whether THOR wrote a file to be read. It can be told to save
// other things, such as the memory of programs, and those stay where they are.
func isThorLog(name string) bool {
	return isOneOf(filepath.Ext(name), []string{".txt", ".log", ".json", ".jsonl", ".csv", ".html", ".htm"})
}

// thorFiles is what is in the folder THOR wrote to: its logs, and anything else.
func thorFiles(dir string) (logs, others []string) {
	list, _ := os.ReadDir(dir)
	for _, e := range list {
		if e.Type().IsRegular() && isThorLog(e.Name()) {
			logs = append(logs, e.Name())
		} else {
			others = append(others, e.Name())
		}
	}
	return logs, others
}

// addThor puts what THOR wrote into the finished zip, and what is to be said of
// it into collection.json. It returns the zip that has it, and how many bytes of
// evidence are in that.
func addThor(zipPath, dir string, man *Manifest, bytes int64, run thorRun) (string, int64, error) {
	before := *man
	logs, others := thorFiles(dir)
	man.Notes = append(without(man.Notes, thorLater), run.notes(len(logs))...)
	man.NotCollected = append([]NotCollected{}, man.NotCollected...)
	for _, name := range others {
		man.NotCollected = append(man.NotCollected, NotCollected{Source: filepath.Join(dir, name), Reason: "THOR wrote it and it is not a log, so it was left there"})
	}
	if t := run.trouble(len(logs)); t != "" {
		man.AddError("thor", run.Path, t)
	}
	at, total, err := addToZip(zipPath, man, bytes, func(a *Archive) error {
		for _, name := range logs {
			if err := addThorFile(a, dir, name); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		*man = before
	}
	return at, total, err
}

func addThorFile(a *Archive, dir, name string) error {
	path := filepath.Join(dir, name)
	f, err := openForRead(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var mod time.Time
	if st, err := f.Stat(); err == nil {
		mod = st.ModTime()
	}
	_, err = a.AddFile(thorFolder+"/"+name, "written by THOR: "+path, methodGenerated, "", mod, 0, f)
	return err
}

// noDot is what went wrong, to go on after: Windows ends most of its own words with a full stop.
func noDot(err error) string { return strings.TrimRight(shortError(err), ". ") }

// without returns a copy of a list without one of its lines.
func without(list []string, line string) []string {
	out := make([]string, 0, len(list))
	for _, l := range list {
		if l != line {
			out = append(out, l)
		}
	}
	return out
}

// lastBytes keeps the end of what is written to it.
type lastBytes struct{ b []byte }

func (l *lastBytes) Write(p []byte) (int, error) {
	const most = 4096
	l.b = append(l.b, p...)
	if n := len(l.b); n > 2*most {
		l.b = append(l.b[:0], l.b[n-most:]...)
	}
	return len(p), nil
}

// waitForZip is how long to wait, five times, for a zip that something has open.
var waitForZip = time.Second

// addToZip adds to a finished zip. A new one is written beside it, with all that
// the old one has as it is, and takes its place only when it is whole: whatever
// goes wrong, there is a finished zip. When the old one cannot be replaced, since
// something has it open, the new one gets a name of its own, which is returned.
func addToZip(path string, man *Manifest, bytes int64, add func(*Archive) error) (at string, total int64, err error) {
	began, _ := time.Parse(time.RFC3339, man.StartedUTC)
	ended, _ := time.Parse(time.RFC3339, man.EndedUTC)
	old, err := zip.OpenReader(path)
	if err != nil {
		return path, bytes, err
	}
	defer old.Close()
	part := path + ".part"
	f, err := os.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return path, bytes, err
	}
	arch := NewArchive(f, man, began)
	arch.Bytes = bytes
	err = arch.keep(old.File)
	if err == nil {
		err = add(arch)
	}
	if err == nil {
		err = arch.Close(ended)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	old.Close() // Windows does not replace a file that is open
	if err != nil {
		os.Remove(part)
		return path, bytes, err
	}
	for i := 0; i < 5; i++ {
		if err = os.Rename(part, path); err == nil {
			return path, arch.Bytes, nil
		}
		time.Sleep(waitForZip)
	}
	other := strings.TrimSuffix(path, ".zip") + "-with-thor.zip"
	if _, serr := os.Lstat(other); errors.Is(serr, fs.ErrNotExist) && os.Rename(part, other) == nil {
		return other, arch.Bytes, nil
	}
	os.Remove(part)
	return path, bytes, err
}
