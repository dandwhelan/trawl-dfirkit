//go:build windows

package main

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestMalwareRefusalIsRespected: when Windows says a security product refused
// a file, the raw volume is not tried.
func TestMalwareRefusalIsRespected(t *testing.T) {
	files := map[string]string{`Windows\Prefetch\A.pf`: "pf"}
	for _, code := range []syscall.Errno{225, 226, syscall.ERROR_ACCESS_DENIED} {
		man := NewManifest("H", time.Now(), true)
		src := &fallbackSource{
			primary:   &fakeSource{files: files, refuse: code, method: methodCopy},
			secondary: &fakeSource{files: files, method: methodRaw},
		}
		c := &Collector{Src: src, Arch: NewArchive(io.Discard, man, time.Now()), Drive: "C"}
		if err := c.Run([]Target{
			{Label: "one", Items: []Item{{Pattern: `Windows\Prefetch\A.pf`}}},
			{Label: "folder", Items: []Item{{Pattern: `Windows\Prefetch\*.pf`}}},
		}); err != nil {
			t.Fatal(err)
		}
		if code == syscall.ERROR_ACCESS_DENIED {
			if len(man.Files) != 1 || len(man.Errors) != 0 {
				t.Errorf("access denied should be read raw: %+v %+v", man.Files, man.Errors)
			}
			continue
		}
		if len(man.Files) != 0 || len(man.Errors) != 2 {
			t.Errorf("error %d: files %+v, errors %+v", code, man.Files, man.Errors)
		}
		for _, e := range man.Errors {
			if !strings.Contains(e.Message, "security product refused") {
				t.Errorf("error %d: the refusal should be recorded: %+v", code, e)
			}
		}
	}
}

// TestWriteHeld: while the file is held it can be read, but not changed,
// removed or moved, and nor can its folder.
func TestWriteHeld(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "work")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "x.ps1")
	f, err := writeHeld(path, []byte("content"))
	if err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(path); err != nil || !bytes.Equal(b, []byte("content")) {
		t.Errorf("reading while held: %q, %v", b, err)
	}
	if err := os.WriteFile(path, []byte("evil"), 0o600); err == nil {
		t.Error("writing while held: expected an error")
	}
	if err := os.Remove(path); err == nil {
		t.Error("removing while held: expected an error")
	}
	if err := os.Rename(path, path+".old"); err == nil {
		t.Error("renaming while held: expected an error")
	}
	if err := os.Rename(dir, dir+"2"); err == nil {
		t.Error("renaming the folder while held: expected an error")
	}
	if _, err := writeHeld(path, []byte("again")); err == nil {
		t.Error("a file that is already there: expected an error")
	}
	f.Close()
	if err := os.RemoveAll(dir); err != nil {
		t.Errorf("removing after closing: %v", err)
	}
}

// TestHeldScriptRuns: PowerShell can still run a script that is held this way.
// The script here only prints a word.
func TestHeldScriptRuns(t *testing.T) {
	ps := powershellPath()
	if ps == "" {
		t.Skip("no Windows PowerShell here")
	}
	path := filepath.Join(t.TempDir(), "hello.ps1")
	f, err := writeHeld(path, []byte("'made-up'\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	cmd := exec.Command(ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", path)
	cmd.Dir = startFolder()
	out, err := cmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "made-up" {
		t.Errorf("got %q, %v", out, err)
	}
}

// TestStartFolder: a program that a program of Windows starts has to run too, as
// quser.exe does from the script. In the 32-bit build it did not (GOARCH=386 go test).
func TestStartFolder(t *testing.T) {
	if powershellPath() == "" {
		t.Skip("no Windows PowerShell here")
	}
	out, err := runSystem(`WindowsPowerShell\v1.0\powershell.exe`, "-NoProfile", "-NonInteractive", "-Command",
		"$p = New-Object System.Diagnostics.ProcessStartInfo 'cmd.exe', '/c cd'; $p.UseShellExecute = $false; [System.Diagnostics.Process]::Start($p).WaitForExit()")
	if err != nil || !strings.EqualFold(strings.TrimSpace(out), os.Getenv("SystemRoot")) {
		t.Errorf("got %q, %v", out, err)
	}
}

// TestJournalWording runs the real journal step with and without a journal.
func TestJournalWording(t *testing.T) {
	ti := buildImage(false)
	v, ix := openTestVolume(t, ti)
	run := func(ix *Index) *Manifest {
		man := NewManifest("H", time.Now(), true)
		if err := collectJournal(NewArchive(io.Discard, man, time.Now()), v, ix, "C", map[string]*Looked{}); err != nil {
			t.Fatal(err)
		}
		return man
	}
	if man := run(ix); len(man.Files) != 1 || len(man.Errors) != 0 {
		t.Errorf("with a journal: %+v", man.Errors)
	}
	if man := run(&Index{Incomplete: true}); len(man.Errors) != 1 || !strings.Contains(man.Errors[0].Message, "not found in the index") {
		t.Errorf("incomplete index: %+v", man.Errors)
	}
}

// TestOldCatalogueCalls: Server 2008 and 2008 R2 only have the calls from
// before Windows 8. They are still in every Windows, so they can be tried here
// on files that Windows signs in a catalogue and on one that nobody signed.
func TestOldCatalogueCalls(t *testing.T) {
	if procCatAcquireOld.Find() != nil || procCatHashOld.Find() != nil {
		t.Fatal("the old calls are not in this Windows")
	}
	ask := func(path string, old bool) (ok, looked bool, who string) {
		f, err := openForRead(path)
		if err != nil {
			t.Skipf("%s: %v", path, err)
		}
		defer f.Close()
		return inCatalogue(path, syscall.Handle(f.Fd()), old)
	}
	sys := filepath.Join(os.Getenv("SystemRoot"), "System32")
	inNew, inOld := 0, 0
	for _, name := range []string{"find.exe", "whoami.exe", "ipconfig.exe", "netstat.exe", "tasklist.exe", "quser.exe", "xcopy.exe", "at.exe"} {
		path := filepath.Join(sys, name)
		if _, err := os.Stat(path); err != nil {
			continue
		}
		ok, looked, who := ask(path, false)
		wasOK, wasLooked, wasWho := ask(path, true)
		t.Logf("%s: new %v %v %q, old %v %v %q", name, ok, looked, who, wasOK, wasLooked, wasWho)
		if !looked || !wasLooked {
			t.Errorf("%s: a catalogue could not be asked", name)
		}
		if ok {
			inNew++
		}
		if wasOK {
			inOld++
			if wasWho == "" {
				t.Errorf("%s: no signer from the old calls", name)
			}
		}
	}
	if inNew > 0 && inOld == 0 {
		t.Error("the old calls found none of Windows' own files in a catalogue")
	}
	mine := filepath.Join(t.TempDir(), "made-up.txt")
	if err := os.WriteFile(mine, []byte("made up, and signed by nobody"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, old := range []bool{false, true} {
		if ok, looked, _ := ask(mine, old); ok || !looked {
			t.Errorf("old=%v: an unsigned file: found %v, looked %v", old, ok, looked)
		}
	}
	if signed, _ := signatureOf(mine); signed != "no" {
		t.Errorf("an unsigned file is %q", signed)
	}
}

// TestPlainLiveData: what this program collects by itself where the script
// cannot run, from this machine. Nothing of it is printed.
func TestPlainLiveData(t *testing.T) {
	man := NewManifest("H", time.Now(), false)
	procs := runningPrograms()
	n, err := collectPlain(NewArchive(io.Discard, man, time.Now()), procs, runSystem)
	if err != nil || n < 2 {
		t.Fatalf("%d files, %v, errors %v", n, err, len(man.Errors))
	}
	me, parent := strconv.Itoa(os.Getpid()), strconv.Itoa(os.Getppid())
	found := false
	for _, p := range procs {
		found = found || p.PID == me && p.Parent == parent
	}
	if !found {
		t.Error("this program and its parent are not in the list")
	}
	text, err := runSystem("netstat.exe", "-ano")
	if err != nil || !strings.Contains(text, "TCP") {
		t.Errorf("netstat: %v", err)
	}
	if _, err := runSystem("no-such-program.exe"); err == nil {
		t.Error("a program that is not there did not give an error")
	}
	if got := oemText([]byte("plain text")); got != "plain text" {
		t.Errorf("text: %q", got)
	}
	if v := powershellVersion("3"); tooOld(powershellVersion("1"), v) {
		t.Errorf("the PowerShell here (%s) is not too old", v)
	}
}

// TestSafeModeHere: the tests do not run in Safe Mode, and Windows says so.
func TestSafeModeHere(t *testing.T) {
	if os.Getenv("SAFEBOOT_OPTION") == "" && safeMode() != "" {
		t.Errorf("not in Safe Mode, but got %q", safeMode())
	}
}

// TestLiveWithoutPowerShell: on a machine without it the program gets what it
// can by itself, and says what is missing.
func TestLiveWithoutPowerShell(t *testing.T) {
	t.Setenv("SystemRoot", t.TempDir())
	man := NewManifest("H", time.Now(), false)
	if err := collectLive(NewArchive(io.Discard, man, time.Now()), t.TempDir(), "C", map[string][]byte{}); err != nil {
		t.Fatal(err)
	}
	if len(man.Files) != 1 || man.Files[0].Path != "Live/processes.csv" {
		t.Errorf("files: %d", len(man.Files))
	}
	said := false
	for _, e := range man.Errors {
		said = said || strings.Contains(e.Message, "PowerShell was not found") && strings.Contains(e.Message, "The rest of the live data is missing")
	}
	if !said || len(man.Errors) != 4 { // that, and the three programs that are not in that folder
		t.Errorf("errors: %+v", man.Errors)
	}
}
