package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// madeUpThor builds testdata/thor, which looks at nothing, into a folder beside
// what stands for this program, and returns that program's folder.
func madeUpThor(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	exe := filepath.Join(dir, "thor", "thor64-lite.exe")
	said, err := exec.Command("go", "build", "-o", exe, "./testdata/thor").CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, said)
	}
	return dir
}

// ours puts the made-up THOR in the place of a real one, which its maker has signed.
func ours(dir string) {
	besideThis = func() string { return dir }
	whoSigned = func(string) (string, string) { return "yes", "Nextron Systems GmbH" }
}

func putBack(t *testing.T) {
	beside, signed := besideThis, whoSigned
	t.Cleanup(func() { besideThis, whoSigned = beside, signed })
}

func TestReadyThor(t *testing.T) {
	putBack(t)
	dir := madeUpThor(t)
	exe := filepath.Join(dir, "thor", "thor64-lite.exe")
	besideThis = func() string { return dir }
	for what, signed := range map[string]func(string) (string, string){
		"nobody signed it":            signatureOf,
		"somebody else signed it":     func(string) (string, string) { return "yes", "Example Software Ltd" },
		"the signature is not good":   func(string) (string, string) { return "no", "Nextron Systems GmbH" },
		"Windows cannot say":          func(string) (string, string) { return "unknown", "Nextron Systems GmbH" },
		"a name that only has theirs": func(string) (string, string) { return "yes", "Not Nextron Systems GmbH" },
	} {
		whoSigned = signed
		if s, err := readyThor(); err == nil {
			s.held.Close()
			t.Errorf("%s, and it would run", what)
		} else if !strings.Contains(err.Error(), "does not confirm that "+exe+" is signed by Nextron Systems") {
			t.Errorf("%s: %v", what, err)
		}
	}
	ours(dir)
	s, err := readyThor()
	if err != nil {
		t.Fatal(err)
	}
	if s.is.Path != exe || len(s.is.SHA256) != 64 {
		t.Errorf("%+v", s.is)
	}
	// Until it has run nobody can put another in its place.
	if f, err := os.OpenFile(exe, os.O_WRONLY, 0); err == nil {
		f.Close()
		t.Error("it can be written to")
	}
	if os.Rename(exe, exe+".old") == nil || os.Rename(filepath.Dir(exe), filepath.Dir(exe)+"-old") == nil {
		t.Error("it can be moved away")
	}
	if r := s.start(false, time.Minute, "--version"); r.Err != nil || thorVersion(r.Said) != "10.7.32" {
		t.Errorf("it cannot be run: %v, %q", r.Err, r.Said)
	}
	s.held.Close()
}

// TestScan runs the made-up THOR after a made-up collection, in every way it can end.
func TestScan(t *testing.T) {
	putBack(t)
	ours(madeUpThor(t))
	const log, html, list = "THOR/WKS-7_thor_2026-03-07_0800.txt", "THOR/WKS-7_thor_2026-03-07_0800.html", "THOR/WKS-7_files_md5s.csv"
	for _, c := range []struct {
		name, how, version string
		well               bool
		in                 []string // in the folder THOR of the zip
		says, notes        string   // in what is said, and in what is noted
		left               string   // in THOR's folder
	}{
		{"as it should be", "", "", true, []string{list, html, log}, "3 files, in the folder THOR", "(10.7.32), signed by Nextron Systems GmbH|with --utc --rfc3339 --nothordb and ended with code 0", ""},
		{"version 11", "", "11.0.4", true, []string{list, html, "THOR/WKS-7_thor_2026-03-07_0800.jsonl"}, "3 files", "with --timestamp-utc --no-thordb and ended with code 0", ""},
		{"a version nobody knows", "", "12.0", true, []string{list, html, log}, "3 files", "(12.0)|Z and ended with code 0", ""},
		{"it knows fewer switches", "knows little", "", true, []string{list, html, log}, "3 files", "Z and ended with code 0", ""},
		{"no licence", "no licence", "", false, nil, "ended with code 1 and wrote nothing|valid licence|no valid license file found", "ended with code 1", ""},
		{"it writes elsewhere", "nothing", "", false, nil, "wrote nothing into the folder", "ended with code 0", ""},
		{"it stopped on its way", "cut off", "", false, []string{log}, "code 3, so its scan may not be whole", "ended with code 3", ""},
		{"it saved memory too", "odd", "", true, []string{list, html, log}, "THOR also wrote what is not a log", "ended with code 0", "powershell.exe-4711.dmp"},
	} {
		t.Setenv("MADE_UP_THOR", c.how)
		t.Setenv("MADE_UP_THOR_VERSION", c.version)
		s, err := readyThor()
		if err != nil {
			t.Fatal(err)
		}
		path, man, size := finished(t)
		got, lines, well := s.scan(outcome{drive: systemDrive(), path: path, man: man, bytes: size}, false, 80)
		said := ""
		for _, l := range lines {
			said += l.Text + "\n"
		}
		names, _, is := inside(t, path)
		in := []string{}
		for _, n := range names {
			if strings.HasPrefix(n, "THOR/") {
				in = append(in, n)
			}
		}
		if well != c.well || got.path != path || strings.Join(in, " ") != strings.Join(c.in, " ") {
			t.Errorf("%s: well %v, %q\n%s", c.name, well, in, said)
		}
		for _, w := range strings.Split(c.says, "|") {
			if !strings.Contains(said, w) {
				t.Errorf("%s: it does not say %q:\n%s", c.name, w, said)
			}
		}
		for _, w := range strings.Split(c.notes, "|") {
			if !strings.Contains(strings.Join(is.Notes, "\n"), w) {
				t.Errorf("%s: it does not note %q: %q", c.name, w, is.Notes)
			}
		}
		if (len(is.Errors) == 1) != c.well { // the made-up collection has one of its own
			t.Errorf("%s: problems %+v", c.name, is.Errors)
		}
		left, _ := filepath.Glob(filepath.Join(filepath.Dir(path), "*-thor", "*"))
		if c.left == "" && len(left) > 0 || c.left != "" && (len(left) != 1 || filepath.Base(left[0]) != c.left) {
			t.Errorf("%s: left in its folder: %q", c.name, left)
		}
		if _, err := os.Stat(strings.TrimSuffix(path, ".zip") + "-thor"); (err == nil) != (c.left != "") {
			t.Errorf("%s: its folder: %v", c.name, err)
		}
	}
}

// TestScanZipIsOpen: something reads the finished zip and does not let go of it.
func TestScanZipIsOpen(t *testing.T) {
	putBack(t)
	ours(madeUpThor(t))
	wait := waitForZip
	waitForZip = time.Millisecond
	t.Cleanup(func() { waitForZip = wait })
	s, err := readyThor()
	if err != nil {
		t.Fatal(err)
	}
	path, man, size := finished(t)
	was, _ := os.ReadFile(path)
	busy, err := hold(path)
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	got, lines, well := s.scan(outcome{drive: systemDrive(), path: path, man: man, bytes: size}, false, 80)
	if now, _ := os.ReadFile(path); !well || !bytes.Equal(was, now) || got.path != strings.TrimSuffix(path, ".zip")+"-with-thor.zip" || !strings.Contains(fmt.Sprint(lines), "without what THOR found") {
		t.Errorf("%v %s %v", well, got.path, lines)
	}
	if names, _, _ := inside(t, got.path); !strings.Contains(strings.Join(names, " "), "THOR/WKS-7_thor") || !strings.Contains(strings.Join(names, " "), "C/$MFT") {
		t.Errorf("%q", names)
	}
}

// TestCtrlC presses Ctrl+C while the made-up THOR runs. Every program in a window
// is told of that, so this happens in a window of its own that nobody sees.
func TestCtrlC(t *testing.T) {
	if as := os.Getenv("TRAWL_TEST_CTRLC"); as != "" {
		// What started the tests can have switched Ctrl+C off, and that is handed down.
		syscall.NewLazyDLL("kernel32.dll").NewProc("SetConsoleCtrlHandler").Call(0, 0)
		ours(os.Getenv("TRAWL_TEST_THOR"))
		s, err := readyThor()
		if err != nil {
			t.Fatal(err)
		}
		path, man, size := finished(t)
		_, lines, well := s.scan(outcome{drive: systemDrive(), path: path, man: man, bytes: size}, as == "window", 80)
		names, _, is := inside(t, path)
		js, _ := json.Marshal(map[string]any{"well": well, "lines": fmt.Sprint(lines), "names": strings.Join(names, " "), "notes": strings.Join(is.Notes, " ")})
		if err := os.WriteFile(os.Getenv("TRAWL_TEST_TO"), js, 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	dir := madeUpThor(t)
	for _, c := range []struct {
		as, how    string
		well       bool
		lines, not string
	}{
		{"window", "ctrl+c", true, "3 files, in the folder THOR", "stopped"},             // THOR asked, and was told to go on
		{"no window", "ctrl+c there", false, "THOR was stopped with Ctrl+C, so", "html"}, // nobody could be asked
	} {
		to := filepath.Join(t.TempDir(), "said.json")
		cmd := exec.Command(os.Args[0], "-test.run=^TestCtrlC$")
		cmd.Env = append(os.Environ(), "TRAWL_TEST_CTRLC="+c.as, "TRAWL_TEST_THOR="+dir, "TRAWL_TEST_TO="+to, "MADE_UP_THOR="+c.how)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x10} // CREATE_NEW_CONSOLE
		began := time.Now()
		err := cmd.Run()
		js, rerr := os.ReadFile(to)
		var got struct {
			Well                bool
			Lines, Names, Notes string
		}
		if json.Unmarshal(js, &got); err != nil || rerr != nil {
			t.Errorf("%s: this program did not live through it: %v, %v", c.as, err, rerr)
			continue
		}
		if got.Well != c.well || !strings.Contains(got.Lines, c.lines) || strings.Contains(got.Lines+got.Names, c.not) || !strings.Contains(got.Names, "THOR/WKS-7_thor_2026-03-07_0800.txt") || !strings.Contains(got.Notes, "Somebody pressed Ctrl+C") {
			t.Errorf("%s: %s", c.as, js)
		}
		if time.Since(began) > 40*time.Second {
			t.Errorf("%s: THOR was not ended, it took %s", c.as, time.Since(began))
		}
	}
}

// TestRunThor starts this test program as the collector with -thor.
func TestRunThor(t *testing.T) {
	if dir := os.Getenv("TRAWL_TEST_THOR"); os.Getenv("TRAWL_TEST_RUN") == "1" {
		if os.Getenv("TRAWL_TEST_SIGNED") == "1" {
			ours(dir)
		}
		besideThis = func() string { return dir }
		at := 0
		for i, a := range os.Args {
			if a == "--" {
				at = i
			}
		}
		os.Args = append(os.Args[:1:1], os.Args[at+1:]...)
		flag.CommandLine = flag.NewFlagSet(os.Args[0], flag.ExitOnError)
		main()
		return
	}
	run := func(dir, signed string, args ...string) (string, int) {
		cmd := exec.Command(os.Args[0], append([]string{"-test.run=^TestRunThor$", "--"}, args...)...)
		cmd.Env = append(os.Environ(), "TRAWL_TEST_RUN=1", "TRAWL_TEST_THOR="+dir, "TRAWL_TEST_SIGNED="+signed)
		said, _ := cmd.CombinedOutput()
		return string(said), cmd.ProcessState.ExitCode()
	}
	out := filepath.Join(t.TempDir(), "out")
	thor := madeUpThor(t)
	for _, c := range []struct{ name, dir, want string }{
		{"there is none", t.TempDir(), "-thor: there is no THOR here. Unpack your own copy into a folder in "},
		{"nobody signed it", thor, "-thor: Windows does not confirm"},
	} {
		if said, code := run(c.dir, "", "-thor", "-out", out); code != 2 || !strings.Contains(said, c.want) {
			t.Errorf("%s: ended with %d\n%s", c.name, code, said)
		}
	}
	if _, err := os.Stat(out); err == nil {
		t.Error("it made the output folder")
	}
	if os.Getenv("TRAWL_TEST_WHOLE") == "" {
		t.Skip("a whole run collects from this machine: set TRAWL_TEST_WHOLE for that")
	}
	said, code := run(thor, "1", "-thor", "-quiet", "-live-only", "-persist=false", "-out", out)
	zips, _ := filepath.Glob(filepath.Join(out, "*"))
	if code != 0 || strings.Count(said, "\nSAVED") != 2 || !strings.Contains(said, "THOR             3 files") || len(zips) != 1 {
		t.Fatalf("ended with %d, %q\n%s", code, zips, said)
	}
	names, _, is := inside(t, zips[0])
	if is.Parameters["thor"] != true || len(names) < 10 || names[len(names)-2] != "THOR/WKS-7_thor_2026-03-07_0800.txt" {
		t.Errorf("%v %q", is.Parameters, names)
	}
	io.WriteString(os.Stdout, said[strings.Index(said, "\nSAVED"):])
}
