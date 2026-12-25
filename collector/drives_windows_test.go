package main

import (
	"archive/zip"
	"encoding/json"
	"flag"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestFindDrives(t *testing.T) {
	system := systemDrive()
	d := findDrive(findDrives(), system)
	if d == nil || d.Kind != kindFixed || d.FileSystem == "" || d.Size < 1<<30 || d.Free <= 0 || d.Free > d.Size {
		t.Fatalf("the drive of this Windows: %+v", d)
	}
}

func TestLookAt(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "a file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	f := lookAt(filepath.Join(dir, "new one", "x") + `\`)
	if f.Problem != "" || f.Free <= 0 || f.Drive == "" || !strings.HasSuffix(f.Path, `new one\x`) {
		t.Errorf("%+v", f)
	}
	if _, err := os.Stat(filepath.Join(dir, "new one")); err == nil {
		t.Error("it made the folder")
	}
	for path, want := range map[string]string{filepath.Join(file, "x"): "is a file", dir + `\a|b`: "cannot have that name", dir + `\a?b`: "cannot have that name"} {
		if f := lookAt(path); !strings.Contains(f.Problem, want) {
			t.Errorf("%s: %q, want %q", path, f.Problem, want)
		}
	}
}

// TestRunMenu starts this test program as the collector, with answers from a pipe.
// The answers stop before anything is collected.
func TestRunMenu(t *testing.T) {
	if os.Getenv("TRAWL_TEST_RUN") == "1" {
		at := 0
		for i, a := range os.Args {
			if a == "--" {
				at = i
			}
		}
		os.Args = append(os.Args[:1:1], os.Args[at+1:]...)
		flag.CommandLine = flag.NewFlagSet(os.Args[0], flag.ExitOnError) // the switches of the test program are not the collector's
		main()
		return
	}
	out := filepath.Join(t.TempDir(), "never made")
	for _, c := range []struct {
		name, in string
		args     []string
		code     int
		want     []string
	}{
		{"the questions, stopped", "3\n" + out + "\nq\n", []string{"-menu"}, 2, []string{"What would you like to do?", "Save in   " + out, "-live-only -out ", "Stopped. Nothing was collected."}},
		{"the answers end", "", []string{"-menu"}, 2, []string{"There was no answer."}},
		{"only the list", "5\n", []string{"-menu"}, 0, []string{"This is only the list: nothing was collected."}},
		{"-menu goes alone", "", []string{"-menu", "-secrets"}, 2, []string{"-menu goes alone"}},
		{"a list with a wrong letter", "", []string{"-drive", "C,DE", "-out", out}, 2, []string{"not a drive letter"}},
	} {
		cmd := exec.Command(os.Args[0], append([]string{"-test.run=^TestRunMenu$", "--"}, c.args...)...)
		cmd.Env = append(os.Environ(), "TRAWL_TEST_RUN=1")
		cmd.Stdin = strings.NewReader(c.in)
		said, _ := cmd.CombinedOutput()
		if cmd.ProcessState.ExitCode() != c.code {
			t.Errorf("%s: ended with %d, want %d\n%s", c.name, cmd.ProcessState.ExitCode(), c.code, said)
		}
		for _, w := range c.want {
			if !strings.Contains(string(said), w) {
				t.Errorf("%s: did not say %q\n%s", c.name, w, said)
			}
		}
	}
	if _, err := os.Stat(out); err == nil {
		t.Error("it made the output folder")
	}
}

// TestFurtherDrive collects a made-up tree as if it were a second drive.
func TestFurtherDrive(t *testing.T) {
	// The path of the zip and the manifest are all collectInto needs; what it looks for on a
	// drive that is not there is not found, and that is not an error of the run.
	letter := ""
	for l := 'Z'; l > 'C'; l-- {
		if _, err := os.Stat(string(l) + `:\`); err != nil {
			letter = string(l)
			break
		}
	}
	if letter == "" {
		t.Skip("every letter is taken")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "PC_1Z_"+letter+".zip")
	man := &Manifest{Tool: "trawl-collect", Parameters: map[string]any{"drive": letter}, Drives: []Drive{{Letter: letter, Kind: kindFixed, Zip: filepath.Base(path)}}}
	if _, err := collectInto(path, man, letter, "ReFS", "", dir, Options{Strange: true, With: "C"}); err != nil {
		t.Fatal(err)
	}
	z, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	var got Manifest
	for _, f := range z.File {
		if strings.HasPrefix(f.Name, "Live/") {
			t.Errorf("live data in a further drive's zip: %s", f.Name)
		}
		if f.Name != "collection.json" {
			continue
		}
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		js, _ := io.ReadAll(r)
		r.Close()
		if err := json.Unmarshal([]byte(strings.TrimPrefix(string(js), "\ufeff")), &got); err != nil {
			t.Fatal(err)
		}
	}
	if len(got.Drives) != 1 || got.Drives[0].Letter != letter {
		t.Errorf("drives: %+v", got.Drives)
	}
	with, said := 0, false
	for _, l := range got.Looked {
		if l.Skipped == "it is in the zip of drive C:" {
			with++
		}
	}
	for _, e := range got.Errors {
		said = said || strings.Contains(e.Message, "ReFS")
	}
	if with < 5 || !said {
		t.Errorf("%d items say where the live data is; ReFS said: %v\n%+v", with, said, got.Errors)
	}
}
