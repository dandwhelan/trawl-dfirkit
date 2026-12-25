package main

import (
	"archive/zip"
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

func TestSafeModeName(t *testing.T) {
	for _, c := range []struct {
		metric, option uint32
		want           string
	}{
		{0, 0, ""}, {1, 1, "Safe Mode"}, {1, 0, "Safe Mode"}, {0, 1, "Safe Mode"},
		{2, 2, "Safe Mode with Networking"}, {2, 0, "Safe Mode with Networking"},
		{1, 3, "Directory Services Restore Mode"}, {0, 3, "Directory Services Restore Mode"},
	} {
		if got := safeModeName(c.metric, c.option); got != c.want {
			t.Errorf("%d, %d: %q, want %q", c.metric, c.option, got, c.want)
		}
	}
}

func TestTooOld(t *testing.T) {
	for _, c := range []struct {
		one, three string
		want       bool
	}{{"1.0", "", true}, {"2.0", "", false}, {"2.0", "5.1.14393.0", false}, {"", "", false}} {
		if tooOld(c.one, c.three) != c.want {
			t.Errorf("%q and %q", c.one, c.three)
		}
	}
}

// Defender does not watch files in Safe Mode, so "off" is no sign of anything there.
func TestDefenderInSafeMode(t *testing.T) {
	now := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	for _, safe := range []string{"", "Safe Mode"} {
		m := quietMachine()
		m.live["defender_status.csv"] = "RealTimeProtectionEnabled,AMRunningMode\r\nFalse,Normal\r\n"
		p := m.probe(now)
		p.safe = safe
		_, list, _, err := check(p)
		if err != nil {
			t.Fatal(err)
		}
		e := find(list, "defender", "Real-time protection")
		if e == nil {
			t.Fatal("not listed")
		}
		if got := has(e.Signs, "defenderoff"); got != (safe == "") {
			t.Errorf("%q: signs %v, %q", safe, e.Signs, e.Extra)
		}
	}
}

func TestCollectPlain(t *testing.T) {
	var b bytes.Buffer
	man := NewManifest("H", time.Now(), true)
	arch := NewArchive(&b, man, time.Now())
	run := func(exe string, args ...string) (string, error) {
		switch exe {
		case "netstat.exe":
			return "  TCP    0.0.0.0:135    0.0.0.0:0    LISTENING    4\r\n", nil
		case "quser.exe":
			return "No User exists for *\r\n", errors.New("exit status 1") // it says so and fails
		}
		return " \r\n", nil
	}
	n, err := collectPlain(arch, []runningProc{{PID: "4", Parent: "0", Name: "System"}, {PID: "9", Parent: "4", Name: `a,"b".exe`, Path: `C:\x\a,"b".exe`}}, run)
	if err != nil || n != 3 {
		t.Fatalf("%d files, %v", n, err)
	}
	if len(man.Errors) != 1 || !strings.Contains(man.Errors[0].Message, "ipconfig.exe printed nothing") {
		t.Errorf("errors: %+v", man.Errors)
	}
	if err := arch.Close(time.Now()); err != nil {
		t.Fatal(err)
	}
	z, err := zip.NewReader(bytes.NewReader(b.Bytes()), int64(b.Len()))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range z.File {
		if f.Name != "Live/processes.csv" {
			continue
		}
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		got, _ := io.ReadAll(r)
		want := "ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine,StartTime,Owner,SessionId\r\n4,0,System,,,,,\r\n9,4,\"a,\"\"b\"\".exe\",\"C:\\x\\a,\"\"b\"\".exe\",,,,\r\n"
		if string(got) != want {
			t.Errorf("processes.csv:\n%s\nwant\n%s", got, want)
		}
		return
	}
	t.Error("no processes.csv")
}
