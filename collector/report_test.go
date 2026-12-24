package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// TestReportShowsPlaces: every place that was looked in is in the file with
// what is there, whether that is something, nothing, or not to be read.
func TestReportShowsPlaces(t *testing.T) {
	now := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	m := quietMachine()
	run := `HKLM\` + keyCurrentVersion + `\Run`
	m.set(run, regValues("Helper", `C:\Users\Public\helper.exe`, "Sound", `C:\Windows\System32\sound.exe`))
	for i := 0; i < 40; i++ {
		m.set(fmt.Sprintf(`%s\Own%02d`, keyServices, i), regValues("Type", 0x10, "Start", 2, "ImagePath", `C:\Windows\System32\own.exe`))
	}
	m.set(keyServices+`\Zebra`, regValues("Type", 0x10, "Start", 2, "ImagePath", `C:\Program Files\Zebra\zebra.exe`))
	p := m.probe(now)
	reg := p.reg
	locked := `HKU\` + fakeSID + `\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`
	p.reg = func(path string) (*regKey, error) {
		if strings.EqualFold(path, locked) {
			return nil, os.ErrPermission
		}
		return reg(path)
	}
	r, list, c, err := check(p)
	if err != nil {
		t.Fatal(err)
	}
	held := 0
	for _, x := range c.Places {
		held += len(x.Items)
	}
	if held != len(list) {
		t.Errorf("%d entries are under a place, of %d", held, len(list))
	}
	file := strings.Join(plain(r.report(list, c, now, 0)), "\n")
	for _, x := range c.Places {
		if !strings.Contains(file, "\n  "+x.Where) {
			t.Errorf("%s is not in the file", x.Where)
		}
	}
	for _, e := range list {
		if !strings.Contains(file, e.Name) {
			t.Errorf("%s %s is not in the file", e.Kind, e.Name)
		}
	}
	for _, want := range []string{
		locked + `   (PC\pat): could not be read`,
		`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce: nothing there`,
		`Image File Execution Options: no program is replaced`,
		`Terminal Server: Remote Desktop is off`,
	} {
		if !strings.Contains(file, want) {
			t.Errorf("the file does not say %q", want)
		}
	}
	at := strings.Index(file, "\n  "+run+"\n")
	if at < 0 || !strings.HasPrefix(strings.SplitN(file[at+1:], "\n", 3)[1], "    !! Helper") {
		t.Errorf("what stands out is not first under its key")
	}
	if strings.Index(file, "LOOK AT FIRST") > strings.Index(file, "WHAT IS IN EACH PLACE") {
		t.Error("the file must start with what stands out")
	}

	for _, width := range []int{narrowest, 119, widest} {
		lines := r.report(list, c, now, width)
		screen := strings.Join(plain(lines), "\n")
		if strings.Index(screen, "LOOK AT FIRST") < strings.Index(screen, "WHAT IS IN EACH PLACE") {
			t.Error("the screen must end with what stands out")
		}
		if !strings.Contains(screen, "Zebra") || !strings.Contains(screen, "more here, ") || strings.Contains(screen, "Own39") {
			t.Errorf("a long list must keep what is not Windows' own and say how many are left out")
		}
		empty := 0
		for _, x := range c.Places {
			if len(x.Items) == 0 && !x.Away {
				empty++
			}
		}
		if strings.Contains(screen, ": nothing there") || !strings.Contains(screen, fmt.Sprintf("%d more places were looked in", empty)) || !strings.Contains(screen, "could not be read") {
			t.Error("the screen must count the empty places, not list them, and must name what could not be read")
		}
		for _, l := range lines {
			if strings.HasPrefix(l.Text, "    !! ") && l.Tone != toneFirst {
				t.Errorf("%q has the tone %q", l.Text, l.Tone)
			}
			if (strings.HasPrefix(l.Text, "    !") || strings.HasPrefix(l.Text, "       ")) && len(l.Text) > width {
				t.Errorf("%d characters in a window of %d: %q", len(l.Text), width, l.Text)
			}
		}
	}
	if os.Getenv("TRAWL_SHOW") != "" {
		t.Log("\n" + strings.Join(plain(r.report(list, c, now, 119)), "\n") + "\n\n=== file ===\n" + file)
	}
}

func TestSettle(t *testing.T) {
	a, b := &Place{Where: `HKLM\Run`}, &Place{Where: `HKLM\Run\Deep`}
	settle([]*Place{a, b}, []*Entry{{Where: `hklm\run`}, {Where: `HKLM\Run\Deep\x`}, {Where: `HKLM\RunOnce`}, {Where: "elsewhere"}})
	if len(a.Items) != 3 || len(b.Items) != 1 {
		t.Errorf("%d and %d", len(a.Items), len(b.Items))
	}
	if screenWidth(0) != narrowest || screenWidth(120) != 119 || screenWidth(500) != widest {
		t.Error("the width of the window")
	}
	if s := cutPath(`\Microsoft\Windows\Defrag\ScheduledDefrag`, 20); s != `...g\ScheduledDefrag` {
		t.Errorf("%q", s)
	}
}

// TestReportSame writes a made-up machine out and compares it with
// testdata/report.txt. tests/Test-Collect.ps1 compares the script's list with
// the same file, so the two tools print the same. -update writes it again.
func TestReportSame(t *testing.T) {
	var made struct {
		Now     time.Time
		Away    []string
		Places  []Place
		Entries []struct {
			Step string
			Entry
		}
	}
	js, err := os.ReadFile("testdata/report.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(js, &made); err != nil {
		t.Fatal(err)
	}
	r, c := testRules(t), Checked{Away: made.Away}
	var list []*Entry
	steps := map[string][]*Place{}
	for i := range made.Places {
		p := &made.Places[i]
		c.Places, steps[p.Step] = append(c.Places, p), append(steps[p.Step], p)
	}
	for i := range made.Entries {
		e := &made.Entries[i].Entry
		if e.Rank == "" {
			e.Rank = rankOrdinary
		}
		list = append(list, e)
		settle(steps[made.Entries[i].Step], []*Entry{e})
	}
	var b strings.Builder
	for _, width := range []int{0, narrowest, 119} {
		for _, l := range r.report(list, c, made.Now, width) {
			fmt.Fprintf(&b, "%d|%s|%s\n", width, l.Tone, l.Text)
		}
	}
	const name = "testdata/report.txt"
	if *update {
		if err := os.WriteFile(name, []byte(b.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	got, old := strings.Split(b.String(), "\n"), strings.Split(strings.ReplaceAll(string(want), "\r", ""), "\n")
	for i := range got {
		if i >= len(old) || got[i] != old[i] {
			t.Fatalf("line %d of %s is not %q: run go test -run TestReportSame -update .", i+1, name, got[i])
		}
	}
}
