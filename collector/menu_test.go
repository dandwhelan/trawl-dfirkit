package main

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"reflect"
	"strings"
	"testing"
)

// answers gives one answer at a time and writes it where the person would see it.
type answers struct {
	left []string
	seen *strings.Builder
}

func (a *answers) Read(p []byte) (int, error) {
	if len(a.left) == 0 {
		return 0, io.EOF
	}
	n := copy(p, a.left[0]+"\r\n")
	a.seen.WriteString(a.left[0] + "\n")
	a.left = a.left[1:]
	return n, nil
}

// TestMenu gives made-up answers and compares what comes of them, and every word
// on the screen, with testdata/menu.txt. tests/Test-Collect.ps1 does the same with
// the script's questions, so the two tools ask alike. -update writes it again.
func TestMenu(t *testing.T) {
	var made struct {
		Drives  []Drive
		Folders []struct {
			Typed, Path, Drive, Problem string
			Free                        int64
		}
		Cases []struct {
			Name, Safe, Only, System, Do, Program string
			Thor, NoThor                          string
			Admin                                 bool
			Answers                               []string
		}
	}
	js, err := os.ReadFile("testdata/menu.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(js, &made); err != nil {
		t.Fatal(err)
	}
	look := func(path string) Folder {
		for _, f := range made.Folders {
			if f.Typed == path {
				if f.Path == "" {
					f.Path = path
				}
				return Folder{Path: f.Path, Drive: f.Drive, Free: f.Free, Problem: f.Problem}
			}
		}
		return Folder{Path: path, Free: -1, Problem: "not in menu.json: " + path}
	}
	var all strings.Builder
	for _, c := range made.Cases {
		var drives []Drive
		for _, d := range made.Drives {
			if c.Only == "" || d.Letter != "" && strings.Contains(c.Only, d.Letter) {
				drives = append(drives, d)
			}
		}
		if c.System == "" {
			c.System = "C"
		}
		all.WriteString("=== " + c.Name + "\n")
		in := &answers{left: c.Answers, seen: &all}
		m := menu{in: bufio.NewReader(in), out: &all, menuFor: menuFor{Host: "HOST", Admin: c.Admin, Safe: c.Safe, System: c.System, Drives: drives,
			NoAdmin: []string{"(what this tool misses then)"}, Folder: `C:\Users\pat\Downloads`, Look: look,
			Command: func(Asked) string { return "(the switches)" }, NoIndex: func(Drive) string { return "" }, Thor: c.Thor, NoThor: c.NoThor}}
		got := m.run()
		if got.Do != c.Do || len(in.left) > 0 {
			t.Errorf("%s: %s, with %d answers left; want %s", c.Name, got.Do, len(in.left), c.Do)
		}
		if got.Do == askCollect {
			if s := strings.Join(got.commandLine(), " "); s != c.Program {
				t.Errorf("%s:\n got %s\nwant %s", c.Name, s, c.Program)
			}
		}
	}
	for _, l := range strings.Split(all.String(), "\n") {
		if len(l) > 79 && !strings.HasPrefix(l, "===") {
			t.Errorf("%d characters, too many for a small window: %s", len(l), l)
		}
		if strings.IndexFunc(l, func(r rune) bool { return r < ' ' || r > '~' }) >= 0 {
			t.Errorf("more than plain letters: %q", l)
		}
	}
	const name = "testdata/menu.txt"
	if *update {
		if err := os.WriteFile(name, []byte(all.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if readLF(t, name) != all.String() {
		t.Errorf("the questions are not the same as in %s; after a change, look at what go test -run TestMenu -update writes", name)
	}
}

func TestChooseDrives(t *testing.T) {
	list := []Drive{{Letter: "C", Kind: kindFixed, FileSystem: "NTFS"}, {Letter: "D", Kind: kindFixed, FileSystem: "ReFS"}, {Letter: "E", Kind: kindUSB, FileSystem: "NTFS"},
		{Letter: "F", Kind: kindRemovable, FileSystem: "FAT32"}, {Letter: "G", Kind: kindCD}, {Letter: "H", Kind: kindNetwork}, {Letter: "I", Kind: kindFixed}, {Letter: "J", Kind: kindAlias, At: `D:\x`}, {Kind: kindFolder, At: `C:\Mounts\x`, FileSystem: "NTFS"}}
	for in, want := range map[string]string{
		"C": "C", " d:": "D", `z:\`: "Z", "H": "H", // one letter is taken as it always was
		"all": "C D", "ALL ": "C D", "C,D": "C D", "d;c": "C D", "E D": "E D", "F,E,f:,C": "C F E",
	} {
		got, err := chooseDrives(in, "C", list)
		if err != nil || strings.Join(got, " ") != want {
			t.Errorf("%q: %v %v, want %s", in, got, err, want)
		}
	}
	for in, want := range map[string]string{"": "not a drive letter", "CD": "not a drive letter", "C,DE": "not a drive letter", "C,Z": "has no drive Z:", "C,G": "CD", "C,H": "network", "C,I": "BitLocker", "C,J": `D:\x`, "all,C": "not a drive letter"} {
		if got, err := chooseDrives(in, "C", list); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v %v, want %q", in, got, err, want)
		}
	}
	if got, _ := chooseDrives("all", "D", list); !reflect.DeepEqual(got, []string{"D", "C"}) {
		t.Errorf("Windows on D: %v", got)
	}

	marked := markDrives(list, []string{"C", "D"}, "PC_1Z")
	if marked[0].Zip != "PC_1Z.zip" || marked[1].Zip != "PC_1Z_D.zip" || marked[0].Left != "" || !strings.Contains(marked[2].Left, "USB") || list[0].Zip != "" {
		t.Errorf("%+v", marked)
	}
	left := drivesLeft(marked)
	if len(left) != 7 || left[0].Source != `E:\` || left[6].Source != `C:\Mounts\x` {
		t.Errorf("%+v", left)
	}
	if left := drivesLeft(markDrives(list, []string{"C"}, "x")); left[0].Reason != "this whole drive: it was not asked for" {
		t.Errorf("%+v", left[0])
	}
}

func TestInCommand(t *testing.T) {
	for in, want := range map[string]string{`E:\`: `E:\`, `E:\case\host-1`: `E:\case\host-1`, `E:\my case\`: `"E:\my case"`, `\\nas\c$`: `"\\nas\c$"`, "trawl-collect (1).exe": `"trawl-collect (1).exe"`} {
		if got := inCommand(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}
