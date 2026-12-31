package main

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// thorCases is made-up cases that Collect-Trawl.ps1 is tested on too, so that both
// find the same THOR, tell it the same and say the same of it.
type thorCases struct {
	Find []struct {
		Name, Want, Why string
		Files           []string
		Narrow          bool // a 32-bit Windows
	}
	Versions []struct{ Said, Is string }
	Told     []struct{ Version, Args string }
	Run      struct{ Path, SHA256, Signer, Began, Ended string }
	Ends     []struct {
		Name, Version, Said, Error, Elsewhere, Trouble string
		Code, Logs                                     int
		Stopped                                        bool
		Notes                                          []string
	}
}

func readThorCases(t *testing.T) (c thorCases) {
	t.Helper()
	js, err := os.ReadFile("testdata/thor-cases.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(js, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestFindThor(t *testing.T) {
	for _, c := range readThorCases(t).Find {
		dir := t.TempDir()
		for _, f := range c.Files {
			path := filepath.Join(dir, filepath.FromSlash(f))
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte("made up"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		got, err := findThor(dir, !c.Narrow)
		why := ""
		if err != nil {
			why = filepath.ToSlash(strings.ReplaceAll(err.Error(), dir, "{here}"))
			if errors.Is(err, errNoThor) != strings.HasPrefix(c.Why, "there is no THOR") {
				t.Errorf("%s: whether there is none at all is not told", c.Name)
			}
		} else if got, err = filepath.Rel(dir, got); err != nil {
			t.Fatal(err)
		}
		if filepath.ToSlash(got) != c.Want || why != c.Why {
			t.Errorf("%s: %q %q, want %q %q", c.Name, got, why, c.Want, c.Why)
		}
	}
	if _, err := findThor(filepath.Join(t.TempDir(), "gone"), true); !errors.Is(err, errNoThor) {
		t.Errorf("a folder that is not there: %v", err)
	}
}

func TestThorWords(t *testing.T) {
	c := readThorCases(t)
	for _, v := range c.Versions {
		if got := thorVersion([]byte(v.Said)); got != v.Is {
			t.Errorf("%q: version %q, want %q", v.Said, got, v.Is)
		}
	}
	for _, v := range c.Told {
		if got := strings.Join(thorArgs(v.Version, `C:\out dir`), "|"); got != v.Args {
			t.Errorf("version %q is told %s, want %s", v.Version, got, v.Args)
		}
	}
	for _, e := range c.Ends {
		r := thorRun{Path: c.Run.Path, SHA256: c.Run.SHA256, Signer: c.Run.Signer, Version: e.Version, Args: thorArgs(e.Version, `E:\x-thor`), Code: e.Code, Stopped: e.Stopped, Said: []byte(e.Said), Elsewhere: e.Elsewhere}
		r.Began, _ = time.Parse(time.RFC3339, c.Run.Began)
		r.Ended, _ = time.Parse(time.RFC3339, c.Run.Ended)
		r.Began = r.Began.In(time.FixedZone("", 3600))
		if e.Error != "" {
			r.Err = errors.New(e.Error)
		}
		notes := r.notes(e.Logs)
		if strings.Join(notes, "\n") != strings.Join(e.Notes, "\n") {
			t.Errorf("%s: noted %q, want %q", e.Name, notes, e.Notes)
		}
		if got := r.trouble(e.Logs); got != e.Trouble {
			t.Errorf("%s: %q, want %q", e.Name, got, e.Trouble)
		}
		for _, n := range append(notes, thorLater) {
			if len(n) > 400 { // the website cuts a note there
				t.Errorf("%s: a note of %d characters", e.Name, len(n))
			}
		}
	}
}

// finished writes a made-up collection, and returns its path and its manifest.
func finished(t *testing.T) (string, *Manifest, int64) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "PC_1Z.zip")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	start := time.Date(2026, 3, 7, 6, 0, 0, 0, time.UTC)
	man := NewManifest("PC", start, true)
	man.Notes = []string{"a note", thorLater}
	man.NotCollected = []NotCollected{{Source: "x", Reason: "y"}}
	a := NewArchive(f, man, start)
	for name, text := range map[string]string{"C/$MFT": strings.Repeat("made up ", 9000), "C/Users/Zoë/Récent/наш файл.lnk": "a name with other letters", "Live/processes.csv": "", "C/$Extend/$UsnJrnl.$J": "j"} {
		if _, err := a.AddFile(name, name, methodCopy, "", start.Add(-time.Hour), 0, strings.NewReader(text)); err != nil {
			t.Fatal(err)
		}
	}
	man.AddError("one", "two", "three")
	if err := a.Close(start.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	return path, man, a.Bytes
}

// inside is every entry of a zip, read as a whole, in order.
func inside(t *testing.T, path string) (names []string, texts map[string]string, man Manifest) {
	t.Helper()
	z, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	texts = map[string]string{}
	for _, f := range z.File {
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(r)
		r.Close()
		if err != nil {
			t.Fatalf("%s: %v", f.Name, err)
		}
		names, texts[f.Name] = append(names, f.Name), string(b)
	}
	if err := json.Unmarshal([]byte(strings.TrimPrefix(texts["collection.json"], "\ufeff")), &man); err != nil {
		t.Fatal(err)
	}
	return names, texts, man
}

func wrote(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestAddThor(t *testing.T) {
	path, man, bytes := finished(t)
	before, texts, was := inside(t, path)
	dir := wrote(t, map[string]string{"PC_thor_1.txt": "a log", "PC_thor_1.HTML": "<p>for people", "PC_files_md5s.csv": "1,2,3", "lsass.dmp": "memory"})
	if err := os.Mkdir(filepath.Join(dir, "a folder.txt"), 0o700); err != nil {
		t.Fatal(err)
	}
	run := thorRun{Path: "thor64.exe", Args: []string{"-e", dir}, Code: 3}
	at, total, err := addThor(path, dir, man, bytes, run)
	if err != nil || at != path {
		t.Fatal(at, err)
	}
	after, now, is := inside(t, path)
	last := len(before) - 1
	if before[last] != "collection.json" || !reflect.DeepEqual(after[:last], before[:last]) || strings.Join(after[last:], " ") != "THOR/PC_files_md5s.csv THOR/PC_thor_1.HTML THOR/PC_thor_1.txt collection.json" {
		t.Errorf("before %q\nafter %q", before, after)
	}
	for _, name := range before[:last] {
		if now[name] != texts[name] {
			t.Errorf("%s is not what it was", name)
		}
	}
	if now["THOR/PC_thor_1.txt"] != "a log" || total != bytes+int64(len("a log<p>for people1,2,3")) {
		t.Errorf("%q, %d bytes after %d", now["THOR/PC_thor_1.txt"], total, bytes)
	}
	if len(is.Files) != len(was.Files)+3 || !reflect.DeepEqual(is.Files[:len(was.Files)], was.Files) || is.Files[len(was.Files)].Method != methodGenerated || is.StartedUTC != was.StartedUTC || is.EndedUTC != was.EndedUTC {
		t.Errorf("collection.json: %+v", is)
	}
	if len(is.Notes) != 3 || is.Notes[0] != "a note" || !strings.HasPrefix(is.Notes[1], "After the collection THOR ran") {
		t.Errorf("notes: %q", is.Notes)
	}
	if len(is.NotCollected) != 3 || !strings.HasSuffix(is.NotCollected[1].Source, "a folder.txt") || !strings.HasSuffix(is.NotCollected[2].Source, "lsass.dmp") {
		t.Errorf("left out: %+v", is.NotCollected)
	}
	if len(is.Errors) != 2 || is.Errors[1].Step != "thor" || !strings.Contains(is.Errors[1].Message, "code 3") {
		t.Errorf("problems: %+v", is.Errors)
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(path), "*")); len(left) != 1 {
		t.Errorf("beside the zip: %q", left)
	}
}

// Whatever goes wrong while adding, the finished zip and what is said of it stay as they are.
func TestAddThorFails(t *testing.T) {
	path, man, size := finished(t)
	was, _ := os.ReadFile(path)
	says, _ := json.Marshal(man)
	same := func(what string) {
		t.Helper()
		now, _ := os.ReadFile(path)
		if said, _ := json.Marshal(man); !bytes.Equal(was, now) || !bytes.Equal(says, said) {
			t.Errorf("%s: the zip or its manifest has changed", what)
		}
		if _, err := os.Stat(path + ".part"); err == nil && what != "a file is in the way" {
			t.Errorf("%s: half a zip was left", what)
		}
	}
	dir := wrote(t, map[string]string{"a.txt": "a log"})
	copied := *man
	if _, _, err := addToZip(path, &copied, size, func(a *Archive) error {
		if err := addThorFile(a, dir, "a.txt"); err != nil {
			t.Fatal(err)
		}
		return errors.New("the disk is full")
	}); err == nil {
		t.Error("an error while adding was not told")
	}
	same("the disk is full")

	if err := os.WriteFile(path+".part", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := addThor(path, dir, man, size, thorRun{Path: "thor64.exe", Args: []string{"-e", dir}}); err == nil {
		t.Error("it wrote over a file that was there")
	}
	same("a file is in the way")
	os.Remove(path + ".part")

	if err := os.WriteFile(path, was[:len(was)/2], 0o600); err != nil {
		t.Fatal(err)
	}
	was = was[:len(was)/2]
	if _, _, err := addThor(path, dir, man, size, thorRun{Path: "thor64.exe", Args: []string{"-e", dir}}); err == nil {
		t.Error("a zip that is cut off was taken for a whole one")
	}
	same("the zip is cut off")
}

// A field that says where an entry of 4 GiB or more starts is true only in the zip it was in.
func TestKeepLeavesOldPlaces(t *testing.T) {
	other := []byte{0x55, 0x54, 5, 0, 1, 0, 0, 0, 0} // the time in UTC
	far := binary.LittleEndian.AppendUint64([]byte{1, 0, 8, 0}, 5<<30)
	for name, in := range map[string][]byte{"both": append(append([]byte{}, far...), other...), "the other way round": append(append([]byte{}, other...), far...), "cut off": append(append([]byte{}, other...), 1, 0, 8), "only the time": other} {
		if got := withoutZip64(in); !bytes.Equal(got, other) {
			t.Errorf("%s: %x", name, got)
		}
	}
	if got := withoutZip64(far); len(got) != 0 {
		t.Errorf("%x", got)
	}
	var first, second bytes.Buffer
	zw := zip.NewWriter(&first)
	w, err := zw.CreateRaw(&zip.FileHeader{Name: "big", Method: zip.Store, CRC32: 0x3610a686, CompressedSize64: 5, UncompressedSize64: 5, Extra: append(far, other...)})
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(w, "hello")
	zw.Close()
	z, err := zip.NewReader(bytes.NewReader(first.Bytes()), int64(first.Len()))
	if err != nil {
		t.Fatal(err)
	}
	a := NewArchive(&second, NewManifest("PC", time.Now(), true), time.Now())
	if err := a.keep(z.File); err != nil || !a.Has("BIG") {
		t.Fatal(err, a.Has("BIG"))
	}
	if err := a.Close(time.Now()); err != nil {
		t.Fatal(err)
	}
	if z, err = zip.NewReader(bytes.NewReader(second.Bytes()), int64(second.Len())); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(z.File[0].Extra, other) {
		t.Errorf("kept %x", z.File[0].Extra)
	}
}
