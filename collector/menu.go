package main

// menu.go: the questions at the start, for whoever does not want to remember
// the switches. It only asks and answers: what it needs to know of the machine
// is given to it, so the tests can run it without a window. Collect-Trawl.ps1
// has the same questions, and testdata/menu.txt is what both have to print.
//
// Plain numbered lines, no colours and no moving about, so that it works in Safe
// Mode, in a small window and through a remote prompt.

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// Asked is what came of the questions.
type Asked struct {
	Do     string // askCollect, askList or askStop
	What   string // whatUsual, whatAll, whatQuick or whatOwn
	Drives string // as -drive takes it: "all", "C" or "C,D"
	Opt    Choice
	Out    string
}

// Choice is the switches the questions are about.
type Choice struct {
	Secrets, Settings, Screens, Content bool
	LiveOnly, Thor                      bool
	WebDays, WebMaxMB                   int64
}

const (
	askCollect = "collect"
	askList    = "list"
	askStop    = "stop"

	whatUsual = "usual"
	whatAll   = "everything"
	whatQuick = "quick"
	whatOwn   = "own"

	mostWebDays  = 36500
	mostWebMaxMB = 1000000
)

// Folder is what is known about a folder somebody wants to save in.
type Folder struct {
	Path    string // the full path
	Drive   string // the letter of the drive it is on, or "" for a share
	Free    int64  // -1 when it is not known
	Problem string // why it cannot be used, or ""
}

// menuFor is what the questions need to know.
type menuFor struct {
	Host    string
	Admin   bool
	NoAdmin []string // what will be missing without administrator rights, and how to get them
	Safe    string   // what to say about Safe Mode, or ""
	System  string   // the letter of the drive Windows runs from
	Drives  []Drive
	Folder  string                   // where the zip goes unless somebody says otherwise
	Look    func(path string) Folder // looks at a folder without making it
	Command func(a Asked) string     // the same run as a command line
	NoIndex func(d Drive) string     // what this tool cannot get from a drive, or ""
	Thor    string                   // the copy of THOR that can run afterwards, or ""
	NoThor  string                   // why the one that is there cannot, or ""
}

// errNoMore is the end of the answers: Ctrl+Z, or an input that has ended.
var errNoMore = errors.New("no more answers")

// errStop is somebody typing Q.
var errStop = errors.New("stopped")

type menu struct {
	menuFor
	in  *bufio.Reader
	out io.Writer
}

func (m *menu) say(format string, args ...interface{}) { fmt.Fprintf(m.out, format+"\n", args...) }

// ask prints a question and reads one line. An empty answer is the one in brackets.
func (m *menu) ask(question, usual string) (string, error) {
	fmt.Fprintf(m.out, "%s [%s]: ", question, usual)
	line, err := m.in.ReadString('\n')
	line = strings.TrimSpace(line)
	if err != nil && line == "" {
		fmt.Fprintln(m.out)
		return "", errNoMore
	}
	if strings.EqualFold(line, "q") {
		return "", errStop
	}
	if line == "" {
		return usual, nil
	}
	return line, nil
}

// pick asks for a number from 1 to most, until there is one.
func (m *menu) pick(most int) (int, error) {
	for {
		s, err := m.ask("Your choice", "1")
		if err != nil {
			return 0, err
		}
		if n, err := strconv.Atoi(s); err == nil && n >= 1 && n <= most {
			return n, nil
		}
		m.say("  Type a number from 1 to %d, or Q to stop.", most)
	}
}

// yes asks a question whose usual answer is no.
func (m *menu) yes(question string) (bool, error) {
	for {
		s, err := m.ask(question+" Y or N", "N")
		if err != nil {
			return false, err
		}
		switch strings.ToLower(s) {
		case "y", "yes":
			return true, nil
		case "n", "no":
			return false, nil
		}
		m.say("  Type Y or N, or Q to stop.")
	}
}

// number asks for a whole number from 0 to most.
func (m *menu) number(question string, usual, most int64) (int64, error) {
	for {
		s, err := m.ask(question, strconv.FormatInt(usual, 10))
		if err != nil {
			return 0, err
		}
		if n, err := strconv.ParseInt(s, 10, 64); err == nil && n >= 0 && n <= most {
			return n, nil
		}
		m.say("  Type a number from 0 to %d, or Q to stop.", most)
	}
}

// run asks everything and returns what to do. It never collects anything.
func (m *menu) run() Asked {
	a, err := m.questions()
	if err != nil {
		if errors.Is(err, errNoMore) {
			m.say("There was no answer.")
		}
		m.say("Stopped. Nothing was collected.")
		return Asked{Do: askStop}
	}
	return a
}

func (m *menu) questions() (Asked, error) {
	m.say("")
	m.say("A few questions first. Enter takes the answer in [ ], Q stops.")
	m.say("Nothing is collected before the last one.")
	if !m.Admin {
		m.say("")
		m.say("NOTE: you are not an administrator here, so much will be missing.")
		for _, l := range m.NoAdmin {
			m.say("%s", l)
		}
	}
	if m.Safe != "" {
		m.say("")
		for _, l := range wrap(m.Safe, 78) {
			m.say("%s", l)
		}
	}
	for {
		a, err := m.what()
		if err != nil || a.Do == askList {
			return a, err
		}
		if a.Opt.Thor, err = m.thor(a.Opt.LiveOnly); err != nil {
			return a, err
		}
		if a.Drives, err = m.drives(a.Opt.LiveOnly); err != nil {
			return a, err
		}
		if a.Out, err = m.folder(a); err != nil {
			return a, err
		}
		again, err := m.sure(a)
		if err != nil || !again {
			return a, err
		}
	}
}

func (m *menu) what() (Asked, error) {
	for {
		m.say("")
		m.say("What would you like to do?")
		m.say("  1  The usual collection (recommended)")
		m.say("  2  Everything, password hashes and private content too")
		m.say("  3  A quick look: what is running now, and no files")
		m.say("  4  Choose for yourself")
		m.say("  5  Show what is collected, and stop")
		n, err := m.pick(5)
		if err != nil {
			return Asked{}, err
		}
		a := Asked{Do: askCollect, What: whatUsual, Opt: Choice{WebDays: defaultWebDays, WebMaxMB: defaultWebMaxMB}}
		switch n {
		case 2:
			m.say("")
			m.say("Everything is the usual collection, and these too:")
			for _, e := range extras {
				m.say("  - %s", e.name)
			}
			m.say("Whoever has the zip can read all of it, and try to crack the passwords.")
			ok, err := m.yes("Are you allowed to take that, and do you want to?")
			if err != nil {
				return a, err
			}
			if !ok {
				continue
			}
			a.What = whatAll
			a.Opt.Secrets, a.Opt.Settings, a.Opt.Screens, a.Opt.Content = true, true, true, true
		case 3:
			a.What, a.Opt.LiveOnly = whatQuick, true
		case 4:
			a.What = whatOwn
			return a, m.own(&a.Opt)
		case 5:
			a.Do = askList
		}
		return a, nil
	}
}

// extras are the groups that are left out unless somebody asks for them.
var extras = []struct {
	name, adds, why string
	set             func(c *Choice, on bool)
	on              func(c Choice) bool
}{
	{"password hashes (the SAM and SECURITY hives)",
		"Adds this computer's own accounts, and when each last signed in.",
		"Left out because the passwords can be cracked from them.",
		func(c *Choice, on bool) { c.Secrets = on }, func(c Choice) bool { return c.Secrets }},
	{"settings of remote access tools, copying tools and web servers",
		"Adds where they connect to and what they allow.",
		"Left out because they can hold saved passwords and keys.",
		func(c *Choice, on bool) { c.Settings = on }, func(c Choice) bool { return c.Settings }},
	{"small pictures of other computers' screens, from Remote Desktop",
		"Adds pieces of what was on the screen of computers this one connected to.",
		"Left out because anything can be on them.",
		func(c *Choice, on bool) { c.Screens = on }, func(c Choice) bool { return c.Screens }},
	{"what people wrote and looked at: notes, AI requests, small pictures",
		"Adds that, and the search index, which has words from people's files.",
		"Left out because it is private, and can be several GB.",
		func(c *Choice, on bool) { c.Content = on }, func(c Choice) bool { return c.Content }},
}

func (m *menu) own(c *Choice) error {
	m.say("")
	m.say("It starts from the usual collection. What should it take besides?")
	for _, e := range extras {
		m.say("")
		m.say("%s%s", strings.ToUpper(e.name[:1]), e.name[1:])
		m.say("  %s", e.adds)
		m.say("  %s", e.why)
		on, err := m.yes("Take it?")
		if err != nil {
			return err
		}
		e.set(c, on)
	}
	m.say("")
	m.say("Web server logs, if there are any")
	var err error
	if c.WebDays, err = m.number("From the last how many days? 0 takes all", c.WebDays, mostWebDays); err != nil {
		return err
	}
	c.WebMaxMB, err = m.number("At most how many MB of them? 0 sets no limit", c.WebMaxMB, mostWebMaxMB)
	return err
}

// thor asks whether THOR should run afterwards. Without one there is no question,
// and a quick look is no time for it.
func (m *menu) thor(liveOnly bool) (bool, error) {
	if liveOnly || m.Thor == "" && m.NoThor == "" {
		return false, nil
	}
	m.say("")
	if m.Thor == "" {
		for _, l := range wrap("THOR is here too, but it cannot be used: "+m.NoThor+".", 78) {
			m.say("%s", l)
		}
		return false, nil
	}
	m.say("Your copy of THOR: %s", cutPath(m.Thor, 58))
	m.say("  Adds what THOR finds: it looks inside files for signs of known attacks.")
	m.say("  It starts when everything is saved, and can take hours. It needs its own")
	m.say("  licence, and antivirus may object to it.")
	return m.yes("Run it too?")
}

// line describes a drive in the question.
func (m *menu) line(d Drive) string {
	s := fmt.Sprintf("  %s:  %10s  %-6s  %s", d.Letter, humanBytes(d.Size), d.FileSystem, cutText(d.Name, 24))
	if d.Kind != kindFixed {
		s = strings.TrimRight(s, " ") + "  (" + d.short() + ")"
	}
	return strings.TrimRight(s, " ")
}

// drives asks which drives to collect. The live data is about the computer and not about a drive.
func (m *menu) drives(liveOnly bool) (string, error) {
	if liveOnly {
		return m.System, nil
	}
	all := everyDrive(m.Drives, m.System)
	var byLetter, never []string
	m.say("")
	m.say("The drives of this computer:")
	for _, d := range m.Drives {
		if d.Letter == "" {
			if d.Kind == kindFolder {
				never = append(never, cutPath(d.At, 40)+" (no letter)")
			}
			continue
		}
		if d.refusal() != "" && d.Letter != m.System {
			never = append(never, d.Letter+": ("+d.short()+")")
			continue
		}
		m.say("%s", m.line(d))
		if why := m.NoIndex(d); why != "" {
			m.say("      %s", why)
		}
		if d.inAll() != "" && d.Letter != m.System {
			byLetter = append(byLetter, d.Letter)
		}
	}
	if len(never) > 0 {
		for _, l := range wrap("Not collected: "+strings.Join(never, ", "), 76) {
			m.say("  %s", l)
		}
	}
	if len(all) == 1 && len(byLetter) == 0 {
		m.say("Only %s: can be collected, so there is nothing to choose.", m.System)
		return m.System, nil
	}
	m.say("")
	m.say("Which drives would you like to collect?")
	m.say("  1  Only the one Windows is on, %s:", m.System)
	most := 2
	if len(all) > 1 {
		most = 3
		m.say("  2  All of them: %s", colons(all))
	}
	m.say("  %d  Some of them, by letter", most)
	if len(byLetter) > 0 && len(all) > 1 {
		m.say("     %s only if you name it here", colons(byLetter))
	}
	n, err := m.pick(most)
	if err != nil {
		return "", err
	}
	switch {
	case n == 1:
		return m.System, nil
	case n == 2 && most == 3:
		return allDrives, nil
	}
	for {
		s, err := m.ask("Letters, such as C,D", m.System)
		if err != nil {
			return "", err
		}
		letters, err := chooseDrives(s, m.System, m.Drives)
		if err == nil && len(letters) == 1 { // one letter is not checked there
			if d := findDrive(m.Drives, letters[0]); d == nil {
				err = fmt.Errorf("this computer has no drive %s:", letters[0])
			} else if why := d.refusal(); why != "" && d.Letter != m.System {
				err = fmt.Errorf("%s: cannot be collected: %s", d.Letter, why)
			}
		}
		if err == nil {
			return strings.Join(letters, ","), nil
		}
		for _, l := range wrap("Sorry, "+err.Error()+".", 76) {
			m.say("  %s", l)
		}
	}
}

// letters is what an answer about drives stands for.
func (m *menu) letters(drives string) []string {
	l, _ := chooseDrives(drives, m.System, m.Drives)
	return l
}

func (m *menu) folder(a Asked) (string, error) {
	chosen := map[string]bool{}
	for _, l := range m.letters(a.Drives) {
		chosen[l] = !a.Opt.LiveOnly
	}
	m.say("")
	m.say("Where should it be saved? Another disk or a share is best.")
	usual := m.Look(m.Folder)
	if chosen[usual.Drive] {
		m.warnSame(usual.Drive)
	}
	for {
		s, err := m.ask("Folder", usual.Path)
		if err != nil {
			return "", err
		}
		f := m.Look(strings.Trim(s, `"`))
		if f.Problem != "" {
			m.say("  %s", f.Problem)
			continue
		}
		if f.Free >= 0 {
			m.say("  %s is free there.", humanBytes(f.Free))
		}
		if chosen[f.Drive] && f.Drive != usual.Drive {
			m.warnSame(f.Drive)
		}
		return f.Path, nil
	}
}

func (m *menu) warnSame(letter string) {
	m.say("  %s: is being collected too. Writing to it can overwrite deleted files on it.", letter)
}

// webText is the limits on web server logs in words.
func (c Choice) webText() string {
	s := "of any age"
	if c.WebDays > 0 {
		s = "from the last " + plural(int(c.WebDays), "day")
	}
	if c.WebMaxMB > 0 {
		s += fmt.Sprintf(", at most %d MB", c.WebMaxMB)
	}
	return s
}

// sure shows what is about to happen. It returns true to ask everything again.
func (m *menu) sure(a Asked) (bool, error) {
	m.say("")
	m.say("Ready to start:")
	m.say("  Collect   %s", map[string]string{whatUsual: "the usual collection", whatAll: "everything", whatQuick: "a quick look: what is running now, and no files", whatOwn: "your own choice"}[a.What])
	if !a.Opt.LiveOnly {
		first := "With      "
		for _, e := range extras {
			if e.on(a.Opt) {
				m.say("  %s%s", first, e.name)
				first = "          "
			}
		}
		if first == "With      " {
			m.say("  Without   password hashes, tool settings, screens and what people wrote")
		}
		m.say("  Web logs  %s", a.Opt.webText())
		letters := m.letters(a.Drives)
		if len(letters) > 1 {
			m.say("  Drives    %s, a zip for each", colons(letters))
		} else {
			m.say("  Drive     %s", colons(letters))
		}
	}
	if a.Opt.Thor {
		m.say("  Then      run THOR, which can take hours")
	}
	m.say("  Save in   %s", a.Out)
	m.say("")
	m.say("The same again without questions, for your notes:")
	m.say("  %s", m.Command(a))
	m.say("")
	for {
		s, err := m.ask("Start? Y, or B to go back to the questions", "Y")
		if err != nil {
			return false, err
		}
		switch strings.ToLower(s) {
		case "y", "yes":
			return false, nil
		case "b", "back":
			return true, nil
		case "n", "no":
			return false, errStop
		}
		m.say("  Type Y, B, or Q to stop.")
	}
}

// inCommand writes a path so that cmd.exe and PowerShell both take it as one word.
func inCommand(path string) string {
	plain := strings.IndexFunc(path, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(`:\._-`, r))
	}) < 0
	if plain {
		return path
	}
	// A backslash before the closing quote would be read as part of the name.
	return `"` + strings.TrimRight(path, `\`) + `"`
}

// commandLine is the switches of this program for the same run. -out is always
// among them, so that it does not ask again.
func (a Asked) commandLine() []string {
	var args []string
	if a.Drives != "C" {
		args = append(args, "-drive", a.Drives)
	}
	for _, s := range []struct {
		on   bool
		name string
	}{{a.Opt.LiveOnly, "-live-only"}, {a.Opt.Secrets, switchSecrets}, {a.Opt.Settings, switchSettings}, {a.Opt.Screens, switchScreens}, {a.Opt.Content, switchContent}, {a.Opt.Thor, switchThor}} {
		if s.on {
			args = append(args, s.name)
		}
	}
	if a.Opt.WebDays != defaultWebDays {
		args = append(args, "-web-days", strconv.FormatInt(a.Opt.WebDays, 10))
	}
	if a.Opt.WebMaxMB != defaultWebMaxMB {
		args = append(args, "-web-max-mb", strconv.FormatInt(a.Opt.WebMaxMB, 10))
	}
	return append(args, "-out", inCommand(a.Out))
}
