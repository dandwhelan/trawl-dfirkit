package main

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// This file writes what the check found, in two shapes: for the screen, as wide
// as the window and with long lists cut short, and for the text file beside the
// zip, whole. Nothing here reads the machine.

// Place is one registry key, folder or list that the check looked in.
type Place struct {
	Step  string // the kind of place, such as "start-up entries"
	Where string // the key or folder itself
	Who   string // whose it is, when it is one person's
	Empty string // what to say when nothing is there, if not the usual words
	Away  bool   // it could not be read
	Items []*Entry
}

// holds reports whether an entry is set in this place or below it.
func (p *Place) holds(where string) bool {
	n := len(p.Where)
	return len(where) >= n && strings.EqualFold(where[:n], p.Where) && (len(where) == n || where[n] == '\\' || where[n] == ' ')
}

// settle puts each entry under the place it is set in: the closest one, or the
// first when it is in none of them. The places are of one step.
func settle(places []*Place, entries []*Entry) {
	if len(places) == 0 {
		return
	}
	for _, e := range entries {
		best := -1
		for i, p := range places {
			if p.holds(e.Where) && (best < 0 || len(p.Where) > len(places[best].Where)) {
				best = i
			}
		}
		if best < 0 {
			best = 0
		}
		places[best].Items = append(places[best].Items, e)
	}
}

// Tones are what a line is, which gives it its colour on the screen.
const (
	toneHead  = "head"  // a heading
	tonePlace = "place" // a registry key or a folder
	toneFirst = "first" // to look at first
	toneLook  = "look"  // worth a look
	toneFaint = "faint" // nothing there, or not as important
	tonePlain = ""
)

// Line is one line of the list.
type Line struct {
	Text string `json:"t"`
	Tone string `json:"c,omitempty"`
}

// plain is the text of the lines.
func plain(lines []Line) []string {
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = l.Text
	}
	return out
}

const (
	narrowest = 79  // cmd.exe on an older Windows has 80 columns
	widest    = 160 // longer lines are hard to read
)

// screenWidth is the width to write for in a window with so many columns. A
// line as long as the window would leave an empty one behind it.
func screenWidth(columns int) int {
	if columns -= 1; columns < narrowest {
		return narrowest
	} else if columns > widest {
		return widest
	}
	return columns
}

// cutPath shortens a name or a path to n characters. The end says more than the start.
func cutPath(s string, n int) string {
	c := []rune(s)
	if len(c) <= n {
		return s
	}
	if strings.Contains(s, `\`) {
		return "..." + string(c[len(c)-n+3:])
	}
	return string(c[:n-3]) + "..."
}

func heading(text string, width int) []Line {
	if width <= 0 || width > 100 {
		width = 100
	}
	return []Line{{"", ""}, {strings.ToUpper(text), toneHead}, {strings.Repeat("-", width), toneHead}}
}

// state is what is known about the file of an entry, in two words at most.
func state(e *Entry) string {
	switch {
	case e.Off:
		return "off"
	case e.Exists == "no":
		return "file gone"
	case e.Signed == "no":
		return "not signed"
	case e.Signed == "yes":
		return "signed"
	case e.Signed == "unknown" && e.Exists == "yes":
		return "not checked"
	}
	return ""
}

// ofWindows reports whether an entry starts one of Windows' own files.
func (r *persistRules) ofWindows(e *Entry) bool {
	return e.Rank == rankOrdinary && e.Signed != "no" && e.Exists != "no" && r.place(r.subject(e)) == "windows"
}

func toneOf(e *Entry) (mark, tone string) {
	switch e.Rank {
	case rankFirst:
		return "!!", toneFirst
	case rankLook:
		return "!", toneLook
	}
	if e.Off {
		return "", toneFaint
	}
	return "", tonePlain
}

// accountNumber is long: on the screen its middle is left out.
var accountNumber = regexp.MustCompile(`(?i)(\\S-1-(?:5-21|12-1)-)[0-9-]+(-[0-9]+)`)

// proseWidth is how wide sentences are.
func proseWidth(width int) int {
	if width > 0 && width < 90 {
		return width
	}
	return 90
}

// placeLines shows the places that were looked in and what is there. With a width
// it is for the screen, where the places with nothing there are only counted, and
// with 0 everything is written out.
func (r *persistRules) placeLines(places []*Place, width int) []Line {
	var out []Line
	say := func(tone, format string, a ...interface{}) {
		out = append(out, Line{strings.TrimRight(fmt.Sprintf(format, a...), " "), tone})
	}
	title := func(p *Place) string {
		text := p.Where
		if width > 0 {
			text = accountNumber.ReplaceAllString(text, "${1}...${2}")
		}
		if p.Who != "" {
			text += "   (" + p.Who + ")"
		}
		return tidyText(text)
	}
	hidden := 0
	for i := 0; i < len(places); {
		step := places[i].Step
		var full, away, empty []*Place
		n := 0
		for ; i < len(places) && places[i].Step == step; i++ {
			p := places[i]
			n += len(p.Items)
			switch {
			case len(p.Items) > 0:
				full = append(full, p)
			case p.Away:
				away = append(away, p)
			default:
				empty = append(empty, p)
			}
		}
		if width > 0 {
			hidden += len(empty)
			if empty = nil; len(full)+len(away) == 0 {
				continue
			}
		}
		say(tonePlain, "")
		say(toneHead, "%s (%d)", strings.ToUpper(step[:1])+step[1:], n)
		for _, p := range full {
			say(tonePlace, "  %s", title(p))
			r.itemLines(p, width, say)
			if p.Away {
				say(toneLook, "       %s", r.Words["partly"])
			}
		}
		for _, p := range away {
			say(toneLook, "  %s: %s", title(p), r.Words["noread"])
		}
		for _, p := range empty {
			words := p.Empty
			if words == "" {
				words = r.Words["empty"]
			}
			say(toneFaint, "  %s: %s", title(p), words)
		}
	}
	if hidden > 0 {
		say(tonePlain, "")
		for _, line := range wrap(strings.ReplaceAll(r.Words["hidden"], "{n}", strconv.Itoa(hidden)), proseWidth(width)) {
			say(toneFaint, "%s", line)
		}
	}
	return out
}

// itemLines shows the entries of one place. In a long list on the screen, what
// stands out is always there and Windows' own files are the first to go.
func (r *persistRules) itemLines(p *Place, width int, say func(string, string, ...interface{})) {
	items := append([]*Entry(nil), p.Items...)
	class := func(e *Entry) int {
		switch {
		case e.Rank == rankFirst:
			return 0
		case e.Rank == rankLook:
			return 1
		case r.ofWindows(e):
			return 4
		case e.Off:
			return 3
		}
		return 2
	}
	sort.SliceStable(items, func(a, b int) bool { return class(items[a]) < class(items[b]) })
	show := len(items)
	if width > 0 && show > r.ShowPlace {
		for show = 0; show < len(items) && (show < r.ShowPlace || class(items[show]) < 2); show++ {
		}
	}
	wide, longest := 8, 60
	if width > 0 {
		longest = width / 3
	}
	for _, e := range items[:show] {
		if n := len([]rune(tidyText(e.Name))); n > wide {
			wide = n
		}
	}
	if wide > longest {
		wide = longest
	}
	for _, e := range items[:show] {
		row := r.row(e)
		mark, tone := toneOf(e)
		name, runs := row[2], row[3]
		if runs == "" && !p.holds(e.Where) {
			runs = row[4]
		}
		if width > 0 {
			name = cutPath(name, wide)
			runs = cutText(runs, width-wide-25)
		}
		say(tone, "    %-2s %-*s  %-11s  %s", mark, wide, name, state(e), runs)
		// The exact key or file, where the name does not already say it.
		if where := row[4]; width == 0 && where != runs && where != row[3] && !strings.EqualFold(e.Where, p.Where) && !strings.EqualFold(e.Where, p.Where+`\`+e.Name) && !strings.EqualFold(e.Where, p.Where+e.Name) {
			say(toneFaint, "       %s %s", r.Words["setin"], where)
		}
	}
	if rest := items[show:]; len(rest) > 0 {
		own := 0
		for _, e := range rest {
			if r.ofWindows(e) {
				own++
			}
		}
		text := strings.NewReplacer("{n}", strconv.Itoa(len(rest)), "{own}", strconv.Itoa(own)).Replace(r.Words["itemsmore"])
		say(toneFaint, "       %s", text)
	}
}

// standOut is each thing that stands out, in full, with how to turn it off.
func (r *persistRules) standOut(list []*Entry, now time.Time, width int) []Line {
	var out []Line
	add := func(tone, text string) { out = append(out, Line{text, tone}) }
	first, look, _ := counts(list)
	if first+look == 0 {
		out = append(out, heading(r.Words["nothing"], width)...)
		for _, line := range wrap(r.Words["none"], proseWidth(width)) {
			add(tonePlain, line)
		}
		return out
	}
	n, whole := 0, width
	if width == 0 {
		whole = 100
	}
	// A command, a key or a path stays on one line, so that it can be copied.
	field := func(label, text, tone string) {
		if text != "" {
			add(tone, fmt.Sprintf("      %-10s%s", label, text))
		}
	}
	for _, rank := range []string{rankFirst, rankLook} {
		shown := false
		for _, e := range list {
			if e.Rank != rank || width > 0 && n >= r.Show {
				continue
			}
			if !shown {
				shown = true
				out = append(out, heading(r.Words[rank], width)...)
			} else {
				add(tonePlain, "")
			}
			n++
			row := r.row(e)
			mark, tone := toneOf(e)
			most := 300
			if width == 0 {
				most = 4000
			}
			add(tone, fmt.Sprintf("%2d. %-2s %s: %s", n, mark, row[1], cutText(row[2], 120)))
			field("Runs", cutText(row[3], most), tonePlain)
			if row[4] != row[3] {
				field("Where", cutText(row[4], most), tonePlace)
			}
			label := "Why"
			for _, line := range wrap(row[9], whole-16) {
				field(label, line, tonePlain)
				label = ""
			}
			if !e.SetUp.IsZero() {
				field("Set up", e.SetUp.UTC().Format("2 January 2006 15:04")+" UTC, "+daysAgo(e.SetUp, now), tonePlain)
			}
			field("Turn off", row[10], toneFaint)
		}
	}
	if left := first + look - n; left > 0 {
		add(tonePlain, "")
		add(toneLook, strings.ReplaceAll(r.Words["more"], "{n}", strconv.Itoa(left)))
	}
	return out
}

// report is the whole list. In a window the last lines are the ones that are
// seen, so what stands out comes after the places there, and before them in the file.
func (r *persistRules) report(list []*Entry, c Checked, now time.Time, width int) []Line {
	first, look, ordinary := counts(list)
	out := heading(r.Words["title"], width)[1:]
	out = append(out, Line{strings.NewReplacer("{first}", strconv.Itoa(first), "{look}", strconv.Itoa(look), "{ordinary}", strconv.Itoa(ordinary)).Replace(r.Words["totals"]), tonePlain})
	places := append(heading(r.Words["places"], width), Line{r.Words["key"], toneFaint})
	if width > 0 {
		for _, line := range wrap(r.Words["whole"], proseWidth(width)) {
			places = append(places, Line{line, toneFaint})
		}
	}
	places = append(places, r.placeLines(c.Places, width)...)
	details := r.standOut(list, now, width)
	if width > 0 {
		out = append(append(out, places...), details...)
	} else {
		out = append(append(out, details...), places...)
	}
	out = append(out, Line{})
	if len(c.Away) > 0 {
		for _, line := range wrap(r.Words["away"]+" "+strings.Join(c.Away, ", ")+".", proseWidth(width)) {
			out = append(out, Line{line, toneLook})
		}
	}
	if first+look > 0 {
		for _, line := range wrap(r.Words["advice"], proseWidth(width)) {
			out = append(out, Line{line, tonePlain})
		}
	}
	return out
}
