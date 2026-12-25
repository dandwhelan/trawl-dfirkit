package main

// drives.go: which drives of this computer are collected, and why the others
// are not. Finding them is in drives_windows.go. Collect-Trawl.ps1 has the same
// rules and words.

import (
	"errors"
	"fmt"
	"strings"
)

// Drive is one drive of this computer, or a volume that has no letter. All of
// them are in collection.json, so that it says what else there was.
type Drive struct {
	Letter     string `json:"letter,omitempty"`
	Kind       string `json:"kind"`
	Name       string `json:"name,omitempty"`
	FileSystem string `json:"fileSystem,omitempty"`
	Size       int64  `json:"size,omitempty"`
	Free       int64  `json:"free,omitempty"`
	At         string `json:"at,omitempty"`   // what another name stands for, or the folder a volume without a letter is in
	Zip        string `json:"zip,omitempty"`  // the zip of this run that has it
	Left       string `json:"left,omitempty"` // why it is in none
}

// The kinds of drive.
const (
	kindFixed     = "fixed"
	kindUSB       = "usb" // a disk that says it is fixed, on a cable
	kindRemovable = "removable"
	kindNetwork   = "network"
	kindCD        = "cd"
	kindAlias     = "alias"  // made with subst: a folder that has a letter
	kindFolder    = "folder" // a volume that is a folder of another drive
	kindHidden    = "hidden" // a volume with neither
	kindUnknown   = "unknown"
)

// allDrives is what -drive takes besides letters.
const allDrives = "all"

// short is the kind in a word or two, for a line of the question.
func (d Drive) short() string {
	switch d.Kind {
	case kindUSB:
		return "USB"
	case kindRemovable:
		return "removable"
	case kindNetwork:
		return "network"
	case kindCD:
		return "CD"
	case kindAlias:
		return "another name for " + d.At
	case kindFixed:
		return "cannot be read"
	}
	return "unknown"
}

// refusal is why a drive is never collected as one of several, or "".
func (d Drive) refusal() string {
	switch d.Kind {
	case kindNetwork:
		return "it is a network drive: its files are on another computer"
	case kindCD:
		return "it is a CD or DVD drive"
	case kindAlias:
		return "it is only another name for " + d.At
	case kindFolder:
		return "it has no letter of its own: it is the folder " + d.At
	case kindHidden:
		return "it has no letter, like the partitions Windows starts and repairs itself from"
	case kindUnknown:
		return "Windows does not say what it is"
	}
	if d.FileSystem == "" {
		return "Windows cannot read it: it can be locked by BitLocker, empty or not formatted"
	}
	return ""
}

// inAll is why "all drives" leaves this one out, or "".
func (d Drive) inAll() string {
	if why := d.refusal(); why != "" {
		return why
	}
	switch d.Kind {
	case kindUSB:
		return "it is connected by USB, and is only taken when its letter is given"
	case kindRemovable:
		return "it is a removable drive, and is only taken when its letter is given"
	}
	return ""
}

func findDrive(list []Drive, letter string) *Drive {
	for i := range list {
		if letter != "" && list[i].Letter == letter {
			return &list[i]
		}
	}
	return nil
}

// everyDrive is the letters "all" stands for, the one Windows runs from first.
func everyDrive(list []Drive, system string) []string {
	letters := []string{system}
	for _, d := range list {
		if d.Letter != "" && d.Letter != system && d.inAll() == "" {
			letters = append(letters, d.Letter)
		}
	}
	return letters
}

// chooseDrives turns what was asked for into letters. The first one's zip gets
// the live data: that is the drive Windows runs from, when it is among them. One
// letter is taken as it is. Of several, each has to be a drive that can be read.
func chooseDrives(asked, system string, list []Drive) ([]string, error) {
	if strings.EqualFold(strings.TrimSpace(asked), allDrives) {
		return everyDrive(list, system), nil
	}
	parts := strings.FieldsFunc(asked, func(r rune) bool { return r == ',' || r == ';' || r == ' ' })
	if len(parts) < 2 {
		one, err := normaliseDrive(asked)
		return []string{one}, err
	}
	var letters []string
	had := map[string]bool{}
	for _, p := range parts {
		l, err := normaliseDrive(p)
		if err != nil {
			return nil, err
		}
		if had[l] {
			continue
		}
		had[l] = true
		d := findDrive(list, l)
		if d == nil {
			return nil, fmt.Errorf("this computer has no drive %s:", l)
		}
		if why := d.refusal(); why != "" && l != system {
			return nil, fmt.Errorf("%s: cannot be collected: %s", l, why)
		}
		if l == system {
			letters = append([]string{l}, letters...)
		} else {
			letters = append(letters, l)
		}
	}
	if len(letters) == 0 {
		return nil, errors.New("no drive letter was given")
	}
	return letters, nil
}

// zipOf is the name of the zip of the drive at place i: the first has the name
// of the run, and the others have their letter behind it.
func zipOf(base string, letters []string, i int) string {
	if i == 0 {
		return base + ".zip"
	}
	return base + "_" + letters[i] + ".zip"
}

// markDrives says for each drive where it went, or why it was left.
func markDrives(list []Drive, letters []string, base string) []Drive {
	out := append([]Drive{}, list...)
	for i := range out {
		d := &out[i]
		for n, l := range letters {
			if d.Letter == l {
				d.Zip = zipOf(base, letters, n)
			}
		}
		if d.Zip == "" {
			if d.Left = d.inAll(); d.Left == "" {
				d.Left = "it was not asked for"
			}
		}
	}
	return out
}

// drivesLeft is the drives that are in no zip, for the list of what was left out.
func drivesLeft(marked []Drive) []NotCollected {
	var out []NotCollected
	for _, d := range marked {
		if d.Zip != "" || d.Kind == kindHidden {
			continue
		}
		where := d.At
		if d.Letter != "" {
			where = d.Letter + `:\`
		}
		out = append(out, NotCollected{Source: where, Reason: "this whole drive: " + d.Left})
	}
	return out
}

// colons writes letters as "C:, D:".
func colons(letters []string) string { return strings.Join(letters, ":, ") + ":" }
