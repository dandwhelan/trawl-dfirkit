//go:build windows

package main

import (
	"fmt"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

var (
	procSetConsoleMode = kernel32.NewProc("SetConsoleMode")
	procConsoleInfo    = kernel32.NewProc("GetConsoleScreenBufferInfo")
)

// colours of each tone, light enough for the black window of cmd.exe and the
// blue one of Windows PowerShell.
var colours = map[string]string{toneHead: "97", tonePlace: "96", toneFirst: "91", toneLook: "93", toneFaint: "37"}

var inColour bool

// useColour turns colours on where the window can show them, and returns what
// puts the window back as it was. A file or a pipe never gets any.
func useColour() func() {
	h := syscall.Handle(os.Stdout.Fd())
	var mode uint32
	if os.Getenv("NO_COLOR") != "" || syscall.GetConsoleMode(h, &mode) != nil {
		return func() {}
	}
	const escapes = 4 // ENABLE_VIRTUAL_TERMINAL_PROCESSING, from Windows 10
	if ok, _, _ := procSetConsoleMode.Call(uintptr(h), uintptr(mode|escapes)); ok == 0 {
		return func() {}
	}
	inColour = true
	return func() {
		inColour = false
		procSetConsoleMode.Call(uintptr(h), uintptr(mode))
	}
}

// consoleWidth is how wide to write for this window.
func consoleWidth() int {
	var info struct {
		sizeX, sizeY, cursorX, cursorY int16
		attributes                     uint16
		left, top, right, bottom       int16
		maxX, maxY                     int16
	}
	if ok, _, _ := procConsoleInfo.Call(os.Stdout.Fd(), uintptr(unsafe.Pointer(&info))); ok == 0 {
		return screenWidth(120)
	}
	return screenWidth(int(info.right-info.left) + 1)
}

// show prints lines, each in the colour of what it is.
func show(lines ...Line) {
	for _, l := range lines {
		if c := colours[l.Tone]; inColour && c != "" && l.Text != "" {
			fmt.Printf("\x1b[%sm%s\x1b[0m\n", c, l.Text)
		} else {
			fmt.Println(l.Text)
		}
	}
}

// pickedUp gives the lines of the summary their tones: what was found is plain.
func pickedUp(lines []string) []Line {
	out := make([]Line, len(lines))
	for i, l := range lines {
		out[i].Text = l
		if strings.Contains(l, " none found") || strings.Contains(l, " not looked for (") {
			out[i].Tone = toneFaint
		}
	}
	return out
}
