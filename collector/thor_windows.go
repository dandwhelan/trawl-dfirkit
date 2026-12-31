//go:build windows

package main

// thor_windows.go: finding, checking and starting THOR. thor.go has the rest.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	createNoWindow = 0x08000000
	noLimit        = 365 * 24 * time.Hour // THOR has a limit of its own
	atOnce         = 2 * time.Minute      // a scan that ends sooner than this has not begun
)

// Where THOR is looked for, and who says whose a program is. The tests have a
// made-up THOR, which nobody signed.
var (
	besideThis = func() string {
		self, err := os.Executable()
		if err != nil {
			return ""
		}
		return filepath.Dir(self)
	}
	whoSigned = signatureOf
)

// scanner is THOR, ready to start. The file is open until this program ends, so
// that nobody can put another in its place.
type scanner struct {
	is   thorRun
	held *os.File
}

// readyThor finds THOR and makes sure that it is what its maker made: it is found
// by its name, and it will run with all the rights this program has.
func readyThor() (*scanner, error) {
	path, err := findThor(besideThis(), strconv.IntSize == 64 || isWow64())
	if err != nil {
		return nil, err
	}
	held, err := hold(path)
	if err != nil && refusedAsMalware(err) {
		return nil, fmt.Errorf("a security product on this machine says that %s is malware, and lets nobody open it", path)
	} else if err != nil {
		return nil, fmt.Errorf("%s could not be opened: %s", path, noDot(err))
	}
	signed, signer := whoSigned(path)
	if signed != "yes" || !strings.HasPrefix(signer, thorMaker) {
		held.Close()
		return nil, fmt.Errorf("Windows does not confirm that %s is signed by %s, who make THOR, so it is not run", path, thorMaker)
	}
	h := sha256.New()
	if _, err := io.Copy(h, held); err != nil {
		held.Close()
		return nil, fmt.Errorf("%s could not be read: %s", path, noDot(err))
	}
	return &scanner{is: thorRun{Path: path, Signer: signer, SHA256: hex.EncodeToString(h.Sum(nil))}, held: held}, nil
}

// start runs THOR and waits for it. In a window THOR has the window: what it prints
// is shown, and Ctrl+C is for THOR, which asks whether to stop. Without one the end
// of what it prints is kept, and Ctrl+C ends it.
func (s *scanner) start(window bool, limit time.Duration, args ...string) (r thorRun) {
	r = s.is
	r.Args = args
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, r.Path, args...)
	cmd.Dir = filepath.Dir(r.Path)
	cmd.WaitDelay = 10 * time.Second
	var end lastBytes
	if window {
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	} else {
		cmd.Stdout, cmd.Stderr = &end, &end
		cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNoWindow}
	}
	pressed := make(chan os.Signal, 1)
	signal.Notify(pressed, os.Interrupt)
	defer signal.Stop(pressed)
	done, over := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(over)
		select {
		case <-pressed:
			r.Stopped = true
			if !window {
				cancel()
			}
		case <-done:
		}
	}()
	r.Began = time.Now()
	err := cmd.Run()
	r.Ended = time.Now()
	close(done)
	<-over
	if cmd.ProcessState == nil {
		r.Err = err
		return r
	}
	r.Said, r.Code = end.b, cmd.ProcessState.ExitCode()
	return r
}

// scan runs THOR when the first zip is finished and adds what it wrote to it. It
// returns that zip as it is now, what to say, and whether all of it went well.
func (s *scanner) scan(first outcome, window bool, width int) (outcome, []Line, bool) {
	defer s.held.Close()
	dir := strings.TrimSuffix(first.path, ".zip") + "-thor"
	if err := os.Mkdir(dir, 0o700); err != nil {
		return first, []Line{{"THOR was not started: the folder " + dir + " could not be made (" + noDot(err) + ").", toneFirst}}, false
	}
	show(heading("THOR", width)...)
	logf("The collection is finished and saved. THOR runs now: %s", s.is.Path)
	logf("It can take from 20 minutes to several hours.")
	if window {
		logf("Below is THOR's own text. Ctrl+C lets you stop it, and what it has found is kept.")
		logf("Do not click in this window: THOR then waits until you press Enter.")
	} else {
		logf("What it prints is not shown here. Ctrl+C stops it, and what it has found is kept.")
	}
	logf("")
	r := s.start(false, 3*time.Minute, "--version")
	if r.Err == nil && !r.Stopped {
		s.is.Version = thorVersion(r.Said)
		if !strings.EqualFold(first.drive+":", os.Getenv("SystemDrive")) {
			s.is.Elsewhere = first.drive
		}
		args := thorArgs(s.is.Version, dir)
		r = s.start(window, noLimit, args...)
		if list, _ := os.ReadDir(dir); r.Err == nil && r.Code != 0 && !r.Stopped && len(list) == 0 && len(args) > 2 && r.Ended.Sub(r.Began) < atOnce {
			logf("")
			logf("THOR ended at once. It may not know what it was told, so once more with less:")
			logf("")
			r = s.start(window, noLimit, args[:2]...)
		}
	}
	if window {
		useColour() // THOR can have left the window without colours
	}
	if r.Err == nil {
		logf("")
		logf("THOR took %s. Adding what it wrote to the zip ...", r.Ended.Sub(r.Began).Round(time.Second))
	}
	logs, others := thorFiles(dir)
	at, bytes, err := addThor(first.path, dir, first.man, first.bytes, r)
	if err != nil {
		return first, []Line{{"What THOR wrote could not be added to the zip: " + noDot(err) + ".", toneFirst},
			{"Drop it on the website too: " + dir, tonePlace}}, false
	}
	var lines []Line
	if at != first.path {
		lines = append(lines, Line{"Something had the first zip open. It is still there, without what THOR found: " + first.path, toneLook})
	}
	first.path, first.bytes = at, bytes
	trouble := r.trouble(len(logs))
	if len(logs) > 0 {
		lines = append(lines, Line{"THOR             " + plural(len(logs), "file") + ", in the folder THOR of that zip", tonePlace})
	}
	if trouble != "" {
		lines = append(lines, Line{trouble, toneFirst})
	}
	for _, name := range logs {
		os.Remove(filepath.Join(dir, name))
	}
	if err := os.Remove(dir); len(others) > 0 {
		lines = append(lines, Line{"THOR also wrote what is not a log. It was left in " + dir, toneLook})
	} else if err != nil {
		lines = append(lines, Line{"This folder could not be removed: " + dir, toneLook})
	}
	return first, lines, trouble == ""
}
