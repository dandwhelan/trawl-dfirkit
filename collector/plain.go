package main

import (
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"strings"
	"time"
)

// The live data this program can get by itself, for a Windows where the script
// cannot run: Server 2008 without PowerShell, or with PowerShell 1.0. It is the
// part that is gone once the machine is turned off.

// commands runs one of Windows' own programs from System32 and gives back what
// it printed, or why it could not.
type commands func(exe string, args ...string) (string, error)

// The files get the names the script gives them, because the website knows them by those.
var plainTexts = []struct {
	file, exe string
	args      []string
}{
	{"netstat.txt", "netstat.exe", []string{"-ano"}},
	{"sessions.txt", "quser.exe", nil},
	{"dns_cache.txt", "ipconfig.exe", []string{"/displaydns"}},
}

// collectPlain adds the running programs, the connections, who is signed in and
// the names looked up to the zip. It returns how many files that made.
func collectPlain(arch *Archive, procs []runningProc, run commands) (int, error) {
	count := 0
	add := func(file, source string, body []byte) error {
		if _, err := arch.AddFile("Live/"+file, source, methodGenerated, "", time.Now().UTC(), 0, bytes.NewReader(body)); err != nil {
			if errors.Is(err, errOutput) {
				return err
			}
			arch.Man.AddError("live", "Live/"+file, err.Error())
			return nil
		}
		count++
		return nil
	}
	if len(procs) == 0 {
		arch.Man.AddError("live", "Live/processes.csv", "Windows did not list the running programs")
	} else {
		var b bytes.Buffer
		w := csv.NewWriter(&b)
		w.UseCRLF = true
		w.Write([]string{"ProcessId", "ParentProcessId", "Name", "ExecutablePath", "CommandLine", "StartTime", "Owner", "SessionId"})
		for _, p := range procs {
			w.Write([]string{p.PID, p.Parent, p.Name, p.Path, "", "", "", ""})
		}
		w.Flush()
		if err := add("processes.csv", "a snapshot of the running programs (no command lines, start times or owners)", b.Bytes()); err != nil {
			return count, err
		}
	}
	for _, t := range plainTexts {
		text, err := run(t.exe, t.args...)
		if strings.TrimSpace(text) == "" {
			if err == nil {
				err = fmt.Errorf("%s printed nothing", t.exe)
			}
			arch.Man.AddError("live", "Live/"+t.file, err.Error())
			continue
		}
		if err := add(t.file, strings.TrimSpace(t.exe+" "+strings.Join(t.args, " ")), []byte(text)); err != nil {
			return count, err
		}
	}
	return count, nil
}

// tooOld says whether the script cannot run in the PowerShell a machine has.
// one and three are the versions in the registry under PowerShell\1, where 1.0
// and 2.0 put theirs, and under PowerShell\3, where every later one does.
func tooOld(one, three string) bool {
	return three == "" && strings.HasPrefix(one, "1.")
}
