// A made-up THOR for the tests of -thor. It looks at nothing: it takes the
// switches THOR 10 and 11 take, stops at others as THOR does, and writes files
// with the names and in the form THOR writes them. The variable MADE_UP_THOR says
// what else should happen, and MADE_UP_THOR_VERSION which version it is.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const head = "WKS-7/10.0.0.7 THOR: "

func main() {
	version, how, out := "10.7.32", os.Getenv("MADE_UP_THOR"), "."
	if v := os.Getenv("MADE_UP_THOR_VERSION"); v != "" {
		version = v
	}
	eleven := strings.HasPrefix(version, "11")
	known := map[string]bool{"--utc": true, "--rfc3339": true, "--nothordb": true}
	if eleven {
		known = map[string]bool{"--timestamp-utc": true, "--no-thordb": true}
	}
	if how == "knows little" {
		known = nil
	}
	args := os.Args[1:]
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--version":
			fmt.Printf("THOR %s\nBuild made-up (2026-01-01 00:00:00) (windows, amd64)\nYARA 4.5.0\n", version)
			return
		case args[i] == "-e" && i+1 < len(args):
			i++
			out = args[i]
		case !known[args[i]]:
			fmt.Fprintln(os.Stderr, "Error: unknown flag:", args[i])
			os.Exit(1)
		}
	}
	fmt.Println("\x1b[32mMADE-UP THOR\x1b[0m, which looks at nothing")
	switch how {
	case "no licence":
		fmt.Fprintln(os.Stderr, "\x1b[31mError:\x1b[0m no valid license file found")
		os.Exit(1)
	case "nothing":
		return
	case "ctrl+c":
		pressCtrlC(false)
	case "ctrl+c there":
		write(out, "WKS-7_thor_2026-03-07_0800.txt", lines(version)[:2])
		pressCtrlC(true)
		time.Sleep(time.Minute) // the collector ends it before that
		os.Exit(9)
	case "cut off":
		write(out, "WKS-7_thor_2026-03-07_0800.txt", lines(version)[:3])
		os.Exit(3)
	case "odd":
		write(out, "powershell.exe-4711.dmp", []string{"made-up memory"})
	}
	log := "WKS-7_thor_2026-03-07_0800"
	if eleven {
		write(out, log+".jsonl", []string{
			`{"type":"THOR message","meta":{"time":"2026-03-07T08:00:00.2077+00:00","level":"Info","module":"Startup","scan_id":"S-ExampleScan1","hostname":"WKS-7"},"message":"Thor Version: ` + version + `","fields":{},"log_version":"v3.0.0"}`,
			`{"type":"THOR assessment","meta":{"time":"2026-03-07T09:14:02.2077+00:00","level":"Alert","module":"Filescan","scan_id":"S-ExampleScan1","hostname":"WKS-7"},"message":"Malicious file found","score":160,"subject":{"type":"file","path":"C:\\Users\\Public\\example.exe","exists":"yes","hashes":{"md5":"11111111111111111111111111111111"},"size":73802},"reasons":[{"type":"reason","summary":"YARA rule Example_Made_Up / A made-up rule","signature":{"score":160,"reference":[],"origin":"internal","kind":"YARA Rule","rule_name":"Example_Made_Up","author":"A. Writer"},"matched":[]}],"log_version":"v3.0.0"}`,
		})
	} else {
		write(out, log+".txt", lines(version))
	}
	write(out, log+".html", []string{"<!DOCTYPE html><title>made up</title><p>What it found, for people."})
	write(out, "WKS-7_files_md5s.csv", []string{`11111111111111111111111111111111,C:\Users\Public\example.exe,160`})
}

func lines(version string) []string {
	return []string{
		"2026-03-07T08:00:00Z " + head + "Info: MODULE: Init MESSAGE: License file found SCANID: S-ExampleScan1 LICENSE_OWNER: Example Licence Holder LICENSE_TYPE: Workstation",
		"2026-03-07T08:00:00Z " + head + "Info: MODULE: Startup MESSAGE: Thor Version: " + version + " SCANID: S-ExampleScan1",
		"2026-03-07T09:14:02Z " + head + `Alert: MODULE: Filescan MESSAGE: Malware file found SCANID: S-ExampleScan1 SCORE: 160 FILE: C:\Users\Public\example.exe EXT: .exe SIZE: 73802 MD5: 11111111111111111111111111111111 CREATED: 2026-03-07T08:41:10Z REASON_1: YARA rule Example_Made_Up / A made-up rule SUBSCORE_1: 160 REF_1: not set SIGTYPE_1: internal SIGCLASS_1: YARA Rule MATCHED_1: Str1: "example" at 0x1f RULEDATE_1: 2026-01-05 TAGS_1: EXAMPLE RULENAME_1: Example_Made_Up AUTHOR_1: A. Writer REASONS_COUNT: 1`,
		"2026-03-07T09:15:00Z " + head + "Info: MODULE: Report MESSAGE: Results SCANID: S-ExampleScan1 ALERTS: 1 WARNINGS: 0 NOTICES: 0 ERRORS: 0",
	}
}

func write(dir, name string, lines []string) {
	if err := os.WriteFile(filepath.Join(dir, name), []byte(strings.Join(lines, "\r\n")+"\r\n"), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
}
