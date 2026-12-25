package main

import "fmt"

// safeModeName is which kind of Safe Mode Windows is in, or "". metric is what
// Windows says of itself (SM_CLEANBOOT). option is what it notes in the
// registry, which also knows the mode for repairing a domain controller.
// Get-SafeModeName in the script is the same.
func safeModeName(metric, option uint32) string {
	switch {
	case option == 3:
		return "Directory Services Restore Mode"
	case option == 2 || metric == 2:
		return "Safe Mode with Networking"
	case option != 0 || metric != 0:
		return "Safe Mode"
	}
	return ""
}

// safeModeNote is what to say about it, in collection.json and under the list.
func safeModeNote(mode string) string {
	return fmt.Sprintf("This machine is in %s. Most services and drivers do not start then, so what was running, connected or signed in here is not what it is in normal use, and what those services would have answered is missing.", mode)
}
