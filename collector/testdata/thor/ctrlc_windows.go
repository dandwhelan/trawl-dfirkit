package main

import (
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// pressCtrlC does what somebody at the keyboard would: every program in the
// window is told. there is the window of the program that started this one.
func pressCtrlC(there bool) {
	kernel := syscall.NewLazyDLL("kernel32.dll")
	call := func(name string, args ...uintptr) {
		if ok, _, err := kernel.NewProc(name).Call(args...); ok == 0 {
			fmt.Fprintf(os.Stderr, "Error: %s: %v\n", name, err)
			os.Exit(8)
		}
	}
	if there {
		// A THOR without a window never hears the key, so this one must not either:
		// in the window of another it would end itself, before the collector can.
		kernel.NewProc("FreeConsole").Call()
		call("AttachConsole", uintptr(os.Getppid()))
		call("SetConsoleCtrlHandler", 0, 1)
		call("GenerateConsoleCtrlEvent", 0, 0)
		return
	}
	told := make(chan os.Signal, 1)
	signal.Notify(told, os.Interrupt)
	call("GenerateConsoleCtrlEvent", 0, 0)
	select {
	case <-told:
	case <-time.After(10 * time.Second):
		os.Exit(8)
	}
	time.Sleep(2 * time.Second) // THOR takes its time too, and PowerShell is slow to notice
}
