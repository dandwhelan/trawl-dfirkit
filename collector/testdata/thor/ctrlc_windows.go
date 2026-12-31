package main

import (
	"os"
	"os/signal"
	"syscall"
	"time"
)

// pressCtrlC does what somebody at the keyboard would: every program in the
// window is told. there is the window of the program that started this one.
func pressCtrlC(there bool) {
	told := make(chan os.Signal, 1)
	signal.Notify(told, os.Interrupt)
	kernel := syscall.NewLazyDLL("kernel32.dll")
	if there {
		kernel.NewProc("FreeConsole").Call()
		kernel.NewProc("AttachConsole").Call(uintptr(os.Getppid()))
	}
	kernel.NewProc("GenerateConsoleCtrlEvent").Call(0, 0)
	select {
	case <-told:
	case <-time.After(10 * time.Second):
		os.Exit(8)
	}
	time.Sleep(2 * time.Second) // THOR takes its time too, and PowerShell is slow to notice
}
