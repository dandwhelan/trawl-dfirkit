//go:build windows

package main

// drives_windows.go: asks Windows which drives there are. Nothing is written,
// and only disks in or on this computer are asked about themselves.

import (
	"os"
	"strings"
	"syscall"
	"unsafe"
)

var (
	procLogicalDrives   = kernel32.NewProc("GetLogicalDrives")
	procVolumeInfo      = kernel32.NewProc("GetVolumeInformationW")
	procDiskFree        = kernel32.NewProc("GetDiskFreeSpaceExW")
	procQueryDosDevice  = kernel32.NewProc("QueryDosDeviceW")
	procFirstVolume     = kernel32.NewProc("FindFirstVolumeW")
	procNextVolume      = kernel32.NewProc("FindNextVolumeW")
	procCloseVolume     = kernel32.NewProc("FindVolumeClose")
	procVolumePaths     = kernel32.NewProc("GetVolumePathNamesForVolumeNameW")
	procWindowStation   = user32.NewProc("GetProcessWindowStation")
	procUserObjectInfo  = user32.NewProc("GetUserObjectInformationW")
	systemDriveFallback = "C"
)

const (
	driveRemovable = 2
	driveRemote    = 4
	driveCDROM     = 5
	driveRAMDisk   = 6

	ioctlStorageQuery = 0x002D1400 // IOCTL_STORAGE_QUERY_PROPERTY: needs no access to the disk's contents
	busTypeUSB        = 7
	busType1394       = 4
)

// systemDrive is the letter of the drive Windows runs from.
func systemDrive() string {
	if l, err := normaliseDrive(os.Getenv("SystemDrive")); err == nil {
		return l
	}
	return systemDriveFallback
}

// findDrives lists the drives of this computer, and its volumes without a letter.
func findDrives() []Drive {
	var out []Drive
	mask, _, _ := procLogicalDrives.Call()
	for i := 0; i < 26; i++ {
		if mask&(1<<uint(i)) == 0 {
			continue
		}
		out = append(out, askDrive(string(rune('A'+i))))
	}
	return append(out, unlettered()...)
}

func askDrive(letter string) Drive {
	d := Drive{Letter: letter, Kind: kindUnknown}
	root := letter + `:\`
	rootPtr, err := syscall.UTF16PtrFromString(root)
	if err != nil {
		return d
	}
	kind, _, _ := procGetDriveType.Call(uintptr(unsafe.Pointer(rootPtr)))
	switch kind {
	case driveRemote:
		d.Kind = kindNetwork // asking more would contact the other computer
		return d
	case driveCDROM:
		d.Kind = kindCD
		return d
	case driveRemovable:
		d.Kind = kindRemovable
	case driveFixed, driveRAMDisk:
		d.Kind = kindFixed
	default:
		return d
	}
	if at := standsFor(letter); at != "" {
		d.Kind, d.At = kindAlias, at
		return d
	}
	if d.Kind == kindFixed && onCable(letter) {
		d.Kind = kindUSB
	}
	d.Name, d.FileSystem = volumeInfo(root)
	d.Size, d.Free, _ = diskSpace(root)
	return d
}

// standsFor is the folder a letter made with subst leads to, or "".
func standsFor(letter string) string {
	var buf [1024]uint16
	name, err := syscall.UTF16PtrFromString(letter + ":")
	if err != nil {
		return ""
	}
	n, _, _ := procQueryDosDevice.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n == 0 {
		return ""
	}
	if s := syscall.UTF16ToString(buf[:]); strings.HasPrefix(s, `\??\`) {
		return s[4:]
	}
	return ""
}

// onCable reports whether a disk is connected by USB or FireWire. Windows calls
// an external hard disk fixed, like the ones inside.
func onCable(letter string) bool {
	name, err := syscall.UTF16PtrFromString(`\\.\` + letter + `:`)
	if err != nil {
		return false
	}
	h, err := syscall.CreateFile(name, 0, shareAll, nil, syscall.OPEN_EXISTING, 0, 0)
	if err != nil {
		return false
	}
	defer syscall.CloseHandle(h)
	var query [12]byte // StorageDeviceProperty, PropertyStandardQuery
	var answer [1024]byte
	var n uint32
	if syscall.DeviceIoControl(h, ioctlStorageQuery, &query[0], uint32(len(query)), &answer[0], uint32(len(answer)), &n, nil) != nil || n < 32 {
		return false
	}
	bus := *(*uint32)(unsafe.Pointer(&answer[28])) // STORAGE_DEVICE_DESCRIPTOR.BusType
	return bus == busTypeUSB || bus == busType1394
}

// volumeInfo is the name and the file system of a volume, or nothing for one Windows cannot read.
func volumeInfo(root string) (name, fs string) {
	var label, kind [261]uint16
	rootPtr, err := syscall.UTF16PtrFromString(root)
	if err != nil {
		return "", ""
	}
	ok, _, _ := procVolumeInfo.Call(uintptr(unsafe.Pointer(rootPtr)), uintptr(unsafe.Pointer(&label[0])), uintptr(len(label)), 0, 0, 0,
		uintptr(unsafe.Pointer(&kind[0])), uintptr(len(kind)))
	if ok == 0 {
		return "", ""
	}
	return tidyText(syscall.UTF16ToString(label[:])), syscall.UTF16ToString(kind[:])
}

// diskSpace is the size of the disk a folder is on and what is free on it for this person.
func diskSpace(folder string) (size, free int64, err error) {
	ptr, err := syscall.UTF16PtrFromString(folder)
	if err != nil {
		return 0, 0, err
	}
	var mine, total, all uint64
	ok, _, e := procDiskFree.Call(uintptr(unsafe.Pointer(ptr)), uintptr(unsafe.Pointer(&mine)), uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&all)))
	if ok == 0 {
		return 0, 0, e
	}
	return int64(total), int64(mine), nil
}

// unlettered is the volumes that have no letter: the ones that are a folder of
// another drive, and hidden partitions.
func unlettered() []Drive {
	var out []Drive
	var buf [260]uint16
	h, _, _ := procFirstVolume.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if h == 0 || h == uintptr(syscall.InvalidHandle) {
		return nil
	}
	defer procCloseVolume.Call(h)
	for n := 0; n < 1000; n++ {
		volume := syscall.UTF16ToString(buf[:])
		if d, ok := askVolume(volume); ok {
			out = append(out, d)
		}
		if ok, _, _ := procNextVolume.Call(h, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf))); ok == 0 {
			break
		}
	}
	return out
}

func askVolume(volume string) (Drive, bool) {
	ptr, err := syscall.UTF16PtrFromString(volume)
	if err != nil {
		return Drive{}, false
	}
	if kind, _, _ := procGetDriveType.Call(uintptr(unsafe.Pointer(ptr))); kind != driveFixed {
		return Drive{}, false
	}
	var paths [4096]uint16
	var n uint32
	if ok, _, _ := procVolumePaths.Call(uintptr(unsafe.Pointer(ptr)), uintptr(unsafe.Pointer(&paths[0])), uintptr(len(paths)), uintptr(unsafe.Pointer(&n))); ok == 0 {
		return Drive{}, false
	}
	at := ""
	for rest := paths[:]; len(rest) > 0 && rest[0] != 0; {
		p := syscall.UTF16ToString(rest)
		if len(p) <= 3 {
			return Drive{}, false // it has a letter, and is on the list already
		}
		if at == "" {
			at = strings.TrimSuffix(p, `\`)
		}
		skip := 0
		for skip < len(rest) && rest[skip] != 0 {
			skip++
		}
		rest = rest[skip+1:]
	}
	d := Drive{Kind: kindHidden, At: at}
	if at != "" {
		d.Kind = kindFolder
	}
	d.Name, d.FileSystem = volumeInfo(volume)
	d.Size, d.Free, _ = diskSpace(volume)
	return d, true
}

// someoneThere reports whether this runs where a person can see a window. A
// service or a task in the background can have a console that nobody sees, and
// a question there would wait for ever.
func someoneThere() bool {
	station, _, _ := procWindowStation.Call()
	if station == 0 {
		return false
	}
	var flags struct{ inherit, reserved, flags uint32 }
	const userObjectFlags, visible = 1, 1
	ok, _, _ := procUserObjectInfo.Call(station, userObjectFlags, uintptr(unsafe.Pointer(&flags)), unsafe.Sizeof(flags), 0)
	return ok != 0 && flags.flags&visible != 0
}
