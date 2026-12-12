//go:build windows

package main

import (
	"syscall"
	"unsafe"
)

var (
	nativeIdentityKernel    = syscall.NewLazyDLL("kernel32.dll")
	nativeIdentityQPC       = nativeIdentityKernel.NewProc("QueryPerformanceCounter")
	nativeIdentityFrequency = nativeIdentityKernel.NewProc("QueryPerformanceFrequency")
	nativeIdentityWallTime  = nativeIdentityKernel.NewProc("GetSystemTimePreciseAsFileTime")
)

// nativeProcessInfoAt only returns the image of a process proven to exist at
// the captured WinDivert QPC tick. A single process handle binds the creation
// and image queries to one process object, even if its PID is later reused.
func nativeProcessInfoAt(pid uint32, captureTick int64) (string, string) {
	if pid == 0 || captureTick <= 0 {
		return "", ""
	}
	for _, proc := range []*syscall.LazyProc{nativeIdentityQPC, nativeIdentityFrequency, nativeIdentityWallTime} {
		if err := proc.Find(); err != nil {
			return "", ""
		}
	}
	var frequency int64 // LARGE_INTEGER is a signed 64-bit output, not uintptr.
	if ok, _, _ := nativeIdentityFrequency.Call(uintptr(unsafe.Pointer(&frequency))); ok == 0 || frequency <= 0 {
		return "", ""
	}
	ph, err := syscall.OpenProcess(0x1000, false, pid) // PROCESS_QUERY_LIMITED_INFORMATION
	if err != nil {
		return "", ""
	}
	defer syscall.CloseHandle(ph)
	creation, ok := nativeProcessCreationFiletime(ph)
	if !ok {
		return "", ""
	}
	var before, after int64
	var wall syscall.Filetime
	if ok, _, _ := nativeIdentityQPC.Call(uintptr(unsafe.Pointer(&before))); ok == 0 {
		return "", ""
	}
	// This API returns VOID. An all-zero FILETIME is rejected below. Require
	// its precise implementation rather than guess a coarse clock's error.
	nativeIdentityWallTime.Call(uintptr(unsafe.Pointer(&wall)))
	if ok, _, _ := nativeIdentityQPC.Call(uintptr(unsafe.Pointer(&after))); ok == 0 {
		return "", ""
	}
	if !nativeIdentityPredatesCapture(creation, nativeIdentityFiletimeValue(wall), captureTick, before, after, frequency) {
		return "", ""
	}
	return nativeProcessImageHandle(ph)
}

func nativeProcessCreationFiletime(ph syscall.Handle) (uint64, bool) {
	var creation, exit, kernel, user syscall.Filetime
	if err := syscall.GetProcessTimes(ph, &creation, &exit, &kernel, &user); err != nil {
		return 0, false
	}
	value := nativeIdentityFiletimeValue(creation)
	return value, value != 0
}

func nativeIdentityFiletimeValue(value syscall.Filetime) uint64 {
	return uint64(value.HighDateTime)<<32 | uint64(value.LowDateTime)
}
