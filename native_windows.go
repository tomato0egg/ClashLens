//go:build windows

package main

import (
	"fmt"
	"path/filepath"
	"syscall"
	"time"
	"unsafe"
)

var (
	iphlp      = syscall.NewLazyDLL("iphlpapi.dll")
	tcpTable   = iphlp.NewProc("GetExtendedTcpTable")
	udpTable   = iphlp.NewProc("GetExtendedUdpTable")
	queryImage = syscall.NewLazyDLL("kernel32.dll").NewProc("QueryFullProcessImageNameW")
)

func nativeTable(family uint32, udp bool) ([]Socket, error) {
	if !udp {
		if rows, err := nativeOwnerTCPTable(family); err == nil {
			return ownerTCPSockets(rows), nil
		}
	}
	proc := tcpTable
	class := uintptr(5)
	if udp {
		proc = udpTable
		class = 1
	}
	var size uint32
	r, _, _ := proc.Call(0, uintptr(unsafe.Pointer(&size)), 0, uintptr(family), class, 0)
	if r != 122 && r != 0 {
		return nil, fmt.Errorf("Windows 连接表查询失败（%d）", r)
	}
	for attempt := 0; attempt < 3; attempt++ {
		if size < 4 || size > 64*1024*1024 {
			return nil, fmt.Errorf("Windows 连接表大小异常")
		}
		buf := make([]byte, size)
		r, _, _ = proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, uintptr(family), class, 0)
		if r == 122 {
			continue
		}
		if r != 0 {
			return nil, fmt.Errorf("Windows 连接表查询失败（%d）", r)
		}
		return decodeTable(buf, int(family), udp)
	}
	return nil, fmt.Errorf("Windows 连接表变化过快，请稍候")
}

func nativeCollect() ([]Socket, NativeStatus) {
	var rows []Socket
	var errs []string
	succeeded := 0
	for _, family := range []uint32{2, 23} {
		for _, udp := range []bool{false, true} {
			r, err := nativeTable(family, udp)
			if err != nil {
				errs = append(errs, err.Error())
			} else {
				succeeded++
				rows = append(rows, r...)
			}
		}
	}
	names := map[uint32]string{}
	h, err := syscall.CreateToolhelp32Snapshot(2, 0)
	if err == nil {
		var e syscall.ProcessEntry32
		e.Size = uint32(unsafe.Sizeof(e))
		for er := syscall.Process32First(h, &e); er == nil; er = syscall.Process32Next(h, &e) {
			names[e.ProcessID] = syscall.UTF16ToString(e.ExeFile[:])
		}
		syscall.CloseHandle(h)
	}
	paths := map[uint32]string{}
	startedAt := map[uint32]time.Time{}
	queried := map[uint32]bool{}
	limited := 0
	for i := range rows {
		pid := rows[i].PID
		if pid != 0 && !queried[pid] {
			queried[pid] = true
			if ph, err := syscall.OpenProcess(0x1000, false, pid); err == nil {
				if creation, ok := nativeProcessCreationFiletime(ph); ok {
					startedAt[pid] = nativeIdentityCreationTime(creation)
				}
				if name, path := nativeProcessImageHandle(ph); path != "" {
					// Prefer the image from this handle over an earlier process
					// snapshot's name, which may predate reuse of the PID.
					names[pid], paths[pid] = name, path
				}
				syscall.CloseHandle(ph)
			}
			if paths[pid] == "" {
				limited++
			}
		}
		rows[i].Process = names[pid]
		rows[i].Path = paths[pid]
		rows[i].ProcessStartedAt = startedAt[pid]
	}
	status := summarizeNativeStatus(4, succeeded, limited, errs)
	status.Count = len(rows)
	return rows, status
}

func nativeProcessInfo(pid uint32) (string, string) {
	ph, err := syscall.OpenProcess(0x1000, false, pid)
	if err != nil {
		return "", ""
	}
	defer syscall.CloseHandle(ph)
	return nativeProcessImageHandle(ph)
}

func nativeProcessImageHandle(ph syscall.Handle) (string, string) {
	if err := queryImage.Find(); err != nil {
		return "", ""
	}
	buf := make([]uint16, 32768)
	n := uint32(len(buf))
	r, _, _ := queryImage.Call(uintptr(ph), 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)))
	if r == 0 || n == 0 || n > uint32(len(buf)) {
		return "", ""
	}
	path := syscall.UTF16ToString(buf[:n])
	if path == "" {
		return "", ""
	}
	return filepath.Base(path), path
}
