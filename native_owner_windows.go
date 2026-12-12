//go:build windows

package main

import (
	"errors"
	"fmt"
	"strings"
	"syscall"
	"unsafe"
)

func nativeTCPPacketOwners(packets []PacketObservation) []PacketObservation {
	if len(packets) == 0 || len(packets) > ownerTCPMaxBatch {
		return packets
	}
	eligible := false
	for _, packet := range packets {
		if packet.PID == 0 && strings.EqualFold(packet.Network, "tcp") && packet.CaptureTick > 0 {
			eligible = true
			break
		}
	}
	if !eligible {
		return packets
	}
	// A fresh snapshot per family per batch; these rows are never retained
	// for subsequent batches and never applied to historical aggregates.
	rows4, _ := nativeOwnerTCPTable(2)
	rows6, _ := nativeOwnerTCPTable(23)
	rows := append(rows4, rows6...)
	if len(rows) == 0 {
		return packets
	}
	clock, ok := nativeOwnerTCPClock()
	if !ok {
		return packets
	}
	return assignTCPPacketOwners(packets, rows, clock, nativeProcessInfoAt)
}

func nativeOwnerTCPTable(family uint32) ([]OwnerTCPRow, error) {
	if family != 2 && family != 23 {
		return nil, errors.New("不支持的 TCP OWNER_MODULE 地址族")
	}
	if err := tcpTable.Find(); err != nil {
		return nil, errors.New("GetExtendedTcpTable 不可用")
	}
	const ownerModuleAll = 8
	var size uint32
	status, _, _ := tcpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, uintptr(family), ownerModuleAll, 0)
	if status != 0 && status != 122 {
		return nil, fmt.Errorf("TCP OWNER_MODULE 查询失败（%d）", status)
	}
	for attempt := 0; attempt < 3; attempt++ {
		if size < 8 || size > ownerTCPMaxTableBytes {
			return nil, errors.New("TCP OWNER_MODULE 表大小无效或超出 64 MiB 上限")
		}
		buffer := make([]byte, int(size))
		status, _, _ = tcpTable.Call(uintptr(unsafe.Pointer(&buffer[0])), uintptr(unsafe.Pointer(&size)), 0, uintptr(family), ownerModuleAll, 0)
		if status == 122 {
			continue
		}
		if status != 0 {
			return nil, fmt.Errorf("TCP OWNER_MODULE 查询失败（%d）", status)
		}
		if uint64(size) > uint64(len(buffer)) {
			return nil, errors.New("TCP OWNER_MODULE 返回大小无效")
		}
		return decodeOwnerTCPTable(buffer[:int(size)], int(family))
	}
	return nil, errors.New("TCP OWNER_MODULE 表连续变化，已达到 3 次读取上限")
}

func nativeOwnerTCPClock() (ownerTCPClock, bool) {
	for _, proc := range []*syscall.LazyProc{nativeIdentityQPC, nativeIdentityFrequency, nativeIdentityWallTime} {
		if err := proc.Find(); err != nil {
			return ownerTCPClock{}, false
		}
	}
	var clock ownerTCPClock
	if ok, _, _ := nativeIdentityFrequency.Call(uintptr(unsafe.Pointer(&clock.Frequency))); ok == 0 || clock.Frequency <= 0 {
		return ownerTCPClock{}, false
	}
	if ok, _, _ := nativeIdentityQPC.Call(uintptr(unsafe.Pointer(&clock.Before))); ok == 0 || clock.Before <= 0 {
		return ownerTCPClock{}, false
	}
	var wall syscall.Filetime
	nativeIdentityWallTime.Call(uintptr(unsafe.Pointer(&wall)))
	if ok, _, _ := nativeIdentityQPC.Call(uintptr(unsafe.Pointer(&clock.After))); ok == 0 || clock.After < clock.Before {
		return ownerTCPClock{}, false
	}
	clock.Wall = nativeIdentityFiletimeValue(wall)
	return clock, clock.Wall != 0
}
