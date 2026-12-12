package main

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strconv"
	"strings"
)

// OwnerTCPRow contains connection ownership evidence from an OWNER_MODULE
// table. Creation is the TCP context-bind FILETIME, not a QPC or process time.
type OwnerTCPRow struct {
	LocalIP     string
	RemoteIP    string
	LocalPort   uint16
	RemotePort  uint16
	LocalScope  uint32
	RemoteScope uint32
	State       uint32
	PID         uint32
	Creation    uint64
}

type ownerTCPClock struct {
	Wall      uint64
	Before    int64
	After     int64
	Frequency int64
}

const (
	ownerTCPMaxTableBytes = 64 * 1024 * 1024
	ownerTCPMaxBatch      = 16384 // Up to two loopback endpoints for each of 8192 pending packets.
	ownerTCPEpochMask     = uint64(1) << 63
)

// SDK tcpmib.h: table[0] is aligned to 8 bytes on Windows, including Win32.
// Decode bytes explicitly rather than inherit Go's 386 uint64 alignment.
func decodeOwnerTCPTable(data []byte, family int) ([]OwnerTCPRow, error) {
	rowSize := 160
	switch family {
	case 2:
	case 23:
		rowSize = 192
	default:
		return nil, errors.New("不支持的 TCP OWNER_MODULE 地址族")
	}
	if len(data) < 8 || len(data) > ownerTCPMaxTableBytes {
		return nil, errors.New("TCP OWNER_MODULE 表大小无效或超出 64 MiB 上限")
	}
	count := binary.LittleEndian.Uint32(data[:4])
	if uint64(count) > uint64((len(data)-8)/rowSize) {
		return nil, errors.New("TCP OWNER_MODULE 表已截断")
	}
	rows := make([]OwnerTCPRow, 0, int(count))
	for i := 0; i < int(count); i++ {
		r := data[8+i*rowSize:][:rowSize]
		var row OwnerTCPRow
		if family == 2 {
			row = OwnerTCPRow{
				State:   binary.LittleEndian.Uint32(r[:4]),
				LocalIP: netip.AddrFrom4([4]byte(r[4:8])).String(), LocalPort: binary.BigEndian.Uint16(r[8:10]),
				RemoteIP: netip.AddrFrom4([4]byte(r[12:16])).String(), RemotePort: binary.BigEndian.Uint16(r[16:18]),
				PID: binary.LittleEndian.Uint32(r[20:24]), Creation: binary.LittleEndian.Uint64(r[24:32]),
			}
		} else {
			row = OwnerTCPRow{
				LocalIP: netip.AddrFrom16([16]byte(r[:16])).String(), LocalPort: binary.BigEndian.Uint16(r[20:22]),
				RemoteIP: netip.AddrFrom16([16]byte(r[24:40])).String(), RemotePort: binary.BigEndian.Uint16(r[44:46]),
				LocalScope: binary.BigEndian.Uint32(r[16:20]), RemoteScope: binary.BigEndian.Uint32(r[40:44]),
				State: binary.LittleEndian.Uint32(r[48:52]), PID: binary.LittleEndian.Uint32(r[52:56]),
				Creation: binary.LittleEndian.Uint64(r[56:64]),
			}
		}
		rows = append(rows, row)
	}
	return rows, nil
}

type ownerTCPKey struct {
	local, remote         netip.Addr
	localPort, remotePort uint16
	scope                 uint32
}

type ownerTCPMatch struct {
	row   OwnerTCPRow
	count int
}

func ownerTCPSockets(rows []OwnerTCPRow) []Socket {
	sockets := make([]Socket, 0, len(rows))
	for _, row := range rows {
		sockets = append(sockets, Socket{
			Network: "tcp", LocalIP: row.LocalIP, LocalPort: row.LocalPort,
			RemoteIP: row.RemoteIP, RemotePort: row.RemotePort,
			State: tcpState(row.State), PID: row.PID,
			FirstSeen:       nativeIdentityCreationTime(row.Creation),
			NativeCreatedAt: nativeIdentityCreationTime(row.Creation),
		})
	}
	return sockets
}

func ownerTCPEndpoints(localIP, remoteIP string, localPort, remotePort uint16, scope uint32) (ownerTCPKey, bool) {
	local, localError := netip.ParseAddr(localIP)
	remote, remoteError := netip.ParseAddr(remoteIP)
	if localError != nil || remoteError != nil || localPort == 0 || remotePort == 0 {
		return ownerTCPKey{}, false
	}
	for _, addr := range []netip.Addr{local, remote} {
		if addr.Zone() != "" {
			zone, err := strconv.ParseUint(addr.Zone(), 10, 32)
			if err != nil || zone == 0 || (scope != 0 && scope != uint32(zone)) {
				return ownerTCPKey{}, false
			}
			scope = uint32(zone)
		}
	}
	local, remote = local.WithZone("").Unmap(), remote.WithZone("").Unmap()
	if local.IsUnspecified() || remote.IsUnspecified() || local.IsMulticast() || remote.IsMulticast() || local.Is4() != remote.Is4() {
		return ownerTCPKey{}, false
	}
	if (local.Is6() && local.IsLinkLocalUnicast() || remote.Is6() && remote.IsLinkLocalUnicast()) && scope == 0 {
		return ownerTCPKey{}, false
	}
	return ownerTCPKey{local: local, remote: remote, localPort: localPort, remotePort: remotePort, scope: scope}, true
}

func assignTCPPacketOwners(packets []PacketObservation, rows []OwnerTCPRow, clock ownerTCPClock, processAt func(uint32, int64) (string, string)) []PacketObservation {
	if len(packets) == 0 || len(packets) > ownerTCPMaxBatch || processAt == nil {
		return packets
	}
	result := append([]PacketObservation(nil), packets...)
	index := make(map[ownerTCPKey]ownerTCPMatch, len(rows))
	for _, row := range rows {
		scope := row.LocalScope
		if scope == 0 {
			scope = row.RemoteScope
		} else if row.RemoteScope != 0 && row.RemoteScope != scope {
			continue
		}
		key, ok := ownerTCPEndpoints(row.LocalIP, row.RemoteIP, row.LocalPort, row.RemotePort, scope)
		if !ok {
			continue
		}
		entry := index[key]
		entry.row, entry.count = row, entry.count+1
		index[key] = entry
	}
	candidates := make([]OwnerTCPRow, len(packets))
	earliest := make(map[uint32]int64)
	for i, packet := range packets {
		if packet.PID != 0 || !strings.EqualFold(packet.Network, "tcp") || packet.CaptureTick <= 0 {
			continue
		}
		key, ok := ownerTCPEndpoints(packet.LocalIP, packet.RemoteIP, packet.LocalPort, packet.RemotePort, packet.InterfaceIndex)
		if !ok {
			continue
		}
		entry := index[key]
		// Non-scoped addresses can match a scope-zero table row regardless
		// of the interface on which NETWORK observed the packet. When both
		// scoped and unscoped rows exist, refuse the ambiguous tuple.
		if key.scope != 0 && !key.local.IsLinkLocalUnicast() && !key.remote.IsLinkLocalUnicast() {
			key.scope = 0
			unscoped := index[key]
			if entry.count == 0 {
				entry = unscoped
			} else {
				entry.count += unscoped.count
			}
		}
		row := entry.row
		if entry.count != 1 || row.PID == 0 || row.State < 3 || row.State > 10 || row.Creation == 0 || row.Creation >= ownerTCPEpochMask {
			continue
		}
		if !nativeIdentityPredatesCapture(row.Creation, clock.Wall, packet.CaptureTick, clock.Before, clock.After, clock.Frequency) {
			continue
		}
		candidates[i] = row
		if previous, ok := earliest[row.PID]; !ok || packet.CaptureTick < previous {
			earliest[row.PID] = packet.CaptureTick
		}
	}
	type processIdentity struct{ name, path string }
	identities := make(map[uint32]processIdentity, len(earliest))
	for pid, capture := range earliest {
		name, path := processAt(pid, capture)
		identities[pid] = processIdentity{name, path}
	}
	for i, row := range candidates {
		identity := identities[row.PID]
		if row.PID == 0 || identity.name == "" || identity.path == "" {
			continue
		}
		result[i].PID, result[i].Process, result[i].Path = row.PID, identity.name, identity.path
		result[i].FlowEpoch = row.Creation ^ ownerTCPEpochMask
		result[i].OwnerEvidence = "tcp-lifetime"
	}
	return result
}
