package main

import (
	"encoding/binary"
	"net/netip"
	"reflect"
	"runtime"
	"testing"
	"time"
)

func TestNativeOwnerIPv4ModuleTableUsesEightByteHeaderAnd160ByteRows(t *testing.T) {
	b := make([]byte, 8+2*160)
	binary.LittleEndian.PutUint32(b, 2)
	copy(b[4:8], []byte{0xde, 0xad, 0xbe, 0xef})
	for i := 0; i < 2; i++ {
		r := b[8+i*160 : 8+(i+1)*160]
		binary.LittleEndian.PutUint32(r, 5)
		copy(r[4:8], []byte{192, 0, 2, 10})
		binary.BigEndian.PutUint16(r[8:10], uint16(51000+i))
		copy(r[12:16], []byte{198, 51, 100, 20})
		binary.BigEndian.PutUint16(r[16:18], 443)
		binary.LittleEndian.PutUint32(r[20:24], uint32(4321+i))
		binary.LittleEndian.PutUint64(r[24:32], uint64(100+i))
		for j := 32; j < 160; j++ {
			r[j] = 0xff // Opaque module data must not enter the identity.
		}
	}
	want := []OwnerTCPRow{
		{LocalIP: "192.0.2.10", LocalPort: 51000, RemoteIP: "198.51.100.20", RemotePort: 443, State: 5, PID: 4321, Creation: 100},
		{LocalIP: "192.0.2.10", LocalPort: 51001, RemoteIP: "198.51.100.20", RemotePort: 443, State: 5, PID: 4322, Creation: 101},
	}
	got, err := decodeOwnerTCPTable(b, 2)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("IPv4 OWNER_MODULE ABI mismatch:\n got %+v, %v\nwant %+v", got, err, want)
	}
}

func TestNativeOwnerIPv6ModuleTableUses192ByteRowsAndCreationAt56(t *testing.T) {
	b := make([]byte, 8+2*192)
	binary.LittleEndian.PutUint32(b, 2)
	for i := 0; i < 2; i++ {
		r := b[8+i*192 : 8+(i+1)*192]
		copy(r[:16], netip.MustParseAddr("2001:db8::10").AsSlice())
		binary.BigEndian.PutUint16(r[20:22], uint16(51000+i))
		copy(r[24:40], netip.MustParseAddr("2001:db8::20").AsSlice())
		binary.BigEndian.PutUint16(r[44:46], 443)
		binary.LittleEndian.PutUint32(r[48:52], 5)
		binary.LittleEndian.PutUint32(r[52:56], uint32(90+i))
		binary.LittleEndian.PutUint64(r[56:64], uint64(200+i))
		for j := 64; j < 192; j++ {
			r[j] = 0xaa
		}
	}
	// The SDK documents the scope DWORDs in network byte order.
	binary.BigEndian.PutUint32(b[8+192+16:], 7)
	binary.BigEndian.PutUint32(b[8+192+40:], 7)
	want := []OwnerTCPRow{
		{LocalIP: "2001:db8::10", LocalPort: 51000, RemoteIP: "2001:db8::20", RemotePort: 443, State: 5, PID: 90, Creation: 200},
		{LocalIP: "2001:db8::10", LocalPort: 51001, RemoteIP: "2001:db8::20", RemotePort: 443, LocalScope: 7, RemoteScope: 7, State: 5, PID: 91, Creation: 201},
	}
	got, err := decodeOwnerTCPTable(b, 23)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("IPv6 OWNER_MODULE ABI mismatch:\n got %+v, %v\nwant %+v", got, err, want)
	}
}

func TestNativeOwnerModuleDecodeRejectsTruncationAndOverflow(t *testing.T) {
	for _, family := range []int{2, 23} {
		size := 160
		if family == 23 {
			size = 192
		}
		empty := make([]byte, 8)
		if got, err := decodeOwnerTCPTable(empty, family); err != nil || got == nil || len(got) != 0 {
			t.Fatalf("empty family %d table must decode to zero rows: %+v %v", family, got, err)
		}
		truncated := make([]byte, 8+size-1)
		binary.LittleEndian.PutUint32(truncated, 1)
		overflow := make([]byte, 8)
		binary.LittleEndian.PutUint32(overflow, 0xffffffff)
		for _, data := range [][]byte{nil, empty[:7], truncated, overflow} {
			if got, err := decodeOwnerTCPTable(data, family); err == nil || len(got) != 0 {
				t.Fatalf("invalid family %d table supplied owner evidence: %+v %v", family, got, err)
			}
		}
	}
	if _, err := decodeOwnerTCPTable(make([]byte, 8), 99); err == nil {
		t.Fatal("unsupported family accepted")
	}
}

func TestNativeOwnerAssignsUniqueExistingTCPAndPreservesPacketMetadata(t *testing.T) {
	now := time.Now()
	packet := PacketObservation{Network: "TCP", LocalIP: "192.0.2.10", LocalPort: 51000, RemoteIP: "198.51.100.20", RemotePort: 443,
		CaptureTick: 200, Timestamp: now, Bytes: 1400, InterfaceIndex: 7, Direction: "inbound", Outbound: true, OwnerEvidence: "pending"}
	packets := []PacketObservation{packet, packet, packet, packet}
	packets[1].PID, packets[1].Process, packets[1].Path, packets[1].FlowEpoch = 99, "known.exe", `C:\known.exe`, 9
	packets[1].OwnerEvidence = "flow-event"
	packets[2].Network = "udp"
	packets[3].CaptureTick = 100
	original := append([]PacketObservation(nil), packets...)
	rows := []OwnerTCPRow{{LocalIP: "192.0.2.10", LocalPort: 51000, RemoteIP: "198.51.100.20", RemotePort: 443, State: 5, PID: 4321, Creation: 100}}
	calls := 0
	got := assignTCPPacketOwners(packets, rows, ownerTCPClock{Wall: 1000000000, Before: 300, After: 300, Frequency: 10000000}, func(pid uint32, tick int64) (string, string) {
		calls++
		if pid != 4321 || tick != 100 {
			t.Fatalf("process identity must be checked at batch's earliest capture: pid=%d tick=%d", pid, tick)
		}
		return "browser.exe", `C:\browser.exe`
	})
	want := append([]PacketObservation(nil), packets...)
	for _, i := range []int{0, 3} {
		want[i].PID, want[i].Process, want[i].Path, want[i].FlowEpoch = 4321, "browser.exe", `C:\browser.exe`, 0x8000000000000064
		want[i].OwnerEvidence = "tcp-lifetime"
	}
	if !reflect.DeepEqual(got, want) || calls != 1 {
		t.Fatalf("new packets did not retain their metadata or exact identity: got %+v, calls %d", got, calls)
	}
	if !reflect.DeepEqual(packets, original) {
		t.Fatal("shared input packet metadata was mutated")
	}
}

func TestNativeOwnerRejectsSocketCreatedAfterActualCapture(t *testing.T) {
	packet := PacketObservation{Network: "tcp", LocalIP: "192.0.2.10", LocalPort: 51000, RemoteIP: "198.51.100.20", RemotePort: 443, CaptureTick: 100}
	base := OwnerTCPRow{LocalIP: packet.LocalIP, LocalPort: packet.LocalPort, RemoteIP: packet.RemoteIP, RemotePort: packet.RemotePort, State: 5, PID: 4321, Creation: 999999800}
	clock := ownerTCPClock{Wall: 1000000000, Before: 300, After: 300, Frequency: 10000000}
	for _, test := range []struct {
		name     string
		creation uint64
		wantPID  uint32
	}{
		{"created before capture", 999999799, 4321},
		{"created at capture boundary", 999999800, 4321},
		{"tuple reused after capture", 999999801, 0},
		{"missing creation", 0, 0},
		{"invalid signed creation", 0x8000000000000000, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			row := base
			row.Creation = test.creation
			got := assignTCPPacketOwners([]PacketObservation{packet}, []OwnerTCPRow{row}, clock, func(uint32, int64) (string, string) { return "browser.exe", `C:\browser.exe` })
			if len(got) != 1 || got[0].PID != test.wantPID {
				t.Fatalf("socket time evidence attributed PID=%d, want %d", got[0].PID, test.wantPID)
			}
		})
	}
}

func TestNativeOwnerRejectsPIDReusedAfterEarliestCapture(t *testing.T) {
	packet := PacketObservation{Network: "tcp", LocalIP: "192.0.2.10", LocalPort: 51000, RemoteIP: "198.51.100.20", RemotePort: 443, CaptureTick: 200}
	packets := []PacketObservation{packet, packet}
	packets[1].CaptureTick = 100
	rows := []OwnerTCPRow{{LocalIP: packet.LocalIP, LocalPort: packet.LocalPort, RemoteIP: packet.RemoteIP, RemotePort: packet.RemotePort, State: 5, PID: 4321, Creation: 100}}
	clock := ownerTCPClock{Wall: 1000000000, Before: 300, After: 300, Frequency: 10000000}
	calls := 0
	got := assignTCPPacketOwners(packets, rows, clock, func(pid uint32, capture int64) (string, string) {
		calls++
		// Model nativeProcessInfoAt using its real time predicate: the new
		// process existed for the later packet, but not for the earlier one.
		if nativeIdentityPredatesCapture(999999850, 1000000000, capture, 300, 300, 10000000) {
			return "new.exe", `C:\new.exe`
		}
		return "", ""
	})
	if !reflect.DeepEqual(got, packets) || calls != 1 {
		t.Fatalf("later PID identity was cached over an earlier packet: %+v calls=%d", got, calls)
	}
}

func TestNativeOwnerRejectsAmbiguityMissingIdentityAndInvalidEvidence(t *testing.T) {
	packet := PacketObservation{Network: "tcp", LocalIP: "192.0.2.10", LocalPort: 51000, RemoteIP: "198.51.100.20", RemotePort: 443, CaptureTick: 100}
	row := OwnerTCPRow{LocalIP: packet.LocalIP, LocalPort: packet.LocalPort, RemoteIP: packet.RemoteIP, RemotePort: packet.RemotePort, State: 5, PID: 4321, Creation: 100}
	clock := ownerTCPClock{Wall: 1000000000, Before: 300, After: 300, Frequency: 10000000}
	for _, test := range []struct {
		name string
		edit func(*PacketObservation, *[]OwnerTCPRow, *ownerTCPClock, *string, *string)
	}{
		{"ambiguous owners", func(_ *PacketObservation, r *[]OwnerTCPRow, _ *ownerTCPClock, _, _ *string) {
			other := (*r)[0]
			other.PID++
			*r = append(*r, other)
		}},
		{"duplicate tuple", func(_ *PacketObservation, r *[]OwnerTCPRow, _ *ownerTCPClock, _, _ *string) { *r = append(*r, (*r)[0]) }},
		{"missing PID", func(_ *PacketObservation, r *[]OwnerTCPRow, _ *ownerTCPClock, _, _ *string) { (*r)[0].PID = 0 }},
		{"listener", func(_ *PacketObservation, r *[]OwnerTCPRow, _ *ownerTCPClock, _, _ *string) { (*r)[0].State = 2 }},
		{"time wait", func(_ *PacketObservation, r *[]OwnerTCPRow, _ *ownerTCPClock, _, _ *string) { (*r)[0].State = 11 }},
		{"different remote tuple", func(_ *PacketObservation, r *[]OwnerTCPRow, _ *ownerTCPClock, _, _ *string) { (*r)[0].RemotePort = 80 }},
		{"invalid address", func(p *PacketObservation, _ *[]OwnerTCPRow, _ *ownerTCPClock, _, _ *string) { p.LocalIP = "invalid" }},
		{"missing capture tick", func(p *PacketObservation, _ *[]OwnerTCPRow, _ *ownerTCPClock, _, _ *string) { p.CaptureTick = 0 }},
		{"failed QPC", func(_ *PacketObservation, _ *[]OwnerTCPRow, c *ownerTCPClock, _, _ *string) { c.Before = 0 }},
		{"failed frequency", func(_ *PacketObservation, _ *[]OwnerTCPRow, c *ownerTCPClock, _, _ *string) { c.Frequency = 0 }},
		{"missing process name", func(_ *PacketObservation, _ *[]OwnerTCPRow, _ *ownerTCPClock, name, _ *string) { *name = "" }},
		{"missing process path", func(_ *PacketObservation, _ *[]OwnerTCPRow, _ *ownerTCPClock, _, path *string) { *path = "" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			p, c := packet, clock
			rows := []OwnerTCPRow{row}
			name, path := "browser.exe", `C:\browser.exe`
			test.edit(&p, &rows, &c, &name, &path)
			got := assignTCPPacketOwners([]PacketObservation{p}, rows, c, func(uint32, int64) (string, string) { return name, path })
			if !reflect.DeepEqual(got, []PacketObservation{p}) {
				t.Fatalf("insufficient evidence changed the packet: %+v", got)
			}
		})
	}
}

func TestNativeOwnerIPv6ExactTupleAndScope(t *testing.T) {
	packet := PacketObservation{Network: "tcp", LocalIP: "fe80::10", LocalPort: 51000, RemoteIP: "fe80::20", RemotePort: 443, InterfaceIndex: 7, CaptureTick: 100}
	row := OwnerTCPRow{LocalIP: packet.LocalIP, LocalPort: packet.LocalPort, RemoteIP: packet.RemoteIP, RemotePort: packet.RemotePort, LocalScope: 7, RemoteScope: 7, State: 5, PID: 90, Creation: 100}
	clock := ownerTCPClock{Wall: 1000000000, Before: 300, After: 300, Frequency: 10000000}
	for _, index := range []uint32{7, 8, 0} {
		packet.InterfaceIndex = index
		got := assignTCPPacketOwners([]PacketObservation{packet}, []OwnerTCPRow{row}, clock, func(uint32, int64) (string, string) { return "app.exe", `C:\app.exe` })
		wantPID := uint32(0)
		if index == 7 {
			wantPID = 90
		}
		if got[0].PID != wantPID {
			t.Fatalf("IPv6 scope %d attributed PID=%d, want %d", index, got[0].PID, wantPID)
		}
	}
	packet.LocalIP, packet.RemoteIP, packet.InterfaceIndex = "2001:0db8:0:0::10", "2001:db8::20", 0
	row.LocalIP, row.RemoteIP, row.LocalScope, row.RemoteScope = "2001:db8::10", "2001:db8::20", 0, 0
	got := assignTCPPacketOwners([]PacketObservation{packet}, []OwnerTCPRow{row}, clock, func(uint32, int64) (string, string) { return "app.exe", `C:\app.exe` })
	if got[0].PID != 90 || got[0].LocalIP != packet.LocalIP {
		t.Fatalf("canonical IPv6 match lost the original metadata: %+v", got)
	}
}

func TestNativeOwnerBatchBoundAndNonWindowsPreserveInput(t *testing.T) {
	packets := make([]PacketObservation, 16385)
	for i := range packets {
		packets[i] = PacketObservation{Network: "tcp", LocalIP: "192.0.2.10", LocalPort: 51000, RemoteIP: "198.51.100.20", RemotePort: 443, CaptureTick: 100}
	}
	row := OwnerTCPRow{LocalIP: "192.0.2.10", LocalPort: 51000, RemoteIP: "198.51.100.20", RemotePort: 443, State: 5, PID: 4321, Creation: 100}
	clock := ownerTCPClock{Wall: 1000000000, Before: 300, After: 300, Frequency: 10000000}
	got := assignTCPPacketOwners(packets, []OwnerTCPRow{row}, clock, func(uint32, int64) (string, string) {
		t.Fatal("oversized batch queried process identity")
		return "", ""
	})
	if !reflect.DeepEqual(got, packets) {
		t.Fatal("oversized input was truncated or changed")
	}
	if runtime.GOOS != "windows" {
		packets[0].PID, packets[0].Process = 42, "known.exe"
		if got := nativeTCPPacketOwners(packets[:2]); !reflect.DeepEqual(got, packets[:2]) {
			t.Fatal("non-Windows changed packet evidence")
		}
		if nativeTCPPacketOwners(nil) != nil {
			t.Fatal("non-Windows changed nil input")
		}
	}
}

func TestNativeOwnerAccepts16384EndpointBatch(t *testing.T) {
	packet := PacketObservation{Network: "tcp", LocalIP: "192.0.2.10", LocalPort: 51000, RemoteIP: "198.51.100.20", RemotePort: 443, CaptureTick: 100}
	packets := make([]PacketObservation, 16384)
	for i := range packets {
		packets[i] = packet
	}
	row := OwnerTCPRow{LocalIP: packet.LocalIP, LocalPort: packet.LocalPort, RemoteIP: packet.RemoteIP, RemotePort: packet.RemotePort, State: 5, PID: 4321, Creation: 100}
	clock := ownerTCPClock{Wall: 1000000000, Before: 300, After: 300, Frequency: 10000000}
	got := assignTCPPacketOwners(packets, []OwnerTCPRow{row}, clock, func(uint32, int64) (string, string) {
		return "browser.exe", `C:\browser.exe`
	})
	if len(got) != 16384 {
		t.Fatalf("maximum batch was truncated to %d packets", len(got))
	}
	for i, observation := range got {
		if observation.PID != 4321 || observation.OwnerEvidence != "tcp-lifetime" {
			t.Fatalf("maximum batch packet %d was not assigned: %+v", i, observation)
		}
		if !reflect.DeepEqual(packets[i], packet) {
			t.Fatalf("maximum batch input packet %d was mutated", i)
		}
	}
}
