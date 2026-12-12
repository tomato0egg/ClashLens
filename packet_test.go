package main

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

func TestParsePacketIPv4TCP(t *testing.T) {
	packet := make([]byte, 20+20)
	packet[0] = 0x45
	packet[2], packet[3] = 0, byte(len(packet))
	packet[9] = 6
	copy(packet[12:16], netip.MustParseAddr("192.0.2.10").AsSlice())
	copy(packet[16:20], netip.MustParseAddr("198.51.100.20").AsSlice())
	binary.BigEndian.PutUint16(packet[20:22], 51000)
	binary.BigEndian.PutUint16(packet[22:24], 443)

	got, ok := parseIPPacket(packet, true, 7)
	if !ok || got.Network != "tcp" || got.LocalIP != "192.0.2.10" || got.RemoteIP != "198.51.100.20" || got.LocalPort != 51000 || got.RemotePort != 443 || got.InterfaceIndex != 7 {
		t.Fatalf("unexpected TCP observation: %+v, %v", got, ok)
	}
}

func TestParsePacketIPv6UDP(t *testing.T) {
	packet := make([]byte, 40+8)
	packet[0] = 0x60
	packet[4], packet[5] = 0, byte(8)
	packet[6] = 17
	copy(packet[8:24], netip.MustParseAddr("2001:db8::10").AsSlice())
	copy(packet[24:40], netip.MustParseAddr("2001:db8::20").AsSlice())
	binary.BigEndian.PutUint16(packet[40:42], 53000)
	binary.BigEndian.PutUint16(packet[42:44], 53)

	got, ok := parseIPPacket(packet, false, 9)
	if !ok || got.Network != "udp" || got.LocalIP != "2001:db8::20" || got.RemoteIP != "2001:db8::10" || got.LocalPort != 53 || got.RemotePort != 53000 || got.Outbound {
		t.Fatalf("unexpected UDP observation: %+v, %v", got, ok)
	}
}

func TestParseInboundPacketNormalizesToOutboundFlowTuple(t *testing.T) {
	makePacket := func(outbound bool) PacketObservation {
		packet := make([]byte, 20+8)
		packet[0] = 0x45
		packet[2], packet[3] = 0, byte(len(packet))
		packet[9] = 17
		client := netip.MustParseAddr("192.0.2.10").AsSlice()
		server := netip.MustParseAddr("198.51.100.53").AsSlice()
		if outbound {
			copy(packet[12:16], client)
			copy(packet[16:20], server)
			binary.BigEndian.PutUint16(packet[20:22], 53000)
			binary.BigEndian.PutUint16(packet[22:24], 53)
		} else {
			copy(packet[12:16], server)
			copy(packet[16:20], client)
			binary.BigEndian.PutUint16(packet[20:22], 53)
			binary.BigEndian.PutUint16(packet[22:24], 53000)
		}
		got, ok := parseIPPacket(packet, outbound, 2)
		if !ok {
			t.Fatal("packet was not parsed")
		}
		return got
	}
	out, in := makePacket(true), makePacket(false)
	if packetFlowKey(out) != packetFlowKey(in) || out.LocalPort != 53000 || in.LocalPort != 53000 {
		t.Fatalf("directions did not normalize to one flow: out=%+v in=%+v", out, in)
	}
}

func TestParsePacketRejectsMalformedOrUnsupportedPackets(t *testing.T) {
	if _, ok := parseIPPacket([]byte{0x45, 0, 0}, true, 0); ok {
		t.Fatal("truncated packet accepted")
	}
	packet := make([]byte, 20)
	packet[0] = 0x45
	packet[9] = 1
	if _, ok := parseIPPacket(packet, true, 0); ok {
		t.Fatal("ICMP packet should not become a socket flow")
	}
}

func TestFlowAggregatorAccumulatesWithoutPayload(t *testing.T) {
	now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	agg := NewFlowAggregator(10 * time.Minute)
	first := PacketObservation{Network: "tcp", LocalIP: "192.0.2.10", LocalPort: 51000, RemoteIP: "198.51.100.20", RemotePort: 443, Outbound: true, InterfaceIndex: 4, Bytes: 100, Timestamp: now}
	second := first
	second.Bytes = 250
	second.Timestamp = now.Add(time.Second)
	agg.Add(first)
	agg.Add(second)
	flows := agg.Snapshot(now.Add(2*time.Second), nil)
	if len(flows) != 1 || flows[0].Packets != 2 || flows[0].Bytes != 350 || flows[0].Upload != 350 || flows[0].Download != 0 {
		t.Fatalf("unexpected aggregate: %+v", flows)
	}
	if flows[0].Network != "tcp" || flows[0].InterfaceIndex != 4 || !flows[0].Outbound {
		t.Fatalf("aggregate lost metadata: %+v", flows[0])
	}
}

func TestFlowAggregatorExpiresInactiveRows(t *testing.T) {
	now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	agg := NewFlowAggregator(time.Second)
	agg.Add(PacketObservation{Network: "udp", LocalIP: "192.0.2.10", LocalPort: 53000, RemoteIP: "198.51.100.53", RemotePort: 53, Timestamp: now, Bytes: 70})
	if got := agg.Snapshot(now.Add(2*time.Second), nil); len(got) != 0 {
		t.Fatalf("expired flow retained: %+v", got)
	}
}

func TestFlowAggregatorKeepsReusedTupleEpochsSeparate(t *testing.T) {
	now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	flow := PacketObservation{Network: "tcp", LocalIP: "192.0.2.10", LocalPort: 51000, RemoteIP: "198.51.100.20", RemotePort: 443, Outbound: true, PID: 55, FlowEpoch: 700, Bytes: 100, Timestamp: now}
	agg := NewFlowAggregator(10 * time.Minute)
	agg.Add(flow)
	agg.Close(flow)
	flow.FlowEpoch = 701
	flow.Timestamp = now.Add(time.Second)
	flow.Bytes = 25
	agg.Add(flow)
	flows := agg.Snapshot(now.Add(2*time.Second), nil)
	if len(flows) != 2 {
		t.Fatalf("reused tuple epochs were merged: %+v", flows)
	}
	closed, active := 0, 0
	for _, item := range flows {
		if item.Closed {
			closed++
		} else {
			active++
		}
	}
	if closed != 1 || active != 1 {
		t.Fatalf("flow close state did not remain epoch-specific: %+v", flows)
	}
}

func TestFlowOwnersAssociatePacketWithProcessWithoutGuessing(t *testing.T) {
	owners := NewFlowOwners()
	flow := PacketObservation{Network: "tcp", LocalIP: "192.0.2.10", LocalPort: 51000, RemoteIP: "198.51.100.20", RemotePort: 443, Outbound: true, PID: 321}
	owners.Set(flow)
	packet := flow
	packet.Outbound = false
	packet.PID = 0
	if got, ok := owners.Lookup(packet); !ok || got != 321 {
		t.Fatalf("packet owner not matched: %d %v", got, ok)
	}
	packet.RemotePort++
	if _, ok := owners.Lookup(packet); ok {
		t.Fatal("different tuple must not inherit process identity")
	}
	owners.Delete(flow)
	if pid, ok := owners.Lookup(flow); !ok || pid != 321 {
		t.Fatal("closed flow owner must remain available for captured history")
	}
	if _, ok := owners.LookupLive(flow); ok {
		t.Fatal("closed owner must not be used for later captured packets")
	}
	owners.Set(flow)
	if pid, ok := owners.LookupLive(flow); !ok || pid != 321 {
		t.Fatal("new establishment should create a live owner epoch")
	}
	oldEpoch := flow
	oldEpoch.FlowEpoch = 8
	newEpoch := flow
	newEpoch.FlowEpoch = 9
	owners.Set(oldEpoch)
	owners.Set(newEpoch)
	owners.Delete(oldEpoch)
	if pid, ok := owners.LookupLive(newEpoch); !ok || pid != 321 {
		t.Fatal("late close event from a reused tuple must not close its new owner")
	}
}

func TestDecodeWinDivertFlowMapsPIDAndNetworkTuple(t *testing.T) {
	data := make([]byte, 64)
	binary.LittleEndian.PutUint64(data[:8], 987654)
	binary.LittleEndian.PutUint32(data[16:20], 4321)
	local := netip.MustParseAddr("192.0.2.1").As16()
	remote := netip.MustParseAddr("198.51.100.2").As16()
	for i := 0; i < 16; i++ {
		data[20+i] = local[15-i]
		data[36+i] = remote[15-i]
	}
	binary.LittleEndian.PutUint16(data[52:54], 51001)
	binary.LittleEndian.PutUint16(data[54:56], 443)
	data[56] = 6
	got, ok := decodeWinDivertFlowData((1 << 17), data)
	if !ok || got.PID != 4321 || got.FlowEpoch != 987654 || got.Network != "tcp" || got.LocalIP != "192.0.2.1" || got.RemoteIP != "198.51.100.2" || got.LocalPort != 51001 || got.RemotePort != 443 || !got.Outbound {
		t.Fatalf("unexpected flow owner observation: %+v, %v", got, ok)
	}
}

func TestParseIPv6PacketWithExtensionHeader(t *testing.T) {
	packet := make([]byte, 40+8+20)
	packet[0] = 0x60
	packet[4], packet[5] = 0, byte(len(packet)-40)
	packet[6] = 0
	copy(packet[8:24], netip.MustParseAddr("2001:db8::10").AsSlice())
	copy(packet[24:40], netip.MustParseAddr("2001:db8::20").AsSlice())
	packet[40] = 6
	packet[41] = 0
	binary.BigEndian.PutUint16(packet[48:50], 50100)
	binary.BigEndian.PutUint16(packet[50:52], 443)
	got, ok := parseIPPacket(packet, true, 1)
	if !ok || got.Network != "tcp" || got.LocalIP != "2001:db8::10" || got.RemoteIP != "2001:db8::20" || got.LocalPort != 50100 {
		t.Fatalf("IPv6 extension header wasn't decoded: %+v, %v", got, ok)
	}
}

func TestFlowOwnerRejectsPacketsCapturedBeforeItsEndpoint(t *testing.T) {
	owners := NewFlowOwners()
	flow := PacketObservation{Network: "tcp", LocalIP: "192.0.2.10", LocalPort: 51000, RemoteIP: "198.51.100.20", RemotePort: 443, PID: 55, FlowEpoch: 701, CaptureTick: 200}
	owners.Set(flow)
	packet := flow
	packet.CaptureTick = 100
	if _, _, ok := owners.LookupLiveFlow(packet); ok {
		t.Fatal("queued packet from an older endpoint inherited a new PID")
	}
}

func TestFlowOwnerCapacityDegradesToUnknownInsteadOfGrowingWithoutBound(t *testing.T) {
	owners := NewFlowOwners()
	owners.limit = 2
	flow := PacketObservation{Network: "udp", LocalIP: "192.0.2.10", LocalPort: 51000, RemoteIP: "198.51.100.20", RemotePort: 443, PID: 55}
	owners.Set(flow)
	for port := uint16(51001); port <= 51002; port++ {
		item := flow
		item.LocalPort = port
		owners.Set(item)
	}
	if len(owners.owners) != 2 {
		t.Fatalf("flow owner cache is unbounded: %d", len(owners.owners))
	}
	if _, ok := owners.LookupLive(flow); ok {
		t.Fatal("evicted ownership must stay unknown")
	}
}

func TestTCPHandshakeDistinguishesServerReplyFromOutgoingConnection(t *testing.T) {
	packet := make([]byte, 40)
	packet[0], packet[9] = 0x45, 6
	binary.BigEndian.PutUint16(packet[2:4], 40)
	copy(packet[12:16], netip.MustParseAddr("192.0.2.10").AsSlice())
	copy(packet[16:20], netip.MustParseAddr("198.51.100.20").AsSlice())
	binary.BigEndian.PutUint16(packet[20:22], 443)
	binary.BigEndian.PutUint16(packet[22:24], 51000)
	packet[32], packet[33] = 0x50, 0x12 // TCP SYN + ACK sent by this server.
	got, ok := parseIPPacket(packet, true, 2)
	if !ok || got.Direction != "inbound" {
		t.Fatalf("an outgoing response is not an outgoing connection: %+v", got)
	}
}

func TestLoopbackResponseCountsAsClientDownloadWithConfirmedFlowOwner(t *testing.T) {
	owners := NewFlowOwners()
	client := PacketObservation{Network: "tcp", LocalIP: "127.0.0.1", LocalPort: 51000, RemoteIP: "127.0.0.1", RemotePort: 1080, PID: 55, FlowEpoch: 700, Outbound: true, CaptureTick: 100, Process: "browser.exe"}
	server := client
	server.LocalPort, server.RemotePort = 1080, 51000
	server.PID, server.FlowEpoch, server.Outbound, server.Process = 66, 701, false, "proxy.exe"
	owners.Set(client)
	owners.Set(server)
	packet := server
	packet.PID, packet.FlowEpoch, packet.Process = 0, 0, ""
	packet.Outbound, packet.Bytes, packet.CaptureTick = true, 100, 200
	got := owners.Observe(packet, true)
	if len(got) != 2 || got[0].PID != 66 || got[0].Direction != "inbound" || got[1].PID != 55 || got[1].Outbound || got[1].Direction != "outbound" {
		t.Fatalf("loopback response was not associated with both real endpoints: %+v", got)
	}
}

func TestIPv6TupleKeysNeverCollideAtAddressPortBoundaries(t *testing.T) {
	first := PacketObservation{Network: "tcp", LocalIP: "2001:db8::1", LocalPort: 80, RemoteIP: "2001:2001:4860::8888", RemotePort: 443, PID: 11}
	second := PacketObservation{Network: "tcp", LocalIP: "2001:db8::1:80", LocalPort: 2001, RemoteIP: "2001:4860::8888", RemotePort: 443, PID: 22}
	owners := NewFlowOwners()
	owners.Set(first)
	owners.Set(second)
	pid, ok := owners.LookupLive(first)
	if !ok || pid != 11 {
		t.Fatalf("different IPv6 tuples share an owner key: pid=%d known=%v", pid, ok)
	}
	agg := NewFlowAggregator(time.Minute)
	agg.Add(first)
	agg.Add(second)
	if got := agg.Snapshot(time.Now(), nil); len(got) != 2 {
		t.Fatalf("different IPv6 tuples collapsed: %+v", got)
	}
}

func TestFullFlowHistoryKeepsNewTrafficAndReportsEviction(t *testing.T) {
	now := time.Now()
	agg := NewFlowAggregator(time.Minute)
	agg.maxRows = 2
	flow := PacketObservation{Network: "udp", LocalIP: "192.0.2.10", LocalPort: 51000, RemoteIP: "198.51.100.53", RemotePort: 53, FlowEpoch: 1, Timestamp: now}
	agg.Add(flow)
	agg.Close(flow)
	flow.FlowEpoch, flow.LocalPort = 2, 51001
	agg.Add(flow)
	agg.Close(flow)
	flow.FlowEpoch, flow.LocalPort, flow.Timestamp = 3, 51002, now.Add(time.Second)
	agg.Add(flow)
	rows := agg.Snapshot(now.Add(time.Second), nil)
	found := false
	for _, row := range rows {
		found = found || row.LocalPort == 51002
	}
	if !found || len(rows) != 2 || agg.Evicted() != 1 {
		t.Fatalf("new traffic lost behind a full historical cache: found=%v rows=%+v", found, rows)
	}
}
