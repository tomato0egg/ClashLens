package main

import (
	"testing"
	"time"
)

func TestMergePacketFlowIntoExactSocketAndKeepCounters(t *testing.T) {
	sockets := []Socket{{Network: "tcp", LocalIP: "192.0.2.10", LocalPort: 51000, RemoteIP: "198.51.100.20", RemotePort: 443, PID: 55, Process: "browser.exe", State: "ESTABLISHED"}}
	flows := []PacketFlow{{Network: "tcp", LocalIP: "192.0.2.10", LocalPort: 51000, RemoteIP: "198.51.100.20", RemotePort: 443, Outbound: true, PID: 55, InterfaceName: "Wi-Fi", Packets: 3, Bytes: 300, Upload: 200, Download: 100, FirstSeen: time.Now(), LastSeen: time.Now()}}
	got := mergePacketFlows(sockets, flows, nil)
	if len(got) != 1 || !got[0].Captured || got[0].Bytes != 300 || got[0].Upload != 200 || got[0].Download != 100 || got[0].Interface != "Wi-Fi" || got[0].Confidence != "packet+socket" {
		t.Fatalf("packet counters were not attached to exact socket: %+v", got)
	}
}

func TestUnmatchedPacketFlowRemainsVisibleWithoutInventingProcess(t *testing.T) {
	flows := []PacketFlow{{Network: "udp", LocalIP: "192.0.2.10", LocalPort: 53000, RemoteIP: "198.51.100.53", RemotePort: 53, Outbound: true, InterfaceName: "Ethernet", Packets: 1, Bytes: 70, Upload: 70, FirstSeen: time.Now(), LastSeen: time.Now()}}
	got := mergePacketFlows(nil, flows, nil)
	if len(got) != 1 || got[0].PID != 0 || got[0].Process != "待识别应用" || got[0].RemoteIP != "198.51.100.53" || !got[0].Captured {
		t.Fatalf("captured flow should remain visible without false ownership: %+v", got)
	}
}

func TestInboundPacketsRemainVisibleWithInboundDirection(t *testing.T) {
	flows := []PacketFlow{{Network: "tcp", LocalIP: "192.0.2.10", LocalPort: 443, RemoteIP: "198.51.100.53", RemotePort: 53000, Outbound: false, Packets: 1, Bytes: 70}}
	flows[0].Direction = "inbound"
	if got := mergePacketFlows(nil, flows, nil); len(got) != 1 || got[0].Direction != "inbound" {
		t.Fatalf("inbound flow must remain visible with its real direction: %+v", got)
	}
}

func TestClosedFlowCannotMergeIntoReusedLiveSocket(t *testing.T) {
	now := time.Now()
	sockets := []Socket{{Network: "tcp", LocalIP: "192.0.2.10", LocalPort: 51000, RemoteIP: "198.51.100.20", RemotePort: 443, PID: 55, State: "ESTABLISHED", ProcessStartedAt: now.Add(-2 * time.Minute)}}
	flows := []PacketFlow{
		{Network: "tcp", LocalIP: "192.0.2.10", LocalPort: 51000, RemoteIP: "198.51.100.20", RemotePort: 443, PID: 55, FlowEpoch: 701, Outbound: true, Bytes: 25, LastSeen: now, FirstSeen: now},
		{Network: "tcp", LocalIP: "192.0.2.10", LocalPort: 51000, RemoteIP: "198.51.100.20", RemotePort: 443, PID: 55, FlowEpoch: 700, Outbound: true, Bytes: 100, Closed: true, LastSeen: now.Add(-time.Second), FirstSeen: now.Add(-time.Minute)},
	}
	got := mergePacketFlows(sockets, flows, nil)
	if len(got) != 2 || got[0].Bytes != 25 || got[0].FlowEpoch != 701 || got[1].Bytes != 100 || got[1].FlowEpoch != 700 {
		t.Fatalf("old endpoint counters contaminated the new endpoint: %+v", got)
	}
	rows := NewEngine().Update(now, nil, nil, got, false)
	if len(rows) != 2 || rows[0].ID == rows[1].ID {
		t.Fatalf("connection epochs collapsed in presentation: %+v", rows)
	}
}

func TestUnknownHistoricalPacketCannotInheritCurrentSocketOwner(t *testing.T) {
	now := time.Now()
	sockets := []Socket{{Network: "tcp", LocalIP: "192.0.2.10", LocalPort: 51000, RemoteIP: "198.51.100.20", RemotePort: 443, PID: 99, State: "ESTABLISHED"}}
	flows := []PacketFlow{{Network: "tcp", LocalIP: "192.0.2.10", LocalPort: 51000, RemoteIP: "198.51.100.20", RemotePort: 443, Outbound: true, Bytes: 100, FirstSeen: now.Add(-time.Minute), LastSeen: now.Add(-time.Minute)}}
	got := mergePacketFlows(sockets, flows, nil)
	if len(got) != 2 || got[1].PID != 0 || got[0].Captured {
		t.Fatalf("an owner unknown at capture time cannot be assigned to a reused socket: %+v", got)
	}
}

func TestEgressClassifierKeepsTunnelDistinctAndUnknownNamesQualified(t *testing.T) {
	if got := classifyEgress("Mihomo TUN", "198.51.100.53"); got != "observed-tunnel" {
		t.Fatalf("tunnel adapter misclassified: %q", got)
	}
	if got := classifyEgress("", "198.51.100.53"); got != "unknown" {
		t.Fatalf("missing interface must not be guessed direct: %q", got)
	}
	if got := classifyEgress("Ethernet", "198.51.100.53"); got != "observed-interface" {
		t.Fatalf("physical interface was presented as a confirmed route: %q", got)
	}
}

func TestLoopbackProxyProcessRemainsACandidate(t *testing.T) {
	flow := PacketFlow{Network: "tcp", LocalIP: "127.0.0.1", LocalPort: 52000, RemoteIP: "127.0.0.1", RemotePort: 1080, Outbound: true}
	sockets := []Socket{{Network: "tcp", LocalPort: 1080, Process: "proxy-service.exe", State: "LISTEN"}}
	kind, detail := classifyFlowEgress(flow, sockets)
	if kind != "local-proxy-candidate" || detail == "" {
		t.Fatalf("local service should be qualified as a candidate: %q %q", kind, detail)
	}
}

func TestUDPFlowDoesNotInferHistoricalOwnerFromCurrentEndpoint(t *testing.T) {
	flow := PacketFlow{Network: "udp", LocalIP: "192.0.2.10", LocalPort: 53000, RemoteIP: "198.51.100.53", RemotePort: 53, Outbound: true, LastSeen: time.Now()}
	oneOwner := []Socket{{Network: "udp", LocalIP: "0.0.0.0", LocalPort: 53000, PID: 44, Process: "dns-client.exe"}}
	got := mergePacketFlows(nil, []PacketFlow{flow}, nil)
	if len(got) != 1 || got[0].PID != 0 {
		t.Fatalf("without endpoint evidence the flow must remain unknown: %+v", got)
	}
	// UDP bindings lack endpoint creation time. A current binding cannot
	// identify who sent an earlier datagram, even if the port is unique now.
	got = mergePacketFlows(oneOwner, []PacketFlow{flow}, nil)
	if len(got) != 2 || got[len(got)-1].PID != 0 {
		t.Fatalf("current UDP endpoint must not reassign historical packets: %+v", got)
	}
	twoOwners := append(oneOwner, Socket{Network: "udp", LocalIP: "192.0.2.10", LocalPort: 53000, PID: 45})
	got = mergePacketFlows(twoOwners, []PacketFlow{flow}, nil)
	if len(got) != 3 || got[len(got)-1].PID != 0 {
		t.Fatalf("ambiguous UDP endpoint ownership must remain unknown: %+v", got)
	}
}

func TestExcludeMonitorIPCAndKeepOtherLoopbackApplications(t *testing.T) {
	rows := []Socket{
		{PID: 77, LocalIP: "127.0.0.1", LocalPort: 45000, RemoteIP: "127.0.0.1", RemotePort: 17891},
		{PID: 78, LocalIP: "127.0.0.1", LocalPort: 51000, RemoteIP: "127.0.0.1", RemotePort: 1080},
		{PID: 77, LocalIP: "192.0.2.10", LocalPort: 50000, RemoteIP: "198.51.100.1", RemotePort: 443},
	}
	got := excludeMonitorTraffic(rows, 77, 17891)
	if len(got) != 1 || got[0].PID != 78 {
		t.Fatalf("monitor control traffic was not isolated: %+v", got)
	}
}

func TestSilentPacketFlowIsIdleRatherThanConfirmedClosed(t *testing.T) {
	flow := PacketFlow{Network: "udp", LocalIP: "192.0.2.10", LocalPort: 53000, RemoteIP: "198.51.100.53", RemotePort: 53, Outbound: true, LastSeen: time.Now().Add(-time.Minute)}
	got := mergePacketFlows(nil, []PacketFlow{flow}, nil)
	if len(got) != 1 || got[0].State != "IDLE" {
		t.Fatalf("lack of packets cannot confirm connection closure: %+v", got)
	}
}

func TestUnclosedOldFlowCannotInheritDifferentExecutableAtReusedPID(t *testing.T) {
	now := time.Now()
	sockets := []Socket{{Network: "tcp", LocalIP: "192.0.2.10", LocalPort: 51000, RemoteIP: "198.51.100.20", RemotePort: 443, PID: 55, Process: "new.exe", Path: `C:\new.exe`, State: "ESTABLISHED"}}
	flows := []PacketFlow{{Network: "tcp", LocalIP: "192.0.2.10", LocalPort: 51000, RemoteIP: "198.51.100.20", RemotePort: 443, PID: 55, FlowEpoch: 700, Process: "old.exe", Path: `C:\old.exe`, Outbound: true, Upload: 999, FirstSeen: now.Add(-time.Minute), LastSeen: now.Add(-time.Minute)}}
	got := mergePacketFlows(sockets, flows, nil)
	if len(got) != 2 || got[0].Upload != 0 || got[1].Process != "old.exe" || got[1].Upload != 999 {
		t.Fatalf("old packet history adopted the new executable: %+v", got)
	}
}

func TestSameExecutableAtReusedPIDCannotAdoptEarlierFlow(t *testing.T) {
	now := time.Now()
	sockets := []Socket{{Network: "tcp", LocalIP: "192.0.2.10", LocalPort: 51000, RemoteIP: "198.51.100.20", RemotePort: 443, PID: 55, Process: "browser.exe", Path: `C:\browser.exe`, State: "ESTABLISHED", ProcessStartedAt: now}}
	flow := PacketFlow{Network: "tcp", LocalIP: "192.0.2.10", LocalPort: 51000, RemoteIP: "198.51.100.20", RemotePort: 443, PID: 55, FlowEpoch: 700, Process: "browser.exe", Path: `C:\browser.exe`, Outbound: true, Upload: 999, FirstSeen: now.Add(-time.Minute), LastSeen: now.Add(-time.Minute)}
	got := mergePacketFlows(sockets, []PacketFlow{flow}, nil)
	if len(got) != 2 || got[0].Upload != 0 || got[1].Upload != 999 {
		t.Fatalf("same executable reused a PID and adopted previous lifetime's flow: %+v", got)
	}
}

func TestNativeOnlyConnectionIdentifiesExactLocalListenerWithoutDriver(t *testing.T) {
	sockets := []Socket{
		{Network: "tcp", LocalIP: "127.0.0.1", LocalPort: 52000, RemoteIP: "127.0.0.1", RemotePort: 7897, State: "ESTABLISHED", PID: 123, Process: "Magpie.exe"},
		{Network: "tcp", LocalIP: "0.0.0.0", LocalPort: 7897, State: "LISTEN", PID: 456, Process: "verge-mihomo.exe"},
	}
	annotateNativeConnections(sockets, emptyEgressInventory())
	rows := NewEngine().Update(time.Now(), nil, nil, sockets, false)
	if len(rows) != 1 || rows[0].App != "Magpie.exe" || rows[0].Route.Kind != "local-proxy-candidate" || rows[0].Route.Interface != "本机入口 → verge-mihomo.exe :7897" {
		t.Fatalf("a real local listener should be shown even without packet capture: %+v", rows)
	}
}

func TestNativeInterfaceAddressIsNotClaimedAsObservedEgress(t *testing.T) {
	sockets := []Socket{{Network: "tcp", LocalIP: "192.0.2.10", LocalPort: 52000, RemoteIP: "198.51.100.1", RemotePort: 443, State: "ESTABLISHED", PID: 123, Process: "browser.exe"}}
	inventory := emptyEgressInventory()
	inventory.Interfaces = []EgressInterface{{Index: 3, Name: "Wi-Fi", Up: true, Addresses: []string{"192.0.2.10/24"}}}
	annotateNativeConnections(sockets, inventory)
	rows := NewEngine().Update(time.Now(), nil, nil, sockets, false)
	if len(rows) != 1 || rows[0].Route.Kind != "direction-unknown" || rows[0].Route.Interface != "本地地址属于 Wi-Fi" {
		t.Fatalf("source address should identify an interface without claiming a packet was observed there: %+v", rows)
	}
}
