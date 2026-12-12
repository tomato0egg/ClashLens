package main

import (
	"errors"
	"testing"
	"time"
)

func transportFixture(t *testing.T) (*Monitor, *controllerRuntime, Socket, Socket) {
	t.Helper()
	m := NewMonitor(false)
	client, _ := NewClashClient("http://127.0.0.1:9097", "")
	runtime := &controllerRuntime{client: client, engine: NewEngine()}
	m.controllers[client.endpoint] = runtime
	listener := Socket{Network: "tcp", LocalIP: "127.0.0.1", LocalPort: 9097, PID: 66, Process: "verge-mihomo.exe", State: "LISTEN"}
	upstream := Socket{Network: "tcp", LocalIP: "192.0.2.10", LocalPort: 51000, RemoteIP: "203.0.113.5", RemotePort: 443, PID: 66, Process: "verge-mihomo.exe", Path: `C:\Mihomo\verge-mihomo.exe`, State: "ESTABLISHED"}
	return m, runtime, listener, upstream
}
func TestFallbackPIDReuseDoesNotInheritTransport(t *testing.T) {
	now := time.Now()
	m, runtime, listener, upstream := transportFixture(t)
	rows, _, _ := m.applyControllerResults(now, []controllerResult{{controller: runtime, snapshot: &ClashSnapshot{}}}, []Socket{listener, upstream})
	if len(rows) != 1 || rows[0].TransportRole != "proxy-core" {
		t.Fatal(rows)
	}
	// The native PID-table fallback provides neither FlowEpoch nor FirstSeen.
	m.applyControllerResults(now.Add(time.Second), []controllerResult{{controller: runtime, snapshot: &ClashSnapshot{}}}, nil)
	browser := upstream
	browser.Process = "browser.exe"
	browser.Path = `C:\Apps\browser.exe`
	browser.ProcessStartedAt = now.Add(2 * time.Second)
	rows, _, _ = m.applyControllerResults(now.Add(3*time.Second), []controllerResult{{controller: runtime, snapshot: &ClashSnapshot{}}}, []Socket{browser})
	for _, row := range rows {
		if row.Active {
			t.Logf("new process: app=%q path=%q role=%q firstSeen=%v", row.App, row.ProcessPath, row.TransportRole, row.FirstSeen)
			if row.TransportRole != "" {
				t.Error("unrelated browser inherited the old core role despite an incompatible executable and later process start")
			}
		}
	}
}
func TestCapturePromotionKeepsKnownCoreRoleOnTimeout(t *testing.T) {
	now := time.Now()
	m, runtime, listener, upstream := transportFixture(t)
	upstream.FirstSeen = now.Add(-time.Minute)
	upstream.ProcessStartedAt = now.Add(-time.Hour)
	rows, _, _ := m.applyControllerResults(now, []controllerResult{{controller: runtime, snapshot: &ClashSnapshot{}}}, []Socket{listener, upstream})
	if len(rows) != 1 || rows[0].TransportRole != "proxy-core" {
		t.Fatal(rows)
	}
	flow := PacketFlow{Network: upstream.Network, LocalIP: upstream.LocalIP, LocalPort: upstream.LocalPort, RemoteIP: upstream.RemoteIP, RemotePort: upstream.RemotePort, PID: upstream.PID, Process: upstream.Process, Path: upstream.Path, FlowEpoch: 123, FirstSeen: now.Add(time.Second), LastSeen: now.Add(time.Second), Upload: 100, Direction: "outbound"}
	merged := mergePacketFlows([]Socket{upstream}, []PacketFlow{flow}, nil)
	if len(merged) != 1 || !merged[0].Captured || merged[0].FirstSeen != upstream.FirstSeen {
		t.Fatal(merged)
	}
	rows, _, _ = m.applyControllerResults(now.Add(time.Second), []controllerResult{{controller: runtime, err: errors.New("controller timeout")}}, merged)
	for _, row := range rows {
		if row.Active {
			t.Logf("same proven native socket after capture merge: source=%q role=%q id=%q", row.Source, row.TransportRole, row.ID)
			if row.TransportRole != "proxy-core" {
				t.Error("the same native socket's core transport classification was lost when capture supplied a flow epoch")
			}
		}
	}
}

func TestOldPacketFlowDoesNotMergeIntoANewerSocketOfTheSameProcess(t *testing.T) {
	now := time.Now()
	socket := Socket{Network: "tcp", LocalIP: "192.0.2.10", LocalPort: 51000, RemoteIP: "198.51.100.20", RemotePort: 443, PID: 55, Process: "browser.exe", Path: `C:\Apps\browser.exe`, State: "ESTABLISHED", FirstSeen: now.Add(-time.Second), ProcessStartedAt: now.Add(-time.Hour)}
	flow := PacketFlow{Network: socket.Network, LocalIP: socket.LocalIP, LocalPort: socket.LocalPort, RemoteIP: socket.RemoteIP, RemotePort: socket.RemotePort, PID: socket.PID, Process: socket.Process, Path: socket.Path, FlowEpoch: 123, FirstSeen: now.Add(-time.Minute), LastSeen: now.Add(-time.Second), Upload: 999}
	rows := mergePacketFlows([]Socket{socket}, []PacketFlow{flow}, nil)
	if len(rows) != 2 || rows[0].Captured || rows[0].Upload != 0 || rows[1].Upload != 999 {
		t.Fatalf("TCP creation time must prevent earlier same-process packets entering a reused socket: %+v", rows)
	}
}
