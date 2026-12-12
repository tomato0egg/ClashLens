package main

import (
	"strings"
	"testing"
	"time"
)

func TestActualRouteUsesObservedChainInsteadOfGroupSelection(t *testing.T) {
	p := map[string]ProxyInfo{"US01": {Type: "Vless"}, "JP01": {Type: "Trojan"}, "选择组": {Type: "Selector", Now: "JP01"}, "DIRECT": {Type: "Direct"}}
	got := routeOf([]string{"US01", "选择组"}, p)
	if got.Kind != "proxy" || got.Node != "US01" || got.Protocol != "Vless" {
		t.Fatalf("observed US01 must survive a later selection change: %+v", got)
	}
	got = routeOf([]string{"MY-DIRECT-US", "选择组"}, p)
	if got.Kind != "proxy" {
		t.Fatalf("node name containing DIRECT is not direct: %+v", got)
	}
	if got = routeOf([]string{"DIRECT", "选择组"}, p); got.Kind != "direct" {
		t.Fatalf("direct adapter missing: %+v", got)
	}
	if got = routeOf(nil, p); got.Kind != "unknown" {
		t.Fatalf("missing chain cannot establish direct: %+v", got)
	}
}

func TestCompatibleOutboundIsNotConfirmedAsProxy(t *testing.T) {
	proxies := map[string]ProxyInfo{"Compatible": {Type: "Compatible"}}
	got := routeOf([]string{"Compatible"}, proxies)
	if got.Kind != "unknown" || got.Node != "" || got.Protocol != "" {
		t.Fatalf("compatible outbound cannot prove a proxy route: %+v", got)
	}
}

func TestWindowsPathCompletesClashProcessIdentity(t *testing.T) {
	e := NewEngine()
	now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	snap := &ClashSnapshot{Connections: []ClashConnection{
		{ID: "one", Metadata: Metadata{Process: "browser.exe", Network: "tcp", SourceIP: "127.0.0.1", SourcePort: "51001", DestinationIP: "1.1.1.1", DestinationPort: "443"}, Chains: []string{"DIRECT"}},
		{ID: "two", Metadata: Metadata{Process: "browser.exe", Network: "tcp", SourceIP: "127.0.0.1", SourcePort: "51002", DestinationIP: "1.1.1.1", DestinationPort: "443"}, Chains: []string{"DIRECT"}},
	}}
	sockets := []Socket{
		{Network: "tcp", LocalIP: "127.0.0.1", LocalPort: 51001, RemoteIP: "1.1.1.1", RemotePort: 443, PID: 101, Process: "browser.exe", Path: `C:\Apps\One\browser.exe`, State: "ESTABLISHED"},
		{Network: "tcp", LocalIP: "127.0.0.1", LocalPort: 51002, RemoteIP: "1.1.1.1", RemotePort: 443, PID: 202, Process: "browser.exe", Path: `D:\Apps\Two\browser.exe`, State: "ESTABLISHED"},
	}
	rows := e.Update(now, snap, nil, sockets, true)
	if len(rows) != 2 {
		t.Fatalf("same-name processes must remain separate: %+v", rows)
	}
	paths := map[string]bool{}
	for _, row := range rows {
		paths[row.ProcessPath] = true
		if row.ProcessPath == "" || row.AppKey != strings.ToLower(row.ProcessPath) {
			t.Fatalf("Windows path was not merged into Clash identity: %+v", row)
		}
	}
	if !paths[`C:\Apps\One\browser.exe`] || !paths[`D:\Apps\Two\browser.exe`] {
		t.Fatalf("both Windows process paths must be retained: %+v", paths)
	}
}

func TestProcessCorrelationUsesDestinationAndRefusesAmbiguousOwners(t *testing.T) {
	m := Metadata{Network: "tcp", SourceIP: "127.0.0.1", SourcePort: "51000", DestinationIP: "1.1.1.1", DestinationPort: "443", InboundPort: "7897"}
	sockets := []Socket{
		{Network: "tcp", LocalIP: "127.0.0.1", LocalPort: 51000, RemoteIP: "127.0.0.1", RemotePort: 7897, PID: 100, Process: "Magpie.exe", Path: `C:\Apps\Magpie.exe`},
		{Network: "tcp", LocalIP: "127.0.0.1", LocalPort: 51000, RemoteIP: "9.9.9.9", RemotePort: 443, PID: 200, Process: "Other.exe"},
	}
	owner, ok := ownerOf(m, sockets)
	if !ok || owner.PID != 100 {
		t.Fatalf("proxy inbound tuple should match Magpie: %+v %v", owner, ok)
	}
	sockets = append(sockets, Socket{Network: "tcp", LocalIP: "127.0.0.1", LocalPort: 51000, RemoteIP: "127.0.0.1", RemotePort: 7897, PID: 300, Process: "Ambiguous.exe"})
	if _, ok = ownerOf(m, sockets); ok {
		t.Fatal("ambiguous PID must not be guessed")
	}
}

func TestUnmatchedSystemConnectionIsUnknownAndClosedRecordsExpire(t *testing.T) {
	e := NewEngine()
	now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	sockets := []Socket{{Network: "tcp", LocalIP: "192.168.1.2", LocalPort: 50000, RemoteIP: "8.8.8.8", RemotePort: 443, PID: 300, Process: "Other.exe", State: "ESTABLISHED"}}
	rows := e.Update(now, &ClashSnapshot{}, nil, sockets, true)
	if len(rows) != 1 || rows[0].Route.Kind != "direction-unknown" {
		t.Fatalf("unmatched OS socket is not proof of direct: %+v", rows)
	}
	rows = e.Update(now.Add(time.Second), &ClashSnapshot{}, nil, nil, true)
	if len(rows) != 1 || rows[0].Active {
		t.Fatal("closed connection history was lost")
	}
	rows = e.Update(now.Add(11*time.Minute), &ClashSnapshot{}, nil, nil, true)
	if len(rows) != 0 {
		t.Fatal("expired history retained")
	}
}

func TestCaptureRateUsesPollIntervalInsteadOfLastPacketTime(t *testing.T) {
	e := NewEngine()
	now := time.Now()
	s := Socket{Network: "tcp", LocalIP: "192.0.2.10", LocalPort: 51000, RemoteIP: "198.51.100.20", RemotePort: 443, PID: 55, Captured: true, State: "ESTABLISHED", Upload: 100, ObservedAt: now.Add(-10 * time.Second)}
	e.Update(now, nil, nil, []Socket{s}, false)
	s.Upload = 300
	s.ObservedAt = now.Add(time.Second)
	rows := e.Update(now.Add(time.Second), nil, nil, []Socket{s}, false)
	if len(rows) != 1 || rows[0].UploadSpeed != 200 {
		t.Fatalf("200 bytes over a one-second sample must be 200 B/s: %+v", rows)
	}
}

func TestFailedClashPollKeepsRowsStaleInsteadOfClosingThem(t *testing.T) {
	e := NewEngine()
	now := time.Now()
	snap := &ClashSnapshot{Connections: []ClashConnection{{ID: "x", Metadata: Metadata{Process: "Magpie.exe", Network: "tcp", Host: "api.example.com"}, Chains: []string{"US01"}}}}
	e.Update(now, snap, nil, nil, true)
	rows := e.Update(now.Add(time.Second), nil, nil, nil, false)
	if len(rows) != 1 || !rows[0].Stale || !rows[0].Active || rows[0].Route.Kind != "proxy" {
		t.Fatalf("API failure must not invent new routing facts: %+v", rows)
	}
}

func TestClashUDPHistoryNeverMigratesToLaterPortOwner(t *testing.T) {
	now := time.Now()
	snap := &ClashSnapshot{Connections: []ClashConnection{{ID: "old-udp", Start: now.Add(-time.Minute).Format(time.RFC3339Nano), Metadata: Metadata{Network: "udp", SourceIP: "192.0.2.10", SourcePort: "53000", DestinationIP: "198.51.100.53", DestinationPort: "53"}, Upload: 999}}}
	e := NewEngine()
	old := Socket{Network: "udp", LocalIP: "0.0.0.0", LocalPort: 53000, PID: 11, Process: "old.exe", Path: `C:\old.exe`}
	rows := e.Update(now, snap, nil, []Socket{old}, true)
	if len(rows) != 1 || rows[0].PID != 0 {
		t.Fatalf("current UDP port binding cannot identify an earlier Clash datagram: %+v", rows)
	}
	newOwner := old
	newOwner.PID, newOwner.Process, newOwner.Path = 22, "new.exe", `C:\new.exe`
	rows = e.Update(now.Add(time.Second), snap, nil, []Socket{newOwner}, true)
	if len(rows) != 1 || rows[0].PID != 0 || rows[0].App == "new.exe" || rows[0].Upload != 999 {
		t.Fatalf("Clash history migrated after port reuse: %+v", rows)
	}
}

func TestClashTCPKeepsItsFirstCorrelatedApplication(t *testing.T) {
	now := time.Now()
	snap := &ClashSnapshot{Connections: []ClashConnection{{ID: "old-tcp", Metadata: Metadata{Network: "tcp", SourceIP: "192.0.2.10", SourcePort: "51000", DestinationIP: "198.51.100.20", DestinationPort: "443"}, Upload: 999}}}
	e := NewEngine()
	s := Socket{Network: "tcp", LocalIP: "192.0.2.10", LocalPort: 51000, RemoteIP: "198.51.100.20", RemotePort: 443, PID: 11, Process: "old.exe", Path: `C:\old.exe`, State: "ESTABLISHED"}
	e.Update(now, snap, nil, []Socket{s}, true)
	s.PID, s.Process, s.Path = 22, "new.exe", `C:\new.exe`
	rows := e.Update(now.Add(time.Second), snap, nil, []Socket{s}, true)
	for _, row := range rows {
		if row.Source == "clash" && (row.PID != 11 || row.App != "old.exe") {
			t.Fatalf("same Clash ID must not migrate to a later tuple owner: %+v", row)
		}
	}
}

func TestClashWithoutInboundPortCorrelatesExactSourceToKnownProxyListener(t *testing.T) {
	metadata := Metadata{Network: "tcp", Type: "HTTP", SourceIP: "127.0.0.1", SourcePort: "51000", DestinationIP: "198.51.100.20", DestinationPort: "443"}
	sockets := []Socket{
		{Network: "tcp", LocalIP: "127.0.0.1", LocalPort: 51000, RemoteIP: "127.0.0.1", RemotePort: 7897, PID: 10, Process: "Magpie.exe", State: "ESTABLISHED"},
		{Network: "tcp", LocalIP: "127.0.0.1", LocalPort: 7897, PID: 20, Process: "verge-mihomo.exe", State: "LISTEN"},
	}
	if owner, ok := ownerOf(metadata, sockets); !ok || owner.PID != 10 {
		t.Fatalf("older Mihomo metadata should match the real proxy listener without inboundPort: %+v %v", owner, ok)
	}
	sockets[1].Process = "unrelated-local-web-server.exe"
	if _, ok := ownerOf(metadata, sockets); ok {
		t.Fatal("unrelated listener guessed as a proxy")
	}
	metadata.Type = "TUN"
	sockets[1].Process = "verge-mihomo.exe"
	if _, ok := ownerOf(metadata, sockets); ok {
		t.Fatal("TUN traffic guessed to belong to an unrelated loopback connection")
	}
}
