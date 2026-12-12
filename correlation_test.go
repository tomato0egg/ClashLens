package main

import (
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestControllerFullProcessPathIsAnApplicationPath(t *testing.T) {
	snap := &ClashSnapshot{Connections: []ClashConnection{{ID: "full-process", Metadata: Metadata{Process: `C:\Apps\Magpie\Magpie.exe`}}}}
	rows := NewEngine().Update(time.Now(), snap, nil, nil, true)
	if len(rows) != 1 || rows[0].App != "Magpie.exe" || rows[0].ProcessPath != `C:\Apps\Magpie\Magpie.exe` || rows[0].AppKey != `c:\apps\magpie\magpie.exe` {
		t.Fatalf("a controller's full process path must not be displayed as an unknown executable: %+v", rows)
	}
}

func TestControllerIdentityUsesCanonicalWindowsExecutablePath(t *testing.T) {
	snap := &ClashSnapshot{Connections: []ClashConnection{{ID: "canonical", Metadata: Metadata{Process: "browser.exe", ProcessPath: `\\?\C:\Apps\Browser\browser.exe`}}}}
	rows := NewEngine().Update(time.Now(), snap, nil, nil, true)
	if len(rows) != 1 || rows[0].ProcessPath != `C:\Apps\Browser\browser.exe` || rows[0].AppKey != `c:\apps\browser\browser.exe` {
		t.Fatalf("Win32 extended path prefixes split one executable into multiple applications: %+v", rows)
	}
}

func TestLateTCPIdentityRequiresConnectionToPredateControllerRecord(t *testing.T) {
	now := time.Now()
	start := now.Add(-10 * time.Second)
	snap := &ClashSnapshot{Connections: []ClashConnection{{ID: "late", Start: start.Format(time.RFC3339Nano), Metadata: Metadata{Network: "tcp", SourceIP: "192.0.2.10", SourcePort: "51000", DestinationIP: "198.51.100.20", DestinationPort: "443"}, Upload: 900}}}
	for _, test := range []struct {
		name    string
		created time.Time
		wantPID uint32
	}{
		{"same connection", start.Add(-time.Second), 55},
		{"reused tuple", start.Add(time.Second), 0},
		{"missing creation evidence", time.Time{}, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			e := NewEngine()
			e.Update(now, snap, nil, nil, true)
			s := Socket{Network: "tcp", LocalIP: "192.0.2.10", LocalPort: 51000, RemoteIP: "198.51.100.20", RemotePort: 443, PID: 55, Process: "Magpie.exe", Path: `C:\Apps\Magpie.exe`, State: "ESTABLISHED", FirstSeen: test.created, ProcessStartedAt: now.Add(-time.Hour)}
			rows := e.Update(now.Add(time.Second), snap, nil, []Socket{s}, true)
			found := false
			for _, row := range rows {
				if row.Source == "clash" {
					found = true
				}
				if row.Source == "clash" && (row.PID != test.wantPID || row.Upload != 900) {
					t.Fatalf("late identity must use connection lifetime without losing controller counters: %+v", row)
				}
			}
			if !found {
				t.Fatal("controller connection disappeared")
			}
		})
	}
}

func TestControllerRetainsAndRelatesBothLocalTransportEndpoints(t *testing.T) {
	now := time.Now()
	client := Socket{Network: "tcp", LocalIP: "127.0.0.1", LocalPort: 51000, RemoteIP: "127.0.0.1", RemotePort: 7897, PID: 55, Process: "Magpie.exe", Path: `C:\Apps\Magpie.exe`, State: "ESTABLISHED", FirstSeen: now.Add(-time.Minute), ProcessStartedAt: now.Add(-time.Hour)}
	server := Socket{Network: "tcp", LocalIP: "127.0.0.1", LocalPort: 7897, RemoteIP: "127.0.0.1", RemotePort: 51000, PID: 66, Process: "verge-mihomo.exe", State: "ESTABLISHED", FirstSeen: client.FirstSeen, ProcessStartedAt: client.ProcessStartedAt}
	unrelated := client
	unrelated.LocalPort, unrelated.RemotePort = 52000, 9000
	upstream := server
	upstream.LocalIP, upstream.LocalPort, upstream.RemoteIP, upstream.RemotePort = "192.0.2.10", 53000, "203.0.113.5", 443
	m := NewMonitor(false)
	c, _ := NewClashClient("http://127.0.0.1:9097", "")
	runtime := &controllerRuntime{client: c, engine: NewEngine()}
	m.controllers[c.endpoint] = runtime
	metadata := Metadata{Network: "tcp", Type: "HTTP", SourceIP: "127.0.0.1", SourcePort: "51000", InboundPort: "7897", Host: "api.example.com", DestinationIP: "198.51.100.20", DestinationPort: "443"}
	snapshot := &ClashSnapshot{Connections: []ClashConnection{
		{ID: "request-one", Start: now.Add(-10 * time.Second).Format(time.RFC3339Nano), Metadata: metadata, Chains: []string{"US01"}, Download: 123},
		{ID: "request-two", Start: now.Add(-5 * time.Second).Format(time.RFC3339Nano), Metadata: metadata, Chains: []string{"US01"}, Download: 456},
	}}
	sockets := []Socket{client, server, unrelated, upstream}
	rows, _, _ := m.applyControllerResults(now, []controllerResult{{controller: runtime, snapshot: snapshot}}, sockets)
	if len(rows) != 6 {
		t.Fatalf("two logical visits and four raw endpoints must remain inspectable: %+v", rows)
	}
	for _, row := range rows {
		if row.Source == "clash" {
			continue
		}
		encoded, _ := json.Marshal(row)
		var contract struct {
			Related []string `json:"relatedConnectionIds"`
		}
		if err := json.Unmarshal(encoded, &contract); err != nil {
			t.Fatal(err)
		}
		if row.ID == socketID(client) || row.ID == socketID(server) {
			if len(contract.Related) != 2 {
				t.Fatalf("both halves must refer to the two logical requests: %+v", row)
			}
		} else if len(contract.Related) != 0 {
			t.Fatalf("an unrelated local service or proxy upstream was assigned to a browser visit: %+v", row)
		}
		if row.Route.Kind == "proxy" || len(row.Route.Chains) != 0 {
			t.Fatalf("raw endpoint acquired an invented proxy chain: %+v", row)
		}
	}
}

func TestSamePIDDoesNotMakeDistinctTransportLifetimesUnambiguous(t *testing.T) {
	metadata := Metadata{Network: "tcp", Type: "HTTP", SourceIP: "127.0.0.1", SourcePort: "51000", InboundPort: "7897"}
	a := Socket{Network: "tcp", LocalIP: "127.0.0.1", LocalPort: 51000, RemoteIP: "127.0.0.1", RemotePort: 7897, State: "CAPTURED", PID: 55, FlowEpoch: 1}
	b := a
	b.FlowEpoch = 2
	if _, ok := ownerOf(metadata, []Socket{a, b}); ok {
		t.Fatal("two transport lifetimes were treated as one just because their PID agrees")
	}
}

func TestProxyCoreRoleRequiresAnActualControllerListener(t *testing.T) {
	now := time.Now()
	m := NewMonitor(false)
	client, _ := NewClashClient("http://127.0.0.1:9097", "")
	runtime := &controllerRuntime{client: client, engine: NewEngine()}
	m.controllers[client.endpoint] = runtime
	listener := Socket{Network: "tcp", LocalIP: "127.0.0.1", LocalPort: 9097, PID: 66, Process: "verge-mihomo.exe", State: "LISTEN"}
	upstream := Socket{Network: "tcp", LocalIP: "192.0.2.10", LocalPort: 51000, RemoteIP: "203.0.113.5", RemotePort: 443, PID: 66, Process: "verge-mihomo.exe", State: "ESTABLISHED"}
	unrelated := upstream
	unrelated.PID, unrelated.Process, unrelated.LocalPort = 77, "other-app.exe", 52000
	rows, _, _ := m.applyControllerResults(now, []controllerResult{{controller: runtime, snapshot: &ClashSnapshot{}}}, []Socket{listener, upstream, unrelated})
	if len(rows) != 2 {
		t.Fatalf("unexpected actual endpoints: %+v", rows)
	}
	for _, row := range rows {
		if row.PID == 66 && row.TransportRole != "proxy-core" {
			t.Fatalf("confirmed core transport was not distinguished: %+v", row)
		}
		if row.PID == 77 && row.TransportRole != "" {
			t.Fatalf("ordinary app was hidden as proxy transport: %+v", row)
		}
	}
}

func TestPathUnavailableApplicationsDoNotMergeByExecutableName(t *testing.T) {
	sockets := []Socket{
		{Network: "tcp", LocalIP: "192.0.2.10", LocalPort: 51000, RemoteIP: "198.51.100.20", RemotePort: 443, PID: 55, Process: "browser.exe", State: "ESTABLISHED"},
		{Network: "tcp", LocalIP: "192.0.2.10", LocalPort: 52000, RemoteIP: "198.51.100.21", RemotePort: 443, PID: 66, Process: "browser.exe", State: "ESTABLISHED"},
	}
	rows := NewEngine().Update(time.Now(), nil, nil, sockets, false)
	if len(rows) != 2 || rows[0].AppKey == rows[1].AppKey {
		t.Fatalf("same-name processes without an executable path were incorrectly merged: %+v", rows)
	}
}

func TestCapturedPIDWithoutImageIsNotAnIdentifiedApplication(t *testing.T) {
	socket := Socket{Network: "tcp", LocalIP: "192.0.2.10", LocalPort: 51000, RemoteIP: "198.51.100.20", RemotePort: 443, PID: 55, State: "CAPTURED", Captured: true}
	rows := NewEngine().Update(time.Now(), nil, nil, []Socket{socket}, false)
	if len(rows) != 1 || rows[0].Identification != "pid-only" {
		t.Fatalf("a numeric PID with no process image must not count as an identified application: %+v", rows)
	}
}

func TestRetainedProxyTransportKeepsEvidenceDuringControllerFailure(t *testing.T) {
	now := time.Now()
	m := NewMonitor(false)
	client, _ := NewClashClient("http://127.0.0.1:9097", "")
	runtime := &controllerRuntime{client: client, engine: NewEngine()}
	m.controllers[client.endpoint] = runtime
	listener := Socket{Network: "tcp", LocalIP: "127.0.0.1", LocalPort: 9097, PID: 66, Process: "verge-mihomo.exe", State: "LISTEN"}
	upstream := Socket{Network: "tcp", LocalIP: "192.0.2.10", LocalPort: 51000, RemoteIP: "203.0.113.5", RemotePort: 443, PID: 66, Process: "verge-mihomo.exe", State: "ESTABLISHED", FirstSeen: now.Add(-time.Minute)}
	m.applyControllerResults(now, []controllerResult{{controller: runtime, snapshot: &ClashSnapshot{}}}, []Socket{listener, upstream})
	rows, _, _ := m.applyControllerResults(now.Add(time.Second), []controllerResult{{controller: runtime, err: errors.New("fixture timeout")}}, []Socket{upstream})
	if len(rows) != 1 || rows[0].TransportRole != "proxy-core" {
		t.Fatalf("a transient timeout lost established transport evidence: %+v", rows)
	}
	// The same PID and tuple can later identify a new connection. Established
	// classifications must not cross a different TCP creation timestamp.
	upstream.FirstSeen = now.Add(2 * time.Second)
	rows, _, _ = m.applyControllerResults(now.Add(3*time.Second), []controllerResult{{controller: runtime, err: errors.New("fixture timeout")}}, []Socket{upstream})
	active := 0
	for _, row := range rows {
		if row.Active {
			active++
			if row.TransportRole != "" {
				t.Fatalf("transport evidence leaked into a reused TCP tuple: %+v", row)
			}
		}
	}
	if active != 1 {
		t.Fatalf("expected one actual live socket, got %+v", rows)
	}
}

func TestCompletedLogicalVisitKeepsRelatedTransportHistory(t *testing.T) {
	now := time.Now()
	m := NewMonitor(false)
	client, _ := NewClashClient("http://127.0.0.1:9097", "")
	runtime := &controllerRuntime{client: client, engine: NewEngine()}
	m.controllers[client.endpoint] = runtime
	socket := Socket{Network: "tcp", LocalIP: "192.0.2.10", LocalPort: 51000, RemoteIP: "198.51.100.20", RemotePort: 443, PID: 55, Process: "browser.exe", Path: `C:\browser.exe`, State: "ESTABLISHED", FirstSeen: now.Add(-time.Minute), ProcessStartedAt: now.Add(-time.Hour)}
	snapshot := &ClashSnapshot{Connections: []ClashConnection{{ID: "tun-visit", Start: now.Add(-10 * time.Second).Format(time.RFC3339Nano), Metadata: Metadata{Network: "tcp", Type: "TUN", SourceIP: "192.0.2.10", SourcePort: "51000", DestinationIP: "198.51.100.20", DestinationPort: "443"}}}}
	m.applyControllerResults(now, []controllerResult{{controller: runtime, snapshot: snapshot}}, []Socket{socket})
	rows, _, _ := m.applyControllerResults(now.Add(time.Second), []controllerResult{{controller: runtime, snapshot: &ClashSnapshot{}}}, nil)
	if len(rows) != 2 {
		t.Fatalf("both logical visit and raw history must remain: %+v", rows)
	}
	for _, row := range rows {
		if row.Source != "clash" && (row.Active || row.TransportRole != "controller-transport" || len(row.RelatedConnectionIDs) != 1) {
			t.Fatalf("completed transport lost its established logical relationship: %+v", row)
		}
	}
}

func TestConflictingControllerProcessNameDoesNotAdoptSocketApplication(t *testing.T) {
	snap := &ClashSnapshot{Connections: []ClashConnection{{ID: "different-process", Metadata: Metadata{Network: "tcp", SourceIP: "192.0.2.10", SourcePort: "51000", DestinationIP: "198.51.100.20", DestinationPort: "443", Process: "Magpie.exe"}}}}
	s := Socket{Network: "tcp", LocalIP: "192.0.2.10", LocalPort: 51000, RemoteIP: "198.51.100.20", RemotePort: 443, PID: 66, Process: "other.exe", Path: `C:\Apps\other.exe`, State: "ESTABLISHED"}
	for _, row := range NewEngine().Update(time.Now(), snap, nil, []Socket{s}, true) {
		if row.Source == "clash" && (row.App != "Magpie.exe" || row.ProcessPath != "" || row.PID != 0) {
			t.Fatalf("socket metadata overwrote conflicting controller process identity: %+v", row)
		}
	}
}
