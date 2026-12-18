package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDiscoveryDoesNotReportProxyListenersAsBrokenControllers(t *testing.T) {
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer proxy.Close()
	api := controllerFixture(t, "Actual-Node", "")
	m := newMonitorWithoutHostConnections()
	m.discover = func([]Socket) []ControllerCandidate {
		return []ControllerCandidate{
			{Endpoint: proxy.URL, Source: "listener:verge-mihomo.exe"},
			{Endpoint: api.URL, Source: "config:clash-verge.yaml"},
		}
	}
	m.scanControllers(t.Context())
	m.poll()
	v := m.Snapshot()
	if len(v.Controllers) != 1 || v.Controllers[0].Endpoint != api.URL || v.Controllers[0].State != "connected" {
		t.Fatalf("unverified proxy listeners must not be listed as failed controllers: %+v", v.Controllers)
	}
}

func TestDiscoveryPreservesConfiguredFailuresAndPreviouslyVerifiedControllers(t *testing.T) {
	api := controllerFixture(t, "Actual-Node", "")
	m := newMonitorWithoutHostConnections()
	source := "listener:verge-mihomo.exe"
	m.discover = func([]Socket) []ControllerCandidate {
		return []ControllerCandidate{{Endpoint: api.URL, Source: source}}
	}
	m.scanControllers(t.Context())
	m.poll()
	api.Close()
	m.scanControllers(t.Context())
	m.poll()
	if v := m.Snapshot(); len(v.Controllers) != 1 || v.Controllers[0].State != "unavailable" {
		t.Fatalf("a previously verified controller must retain its failure diagnostics: %+v", v.Controllers)
	}
	m = newMonitorWithoutHostConnections()
	source = "config:clash-verge.yaml"
	m.discover = func([]Socket) []ControllerCandidate {
		return []ControllerCandidate{{Endpoint: api.URL, Source: source}}
	}
	m.scanControllers(t.Context())
	if v := m.Snapshot(); len(v.Controllers) != 1 || v.Controllers[0].State != "unavailable" {
		t.Fatalf("configured controller failures must remain actionable: %+v", v.Controllers)
	}
}

func controllerFixture(t *testing.T, node, secret string) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if secret != "" && r.Header.Get("Authorization") != "Bearer "+secret {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/version":
			json.NewEncoder(w).Encode(map[string]any{"meta": true, "version": "fixture-1"})
		case "/connections":
			json.NewEncoder(w).Encode(ClashSnapshot{Connections: []ClashConnection{{ID: "same-id-in-two-cores", Metadata: Metadata{Process: "browser.exe", Network: "tcp", Host: "api.example.com"}, Chains: []string{node}, Upload: 25}}})
		case "/proxies":
			json.NewEncoder(w).Encode(map[string]any{"proxies": map[string]ProxyInfo{node: {Type: "Trojan"}}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func TestAutomaticDiscoveryConnectsTwoControllersWithoutLeakingCredentials(t *testing.T) {
	a := controllerFixture(t, "Node-A", "credential-A")
	b := controllerFixture(t, "Node-B", "credential-B")
	m := newMonitorWithoutHostConnections()
	m.discover = func([]Socket) []ControllerCandidate {
		return []ControllerCandidate{
			{Endpoint: a.URL, Source: "fixture-config-a", Secret: "credential-A"},
			{Endpoint: b.URL, Source: "fixture-config-b", Secret: "credential-B"},
		}
	}
	m.scanControllers(t.Context())
	m.poll()
	v := m.Snapshot()
	if !v.Connected || len(v.Controllers) != 2 || len(v.Rows) != 2 {
		t.Fatalf("automatic startup did not collect both actual controllers: %+v", v)
	}
	nodes := map[string]bool{}
	ids := map[string]bool{}
	for _, row := range v.Rows {
		nodes[row.Route.Node] = true
		ids[row.ID] = true
		if row.Controller == "" || row.Source != "clash" {
			t.Fatalf("controller evidence absent: %+v", row)
		}
	}
	if len(ids) != 2 || !nodes["Node-A"] || !nodes["Node-B"] {
		t.Fatalf("connection IDs or routes from separate controllers collided: %+v", v.Rows)
	}
	encoded, _ := json.Marshal(v)
	for _, secret := range []string{"credential-A", "credential-B"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatal("controller credential leaked into UI snapshot")
		}
	}
}

func TestDiscoveryReportsAuthenticationInsteadOfInventingNodes(t *testing.T) {
	s := controllerFixture(t, "Private-Node", "correct-secret")
	m := newMonitorWithoutHostConnections()
	m.discover = func([]Socket) []ControllerCandidate {
		return []ControllerCandidate{{Endpoint: s.URL, Source: "fixture-config"}}
	}
	m.scanControllers(t.Context())
	m.poll()
	v := m.Snapshot()
	if v.Connected || len(v.Rows) != 0 || len(v.Controllers) != 1 || v.Controllers[0].State != "auth-required" {
		t.Fatalf("protected controller must report credentials needed without fabricated data: %+v", v)
	}
}

func TestOneUnavailableControllerDoesNotInvalidateOtherController(t *testing.T) {
	a := controllerFixture(t, "Node-A", "")
	b := controllerFixture(t, "Node-B", "")
	m := newMonitorWithoutHostConnections()
	m.discover = func([]Socket) []ControllerCandidate {
		return []ControllerCandidate{{Endpoint: a.URL, Source: "fixture-a"}, {Endpoint: b.URL, Source: "fixture-b"}}
	}
	m.scanControllers(t.Context())
	m.poll()
	a.Close()
	m.poll()
	v := m.Snapshot()
	var aStale, bFresh bool
	for _, row := range v.Rows {
		if row.Route.Node == "Node-A" {
			aStale = row.Stale
		}
		if row.Route.Node == "Node-B" {
			bFresh = !row.Stale
		}
	}
	if !v.Connected || !aStale || !bFresh {
		t.Fatalf("controllers must retain independent health and histories: %+v", v.Rows)
	}
}

func TestDiscoveryRejectsUnrelatedJSONService(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":true}`))
	}))
	defer s.Close()
	m := newMonitorWithoutHostConnections()
	m.discover = func([]Socket) []ControllerCandidate {
		return []ControllerCandidate{{Endpoint: s.URL, Source: "fixture-service"}}
	}
	m.scanControllers(t.Context())
	m.poll()
	if v := m.Snapshot(); v.Connected || len(v.Rows) != 0 {
		t.Fatalf("unrelated local service accepted as a controller: %+v", v)
	}
}
