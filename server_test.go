package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestMonitorRequiresSessionAndNeverExportsAPISecret(t *testing.T) {
	m := NewMonitor(true)
	m.poll()
	h := NewHandler(m, "session-test")
	r := httptest.NewRequest("GET", "http://127.0.0.1:17891/api/snapshot", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatalf("unauthenticated access accepted: %d", w.Code)
	}
	r = httptest.NewRequest("GET", "http://127.0.0.1:17891/api/snapshot", nil)
	r.Header.Set("X-ClashLens-Token", "session-test")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var data ViewSnapshot
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &data) != nil || !data.Demo || len(data.Rows) == 0 {
		t.Fatalf("authenticated demo snapshot unavailable: %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(strings.ToLower(w.Body.String()), "secret") {
		t.Fatal("snapshot exports credential fields")
	}
}

func TestMonitorBlocksForeignOriginMutations(t *testing.T) {
	h := NewHandler(NewMonitor(false), "session-test")
	r := httptest.NewRequest("POST", "http://127.0.0.1:17891/api/connect", strings.NewReader(`{"endpoint":"http://127.0.0.1:9097","secret":"x"}`))
	r.Header.Set("X-ClashLens-Token", "session-test")
	r.Header.Set("Origin", "https://foreign.example")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatalf("foreign Origin accepted: %d", w.Code)
	}
}

func TestHandlerDoesNotServeBrowserPages(t *testing.T) {
	h := NewHandler(NewMonitor(false), "session-test")
	r := httptest.NewRequest("GET", "http://127.0.0.1:17891/", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusNotFound {
		t.Fatalf("API-only core must not expose a browser interface: %d", w.Code)
	}
}

func TestNormalMonitorStartsWithEmptyLiveRowsAndCaptureStatus(t *testing.T) {
	m := NewMonitor(false)
	v := m.Snapshot()
	if v.Demo || v.Rows == nil || len(v.Rows) != 0 {
		t.Fatalf("normal startup must contain no fabricated rows: %+v", v)
	}
	if v.Capture.State != "starting" && v.Capture.State != "unavailable" {
		t.Fatalf("capture state must truthfully describe startup: %+v", v.Capture)
	}
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var data map[string]json.RawMessage
	if err := json.Unmarshal(b, &data); err != nil {
		t.Fatal(err)
	}
	if _, ok := data["capture"]; !ok {
		t.Fatalf("snapshot missing live capture status: %s", b)
	}
}

func TestConnectionChangeResetsHistoryFromPreviousCore(t *testing.T) {
	m := newMonitorWithoutHostConnections()
	m.mu.Lock()
	m.engine.Update(time.Now(), &ClashSnapshot{Connections: []ClashConnection{{ID: "old", Chains: []string{"US01"}}}}, nil,
		[]Socket{{Network: "tcp", LocalIP: "192.0.2.10", LocalPort: 51000, RemoteIP: "198.51.100.20", RemotePort: 443, PID: 55, Captured: true, State: "CLOSED", ObservedAt: time.Now()}}, true)
	m.mu.Unlock()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/connections":
			w.Write([]byte(`{"connections":[]}`))
		case "/proxies":
			w.Write([]byte(`{"proxies":{}}`))
		case "/version":
			w.Write([]byte(`{"version":"test"}`))
		}
	}))
	defer s.Close()
	if err := m.Connect(t.Context(), s.URL, "hidden-test-credential"); err != nil {
		t.Fatal(err)
	}
	v := m.Snapshot()
	if len(v.Rows) != 1 || v.Rows[0].Source != "capture" {
		t.Fatalf("switching the optional controller must discard its rows but retain system history: %+v", v.Rows)
	}
	b, _ := json.Marshal(v)
	if strings.Contains(string(b), "hidden-test-credential") {
		t.Fatal("secret exported")
	}
}

func newMonitorWithoutHostConnections() *Monitor {
	m := NewMonitor(false)
	m.collectNative = func() ([]Socket, NativeStatus) { return nil, NativeStatus{} }
	return m
}
