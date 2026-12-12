package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestClientReadsObservedConnectionsAndAcceptsBothPortEncodings(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer local-secret" {
			t.Error("missing authorization")
		}
		switch r.URL.Path {
		case "/version":
			w.Write([]byte(`{"version":"v1.19.21"}`))
		case "/connections":
			w.Write([]byte(`{"connections":[{"id":"one","metadata":{"network":"tcp","sourcePort":"52000","destinationPort":443,"host":"api.example.com"},"chains":["US01","Default"],"upload":15,"download":90}]}`))
		case "/proxies":
			w.Write([]byte(`{"proxies":{"US01":{"type":"Vless"}}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer s.Close()
	c, err := NewClashClient(s.URL, "local-secret")
	if err != nil {
		t.Fatal(err)
	}
	snap, proxies, version, err := c.Fetch(context.Background())
	if err != nil || version != "v1.19.21" || len(snap.Connections) != 1 || snap.Connections[0].Metadata.DestinationPort != "443" || proxies["US01"].Type != "Vless" {
		t.Fatalf("REST contract failed: %+v %+v %q %v", snap, proxies, version, err)
	}
}

func TestClientRefusesNonLocalEndpointsAndDoesNotFollowRedirects(t *testing.T) {
	for _, s := range []string{"http://example.com:9090", "http://127.0.0.1.evil.test", "http://user:pass@localhost:9090", "ftp://localhost:9090", "http://localhost:9090/path", "http://localhost:9090?token=x"} {
		if _, err := NewClashClient(s, "secret"); err == nil {
			t.Fatalf("accepted unsafe API address: %q", s)
		}
	}
	received := false
	dst := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { received = true }))
	defer dst.Close()
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, dst.URL, http.StatusFound) }))
	defer src.Close()
	c, _ := NewClashClient(src.URL, "never-forward-this")
	_, _, _, err := c.Fetch(context.Background())
	if err == nil || received {
		t.Fatalf("redirect leaked a request: %v, received=%v", err, received)
	}
}

func TestClientReportsAuthErrorWithoutEchoingSecretOrResponseBody(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(401)
		w.Write([]byte("private-secret echoed"))
	}))
	defer s.Close()
	c, _ := NewClashClient(s.URL, "private-secret")
	_, _, _, err := c.Fetch(context.Background())
	if err == nil || strings.Contains(err.Error(), "private-secret") || !strings.Contains(err.Error(), "401") {
		t.Fatalf("unsafe or missing auth error: %v", err)
	}
}

func TestPortRejectsFractionAndOutOfRange(t *testing.T) {
	for _, s := range []string{"1.2", "70000", "\"-1\"", "true"} {
		var p Port
		if json.Unmarshal([]byte(s), &p) == nil {
			t.Errorf("accepted invalid port: %s", s)
		}
	}
}
