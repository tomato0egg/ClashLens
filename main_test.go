package main

import (
	"encoding/json"
	"testing"
)

func TestDesktopHandshakeProvidesLoopbackEndpointAndSession(t *testing.T) {
	line, err := desktopHandshake("http://127.0.0.1:41027", "session-token")
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Endpoint string `json:"endpoint"`
		Token    string `json:"token"`
	}
	if err := json.Unmarshal(line, &got); err != nil {
		t.Fatalf("desktop bootstrap is not JSON: %s: %v", line, err)
	}
	if got.Endpoint != "http://127.0.0.1:41027" || got.Token != "session-token" {
		t.Fatalf("desktop bootstrap mismatch: %+v", got)
	}
}
