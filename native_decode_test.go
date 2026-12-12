package main

import (
	"encoding/binary"
	"testing"
)

func TestNativeStatusDistinguishesCompletePartialAndUnavailable(t *testing.T) {
	complete := summarizeNativeStatus(4, 4, 0, nil)
	if complete.State != "complete" || !complete.Supported {
		t.Fatalf("all native tables should be complete: %+v", complete)
	}
	partial := summarizeNativeStatus(4, 3, 0, []string{"IPv6 UDP failed"})
	if partial.State != "partial" || !partial.Supported || partial.Message == "" {
		t.Fatalf("one failed native table should be visibly partial: %+v", partial)
	}
	limited := summarizeNativeStatus(4, 4, 2, nil)
	if limited.State != "partial" || !limited.Supported || limited.Limited != 2 {
		t.Fatalf("unreadable process paths should lower native confidence: %+v", limited)
	}
	unavailable := summarizeNativeStatus(4, 0, 0, []string{"IPv4 TCP failed", "IPv4 UDP failed", "IPv6 TCP failed", "IPv6 UDP failed"})
	if unavailable.State != "unavailable" || unavailable.Supported || unavailable.Message == "" {
		t.Fatalf("all native tables failing should be unavailable: %+v", unavailable)
	}
}

func TestWindowsTCP4TableDecodesNetworkPortOrderAndPID(t *testing.T) {
	b := make([]byte, 28)
	binary.LittleEndian.PutUint32(b, 1)
	r := b[4:]
	binary.LittleEndian.PutUint32(r, 5)
	copy(r[4:8], []byte{127, 0, 0, 1})
	copy(r[8:10], []byte{0xc3, 0x50})
	copy(r[12:16], []byte{1, 1, 1, 1})
	copy(r[16:18], []byte{1, 0xbb})
	binary.LittleEndian.PutUint32(r[20:], 4321)
	s, err := decodeTable(b, 2, false)
	if err != nil || len(s) != 1 || s[0].LocalPort != 50000 || s[0].RemotePort != 443 || s[0].PID != 4321 || s[0].RemoteIP != "1.1.1.1" || s[0].State != "ESTABLISHED" {
		t.Fatalf("wrong Windows TCP decode: %+v %v", s, err)
	}
}

func TestWindowsTCP6AndUDPTableLayouts(t *testing.T) {
	b := make([]byte, 60)
	binary.LittleEndian.PutUint32(b, 1)
	r := b[4:]
	r[15] = 1
	copy(r[20:22], []byte{0x27, 0x11})
	r[39] = 1
	copy(r[44:46], []byte{0x1e, 0xd9})
	binary.LittleEndian.PutUint32(r[48:], 5)
	binary.LittleEndian.PutUint32(r[52:], 90)
	s, err := decodeTable(b, 23, false)
	if err != nil || len(s) != 1 || s[0].LocalIP != "::1" || s[0].LocalPort != 10001 || s[0].RemotePort != 7897 || s[0].PID != 90 {
		t.Fatalf("TCP6: %+v %v", s, err)
	}
	u := make([]byte, 16)
	binary.LittleEndian.PutUint32(u, 1)
	copy(u[4:8], []byte{0, 0, 0, 0})
	copy(u[8:10], []byte{0x14, 0xe9})
	binary.LittleEndian.PutUint32(u[12:], 42)
	s, err = decodeTable(u, 2, true)
	if err != nil || len(s) != 1 || s[0].Network != "udp" || s[0].LocalPort != 5353 || s[0].PID != 42 || s[0].RemoteIP != "" {
		t.Fatalf("UDP4 must not invent destinations: %+v %v", s, err)
	}
}

func TestWindowsTableRejectsTruncation(t *testing.T) {
	for _, b := range [][]byte{nil, {1, 0, 0, 0}, {255, 255, 255, 255}} {
		if _, err := decodeTable(b, 2, false); err == nil {
			t.Fatal("truncated table accepted")
		}
	}
}
