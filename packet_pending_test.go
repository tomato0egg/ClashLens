package main

import (
	"testing"
	"time"
)

func TestQueuedPacketUsesFlowOwnerDeliveredAfterNetworkPacket(t *testing.T) {
	now := time.Now()
	packet := PacketObservation{Network: "tcp", LocalIP: "192.0.2.10", LocalPort: 50000, RemoteIP: "198.51.100.1", RemotePort: 443, Outbound: true, CaptureTick: 200, Timestamp: now, Bytes: 100}
	pending := NewPendingPackets(150*time.Millisecond, 4000)
	owners := NewFlowOwners()
	if !pending.Add(packet, false, now) {
		t.Fatal("packet was not queued")
	}
	if ready := pending.Drain(now.Add(100*time.Millisecond), owners, nil); len(ready) != 0 {
		t.Fatal("packet was resolved before FLOW queue had a chance")
	}
	flow := packet
	flow.PID, flow.FlowEpoch, flow.CaptureTick, flow.Process, flow.Path = 42, 900, 100, "browser.exe", `C:\browser.exe`
	owners.Set(flow)
	ready := pending.Drain(now.Add(200*time.Millisecond), owners, nil)
	if len(ready) != 1 || ready[0].PID != 42 || ready[0].Process != "browser.exe" || ready[0].Timestamp != now || ready[0].Bytes != 100 {
		t.Fatalf("late FLOW did not identify the originally captured packet: %+v", ready)
	}
}

func TestClosedOwnerCanResolveAlreadyQueuedEarlierPacketsButNotNewOnes(t *testing.T) {
	now := time.Now()
	packet := PacketObservation{Network: "tcp", LocalIP: "192.0.2.10", LocalPort: 50000, RemoteIP: "198.51.100.1", RemotePort: 443, Outbound: true, CaptureTick: 200, Timestamp: now, Bytes: 100}
	owners := NewFlowOwners()
	flow := packet
	flow.PID, flow.FlowEpoch, flow.CaptureTick = 42, 900, 100
	owners.Set(flow)
	flow.CaptureTick = 300
	owners.Delete(flow)
	pending := NewPendingPackets(time.Millisecond, 5)
	pending.Add(packet, false, now)
	ready := pending.Drain(now.Add(2*time.Millisecond), owners, nil)
	if len(ready) != 1 || ready[0].PID != 42 {
		t.Fatalf("packet captured before deletion lost its known process: %+v", ready)
	}
	packet.CaptureTick = 400
	pending.Add(packet, false, now)
	ready = pending.Drain(now.Add(2*time.Millisecond), owners, nil)
	if len(ready) != 1 || ready[0].PID != 0 {
		t.Fatalf("packet captured after deletion inherited old owner: %+v", ready)
	}
}

func TestPendingPacketsNeverReassignAlreadyAggregatedUnknownHistory(t *testing.T) {
	now := time.Now()
	packet := PacketObservation{Network: "tcp", LocalIP: "192.0.2.10", LocalPort: 50000, RemoteIP: "198.51.100.1", RemotePort: 443, Outbound: true, CaptureTick: 200, Timestamp: now, Bytes: 100}
	owners := NewFlowOwners()
	pending := NewPendingPackets(time.Millisecond, 5)
	aggregator := NewFlowAggregator(time.Minute)
	pending.Add(packet, false, now)
	for _, ready := range pending.Drain(now.Add(2*time.Millisecond), owners, nil) {
		aggregator.Add(ready)
	}
	flow := packet
	flow.PID, flow.FlowEpoch, flow.CaptureTick = 42, 900, 100
	owners.Set(flow)
	rows := aggregator.Snapshot(now, nil)
	if len(rows) != 1 || rows[0].PID != 0 || rows[0].Bytes != 100 {
		t.Fatal("an event received later changed historical unassociated bytes")
	}
}
