package main

import (
	"sync"
	"time"
)

type pendingPacket struct {
	packet   PacketObservation
	loopback bool
	readyAt  time.Time
}

// PendingPackets briefly retains only decoded metadata so independent
// WinDivert NETWORK/FLOW receiver scheduling cannot lose the process owner.
// Once a packet has been drained, future owners never rewrite its history.
type PendingPackets struct {
	mu    sync.Mutex
	delay time.Duration
	limit int
	queue []pendingPacket
}

func NewPendingPackets(delay time.Duration, limit int) *PendingPackets {
	return &PendingPackets{delay: delay, limit: max(1, limit)}
}

func (p *PendingPackets) Add(packet PacketObservation, loopback bool, now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.queue) >= p.limit {
		return false
	}
	p.queue = append(p.queue, pendingPacket{packet: packet, loopback: loopback, readyAt: now.Add(p.delay)})
	return true
}

func (p *PendingPackets) Drain(now time.Time, owners *FlowOwners, fallback func([]PacketObservation) []PacketObservation) []PacketObservation {
	p.mu.Lock()
	count := 0
	for count < len(p.queue) && !p.queue[count].readyAt.After(now) {
		count++
	}
	ready := append([]pendingPacket(nil), p.queue[:count]...)
	p.queue = append(p.queue[:0], p.queue[count:]...)
	p.mu.Unlock()
	observations := make([]PacketObservation, 0, len(ready))
	for _, queued := range ready {
		observations = append(observations, owners.Observe(queued.packet, queued.loopback)...)
	}
	if fallback != nil {
		observations = fallback(observations)
	}
	return observations
}
