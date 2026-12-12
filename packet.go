package main

import (
	"container/list"
	"encoding/binary"
	"fmt"
	"net/netip"
	"sort"
	"sync"
	"time"
)

type PacketObservation struct {
	Network        string
	LocalIP        string
	LocalPort      uint16
	RemoteIP       string
	RemotePort     uint16
	Outbound       bool
	InterfaceIndex uint32
	Bytes          int
	PID            uint32
	FlowEpoch      uint64
	CaptureTick    int64
	Direction      string
	Process        string
	Path           string
	OwnerEvidence  string
	Timestamp      time.Time
}

type PacketFlow struct {
	ID             string    `json:"id"`
	Network        string    `json:"network"`
	LocalIP        string    `json:"localIP"`
	LocalPort      uint16    `json:"localPort"`
	RemoteIP       string    `json:"remoteIP"`
	RemotePort     uint16    `json:"remotePort"`
	Outbound       bool      `json:"outbound"`
	InterfaceIndex uint32    `json:"interfaceIndex"`
	InterfaceName  string    `json:"interfaceName"`
	Packets        int64     `json:"packets"`
	Bytes          int64     `json:"bytes"`
	Upload         int64     `json:"upload"`
	Download       int64     `json:"download"`
	PID            uint32    `json:"pid"`
	FlowEpoch      uint64    `json:"flowEpoch"`
	Direction      string    `json:"direction"`
	Closed         bool      `json:"closed"`
	Process        string    `json:"process"`
	Path           string    `json:"path"`
	OwnerEvidence  string    `json:"ownerEvidence"`
	FirstSeen      time.Time `json:"firstSeen"`
	LastSeen       time.Time `json:"lastSeen"`
}

func parseIPPacket(packet []byte, outbound bool, interfaceIndex uint32) (PacketObservation, bool) {
	if len(packet) < 1 {
		return PacketObservation{}, false
	}
	version := packet[0] >> 4
	var network string
	var source, destination netip.Addr
	var transport []byte
	switch version {
	case 4:
		if len(packet) < 20 || packet[0]&0x0f < 5 {
			return PacketObservation{}, false
		}
		if binary.BigEndian.Uint16(packet[6:8])&0x1fff != 0 {
			return PacketObservation{}, false
		}
		headerLength := int(packet[0]&0x0f) * 4
		if len(packet) < headerLength {
			return PacketObservation{}, false
		}
		protocol := packet[9]
		if protocol != 6 && protocol != 17 {
			return PacketObservation{}, false
		}
		var ok bool
		source, ok = netip.AddrFromSlice(packet[12:16])
		if !ok {
			return PacketObservation{}, false
		}
		destination, ok = netip.AddrFromSlice(packet[16:20])
		if !ok {
			return PacketObservation{}, false
		}
		network = mapProtocol(protocol)
		transport = packet[headerLength:]
	case 6:
		if len(packet) < 40 {
			return PacketObservation{}, false
		}
		var ok bool
		source, ok = netip.AddrFromSlice(packet[8:24])
		if !ok {
			return PacketObservation{}, false
		}
		destination, ok = netip.AddrFromSlice(packet[24:40])
		if !ok {
			return PacketObservation{}, false
		}
		nextHeader := packet[6]
		offset := 40
		for extensions := 0; extensions < 8; extensions++ {
			switch nextHeader {
			case 6, 17:
				network = mapProtocol(nextHeader)
				transport = packet[offset:]
				extensions = 8
			case 0, 43, 60, 135:
				if len(packet) < offset+2 {
					return PacketObservation{}, false
				}
				nextHeader = packet[offset]
				offset += (int(packet[offset+1]) + 1) * 8
			case 44:
				if len(packet) < offset+8 || binary.BigEndian.Uint16(packet[offset+2:offset+4])&0xfff8 != 0 {
					return PacketObservation{}, false
				}
				nextHeader = packet[offset]
				offset += 8
			case 51:
				if len(packet) < offset+2 {
					return PacketObservation{}, false
				}
				nextHeader = packet[offset]
				offset += (int(packet[offset+1]) + 2) * 4
			default:
				return PacketObservation{}, false
			}
			if offset > len(packet) {
				return PacketObservation{}, false
			}
		}
		if len(transport) < 4 {
			return PacketObservation{}, false
		}
	default:
		return PacketObservation{}, false
	}
	if len(transport) < 4 {
		return PacketObservation{}, false
	}
	direction := ""
	if network == "tcp" && len(transport) >= 14 && transport[13]&0x02 != 0 {
		// Only a SYN (or SYN+ACK) establishes who initiated a TCP
		// connection. An outbound data packet can also be a server reply.
		initiatedHere := outbound != (transport[13]&0x10 != 0)
		if initiatedHere {
			direction = "outbound"
		} else {
			direction = "inbound"
		}
	}
	localIP, remoteIP := source, destination
	localPort := binary.BigEndian.Uint16(transport[:2])
	remotePort := binary.BigEndian.Uint16(transport[2:4])
	if !outbound {
		localIP, remoteIP = destination, source
		localPort, remotePort = remotePort, localPort
	}
	return PacketObservation{
		Network:        network,
		LocalIP:        localIP.String(),
		LocalPort:      localPort,
		RemoteIP:       remoteIP.String(),
		RemotePort:     remotePort,
		Outbound:       outbound,
		InterfaceIndex: interfaceIndex,
		Bytes:          len(packet),
		Direction:      direction,
		Timestamp:      time.Now(),
	}, true
}

func mapProtocol(protocol byte) string {
	if protocol == 6 {
		return "tcp"
	}
	return "udp"
}

type flowAggregate struct {
	PacketFlow
}

type FlowAggregator struct {
	mu      sync.Mutex
	ttl     time.Duration
	maxRows int
	flows   map[string]*flowAggregate
	evicted int64
}

func (a *FlowAggregator) Evicted() int64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.evicted
}

type FlowOwners struct {
	mu      sync.RWMutex
	owners  map[string]flowOwner
	limit   int
	order   *list.List
	entries map[string]*list.Element
}

type flowOwner struct {
	PID         uint32
	Epoch       uint64
	Expires     time.Time
	ClosedAt    time.Time
	ClosedTick  int64
	CaptureTick int64
	Direction   string
	Process     string
	Path        string
}

func NewFlowOwners() *FlowOwners {
	return &FlowOwners{owners: map[string]flowOwner{}, limit: 32768, order: list.New(), entries: map[string]*list.Element{}}
}

func (o *FlowOwners) Set(flow PacketObservation) {
	if flow.PID == 0 {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	now := time.Now()
	key := packetFlowKey(flow)
	if entry := o.entries[key]; entry != nil {
		o.order.MoveToBack(entry)
	} else {
		for len(o.owners) >= max(1, o.limit) {
			oldest := o.order.Front()
			o.removeLocked(oldest.Value.(string))
		}
		o.entries[key] = o.order.PushBack(key)
	}
	direction := "inbound"
	if flow.Outbound {
		direction = "outbound"
	}
	o.owners[key] = flowOwner{PID: flow.PID, Epoch: flow.FlowEpoch, Expires: now.Add(10 * time.Minute), CaptureTick: flow.CaptureTick, Direction: direction, Process: flow.Process, Path: flow.Path}
}

func (o *FlowOwners) removeLocked(key string) {
	delete(o.owners, key)
	if entry := o.entries[key]; entry != nil {
		o.order.Remove(entry)
		delete(o.entries, key)
	}
}

func (o *FlowOwners) Delete(flow PacketObservation) {
	key := packetFlowKey(flow)
	o.mu.Lock()
	if owner, ok := o.owners[key]; ok && (flow.FlowEpoch == 0 || owner.Epoch == flow.FlowEpoch) && (flow.PID == 0 || owner.PID == flow.PID) {
		now := time.Now()
		owner.ClosedAt = now
		owner.ClosedTick = flow.CaptureTick
		owner.Expires = now.Add(10 * time.Minute)
		o.owners[key] = owner
	}
	o.mu.Unlock()
}

func (o *FlowOwners) Lookup(flow PacketObservation) (uint32, bool) {
	pid, _, ok := o.lookup(flow, false)
	return pid, ok
}

// LookupLive excludes owners retained only so recently closed flows can still
// be displayed. This prevents a reused tuple from inheriting the old PID.
func (o *FlowOwners) LookupLive(flow PacketObservation) (uint32, bool) {
	pid, _, ok := o.LookupLiveFlow(flow)
	return pid, ok
}

func (o *FlowOwners) LookupLiveFlow(flow PacketObservation) (uint32, uint64, bool) {
	return o.lookup(flow, true)
}

func (o *FlowOwners) Resolve(flow PacketObservation) (flowOwner, bool) {
	return o.owner(flow, true)
}

// NETWORK marks every loopback packet outbound, including server replies.
// Resolve each real endpoint separately, reversing the tuple for the peer.
func (o *FlowOwners) Observe(packet PacketObservation, loopback bool) []PacketObservation {
	observations := make([]PacketObservation, 0, 2)
	if owner, ok := o.Resolve(packet); ok {
		packet.PID, packet.FlowEpoch = owner.PID, owner.Epoch
		packet.Direction, packet.Process, packet.Path = owner.Direction, owner.Process, owner.Path
		packet.OwnerEvidence = "flow-event"
	}
	observations = append(observations, packet)
	if loopback {
		peer := packet
		peer.LocalIP, peer.RemoteIP = packet.RemoteIP, packet.LocalIP
		peer.LocalPort, peer.RemotePort = packet.RemotePort, packet.LocalPort
		peer.Outbound = false
		peer.PID, peer.FlowEpoch, peer.Process, peer.Path, peer.OwnerEvidence = 0, 0, "", "", ""
		if owner, ok := o.Resolve(peer); ok {
			peer.PID, peer.FlowEpoch = owner.PID, owner.Epoch
			peer.Direction, peer.Process, peer.Path = owner.Direction, owner.Process, owner.Path
			peer.OwnerEvidence = "flow-event"
			observations = append(observations, peer)
		}
	}
	return observations
}

func (o *FlowOwners) lookup(flow PacketObservation, liveOnly bool) (uint32, uint64, bool) {
	owner, ok := o.owner(flow, liveOnly)
	return owner.PID, owner.Epoch, ok
}

func (o *FlowOwners) owner(flow PacketObservation, liveOnly bool) (flowOwner, bool) {
	key := packetFlowKey(flow)
	o.mu.Lock()
	defer o.mu.Unlock()
	owner, ok := o.owners[key]
	if ok && !owner.ClosedAt.IsZero() && time.Now().After(owner.Expires) {
		o.removeLocked(key)
		ok = false
	}
	if ok && liveOnly && !owner.ClosedAt.IsZero() {
		// A queued NETWORK packet may have been captured before FLOW_DELETE
		// was delivered. Its QPC timestamp can prove that this exact owner
		// was still valid; newly captured packets cannot inherit it.
		ok = flow.CaptureTick > 0 && owner.ClosedTick > 0 && flow.CaptureTick < owner.ClosedTick
	}
	if ok && flow.CaptureTick != 0 && owner.CaptureTick != 0 && flow.CaptureTick < owner.CaptureTick {
		ok = false
	}
	if !ok {
		return flowOwner{}, false
	}
	return owner, true
}

func decodeWinDivertFlowData(flags uint32, data []byte) (PacketObservation, bool) {
	if len(data) < 57 {
		return PacketObservation{}, false
	}
	ipv6 := flags&(1<<20) != 0
	local, ok := divertAddress(data[20:36], ipv6)
	if !ok {
		return PacketObservation{}, false
	}
	remote, ok := divertAddress(data[36:52], ipv6)
	if !ok {
		return PacketObservation{}, false
	}
	protocol := data[56]
	if protocol != 6 && protocol != 17 {
		return PacketObservation{}, false
	}
	return PacketObservation{
		Network: mapProtocol(protocol), LocalIP: local, LocalPort: binary.LittleEndian.Uint16(data[52:54]),
		RemoteIP: remote, RemotePort: binary.LittleEndian.Uint16(data[54:56]),
		Outbound: flags&(1<<17) != 0, PID: binary.LittleEndian.Uint32(data[16:20]), FlowEpoch: binary.LittleEndian.Uint64(data[:8]), Timestamp: time.Now(),
	}, true
}

func divertAddress(data []byte, ipv6 bool) (string, bool) {
	if len(data) < 16 {
		return "", false
	}
	var bytes [16]byte
	for i := range bytes {
		bytes[i] = data[15-i]
	}
	addr := netip.AddrFrom16(bytes)
	if !ipv6 {
		addr = addr.Unmap()
	}
	return addr.String(), true
}

func packetFlowKey(flow PacketObservation) string {
	// '|' cannot occur in an IP address. Colons alone are ambiguous when
	// the address itself is IPv6 and the next field is a decimal port.
	return fmt.Sprintf("%s|%s|%d|%s|%d", flow.Network, flow.LocalIP, flow.LocalPort, flow.RemoteIP, flow.RemotePort)
}

func NewFlowAggregator(ttl time.Duration) *FlowAggregator {
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	return &FlowAggregator{ttl: ttl, maxRows: 5000, flows: map[string]*flowAggregate{}}
}

func (a *FlowAggregator) Add(observation PacketObservation) {
	if observation.Network == "" || observation.LocalIP == "" || observation.RemoteIP == "" || observation.LocalPort == 0 || observation.RemotePort == 0 {
		return
	}
	if observation.Timestamp.IsZero() {
		observation.Timestamp = time.Now()
	}
	// WinDivert FLOW endpoint IDs distinguish later connections that reuse a
	// five-tuple. PID is a fallback epoch when FLOW events are unavailable.
	epoch := fmt.Sprintf("p%d", observation.PID)
	if observation.FlowEpoch != 0 {
		epoch = fmt.Sprintf("e%d", observation.FlowEpoch)
	}
	id := fmt.Sprintf("packet:%s|%s", packetFlowKey(observation), epoch)
	a.mu.Lock()
	defer a.mu.Unlock()
	if flow, ok := a.flows[id]; ok {
		flow.Packets++
		flow.Bytes += int64(max(0, observation.Bytes))
		flow.LastSeen = observation.Timestamp
		if observation.Outbound {
			flow.Upload += int64(max(0, observation.Bytes))
		} else {
			flow.Download += int64(max(0, observation.Bytes))
		}
		flow.Outbound = flow.Outbound || observation.Outbound
		if observation.Outbound && observation.InterfaceIndex != 0 {
			flow.InterfaceIndex = observation.InterfaceIndex
		}
		if flow.PID == 0 {
			flow.PID = observation.PID
		}
		if flow.FlowEpoch == 0 {
			flow.FlowEpoch = observation.FlowEpoch
		}
		if flow.Direction == "" {
			flow.Direction = observation.Direction
		}
		return
	}
	if len(a.flows) >= a.maxRows {
		a.expireLocked(observation.Timestamp)
		if len(a.flows) >= a.maxRows {
			// Keep recent traffic visible at capacity. Prefer evicting a
			// closed record, then the least recently observed active one.
			oldest := ""
			for key, candidate := range a.flows {
				previous := a.flows[oldest]
				if previous == nil || (candidate.Closed && !previous.Closed) || (candidate.Closed == previous.Closed && candidate.LastSeen.Before(previous.LastSeen)) {
					oldest = key
				}
			}
			delete(a.flows, oldest)
			a.evicted++
		}
	}
	a.flows[id] = &flowAggregate{PacketFlow: PacketFlow{
		ID: id, Network: observation.Network, LocalIP: observation.LocalIP, LocalPort: observation.LocalPort,
		RemoteIP: observation.RemoteIP, RemotePort: observation.RemotePort, Outbound: observation.Outbound,
		InterfaceIndex: observation.InterfaceIndex, Packets: 1, Bytes: int64(max(0, observation.Bytes)),
		Upload: func() int64 {
			if observation.Outbound {
				return int64(max(0, observation.Bytes))
			}
			return 0
		}(),
		Download: func() int64 {
			if observation.Outbound {
				return 0
			}
			return int64(max(0, observation.Bytes))
		}(),
		PID: observation.PID, FlowEpoch: observation.FlowEpoch, Direction: observation.Direction,
		Process: observation.Process, Path: observation.Path,
		OwnerEvidence: observation.OwnerEvidence,
		FirstSeen:     observation.Timestamp, LastSeen: observation.Timestamp,
	}}
}

func (a *FlowAggregator) Close(observation PacketObservation) {
	if observation.FlowEpoch == 0 {
		return
	}
	key := fmt.Sprintf("packet:%s|e%d", packetFlowKey(observation), observation.FlowEpoch)
	a.mu.Lock()
	if flow, ok := a.flows[key]; ok {
		flow.Closed = true
	}
	a.mu.Unlock()
}

func (a *FlowAggregator) Snapshot(now time.Time, interfaces map[uint32]string) []PacketFlow {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.expireLocked(now)
	rows := make([]PacketFlow, 0, len(a.flows))
	for _, flow := range a.flows {
		copy := flow.PacketFlow
		copy.InterfaceName = interfaces[copy.InterfaceIndex]
		rows = append(rows, copy)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].LastSeen.After(rows[j].LastSeen) })
	return rows
}

func (a *FlowAggregator) expireLocked(now time.Time) {
	for id, flow := range a.flows {
		if now.Sub(flow.LastSeen) > a.ttl {
			delete(a.flows, id)
		}
	}
}
