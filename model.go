package main

import (
	"encoding/json"
	"fmt"
	"strconv"
	"time"
)

// Mihomo versions encode ports as either JSON strings or numbers.
type Port string

func (p *Port) UnmarshalJSON(b []byte) error {
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	switch x := v.(type) {
	case nil:
		*p = ""
	case string:
		*p = Port(x)
	case float64:
		if x < 0 || x > 65535 || x != float64(int(x)) {
			return fmt.Errorf("invalid port")
		}
		*p = Port(strconv.Itoa(int(x)))
	default:
		return fmt.Errorf("invalid port")
	}
	if *p != "" {
		if n, err := strconv.Atoi(string(*p)); err != nil || n < 0 || n > 65535 {
			return fmt.Errorf("invalid port")
		}
	}
	return nil
}

type Metadata struct {
	Network           string `json:"network"`
	Type              string `json:"type"`
	SourceIP          string `json:"sourceIP"`
	SourcePort        Port   `json:"sourcePort"`
	DestinationIP     string `json:"destinationIP"`
	DestinationPort   Port   `json:"destinationPort"`
	Host              string `json:"host"`
	SniffHost         string `json:"sniffHost"`
	Process           string `json:"process"`
	ProcessPath       string `json:"processPath"`
	InboundName       string `json:"inboundName"`
	InboundIP         string `json:"inboundIP"`
	InboundPort       Port   `json:"inboundPort"`
	SpecialProxy      string `json:"specialProxy"`
	RemoteDestination string `json:"remoteDestination"`
}

type ClashConnection struct {
	ID          string   `json:"id"`
	Metadata    Metadata `json:"metadata"`
	Chains      []string `json:"chains"`
	Rule        string   `json:"rule"`
	RulePayload string   `json:"rulePayload"`
	Upload      int64    `json:"upload"`
	Download    int64    `json:"download"`
	Start       string   `json:"start"`
}

type ClashSnapshot struct {
	Connections   []ClashConnection `json:"connections"`
	UploadTotal   int64             `json:"uploadTotal"`
	DownloadTotal int64             `json:"downloadTotal"`
}

type ProxyInfo struct {
	Type string   `json:"type"`
	Now  string   `json:"now"`
	All  []string `json:"all"`
}

type Socket struct {
	Network          string    `json:"network"`
	LocalIP          string    `json:"localIP"`
	LocalPort        uint16    `json:"localPort"`
	RemoteIP         string    `json:"remoteIP"`
	RemotePort       uint16    `json:"remotePort"`
	PID              uint32    `json:"pid"`
	Process          string    `json:"process"`
	Path             string    `json:"path"`
	State            string    `json:"state"`
	Bytes            int64     `json:"bytes"`
	Upload           int64     `json:"upload"`
	Download         int64     `json:"download"`
	Packets          int64     `json:"packets"`
	Interface        string    `json:"interface"`
	Confidence       string    `json:"confidence"`
	Captured         bool      `json:"captured"`
	ObservedAt       time.Time `json:"observedAt"`
	FirstSeen        time.Time `json:"firstSeen"`
	RouteKind        string    `json:"routeKind"`
	FlowEpoch        uint64    `json:"flowEpoch"`
	Direction        string    `json:"direction"`
	ProcessStartedAt time.Time `json:"-"`
	NativeCreatedAt  time.Time `json:"-"`
}

type Route struct {
	Kind      string   `json:"kind"`
	Node      string   `json:"node"`
	Protocol  string   `json:"protocol"`
	Chains    []string `json:"chains"`
	Interface string   `json:"interface"`
}

type CaptureStatus struct {
	Supported          bool     `json:"supported"`
	State              string   `json:"state"`
	Message            string   `json:"message"`
	Interfaces         []string `json:"interfaces"`
	Packets            int64    `json:"packets"`
	PermissionRequired bool     `json:"permissionRequired"`
	EvictedFlows       int64    `json:"evictedFlows"`
	Diagnostics        []string `json:"diagnostics,omitempty"`
}

type Row struct {
	ID                   string    `json:"id"`
	AppKey               string    `json:"appKey"`
	App                  string    `json:"app"`
	ProcessPath          string    `json:"processPath"`
	PID                  uint32    `json:"pid"`
	Identification       string    `json:"identification"`
	Metadata             Metadata  `json:"metadata"`
	Route                Route     `json:"route"`
	Rule                 string    `json:"rule"`
	RulePayload          string    `json:"rulePayload"`
	Upload               int64     `json:"upload"`
	Download             int64     `json:"download"`
	UploadSpeed          int64     `json:"uploadSpeed"`
	DownloadSpeed        int64     `json:"downloadSpeed"`
	FirstSeen            time.Time `json:"firstSeen"`
	LastSeen             time.Time `json:"lastSeen"`
	Active               bool      `json:"active"`
	Stale                bool      `json:"stale"`
	Source               string    `json:"source"`
	Confidence           string    `json:"confidence"`
	Direction            string    `json:"direction"`
	ObservationState     string    `json:"observationState"`
	Controller           string    `json:"controller"`
	RelatedConnectionIDs []string  `json:"relatedConnectionIds,omitempty"`
	TransportRole        string    `json:"transportRole,omitempty"`
	SampledAt            time.Time `json:"-"`
}
