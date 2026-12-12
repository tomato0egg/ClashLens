//go:build !windows

package main

import "context"

type unsupportedPacketCollector struct{}

func newPacketCollector() PacketCollector { return unsupportedPacketCollector{} }

func (unsupportedPacketCollector) Start(context.Context) CaptureStatus {
	return CaptureStatus{State: "unavailable", Message: "系统抓包仅支持 Windows x64", Interfaces: []string{}}
}

func (unsupportedPacketCollector) Snapshot() ([]PacketFlow, CaptureStatus) {
	return []PacketFlow{}, CaptureStatus{State: "unavailable", Message: "系统抓包仅支持 Windows x64", Interfaces: []string{}}
}

func (unsupportedPacketCollector) Stop() {}
