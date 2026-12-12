package main

import "context"

type PacketCollector interface {
	Start(context.Context) CaptureStatus
	Snapshot() ([]PacketFlow, CaptureStatus)
	Stop()
}
