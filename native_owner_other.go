//go:build !windows

package main

func nativeTCPPacketOwners(packets []PacketObservation) []PacketObservation { return packets }
