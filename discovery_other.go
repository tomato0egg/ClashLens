//go:build !windows

package main

// Controller discovery is intentionally Windows-only. Other builds can still
// use manually configured controllers through the existing server API.
func discoverControllerCandidates(_ []Socket) []ControllerCandidate {
	return []ControllerCandidate{}
}
