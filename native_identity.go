package main

import (
	"math/bits"
	"time"
)

// creation and wall are unsigned 100ns FILETIME units since 1601. The wall
// sample occurred between before and after QPC. Use the latest QPC sample
// and round elapsed time upward to obtain an earliest capture wall time;
// uncertain creation times are rejected rather than attributed to a PID.
func nativeIdentityPredatesCapture(creation, wall uint64, capture, before, after, hz int64) bool {
	if creation == 0 || wall == 0 || creation > wall || hz <= 0 || capture <= 0 || before < capture || after < before {
		return false
	}
	// Validated positive signed inputs make the subtraction safe. Keep the
	// multiplication in 128 bits so high-frequency/long-uptime counters work.
	hi, lo := bits.Mul64(uint64(after-capture), 10000000)
	if hi >= uint64(hz) { // Div64 would overflow or panic.
		return false
	}
	elapsed, remainder := bits.Div64(hi, lo, uint64(hz))
	if remainder != 0 {
		if elapsed == ^uint64(0) {
			return false
		}
		elapsed++
	}
	if elapsed > wall {
		return false
	}
	return creation <= wall-elapsed
}

func nativeIdentityCreationTime(value uint64) time.Time {
	if value == 0 {
		return time.Time{}
	}
	// Split first: converting all FILETIME units to signed nanoseconds would
	// overflow, including for otherwise representable dates after 2262.
	seconds := int64(value/10000000) - 11644473600
	nanoseconds := int64(value%10000000) * 100
	return time.Unix(seconds, nanoseconds).UTC()
}
