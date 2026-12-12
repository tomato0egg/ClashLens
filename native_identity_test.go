package main

import (
	"runtime"
	"testing"
	"time"
)

func TestNativeIdentityRejectsProcessCreatedAfterQueuedEvent(t *testing.T) {
	// The event was 200 QPC ticks before the wall-clock sample. At 10 MHz,
	// those ticks equal 200 FILETIME units, so capture was at 999999800.
	for _, test := range []struct {
		name     string
		creation uint64
		want     bool
	}{
		{"existing process", 999999799, true},
		{"same instant", 999999800, true},
		{"reused PID one unit later", 999999801, false},
		{"process newer than wall sample", 1000000001, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := nativeIdentityPredatesCapture(test.creation, 1000000000, 100, 300, 300, 10000000); got != test.want {
				t.Fatalf("capture identity decision = %v, want %v for creation FILETIME %d", got, test.want, test.creation)
			}
		})
	}
}

func TestNativeIdentityUsesConservativeSampleBracket(t *testing.T) {
	// FILETIME was read somewhere in QPC [200,300]. Capture was at 100;
	// accepting creation at 999999850 would depend on guessing sample order.
	if nativeIdentityPredatesCapture(999999850, 1000000000, 100, 200, 300, 10000000) {
		t.Fatal("uncertain creation inside the clock sampling interval was accepted")
	}
	if !nativeIdentityPredatesCapture(999999800, 1000000000, 100, 200, 300, 10000000) {
		t.Fatal("a process proven to predate the earliest possible capture was rejected")
	}
}

func TestNativeIdentityRoundsFractionalFiletimeAgainstAttribution(t *testing.T) {
	// One tick at 3 Hz is 3333333 + 1/3 FILETIME units. The safe integer
	// upper bound on elapsed time is 3333334, leaving capture at 96666666.
	if !nativeIdentityPredatesCapture(96666666, 100000000, 10, 11, 11, 3) {
		t.Fatal("creation before the conservative capture boundary was rejected")
	}
	if nativeIdentityPredatesCapture(96666667, 100000000, 10, 11, 11, 3) {
		t.Fatal("rounding toward a newer capture time admitted a later process")
	}
}

func TestNativeIdentityHandlesLargeCountersWithoutMultiplicationOverflow(t *testing.T) {
	// deltaQPC * 10000000 overflows uint64, but the quotient is exactly
	// 8e18 and still fits. Avoid float64, int conversion, and nanoseconds.
	if !nativeIdentityPredatesCapture(1000000000000000000, 9000000000000000000, 1, 8000000000000000001, 8000000000000000001, 10000000) {
		t.Fatal("valid 128-bit intermediate conversion was rejected")
	}
	if nativeIdentityPredatesCapture(1000000000000000001, 9000000000000000000, 1, 8000000000000000001, 8000000000000000001, 10000000) {
		t.Fatal("overflow or floating-point rounding admitted a newer process")
	}
	maxFiletime := ^uint64(0)
	if !nativeIdentityPredatesCapture(maxFiletime-1, maxFiletime, 1, 2, 2, 10000000) {
		t.Fatal("unsigned FILETIME was narrowed to signed time")
	}
	if nativeIdentityPredatesCapture(maxFiletime, maxFiletime, 1, 2, 2, 10000000) {
		t.Fatal("unsigned FILETIME comparison admitted a later process")
	}
}

func TestNativeIdentityRejectsInvalidClocksAndConversionBounds(t *testing.T) {
	tests := []struct {
		name                       string
		creation, wall             uint64
		capture, before, after, hz int64
	}{
		{"unknown creation", 0, 1000000000, 100, 300, 300, 10000000},
		{"unknown FILETIME", 1, 0, 100, 300, 300, 10000000},
		{"zero event QPC", 1, 1000000000, 0, 300, 300, 10000000},
		{"negative event QPC", 1, 1000000000, -1, 300, 300, 10000000},
		{"zero current QPC", 1, 1000000000, 100, 0, 0, 10000000},
		{"reversed QPC samples", 1, 1000000000, 100, 300, 299, 10000000},
		{"event in sampling bracket", 1, 1000000000, 250, 200, 300, 10000000},
		{"future event QPC", 1, 1000000000, 301, 300, 300, 10000000},
		{"zero frequency", 1, 1000000000, 100, 300, 300, 0},
		{"negative frequency", 1, 1000000000, 100, 300, 300, -1},
		{"elapsed conversion overflows uint64", 1, 1000000000, 1, 8000000000000000001, 8000000000000000001, 1},
		{"capture precedes FILETIME epoch", 1, 50, 100, 300, 300, 10000000},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if nativeIdentityPredatesCapture(test.creation, test.wall, test.capture, test.before, test.after, test.hz) {
				t.Fatal("invalid time evidence admitted a process identity")
			}
		})
	}
}

func TestNativeIdentityNonWindowsUsesExistingFallback(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("non-Windows fallback contract")
	}
	wantName, wantPath := nativeProcessInfo(1234)
	name, path := nativeProcessInfoAt(1234, 100)
	if name != wantName || path != wantPath {
		t.Fatalf("platform fallback changed: (%q, %q), want (%q, %q)", name, path, wantName, wantPath)
	}
}

func TestNativeIdentityCreationFiletimeConversionPreservesEpochAndPrecision(t *testing.T) {
	for _, test := range []struct {
		name  string
		value uint64
		want  time.Time
	}{
		{"unavailable creation remains zero", 0, time.Time{}},
		{"Windows epoch plus 100ns", 1, time.Date(1601, 1, 1, 0, 0, 0, 100, time.UTC)},
		{"Unix epoch", 116444736000000000, time.Unix(0, 0).UTC()},
		{"100ns precision", 116444736000000001, time.Unix(0, 100).UTC()},
		{"creation beyond Unix nanosecond range", 300000000000000000, time.Unix(18355526400, 0).UTC()},
		{"full unsigned FILETIME range", ^uint64(0), time.Unix(1833029933770, 955161500).UTC()},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := nativeIdentityCreationTime(test.value); !got.Equal(test.want) {
				t.Fatalf("creation time = %s, want %s", got, test.want)
			}
		})
	}
}
