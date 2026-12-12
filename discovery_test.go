package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseControllerConfigBindsTopLevelSecretToBothControllerEndpoints(t *testing.T) {
	config := []byte(`
external-controller: 0.0.0.0:9090 # local API
external-controller-tls: '[::]:9091'
secret: "api#token" # inline comment
profile:
  external-controller: attacker.example:1
  secret: nested-secret
`)

	got := parseControllerConfig(config, "config.yaml")
	want := []ControllerCandidate{
		{Endpoint: "http://127.0.0.1:9090", Secret: "api#token", Source: "config.yaml"},
		{Endpoint: "https://127.0.0.1:9091", Secret: "api#token", Source: "config.yaml"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d candidates, want %d: %+v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("candidate %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestParseControllerConfigHandlesSingleQuotedSecretAndIgnoresNestedOverrides(t *testing.T) {
	got := parseControllerConfig([]byte("external-controller: localhost:7890\nsecret: 'one''two'\nprofile:\n  secret: wrong\n  external-controller: 203.0.113.2:8\n"), "runtime.yaml")
	if len(got) != 1 || got[0].Endpoint != "http://localhost:7890" || got[0].Secret != "one'two" {
		t.Fatalf("top-level config was not parsed conservatively: %+v", got)
	}
}

func TestParseControllerConfigRejectsDuplicateKeysAndOversizedInput(t *testing.T) {
	for _, config := range [][]byte{
		[]byte("external-controller: 127.0.0.1:9090\nexternal-controller: 127.0.0.1:9091\nsecret: token\n"),
		[]byte("external-controller: 127.0.0.1:9090\nsecret: first\nsecret: second\n"),
		append([]byte("external-controller: 127.0.0.1:9090\nsecret: token\n"), make([]byte, maxControllerConfigBytes)...),
	} {
		if got := parseControllerConfig(config, "ambiguous.yaml"); len(got) != 0 {
			t.Fatalf("ambiguous or oversized config yielded candidates: %+v", got)
		}
	}
}

func TestControllerEndpointRejectsRemoteUserInfoPathQueryAndInvalidPorts(t *testing.T) {
	for _, raw := range []string{
		"http://user@127.0.0.1:9090",
		"http://127.0.0.1:9090/api",
		"http://127.0.0.1:9090?token=x",
		"http://example.com:9090",
		"127.0.0.1:0",
		"127.0.0.1:65536",
		"127.0.0.1:not-a-port",
	} {
		if endpoint, ok := normalizeControllerEndpoint(raw, false); ok {
			t.Errorf("unsafe endpoint %q accepted as %q", raw, endpoint)
		}
	}
}

func TestControllerEndpointMapsWildcardBindsToIPv4Loopback(t *testing.T) {
	for raw, want := range map[string]string{
		"0.0.0.0:9090": "http://127.0.0.1:9090",
		"[::]:9090":    "http://127.0.0.1:9090",
		":9090":        "http://127.0.0.1:9090",
		"[::1]:9090":   "http://[::1]:9090",
	} {
		got, ok := normalizeControllerEndpoint(raw, false)
		if !ok || got != want {
			t.Errorf("normalizeControllerEndpoint(%q) = %q, %v; want %q", raw, got, ok, want)
		}
	}
}

func TestControllerCandidateDedupPreservesConfiguredCredentialsAndDropsConflicts(t *testing.T) {
	endpoint := "http://127.0.0.1:9090"
	got := mergeControllerCandidates([]ControllerCandidate{
		{Endpoint: endpoint, Source: "default-port"},
		{Endpoint: endpoint, Secret: "correct", Source: "config.yaml"},
		{Endpoint: endpoint, Secret: "correct", Source: "other.yaml"},
	})
	if len(got) != 1 || got[0].Secret != "correct" || got[0].Source != "config.yaml" {
		t.Fatalf("configured credential was lost or duplicated: %+v", got)
	}
	got = mergeControllerCandidates([]ControllerCandidate{
		{Endpoint: endpoint, Secret: "first", Source: "one.yaml"},
		{Endpoint: endpoint, Secret: "second", Source: "two.yaml"},
	})
	if len(got) != 0 {
		t.Fatalf("conflicting credentials for one controller must be omitted: %+v", got)
	}
}

func TestRuntimeConfigWinsOverGenericConfigForSameEndpoint(t *testing.T) {
	for _, candidates := range [][]ControllerCandidate{
		{
			{Endpoint: "http://127.0.0.1:9090", Secret: "generic", Source: "config:config.yaml"},
			{Endpoint: "http://127.0.0.1:9090", Secret: "runtime", Source: "config:clash-verge.yaml"},
		},
		{
			{Endpoint: "http://127.0.0.1:9090", Secret: "runtime", Source: "config:clash-verge.yaml"},
			{Endpoint: "http://127.0.0.1:9090", Secret: "generic", Source: "config:config.yaml"},
		},
	} {
		got := mergeControllerCandidates(candidates)
		if len(got) != 1 || got[0].Secret != "runtime" || got[0].Source != "config:clash-verge.yaml" {
			t.Fatalf("runtime config did not win over generic config: %+v", got)
		}
	}
}

func TestControllerConfigReadBudgetCountsSuccessfulFilesAndCapsAttempts(t *testing.T) {
	dir := t.TempDir()
	paths := make([]string, 0, maxControllerConfigFiles+40)
	for i := 0; i < 40; i++ {
		paths = append(paths, filepath.Join(dir, "missing", fmt.Sprintf("%d.yaml", i)))
	}
	for i := 0; i < maxControllerConfigFiles+1; i++ {
		path := filepath.Join(dir, fmt.Sprintf("config-%d.yaml", i))
		if err := os.WriteFile(path, []byte(fmt.Sprintf("external-controller: 127.0.0.1:%d\n", 10000+i)), 0600); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, path)
	}
	got := readControllerConfigCandidates(paths, readControllerConfigFile)
	if len(got) != maxControllerConfigFiles {
		t.Fatalf("successful reads were not counted independently of failed attempts: got %d", len(got))
	}

	paths = make([]string, 0, maxControllerConfigAttempts+1)
	for i := 0; i < maxControllerConfigAttempts; i++ {
		paths = append(paths, filepath.Join(dir, "never", fmt.Sprintf("%d.yaml", i)))
	}
	valid := filepath.Join(dir, "after-attempt-budget.yaml")
	if err := os.WriteFile(valid, []byte("external-controller: 127.0.0.1:19090\n"), 0600); err != nil {
		t.Fatal(err)
	}
	paths = append(paths, valid)
	if got := readControllerConfigCandidates(paths, readControllerConfigFile); len(got) != 0 {
		t.Fatalf("config after attempt budget was read: %+v", got)
	}
}

func TestControllerListenerCandidateRequiresClashCoreAndLocalBind(t *testing.T) {
	base := Socket{Network: "tcp", LocalIP: "0.0.0.0", LocalPort: 9097, Process: "mihomo-windows-amd64.exe", State: "LISTEN"}
	got, ok := controllerCandidateFromSocket(base)
	if !ok || got.Endpoint != "http://127.0.0.1:9097" || got.Secret != "" {
		t.Fatalf("core listener did not become a loopback-only empty-secret candidate: %+v %v", got, ok)
	}
	for _, socket := range []Socket{
		{Network: "tcp", LocalIP: "192.0.2.1", LocalPort: 9097, Process: "mihomo.exe", State: "LISTEN"},
		{Network: "tcp", LocalIP: "127.0.0.1", LocalPort: 9097, Process: "clash-verge.exe", State: "LISTEN"},
		{Network: "tcp", LocalIP: "127.0.0.1", LocalPort: 9097, Process: "mihomo.exe", State: "ESTABLISHED"},
		{Network: "udp", LocalIP: "127.0.0.1", LocalPort: 9097, Process: "mihomo.exe", State: "LISTEN"},
	} {
		if candidate, ok := controllerCandidateFromSocket(socket); ok {
			t.Errorf("non-core or non-loopback socket yielded candidate: %+v %+v", socket, candidate)
		}
	}
}

func TestControllerListenerRecognizesVergeMihomoAndAlphaCores(t *testing.T) {
	for _, process := range []string{"verge-mihomo.exe", `C:\portable\verge-mihomo-alpha.exe`} {
		candidate, ok := controllerCandidateFromSocket(Socket{
			Network: "tcp", LocalIP: "127.0.0.1", LocalPort: 9090,
			Process: process, State: "LISTEN",
		})
		if !ok || candidate.Endpoint != "http://127.0.0.1:9090" {
			t.Fatalf("core process %q was not recognized: %+v, %v", process, candidate, ok)
		}
	}
	if _, ok := controllerCandidateFromSocket(Socket{
		Network: "tcp", LocalIP: "127.0.0.1", LocalPort: 9090,
		Process: "alpha.exe", State: "LISTEN",
	}); ok {
		t.Fatal("generic alpha.exe must not be treated as a Clash core")
	}
}

func TestControllerCandidateSourceNeverContainsConfiguredSecret(t *testing.T) {
	secret := "private-token-should-not-appear-in-source"
	got := parseControllerConfig([]byte("external-controller: 127.0.0.1:9090\nsecret: "+secret+"\n"), "config.yaml")
	if len(got) != 1 || strings.Contains(got[0].Source, secret) {
		t.Fatalf("candidate source leaked secret or candidate missing: %+v", got)
	}
}
