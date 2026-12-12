package main

import (
	"bufio"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	maxControllerCandidates     = 32
	maxControllerConfigBytes    = 2 << 20
	maxControllerConfigFiles    = 32
	maxControllerConfigAttempts = 256
)

type ControllerCandidate struct {
	Endpoint string
	Secret   string
	Source   string
}

func readControllerConfigFile(path string) ([]byte, bool) {
	file, err := os.Open(path)
	if err != nil {
		return nil, false
	}
	defer file.Close()

	if info, err := file.Stat(); err != nil || !info.Mode().IsRegular() || info.Size() > int64(maxControllerConfigBytes) {
		return nil, false
	}
	data, err := io.ReadAll(io.LimitReader(file, int64(maxControllerConfigBytes)+1))
	if err != nil || len(data) > maxControllerConfigBytes {
		return nil, false
	}
	return data, true
}

func readControllerConfigCandidates(paths []string, read func(string) ([]byte, bool)) []ControllerCandidate {
	candidates := make([]ControllerCandidate, 0, maxControllerCandidates)
	seenFiles := make(map[string]struct{}, len(paths))
	readCount, attemptCount := 0, 0
	for _, path := range paths {
		if readCount >= maxControllerConfigFiles || attemptCount >= maxControllerConfigAttempts {
			break
		}
		path = filepath.Clean(path)
		if path == "." {
			continue
		}
		if _, seen := seenFiles[path]; seen {
			continue
		}
		seenFiles[path] = struct{}{}
		attemptCount++
		data, ok := read(path)
		if !ok {
			continue
		}
		readCount++
		candidates = append(candidates, parseControllerConfig(data, "config:"+filepath.Base(path))...)
	}
	return candidates
}

func parseControllerConfig(data []byte, source string) []ControllerCandidate {
	if len(data) == 0 || len(data) > maxControllerConfigBytes || !utf8.Valid(data) {
		return []ControllerCandidate{}
	}

	values := make(map[string]string, 3)
	present := make(map[string]bool, 3)
	secretValid := true
	pendingEmptyMapping := false
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	scanner.Buffer(make([]byte, 4096), maxControllerConfigBytes)
	first := true
	for scanner.Scan() {
		line := scanner.Text()
		if first {
			line = strings.TrimPrefix(line, "\uFEFF")
			first = false
		}
		clean, valid := stripYAMLInlineComment(line)
		if !valid {
			return []ControllerCandidate{}
		}
		if strings.TrimSpace(clean) == "" {
			continue
		}
		if clean[0] == ' ' || clean[0] == '\t' {
			if pendingEmptyMapping {
				return []ControllerCandidate{}
			}
			continue
		}
		pendingEmptyMapping = false
		trimmed := strings.TrimSpace(clean)
		if trimmed == "---" || trimmed == "..." || strings.HasPrefix(trimmed, "%YAML") {
			continue
		}
		key, rawValue, found := strings.Cut(clean, ":")
		if !found {
			continue
		}
		key = strings.TrimSpace(key)
		if key != "external-controller" && key != "external-controller-tls" && key != "secret" {
			continue
		}
		if present[key] {
			return []ControllerCandidate{}
		}
		present[key] = true
		value, ok := parseYAMLScalar(strings.TrimSpace(rawValue))
		if !ok {
			if key == "secret" {
				secretValid = false
			}
			continue
		}
		values[key] = value
		if strings.TrimSpace(rawValue) == "" {
			pendingEmptyMapping = true
		}
	}
	if scanner.Err() != nil || !secretValid {
		return []ControllerCandidate{}
	}

	secret := values["secret"]
	if strings.EqualFold(secret, "null") || secret == "~" {
		secret = ""
	}
	candidates := make([]ControllerCandidate, 0, 2)
	for _, key := range []string{"external-controller", "external-controller-tls"} {
		value, exists := values[key]
		if !exists {
			continue
		}
		endpoint, ok := normalizeControllerEndpoint(value, key == "external-controller-tls")
		if !ok {
			continue
		}
		candidates = append(candidates, ControllerCandidate{Endpoint: endpoint, Secret: secret, Source: source})
	}
	return candidates
}

func parseYAMLScalar(raw string) (string, bool) {
	if raw == "" {
		return "", true
	}
	switch raw[0] {
	case '\'', '"':
		if len(raw) < 2 || raw[len(raw)-1] != raw[0] {
			return "", false
		}
		if raw[0] == '"' {
			value, err := strconv.Unquote(raw)
			return value, err == nil
		}
		inner := raw[1 : len(raw)-1]
		var value strings.Builder
		for i := 0; i < len(inner); i++ {
			if inner[i] != '\'' {
				value.WriteByte(inner[i])
				continue
			}
			if i+1 >= len(inner) || inner[i+1] != '\'' {
				return "", false
			}
			value.WriteByte('\'')
			i++
		}
		return value.String(), true
	default:
		if strings.ContainsAny(raw, "{}[]\n\r") {
			return "", false
		}
		return raw, true
	}
}

func stripYAMLInlineComment(line string) (string, bool) {
	quote := byte(0)
	for i := 0; i < len(line); i++ {
		c := line[i]
		if quote == '"' {
			if c == '\\' {
				i++
				continue
			}
			if c == '"' {
				quote = 0
			}
			continue
		}
		if quote == '\'' {
			if c == '\'' {
				if i+1 < len(line) && line[i+1] == '\'' {
					i++
				} else {
					quote = 0
				}
			}
			continue
		}
		switch c {
		case '"', '\'':
			prefix := strings.TrimSpace(line[:i])
			if prefix == "" || strings.HasSuffix(prefix, ":") {
				quote = c
			}
		case '#':
			if i == 0 || line[i-1] == ' ' || line[i-1] == '\t' {
				return strings.TrimRight(line[:i], " \t"), true
			}
		}
	}
	return line, quote == 0
}

func normalizeControllerEndpoint(raw string, tlsDefault bool) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.ContainsAny(raw, " \t\r\n") {
		return "", false
	}
	scheme := "http"
	if tlsDefault {
		scheme = "https"
	}
	var host, port string
	if strings.Contains(raw, "://") {
		parsed, err := url.Parse(raw)
		if err != nil || parsed.Opaque != "" || parsed.User != nil || parsed.Path != "" || parsed.RawPath != "" || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" || parsed.RawFragment != "" {
			return "", false
		}
		if parsed.Scheme != "http" && parsed.Scheme != "https" {
			return "", false
		}
		if tlsDefault && parsed.Scheme != "https" {
			return "", false
		}
		scheme = parsed.Scheme
		host = parsed.Hostname()
		port = parsed.Port()
		if host == "" || port == "" || strings.Contains(parsed.Host, "%") {
			return "", false
		}
	} else {
		var err error
		host, port, err = net.SplitHostPort(raw)
		if err != nil {
			return "", false
		}
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return "", false
	}

	canonicalHost := ""
	if host == "" || strings.EqualFold(host, "0.0.0.0") || host == "::" {
		canonicalHost = "127.0.0.1"
	} else if strings.EqualFold(host, "localhost") {
		canonicalHost = "localhost"
	} else {
		if strings.Contains(host, "%") {
			return "", false
		}
		address, parseErr := netip.ParseAddr(host)
		if parseErr != nil {
			return "", false
		}
		address = address.Unmap()
		if address.IsUnspecified() {
			canonicalHost = "127.0.0.1"
		} else if address.IsLoopback() {
			canonicalHost = address.String()
		} else {
			return "", false
		}
	}
	return scheme + "://" + net.JoinHostPort(canonicalHost, strconv.Itoa(portNumber)), true
}

func controllerCandidateFromSocket(socket Socket) (ControllerCandidate, bool) {
	if !strings.EqualFold(socket.Network, "tcp") || !strings.EqualFold(socket.State, "LISTEN") || socket.LocalIP == "" || socket.LocalPort == 0 || !isMihomoCoreProcess(socket.Process) {
		return ControllerCandidate{}, false
	}
	endpoint, ok := normalizeControllerEndpoint(net.JoinHostPort(socket.LocalIP, strconv.Itoa(int(socket.LocalPort))), false)
	if !ok {
		return ControllerCandidate{}, false
	}
	return ControllerCandidate{Endpoint: endpoint, Source: "listener:" + strings.ToLower(filepath.Base(strings.ReplaceAll(socket.Process, "\\", "/")))}, true
}

func isMihomoCoreProcess(process string) bool {
	name := strings.ToLower(filepath.Base(strings.ReplaceAll(strings.TrimSpace(process), "\\", "/")))
	name = strings.TrimSuffix(name, ".exe")
	if name == "clash-verge" || name == "clash-for-windows" || strings.Contains(name, "gui") || strings.Contains(name, "tray") {
		return false
	}
	for _, known := range []string{"clash", "clash-meta", "clash-premium", "clash-win64", "mihomo"} {
		if name == known || strings.HasPrefix(name, known+"-") {
			return true
		}
	}
	return name == "verge-mihomo" || name == "verge-mihomo-alpha"
}

func mergeControllerCandidates(candidates []ControllerCandidate) []ControllerCandidate {
	type candidateState struct {
		candidate ControllerCandidate
		conflict  bool
	}
	states := make(map[string]*candidateState)
	order := make([]string, 0, len(candidates))
	for _, candidate := range candidates {
		endpoint, ok := normalizeControllerEndpoint(candidate.Endpoint, false)
		if !ok {
			// Inputs produced by config parsing may already use HTTPS.
			endpoint, ok = normalizeControllerEndpoint(candidate.Endpoint, true)
		}
		if !ok {
			continue
		}
		candidate.Endpoint = endpoint
		state, exists := states[endpoint]
		if !exists {
			states[endpoint] = &candidateState{candidate: candidate}
			order = append(order, endpoint)
			continue
		}
		previous := state.candidate
		previousPriority := controllerCandidatePriority(previous)
		candidatePriority := controllerCandidatePriority(candidate)
		if candidatePriority > previousPriority {
			state.candidate = candidate
			state.conflict = false
			continue
		}
		if candidatePriority < previousPriority || state.conflict {
			continue
		}
		if previous.Secret == candidate.Secret {
			continue
		}
		if previous.Secret == "" && candidate.Secret != "" {
			state.candidate = candidate
			continue
		}
		if previous.Secret != "" && candidate.Secret != "" {
			state.conflict = true
		}
	}

	result := make([]ControllerCandidate, 0, min(len(states), maxControllerCandidates))
	for _, endpoint := range order {
		state := states[endpoint]
		if state == nil || state.conflict {
			continue
		}
		result = append(result, state.candidate)
		if len(result) == maxControllerCandidates {
			break
		}
	}
	return result
}

func controllerCandidatePriority(candidate ControllerCandidate) int {
	source := strings.ToLower(candidate.Source)
	switch {
	case strings.HasPrefix(source, "default"):
		return 1
	case strings.HasPrefix(source, "listener:"):
		return 2
	case strings.HasPrefix(source, "config:clash-verge.yaml"):
		return 4
	default:
		return 3
	}
}
