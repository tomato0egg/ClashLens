//go:build windows

package main

import (
	"os"
	"path/filepath"
	"strconv"
)

const (
	defaultHTTPControllerPort = 9090
	defaultTLSControllerPort  = 9097
)

// discoverControllerCandidates only examines a bounded list of well-known
// files and the .config directory beside an observed executable. It does not
// recurse, execute a process, or make a network request.
func discoverControllerCandidates(sockets []Socket) []ControllerCandidate {
	candidates := make([]ControllerCandidate, 0, maxControllerCandidates)
	candidates = append(candidates, readControllerConfigCandidates(
		knownControllerConfigPaths(sockets), readControllerConfigFile,
	)...)

	for _, socket := range sockets {
		if candidate, ok := controllerCandidateFromSocket(socket); ok {
			candidates = append(candidates, candidate)
		}
	}
	for _, port := range []uint16{defaultHTTPControllerPort, defaultTLSControllerPort} {
		candidates = append(candidates, ControllerCandidate{
			Endpoint: "http://127.0.0.1:" + portString(port),
			Source:   "default-port",
		})
	}

	return mergeControllerCandidates(candidates)
}

func knownControllerConfigPaths(sockets []Socket) []string {
	paths := make([]string, 0, 48)
	addRoot := func(root string) {
		if root == "" {
			return
		}
		// Clash Verge's runtime file is first because it is the file that
		// normally contains the active external-controller and secret.
		for _, relative := range []string{
			"clash-verge.yaml",
			filepath.Join("config", "clash-verge.yaml"),
			"config.yaml",
			filepath.Join("config", "config.yaml"),
			"clash.yaml",
			filepath.Join("config", "clash.yaml"),
		} {
			paths = append(paths, filepath.Join(root, relative))
		}
	}

	appData := os.Getenv("APPDATA")
	localAppData := os.Getenv("LOCALAPPDATA")
	for _, base := range []string{appData, localAppData} {
		if base == "" {
			continue
		}
		for _, name := range []string{
			"io.github.clash-verge-rev.clash-verge-rev",
			"io.github.clash-verge.clash-verge",
			"Clash for Windows",
			"mihomo",
		} {
			addRoot(filepath.Join(base, name))
		}
	}

	home := os.Getenv("USERPROFILE")
	if home == "" {
		if resolved, err := os.UserHomeDir(); err == nil {
			home = resolved
		}
	}
	if home != "" {
		addRoot(filepath.Join(home, ".config", "clash"))
		addRoot(filepath.Join(home, ".config", "mihomo"))
	}

	// Portable Clash Verge/Mihomo installations commonly keep their runtime
	// configuration in a sibling .config directory of the core executable.
	seenDirs := make(map[string]struct{})
	for _, socket := range sockets {
		if !isMihomoCoreProcess(socket.Process) || socket.Path == "" {
			continue
		}
		dir := filepath.Dir(socket.Path)
		if dir == "" || dir == "." {
			continue
		}
		dir = filepath.Clean(filepath.Join(dir, ".config"))
		if _, seen := seenDirs[dir]; seen {
			continue
		}
		seenDirs[dir] = struct{}{}
		addRoot(dir)
	}
	return paths
}

func portString(port uint16) string {
	return strconv.Itoa(int(port))
}
