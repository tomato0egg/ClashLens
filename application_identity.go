package main

import "strings"

func canonicalProcessPath(path string) string {
	path = strings.TrimSpace(path)
	if strings.HasPrefix(path, `\\?\UNC\`) {
		path = `\\` + path[len(`\\?\UNC\`):]
	} else {
		path = strings.TrimPrefix(strings.TrimPrefix(path, `\\?\`), `\??\`)
	}
	if len(path) >= 3 && path[1] == ':' || strings.HasPrefix(path, `\\`) {
		path = strings.ReplaceAll(path, "/", `\`)
	}
	return path
}

func executableName(path string) string {
	parts := strings.FieldsFunc(path, func(r rune) bool { return r == '/' || r == '\\' })
	if len(parts) > 0 {
		return parts[len(parts)-1]
	}
	return ""
}

func compatibleApplication(row Row, socket Socket) bool {
	if row.ProcessPath != "" && socket.Path != "" {
		return strings.EqualFold(canonicalProcessPath(row.ProcessPath), canonicalProcessPath(socket.Path))
	}
	if row.Identification != "unknown" && row.Identification != "pid-only" && row.App != "" && socket.Process != "" {
		return strings.EqualFold(executableName(row.App), executableName(socket.Process))
	}
	return true
}

// Only previously unknown identity may be supplemented later. A current TCP
// tuple is not enough: it must be proven to have existed at this connection's
// controller start, with a compatible process from that lifetime.
func supplementClashIdentity(row *Row, previous Row, exists bool, sockets []Socket) (Socket, bool) {
	socket, ok := ownerOf(row.Metadata, sockets)
	if !ok || !compatibleApplication(*row, socket) || socket.ProcessStartedAt.After(row.FirstSeen) {
		return Socket{}, false
	}
	if exists {
		if previous.PID != 0 && previous.PID != socket.PID {
			return Socket{}, false
		}
		if previous.PID == 0 && (socket.FirstSeen.IsZero() || socket.FirstSeen.After(row.FirstSeen) || socket.ProcessStartedAt.IsZero()) {
			return Socket{}, false
		}
	}
	if !socket.FirstSeen.IsZero() && socket.FirstSeen.After(row.FirstSeen) {
		return Socket{}, false
	}
	name, path := row.App, row.ProcessPath
	if row.Identification == "unknown" || row.Identification == "pid-only" {
		name = socket.Process
	}
	if path == "" {
		path = socket.Path
	}
	identify(row, name, path, socket.PID, "windows")
	return socket, true
}
