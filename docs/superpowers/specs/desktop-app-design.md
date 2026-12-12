# ClashLens Native Desktop App Design

## Goal

Replace the browser-facing panel with a real Windows desktop application and improve the visual hierarchy so application ownership, destination, observed route, protocol, and route deviations are immediately legible.

## Architecture

The user launches a self-contained WPF application. It extracts the bundled Go monitoring core to the current user's Local AppData folder, starts it without a console window or browser, receives a one-time loopback endpoint/session handshake over stdout, and uses an in-process `HttpClient` to connect the user's configured Mihomo controller. The Go core remains responsible for controller validation, sampling, Windows socket ownership, route correlation, staleness, and snapshot generation. The WPF process owns all visible UI and local presentation preferences. The API secret is sent to the core only at connection time and is not persisted.

The native window uses a three-column workspace: application navigation on the left, selected application's connection table in the center, and selected connection details on the right. A compact header provides global connection health, search, route filtering, alert-only filtering, refresh pause, settings, and CSV export. Policy checks are visible at both application and connection level. A dark graphite background, restrained cyan/teal accent, neutral text, and amber/red exception states prioritize route facts over decorative elements.

## Behavior

- The application shows the application's executable path/name as its root and its observed connections as child rows in the central table.
- Selecting a connection shows actual `chains`, final outbound adapter/node/protocol, rule, destination, transport, inbound name/port, byte counts, speeds, PID/path, timestamps, and confidence state.
- Policies support observe-only, must-proxy, exact allowed node/group names, and expected-direct modes. Policies and controller address are stored under Local AppData; controller credentials are memory-only.
- Stale API records, unknown adapter routes, unmatched Windows sockets, partial native-table coverage, and unreadable process paths remain explicitly qualified. No incomplete observation is labeled as confirmed bypass.
- Demo mode remains available through a launcher argument for visual review. The app never modifies Clash routing, system proxy settings, or application settings.
- The backend becomes API-only; it does not serve a browser UI or launch a browser.

## Components

- Go backend: machine-readable startup handshake, API-only HTTP handler, existing monitor/client/engine/native collector.
- WPF desktop: startup/core lifecycle, API client and DTOs, application grouping/filtering/policy assessment, connection details, settings dialog, CSV export, polished native layout.
- Build/package: self-contained `win-x64` WPF publish with the Go backend embedded as a resource; output is one `ClashLens.exe` plus a short Chinese README in a ZIP.

## Validation

Run all Go tests and `go vet`; exercise the desktop handshake and API-only behavior through HTTP integration tests; compile the WPF project with Windows targeting enabled; publish self-contained `win-x64`; inspect the PE architecture and package contents. Linux cannot execute the Windows GUI, so final native rendering and Windows socket collection must be reported as not run on a physical Windows host.
