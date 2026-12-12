# ClashLens Native Desktop App Implementation Plan

**Goal:** Replace the browser panel with a self-contained native Windows application and improve the interface around application-level route inspection.

**Architecture:** A WPF executable embeds and starts the Go monitor core as a hidden sidecar extracted under Local AppData. The native UI uses the loopback API for live snapshots and connection setup; the backend remains the source of route and process-correlation facts.

**Tech Stack:** Go 1.26 standard library; .NET 10 WPF; System.Text.Json; self-contained win-x64 publish.

**Spec:** `docs/superpowers/specs/desktop-app-design.md`

## Global Constraints

- The visible interface is a native WPF desktop window; launching the app does not open a browser.
- The controller endpoint must remain loopback-only, API credentials are memory-only, and the app does not alter Clash routing or OS proxy configuration.
- Unknown and unmatched routes stay qualified as unknown/pending; they are never presented as confirmed direct traffic.
- Store controller address and per-app expectations under Local AppData; never persist the API secret.
- Package a self-contained Windows x64 executable that includes the Go monitor core.

---

### Task 1: API-only monitor startup and handshake

**Files:** Modify `main.go`, `server.go`, `main_test.go`, `server_test.go`, `README.md`; delete embedded browser assets in `web/` and `package.json` after the desktop project replaces their UI.

- [ ] Add a `-desktop` backend mode that binds `127.0.0.1:0`, disables browser opening, and emits one JSON line containing the selected loopback endpoint and random session token. Preserve the current `NewClashClient` loopback validation and `/api/snapshot` and `/api/connect` contracts.
- [ ] Add a regression test for API-only routing: non-API GET paths return 404; authenticated `/api/snapshot` remains usable; desktop handshake output parses into a loopback endpoint and nonempty token.
- [ ] Remove static `embed.FS` serving and browser launch behavior from the monitor core. Keep the HTTP handler's API authentication, origin checks, CSP/security headers, and request validation.
- [ ] Run `go test ./...` and `go vet ./...`.

### Task 2: Native WPF application and presentation

**Files:** Create `ClashLens.Desktop/ClashLens.Desktop.csproj`, `App.xaml`, `App.xaml.cs`, `MainWindow.xaml`, `MainWindow.xaml.cs`, `Models.cs`, `CoreProcess.cs`, `MonitorApi.cs`, `PreferencesStore.cs`, `PolicyDialog.xaml`, `PolicyDialog.xaml.cs`, `SettingsDialog.xaml`, `SettingsDialog.xaml.cs`, and `CsvExporter.cs`.

- [ ] Create a `net10.0-windows` WPF project with cross-targeting enabled and no external UI framework dependency.
- [ ] Add snapshot DTOs matching Go JSON and a core launcher that extracts the bundled backend, starts it hidden using `-desktop`, parses the JSON handshake, reads errors safely, and stops the process with the window lifecycle.
- [ ] Add a loopback-only API client with a 1-second snapshot poll, connect POST, API session header, memory-only secret handling, cancellation, and stale/disconnected status display.
- [ ] Add local settings persistence for controller endpoint and app policies under `%LOCALAPPDATA%\ClashLens`; do not serialize or log the secret.
- [ ] Build a dark graphite three-column layout: application list and route status on the left, searchable/sortable selected-app connection table in the center, selected-connection detail panel on the right. Use restrained teal for active/confirmed, amber for review, red for mismatch, readable typography, and consistent spacing.
- [ ] Add app policy editor for observe-only, must-proxy, allowed node/group, and expected-direct modes; assess chain contents without inferring live route from current proxy group selection.
- [ ] Add CSV export of the selected app or filtered connections, with spreadsheet formula injection protection.
- [ ] Add demo launch mode using the existing Go demo snapshot to inspect the native UI without a running Clash controller.

### Task 3: Windows single-file package and documentation

**Files:** Modify the WPF project publish target and `README.md`; create release ZIP in the visualization output folder.

- [ ] Build the Go core as Windows amd64 and embed it as a WPF resource during the build.
- [ ] Publish a self-contained single-file `win-x64` WPF executable; include only the executable and concise Chinese README in the ZIP.
- [ ] Verify PE machine type, ZIP CRC and entries, frontend/API security assumptions, and report that native rendering and Windows API collection need a real Windows run.
- [ ] Run fresh Go tests, `go vet`, and WPF build/publish.
