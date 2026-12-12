# System-wide Egress Monitoring Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the Windows desktop app automatically observe system-wide outbound traffic and present real, per-application egress evidence across direct, local-proxy, VPN/TUN, and other interfaces, with empty results whenever no traffic was actually observed.

**Architecture:** Keep the existing Go monitor as the privileged-adjacent data collector and WPF process as the UI. Add an optional WinDivert packet collector that is started only on Windows, captures metadata and byte counts without decrypting payloads, correlates packet flow to Windows socket/PID data, and labels associations as confirmed or pending. Continue using Clash/Mihomo as an enrichment source when configured, but never require it and never invent route or node records when it is absent.

**Tech Stack:** Go, Windows WinDivert 2.x runtime, Windows IP Helper APIs, WPF/.NET 10, existing loopback JSON API, Go tests, desktop logic checks.

**Spec:** `docs/superpowers/specs/desktop-app-design.md` plus the user requirement in this chat that normal operation must show no fabricated data when no traffic is detected.

## Global Constraints

- Normal desktop startup must use live collection only; `--demo` is the sole opt-in path for fabricated demonstration rows.
- No HTTPS decryption, payload storage, packet rewriting, routing changes, system proxy changes, or Clash configuration changes.
- The collector must never label an uncorrelated packet as a confirmed application or confirmed proxy route.
- A missing driver, denied privilege, unavailable interface, or empty capture must be represented as status metadata with `rows: []` when there is no observed connection.
- The WinDivert driver and DLL must be redistributed only from the pinned official package, with license/readme included in the release archive.
- The desktop package remains a self-contained Windows x64 WPF executable; Linux can compile and test logic but cannot validate native Windows capture or WPF rendering.

---

### Task 1: Define live capture and empty-state contracts

**Files:**
- Modify: `model.go`
- Modify: `server.go`
- Modify: `engine.go`
- Test: `engine_test.go`
- Test: `server_test.go`

**Interfaces:**
- Produces `CaptureStatus` JSON with `supported`, `state`, `message`, `interfaces`, `packets`, and `permissionRequired` fields.
- Produces `Route` values `direct`, `proxy`, `vpn`, `unknown`, and `unobserved` without synthesizing node names.
- Keeps `ViewSnapshot.Rows` empty until a live collector or configured Clash API returns an actual record.

- [ ] **Step 1: Write failing tests for empty normal snapshots and capture status.** Add tests that construct a monitor without demo mode, poll with no socket rows and no Clash client, and assert `Rows` is non-nil and has length zero. Add JSON assertions for the new capture status fields and for an uncorrelated route remaining `unobserved`.

- [ ] **Step 2: Run the focused Go tests and confirm they fail for the missing fields/behavior.**

  ```bash
  go test ./... -run 'Test(Empty|Capture|Unobserved)'
  ```

  Expected result: compilation or assertion failures because the live capture status and empty-state contract do not yet exist.

- [ ] **Step 3: Implement the minimum model and engine changes.** Add the status type, include it in `ViewSnapshot`, preserve a non-nil empty rows slice, and keep route inference conservative when there is no confirmed chain.

- [ ] **Step 4: Run the focused tests and then the complete Go test suite.**

  ```bash
  go test ./... -run 'Test(Empty|Capture|Unobserved)'
  go test ./...
  ```

- [ ] **Step 5: Commit the contract changes.**

  ```bash
  git add model.go server.go engine.go engine_test.go server_test.go
  git commit -m "feat: define live capture and empty-state contracts"
  ```

### Task 2: Add WinDivert packet capture and flow aggregation

**Files:**
- Create: `windivert_windows.go`
- Create: `windivert_other.go`
- Create: `packet.go`
- Create: `packet_test.go`
- Create: `windivert_assets.go`
- Create: `third_party/WinDivert/README.txt`
- Modify: `go.mod`
- Modify: `build-windows.ps1`

**Interfaces:**
- Produces `PacketCollector.Start(context.Context) error`, `PacketCollector.Snapshot() []PacketFlow`, and `PacketCollector.Status() CaptureStatus`.
- `PacketFlow` contains interface index/name, network, local/remote endpoints, PID when known, packet/byte counts, first/last seen, and a confidence value.
- The Windows implementation dynamically loads `WinDivert.dll`, opens a read-only filter for outbound and inbound IP traffic on the local machine, and closes the handle on context cancellation.
- The non-Windows implementation returns `supported=false` and an empty flow list so cross-platform tests remain deterministic.

- [ ] **Step 1: Write failing packet parser and aggregation tests.** Test IPv4 TCP, IPv4 UDP, IPv6 TCP, malformed/truncated packets, direction filtering, and aggregation of repeated five-tuples into one flow with accumulated packet and byte counts. Assert that no payload bytes are retained.

- [ ] **Step 2: Run the packet tests and confirm they fail because the parser/collector types are missing.**

  ```bash
  go test ./... -run 'Test(Packet|Flow)'
  ```

- [ ] **Step 3: Implement pure packet decoding and aggregation.** Decode only IP headers and TCP/UDP ports, hash the five-tuple for aggregation, cap retained flow records, and expire inactive records after a bounded interval. Do not infer a domain, node, or application from encrypted bytes.

- [ ] **Step 4: Run the packet tests and confirm they pass.**

  ```bash
  go test ./... -run 'Test(Packet|Flow)'
  ```

- [ ] **Step 5: Implement the Windows WinDivert adapter.** Use a runtime-loaded DLL so the core can report a clear “capture runtime missing” state instead of failing to start. Open with network-layer read-only flags, use overlapped receive where supported, and map access-denied/driver-missing errors to `permissionRequired` and a human-readable status.

- [ ] **Step 6: Add the pinned asset acquisition and build checks.** The PowerShell build script downloads the official WinDivert x64 runtime at the pinned version, verifies its SHA-256, places the DLL/SYS files under the core asset directory, and fails closed when the checksum or files do not match. Include the official redistribution notice in the source and release package.

- [ ] **Step 7: Run all Go tests and vet.**

  ```bash
  go test ./...
  go vet ./...
  ```

- [ ] **Step 8: Commit the collector implementation.**

  ```bash
  git add windivert_windows.go windivert_other.go packet.go packet_test.go windivert_assets.go third_party/WinDivert README.md build-windows.ps1 go.mod
  git commit -m "feat: capture system-wide packet metadata with WinDivert"
  ```

### Task 3: Correlate captured flows with applications and egress paths

**Files:**
- Modify: `native_windows.go`
- Modify: `engine.go`
- Modify: `model.go`
- Create: `egress.go`
- Create: `egress_test.go`

**Interfaces:**
- Produces `EgressSnapshot` containing live interfaces, default routes, system proxy settings, detected local proxy listeners, and packet flows.
- `correlateEgress` matches a flow to a Windows socket by local endpoint and protocol, then uses the socket PID/path. It marks the match source as `socket`, `packet`, `clash`, or `unknown`.
- A local proxy hop is displayed as a separate hop when the application socket targets loopback or a known local virtual interface; the upstream socket is associated with the proxy process only when the tuple and PID evidence match.
- VPN/TUN/Wintun-style interfaces are classified from adapter and route metadata; the classification is evidence-based and never invents a remote node.

- [ ] **Step 1: Write failing correlation tests.** Cover direct TCP, an application connecting to `127.0.0.1:10001` with a proxy process connecting upstream, a VPN interface with no node name, multiple processes sharing a port, and packets without a matching socket. Assert the expected confidence and route kind for each case.

- [ ] **Step 2: Run the focused tests and verify the intended failures.**

  ```bash
  go test ./... -run 'Test(Correlate|Egress)'
  ```

- [ ] **Step 3: Implement interface and route enumeration.** Use Windows adapter and route APIs, read system proxy settings without changing them, enumerate listening TCP/UDP endpoints, and retain only live evidence. Keep the existing process path lookup and report limited access where Windows denies it.

- [ ] **Step 4: Implement conservative flow correlation and egress classification.** Prefer exact local tuple/PID matches, preserve ambiguous candidates as `unknown`/`pending`, and distinguish `direct`, `local-proxy`, `vpn-or-tunnel`, and `unobserved` in the route metadata.

- [ ] **Step 5: Run correlation tests and the complete Go checks.**

  ```bash
  go test ./... -run 'Test(Correlate|Egress)'
  go test ./...
  go vet ./...
  ```

- [ ] **Step 6: Commit the correlation changes.**

  ```bash
  git add native_windows.go engine.go model.go egress.go egress_test.go
  git commit -m "feat: correlate flows with applications and egress interfaces"
  ```

### Task 4: Run live collection independently of Clash and expose truthful status

**Files:**
- Modify: `main.go`
- Modify: `server.go`
- Modify: `client.go`
- Modify: `ClashLens.Desktop/Infrastructure.cs`
- Modify: `ClashLens.Desktop/MainWindow.xaml.cs`
- Modify: `ClashLens.Desktop/MainWindow.xaml`
- Modify: `ClashLens.Desktop.Core/Models.cs`
- Modify: `ClashLens.Desktop.Core/PresentationLogic.cs`
- Test: `ClashLens.Desktop.Tests/Program.cs`

**Interfaces:**
- The monitor starts packet capture as soon as the core starts; Clash configuration is optional enrichment rather than a prerequisite for rows.
- `/api/snapshot` reports `connected=false` for Clash while still returning live capture rows, and reports `capture` status separately.
- The WPF header shows capture state, privilege/driver guidance, interface count, and actual observed flow count. It shows a blank table and an explicit empty state when there are no rows.
- No demo label or synthetic rows are shown in normal mode.

- [ ] **Step 1: Add failing desktop logic checks.** Test that a snapshot with no rows renders the empty state, that a live capture-only snapshot does not require Clash, and that missing capture support produces a warning without creating a fake row.

- [ ] **Step 2: Run the desktop checks and confirm the expected failures.**

  ```bash
  dotnet run --configuration Release --project ClashLens.Desktop.Tests/ClashLens.Desktop.Tests.csproj
  ```

- [ ] **Step 3: Start the collector unconditionally in the Go monitor.** Keep `--demo` as the only branch that calls `demoData`; normal startup passes empty live inputs and lets the collector populate them over time.

- [ ] **Step 4: Update the desktop DTOs, labels, filters, and empty state.** Add capture status and egress path fields, remove wording that implies Clash is required, show “未检测到活动连接” for an empty snapshot, and keep unknown routes visibly qualified.

- [ ] **Step 5: Run desktop checks, Go tests, and vet.**

  ```bash
  dotnet run --configuration Release --project ClashLens.Desktop.Tests/ClashLens.Desktop.Tests.csproj
  go test ./...
  go vet ./...
  ```

- [ ] **Step 6: Commit the independent live-monitor behavior.**

  ```bash
  git add main.go server.go client.go ClashLens.Desktop/Infrastructure.cs ClashLens.Desktop/MainWindow.xaml.cs ClashLens.Desktop/MainWindow.xaml ClashLens.Desktop.Core/Models.cs ClashLens.Desktop.Core/PresentationLogic.cs ClashLens.Desktop.Tests/Program.cs
  git commit -m "feat: make live capture independent of Clash configuration"
  ```

### Task 5: Package the driver/runtime and publish a Windows x64 release

**Files:**
- Modify: `README.md`
- Modify: `build-windows.ps1`
- Modify: `ClashLens.Desktop/ClashLens.Desktop.csproj`
- Modify: `ClashLens.Desktop/Infrastructure.cs`
- Create: `ClashLens.Desktop/Assets/WinDivert.dll`
- Create: `ClashLens.Desktop/Assets/WinDivert64.sys`
- Create: `ClashLens-ThirdParty-Notices.txt`

**Interfaces:**
- The WPF app extracts the core and signed WinDivert runtime to a versioned Local AppData directory before the core starts.
- The ZIP contains `ClashLens.exe`, `README.md`, and the third-party notice; the app itself remains the only user-launched executable.

- [ ] **Step 1: Add packaging tests/checks for runtime extraction paths and missing-driver status.** Verify the core can start without the runtime files only by returning a capture-unavailable status and that the WPF extraction code does not overwrite a running version.

- [ ] **Step 2: Update the build script and project resources.** Embed the pinned x64 DLL/SYS assets, add the redistribution notice, and ensure normal publish does not include the old browser-facing package.

- [ ] **Step 3: Update the Chinese README.** Explain automatic system-wide observation, administrator permission, what metadata is visible, why encrypted proxy reuse can remain pending, how to handle the driver prompt, and that an empty table means no actual flow was observed.

- [ ] **Step 4: Run the full verification suite and publish.**

  ```bash
  go test ./...
  go vet ./...
  dotnet run --configuration Release --project ClashLens.Desktop.Tests/ClashLens.Desktop.Tests.csproj
  dotnet publish ClashLens.Desktop/ClashLens.Desktop.csproj --configuration Release --runtime win-x64 --self-contained true --output build/windows-x64 -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -p:DebugType=None -p:DebugSymbols=false -p:EnableWindowsTargeting=true
  ```

- [ ] **Step 5: Build and validate the ZIP.** Include the executable, README, and third-party notice; check ZIP CRCs, the PE machine field `0x8664`, and that no demo data is present in the normal startup path.

- [ ] **Step 6: Report the physical-Windows validation boundary.** State that Linux cross-compilation cannot prove driver installation, packet capture, UAC behavior, or WPF rendering; those require a Windows x64 smoke test with an actual direct connection, local proxy, VPN/TUN interface, and no-traffic period.

