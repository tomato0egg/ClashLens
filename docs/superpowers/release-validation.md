# ClashLens 1.3.1 release validation

Date: 2026-12-12 (Asia/Shanghai)

This workspace is a standalone source directory, not a Git repository. The
deliverables are a Windows x64 ZIP and a source ZIP; no merge or remote
publication is required.

## Requirement decisions

- Regular startup uses live Windows collection. The existing explicit
  `--demo` switch remains a separate UI preview path.
- Capture is independent of Clash. The optional controller enriches actual
  connection records with node chains and rules. Other proxy processes,
  TCP listeners, adapters and system proxy configuration are visible as
  evidence without inventing their internal nodes.
- Configuration inventory is separate from observed packet interfaces.
  A default route or configured proxy does not establish a connection's
  actual path.
- TCP handshake/FLOW evidence establishes initiation direction. TCP endpoint
  tables alone do not; outbound packets may be server responses. Both
  incoming and outgoing observed endpoints can be inspected.
- Never reattribute historical unknown packets using a current owner of the
  same port. Flow endpoint IDs separate tuple reuse; capture timestamps
  reject queued packets older than an owner's establishment event.
- A bounded metadata queue waits briefly for FLOW events. Already aggregated
  unknown history is never reassigned. Deleted FLOW owners only apply to
  packets captured within their observed lifetime.
- Existing TCP connections can use a fresh Windows OWNER_MODULE table only
  when the unique tuple, connection creation time and process creation time
  predate the actual packet capture. This fallback is labeled separately
  from FLOW evidence and does not assign UDP owners by current bindings.
- Automatic discovery reads bounded common local configuration paths and
  verifies loopback controllers. Each controller has separate connection
  history and namespaced IDs. Credentials remain in memory and do not appear
  in snapshots. Authentication failures do not create connection rows.
- Unverified listener/default-port probes are not presented as broken
  controllers. Configured failures, authentication challenges and previously
  verified controllers remain inspectable. Other TCP services stay in the
  network inventory, without guessing that they are controller APIs.
- The user reported a connected controller at 127.0.0.1:9090 returning 33
  actual connections, but both WinDivert layers failed with "A device which
  does not exist was specified" and zero captured packets. This establishes
  that controller and native endpoint collection work; it does not establish
  a reason for driver failure or restored full capture.
- WinDivert errors retain numeric Win32 codes and distinguish device,
  access-denied, signature, blocked-driver and BFE errors. Failed startup
  includes read-only runtime file, elevation, DOS device, WinDivert/BFE service
  status and driver ImagePath queries. No service is stopped or reconfigured.
- The connection template's two read-only Run.Text bindings explicitly use
  OneWay. WPF Run.Text defaults to TwoWay; attempting to write these display
  properties is a concrete defect in 1.3.0. The regression parses the actual
  window markup and checks its contract against the real DTO properties; it
  is not a WPF runtime test on Linux.
- Startup and dispatcher failures save local error details before fatal UI
  shutdown. Monitor-core startup errors preserve the window error state and
  save the exception. Error logging tolerates an unavailable log directory.
- Ordinary observed system connections without an explicit path policy are
  informational. Missing proxy node evidence does not hide their destination
  or create a policy alert by itself.
- The native WPF interface uses a light theme, local application icons,
  compact connection rows and a collapsible detail panel. Diagnostics expose
  actual collection and controller states without API secrets.
- The normal table prioritizes logical controller records and external
  system endpoints. Local communication, positively related transport
  endpoints and processes identified by an actual controller listener are
  expandable. Raw records remain available; no proxy upstream is assigned
  to a browser by process name or timing alone.
- Controller destinations use host/sniffHost/remoteDestination/destinationIP
  fields. Native endpoint IPs are labeled as system observations or local
  communication rather than a confirmed application website.
- Late controller-to-TCP correlation requires unique compatible process
  evidence, socket creation before the controller connection start, and a
  process lifetime covering that start. Existing known history cannot
  migrate to a different application or PID.
- Full process paths and extended Windows path prefixes are normalized.
  Same-name processes without a readable path remain separate by PID;
  a numeric PID without a process image is not counted as an identified app.
- UI refresh defaults to five seconds with selectable 1/3/5/10-second
  intervals. Live counter updates retain collection objects and positions;
  packet collection and the core's periodic polling continue independently.
- Established transport classification survives controller timeouts and
  completion of the corresponding logical requests. Native TCP creation
  identity remains stable when packet capture enriches an existing socket;
  fallback identities include owner evidence to avoid inheritance by a
  later process reusing the same PID and tuple.
- A long quiet period is labeled idle; it does not establish closure.
- The elevated runtime uses Program Files, content-addressed resource
  directories, ACL/reparse-point checks, pinned official WinDivert hashes,
  atomic writes and read leases. It replaces the plan's original
  user-writable runtime cache.
- The original plan's Git commit/worktree steps do not apply to this
  standalone directory. Implementation and release files are preserved.

## Automated checks

- Go unit/integration tests and `go vet` on Linux.
- Windows amd64 Go `vet`, compilation of tests (`go test -c`), and core
  cross-compilation. Windows tests are not executed on Linux.
- Desktop presentation checks: route policy, observed chains, separate
  application identities, CSV neutralization, DTO deserialization, incoming
  direction, empty real data, ordinary identified connections without node
  evidence and destinations with unknown initiation direction.
- Go regressions cover independent controller identity and health, automatic
  configuration discovery, authentication, metadata arrival order, connection
  lifetime ownership, ambiguous tuples, late application correlation,
  conflicting process identities, paired local transport, independent
  multiplexed visits, transport history across controller failure, capture
  promotion, fallback PID reuse and preservation of unknown history.
- Desktop regressions cover remoteDestination, IPv6 addresses, primary/raw
  visibility, null optional fields and preservation of row objects/order
  while live counters change.
- New regressions cover the actual read-only WPF bindings, listener probe
  noise versus confirmed controller failures, language-independent Win32
  error classification and local crash-log persistence/failure handling.
- Protected runtime's content digest and tamper detection checks. These do
  not execute Windows ACL APIs.
- WPF compilation and self-contained single-file Windows x64 publication.
- Normal-start core API smoke check: unsupported platform returns empty
  connection/inventory arrays, no demo data, and requires a session token.
- Release verification compares the actual single-file bundle's embedded
  core and WinDivert resource bytes with the current assets, checks PE x64
  and administrator manifest, and tests ZIP CRCs.

## Final release evidence

The final integrated source was checked again before packaging:

- `go test -count=1 ./...`: passed.
- Linux and Windows amd64 `go vet ./...`: passed.
- Windows amd64 `go test -c`: compiled successfully; not executed here.
- A fresh Windows amd64 core build matched the embedded core asset byte for
  byte. Core SHA-256:
  `333f3fbf7074845417fe3aa07e89da2fa924fa5c93e344981ec70ddcef8abf55`.
- All 19 desktop presentation/binding-contract checks, 5 protected-runtime
  integrity checks and 3 local error-log checks passed.
- Self-contained Windows x64 WPF publication completed successfully.
- The published executable's actual single-file bundle was inspected. All
  five embedded assets matched the current source assets; its PE machine
  is AMD64 and its manifest requests administrator access. The extracted
  managed assembly version is 1.3.1.0. Published executable SHA-256:
  `84e999dd12daa79cd61a647a9cfc7d35b7b963f54e6fea9c3e660153f210bf54`.
- Normal-start Linux API smoke check returned `demo=false`, `rows=[]`,
  unavailable capture, no controllers and empty inventory arrays. An
  unauthenticated request returned HTTP 401; authenticated rescan was
  accepted; SIGINT shutdown returned exit code 0.
- Prior 1.3 transport-lifetime regressions remain passing. The 1.3.1
  listener-noise and WinDivert-code reproductions were observed failing
  before correction. Crash-log tests first failed because no log was saved,
  then passed after implementation. The WPF binding-contract regression
  first rejected the default TwoWay binding and passes with explicit OneWay.

The release package includes its current source archive and a SHA-256
manifest. Packaging verifies ZIP CRCs, required entries, each payload hash
and byte equality between the source files and their archived copies.

The PowerShell packaging script was reviewed but not executed: PowerShell
is unavailable on this host. This release was packaged with Python after
the Go/.NET build and verification commands above. Its source archive
includes the Windows build script, official runtime assets and upstream
WinDivert source archive, without requiring an existing ClashLens source
ZIP in order to rebuild.

## Windows runtime validation still required

Linux compilation does not execute the Windows driver, UAC, WinHTTP,
IP Helper or WPF window. Actual Windows validation should cover startup,
driver availability, a newly opened outgoing TCP/UDP connection, a local
proxy request and response, an incoming server connection, available
tunnel/physical interfaces, existing TCP connection ownership, automatic
controller discovery with real Clash Verge configuration, the new UI at
different display scaling settings, stable selection and scroll while live
data changes, and an empty or unavailable capture. Local product-name reads
and Windows OWNER_MODULE table access also require real Windows validation.

The Go race detector was not run successfully: this host has no C compiler
for cgo. No race-detection or full-traffic coverage claim is made.
