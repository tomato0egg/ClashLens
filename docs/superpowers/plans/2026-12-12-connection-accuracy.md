# Connection accuracy and stable refresh

Goal: show the logical application visits reported by Mihomo without filling
the main table with their local transport endpoints, and keep rows readable
while monitoring continues.

This is a correction to the existing collection and presentation flows.
Implement inline in this standalone directory; no Git worktree is available.
The user's existing instructions authorize the fixes and a replacement ZIP.

Evidence: the supplied Clash Verge 2.4.3 UI uses metadata.host,
remoteDestination, destinationIP and process/processPath, and sorts by start
time. ClashLens ignores remoteDestination, freezes a missing first-poll OS
identity, sorts by volatile LastSeen, and replaces collection objects every
second. Its controller merge also leaves the reverse local server endpoint
as an independent apparent visit.

- [x] Add failing Go regressions for full-path process names, late TCP
  correlation proven by connection creation, refusal after tuple reuse, and
  separation of logical connections from paired transport endpoints.
- [x] Use existing Windows OWNER_MODULE decoding to collect TCP creation
  times, preserving a PID-table fallback. Prefer controller process identity;
  supplement it only with compatible, unique socket evidence. Never reassign
  already identified connection history to a new process.
- [x] Preserve raw rows and annotate their relationship to confirmed Clash
  records. Do not copy node, domain or byte counters into unrelated raw rows.
  Multiple logical requests may share one transport connection.
- [x] Add failing desktop regressions for remoteDestination, local/transport
  visibility, deterministic ordering and preservation of collection object
  identity during counter updates. Implement the minimal presentation helpers.
- [x] Apply the helpers to the WPF table and application list; default refresh
  to 5 seconds with 1/3/5/10-second options. Keep background collection running
  and retain pause. Default view hides local/related transport rows; a visible
  checkbox restores them. Application names use local executable product
  metadata with the actual executable path and PID available in details.
- [x] Run Go tests/vet, Windows cross-compilation, desktop and runtime checks;
  publish a self-contained Windows x64 1.3.0 package. Inspect actual embedded
  assets and ZIP integrity. State the Windows runtime verification boundary.
