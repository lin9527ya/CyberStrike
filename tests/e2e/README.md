# End-to-end lab tests

> **Phase 3 note (2027-01-01):** Go Workhorse (`implant/workhorse/`) and the
> Go-only `internal/beacon` / `internal/coffload` packages were removed. The
> sole implant implementation is the Rust Workhorse (`implant/workhorse-rs`);
> historical Go unit-test references below are obsolete. Equivalent Rust tests
> live in `implant/workhorse-rs/src/tests.rs` (`cargo test --manifest-path
> implant/workhorse-rs/Cargo.toml --locked [--features ghost]`).

## M1 (`TestM1ManualLifecycle`)

`go test ./tests/e2e -v -count=1` builds real `teamserver`, `c2ctl` and
`workhorse` binaries into a temporary directory, then verifies on ephemeral
ports:

- `c2ctl login` / listener creation with an explicit RoE scope
- implant enrollment and Noise_IK check-in
- `sessions ls`, `capabilities`
- `linux.whoami`, `hostname`, `ls`, `cat`, `ps` via `run --wait`
- normalized observation in `observations`, structured inline/blob results
- `events`, `trace`, `task get`
- hard-kill and restart of the teamserver: persisted task state plus
  transparent implant re-handshake and another completed task

No LLM environment variables or `agentd` process are involved.

## M2 coverage in the same test

The M1 test now also exercises the Linux M2 main line:

- `c2ctl socks` → gRPC `Tunnel` → L3 `PIVOT` frames → implant native dial,
  including a chunked echo and a half-close request/response server
- `c2ctl build` with embedded config/kill date and payload lineage
- `linux.upload` + footprint ledger + `cleanup plan/run` verification
- `c2ctl download` with 64KiB chunks, blob-offloaded chunk results, and a
  resume from a pre-seeded `.part` offset
- `c2ctl upload` with chunks, a pre-seeded resume state, and deduplicated
  pending footprints
- `linux.p2p_listen` relay: a child payload built with `--server-url` pointing
  at the parent relay checks in and executes a task through it
- `linux.bof` executing a real x86-64 COFF fixture (pure code, MS x64 ABI)
- `implant revoke` → session CLOSED + dropped transport

## Windows (`TestWindowsGhostBOF`)

Requires a local Wine runtime (see `scripts/wine-local.sh`; the test skips when
`~/.local/share/cyberstrike/wine-root` or the launcher is absent). It builds
real `teamserver`/`c2ctl`, then:

- `c2ctl build --goos windows --goarch amd64 --ghost` produces an embedded-config
  Windows Ghost-profile PE (Go shared core with `-tags ghost`; pivot/P2P removed)
- starts the PE under `scripts/wine-local.sh` and waits for check-in
- executes Windows `linux.whoami`, `linux.ls path=C:\windows`, `linux.ps`
- runs `c2ctl bof tests/e2e/testdata/bof_beacon_demo.o --arg z:world --arg i:42`:
  the BOF uses `BeaconDataParse/Extract/Int`, `BeaconFormat*`, `BeaconPrintf`,
  `BeaconOutput`, and `KERNEL32$GetCurrentProcessId` (resolved through the
  loader's `DLL$Func` import path), and asserts `hello world 42 pid=`,
  `fmt:42`, and `raw-output`

The fixture object is checked in; rebuild it with mingw if the C source changes:

```bash
x86_64-w64-mingw32-gcc -c -O2 -fno-stack-protector \
  -fno-asynchronous-unwind-tables -fno-ident -mno-stack-arg-probe \
  -o tests/e2e/testdata/bof_beacon_demo.o \
  tests/e2e/testdata/bof_beacon_demo.c
```

`-short` skips the Wine test.

## M2 remaining coverage

`TestM2CreditFlowAndL3Relay` builds real `teamserver`/`c2ctl`/`workhorse` and
verifies:

- `linux.p2p_listen` with `transport=relay`: a child payload built with
  `--server-url http://<parent-relay>` sends HTTP carrier requests over local
  TCP, which the parent tunnels as L3 `FRAME_TYPE_RELAY` frames through its
  authenticated poll channel to Teamserver; the child checks in and executes a
  task
- credit-window flow control: a 216 KiB SOCKS5 echo exceeds the 64 KiB initial
  per-stream credit window in both directions, proving chunking, blocking and
  `PivotCredit` replenishment

`TestM2WindowsNamedPipeP2P` (Wine, skips without it) verifies the Windows SMB
Named Pipe transport: a Windows parent Workhorse listens on `\\.\pipe\...`
with `transport=smb`, a child built with `--server-url pipe://...` speaks HTTP
over the pipe, and its task commits through the parent's L3 `RELAY` path.

`TestM2OOBCLIEncryptedRoundTrip` starts a real `c2ctl oob serve` hub and runs
`oob offer`/`put`/`get` on a >200 KiB file: the restored bytes match, the hub
only stores sealed chunks, and a second `get` fails after the remote burn.

`TestM2GhostStage0NativeLoader` compiles `implant/ghost/stage0/stage0.c` with
mingw-w64, seals a tiny x86-64 assembly Stage-1 stub with AES-256-GCM
(AAD `cyberstrike:stage1`), runs the W^X loader under Wine and asserts the
Stage-1 return code 42; a tampered ciphertext must be rejected. All four tests
skip with `-short`.

The expanded Windows Beacon BOF fixture (`TestWindowsGhostBOF`) additionally
covers `BeaconDataShort`, `BeaconDataLength`, `BeaconAddValue`/`GetValue`/
`RemoveValue`, `BeaconGetSpawnTo`, `BeaconIsAdmin`, `BeaconRevertToken` and a
`BeaconSpawnTemporaryProcess` import stub.

## M2 boundaries

The BOF/Beacon surface remains a compatible subset (not the full Cobalt Strike
API); the Go Ghost profile does pre-flight debugger checks and sleep-slice
scratch scrubbing rather than full image/heap sleep encryption; the native C
Stage-0 loader is a lab prototype operating on a sealed PIC blob plus a
hex-encoded key argument and is not yet wired into `c2ctl build`; OOB is an
independent hub/CLI data plane and does not automatically switch over from the
normal task/blob path. `c2ctl upload`/`download` now persist a SACK bitmap and
only send missing chunk indices on resume while remaining compatible with legacy
`offset`-only state.


## M3 (`TestM3EdgeEnvelopeLifecycle`, `TestM3DeadManFreezeAndUnlock`)

`TestM3EdgeEnvelopeLifecycle` builds real `teamserver`, `c2ctl` and `edge`
binaries and runs the full M3 edge path with envelope-encrypted storage:

- teamserver starts with `--passphrase-file`; DB uses the XTS-encrypted SQLite
  VFS, blobs use per-artifact HKDF + XChaCha20-Poly1305, and server/CA keys are
  sealed under the vault DEK
- listener creation + `c2ctl profile publish` v1; two edges enroll with
  short-lived edge-CA certificates and connect over the mTLS
  `EdgeBackhaulService.Connect` stream, receiving the active profile
- unauthenticated/wrong-host probes are transparently served by a local decoy
  upstream
- an edge-built payload checks in through primary, runs `linux.whoami`, then
  keeps working after profile v2 is hot-published (v1/v2 coexist); a new v2
  payload checks in alongside it
- primary edge process is killed: both existing sessions continue over backup
  with the same session IDs and Noise_IK transports
- a third edge is started and `c2ctl listener endpoints` makes the gateway push
  `UpdateEndpoints`; both payloads log `endpoints updated`, then backup is
  killed and they migrate to the third edge
- `c2ctl edge revoke` on the active edge cuts its backhaul immediately (edge
  logs `edge revoked by teamserver`, list shows `REVOKED`); restarting backup
  restores both sessions
- `pki issue-role`/`revoke`/`list` are exercised; a large `linux.cat` result
  creates an encrypted blob which decrypts via `artifact get`; raw DB, blob,
  sealed server key and sealed CA key files contain no plaintext markers
- `c2ctl key shred --confirm --confirm-phrase SHRED-ENVELOPE --hardware-key <pem>`
  (server started with `--shred-pubkey <pub.pem>`) exits the server, removes
  `key_envelope.sealed`, and a restart with the same passphrase refuses to open
  the existing database; raw DB/blob files remain ciphertext

`TestM3DeadManFreezeAndUnlock` starts a server with `--deadman-timeout 3s`,
proves `c2ctl keepalive` extends the deadline, waits for the cold-lock exit,
confirms `key_envelope.sealed` is preserved, and restarts with the same
passphrase to find the listener intact.

Both tests are skipped with `-short`.


## M3 control-plane mTLS (`TestM3ControlMTLS`)

Builds real `teamserver`/`c2ctl` and starts the mTLS admin listener alongside
the legacy token bootstrap listener:

- plaintext gRPC to the mTLS port is rejected
- operator/ai/builder/analyzer role certificates are issued through the
  bootstrap listener and each logs in via `c2ctl login --cert/--key/--ca`
- operator can create/list listeners; AI can list capabilities/listeners but is
  denied infrastructure mutation; builder is limited to build-time reads/RPCs
  and analyzer is denied listener access
- builder can call `ListListeners` and `RecordPayload` over mTLS but gets
  `PermissionDenied` on `ListSessions`/`GetArtifact`; analyzer gets authz-past
  `NotFound` on an unknown artifact and `PermissionDenied` on
  `ListSessions`/`ListListeners`
- revoking a certificate through the bootstrap listener makes the very next
  RPC on an already-established mTLS connection return `PermissionDenied`,
  cancels its active `WatchEvents` stream, and blocks a new TLS connection
  with the revoked certificate

Skipped with `-short`.


## M4 (`TestM4GovernanceLifecycle`, `TestM4WebGovernanceConsole`)

`TestM4GovernanceLifecycle` boots a real encrypted teamserver + workhorse and
exercises the governance loop:

- capability manifest `lint`/`publish` + linter rejection of a mutating
  capability without a cleanup recipe
- `policy list`/`simulate` (ALLOW, REQUIRE_HITL, human `--force` downgrade to
  ALLOW_WITH_WARNING, simulated AI actor)
- high-noise upload without envelope -> PENDING_APPROVAL -> approvals list ->
  approve -> COMMITTED + target file written
- pending approval across a policy hot reload -> `INVALIDATED_STALE` and no
  target write; allow-all weak policy rejected by mandatory regression; valid
  new policy version hot-loaded and persisted
- tactical envelope covers an upload and consumes its 30-point risk budget;
  second use exceeds budget -> REQUIRE_HITL; envelope revoke
- pending task cancellation -> CANCELLED_LOCAL with no target effect
- AI mTLS role acquires exclusive lease; human operator preempts (higher
  priority, fencing token increments), AI pending task becomes
  CANCELLED_PREEMPTED, AI submission with old fencing token is rejected with
  `stale fencing token`, human task with new token commits, release lease
- narrow-scope listener session: RoE out-of-scope task with `--force` still
  yields REJECTED_POLICY / HARD_DENY / `roe.scope.strict_boundary`
- world graph endpoint returns projection metadata

`TestM4WebGovernanceConsole` checks the embedded V1 workbench shell: Chinese
`zh-CN` title/labels, topbar/rail/session tree/asset matrix/C2 console/Dock and
palette hooks, light/dark theme controls, light-theme CSS tokens and the
persisted `cs_theme` browser state. It covers Connect JSON `Login` (401 without
token, accessToken with token), `CreateListener`, `ListSessions`,
`ListPolicyRules`, `GetWorldGraph`, envelope create/list/revoke,
`ListApprovals`, and an unimplemented method returning 501 JSON. It also starts
Teamserver with `--web-build-source <repo>`, verifies authenticated build info,
creates a listener on a separate free port (not the bootstrap `--implant-addr`),
confirms the new HTTP carrier port is actually bound and answers the Gateway with
401, creates a real Linux payload through `POST /api/web/build`, checks the returned
size against the downloaded ELF magic, and confirms `ListPayloads` contains the
new lineage. The build requires the Go toolchain and populated module cache.

`internal/server` additionally has platform-independent tests for the localized
workbench assets, authenticated `/api/web/build/info` disabled-state behavior,
safe download filenames, listener URL normalization, and dynamic HTTP port
binding and shutdown, plus task-result protobuf-to-JSON decoding/validation for
the Web file browser and C2 console result rendering.

Existing M1/M2 e2e calls that exercise noise tier >= 3 human actions
(`linux.upload`, chunk uploads, `linux.bof`, cleanup `linux.rm`) now pass
`--force`, matching the M4 default policy (RoE remains enforced).

Both tests are skipped with `-short`.


## M3 strict mTLS (`TestM3StrictMTLSOnly`)

Boots a real Teamserver with the legacy token listener, issues an operator role
certificate, then restarts with `--admin-addr -`:

- the old legacy token gRPC port is no longer bound
- Web `Login` with the operator token is rejected (`legacy token login
  disabled`), so no bearer token can be minted
- login and `listener list` over the mTLS port with the issued operator
  certificate still succeed
- starting Teamserver with both `--admin-addr -` and `--admin-mtls-addr -` fails
  closed with an explicit error

## M4 follow-ups (`TestM4CapabilityColdRootSignature`, `TestM4P2PTopologyAndCascadeCancel`)

`TestM4CapabilityColdRootSignature` starts Teamserver with
`--capability-pubkey` generated by `c2ctl pki cold-root`:

- unsigned `capability publish` is rejected with a signature-required error
- `c2ctl capability sign` produces a 64-byte detached signature; publishing
  with `--signature-file` or inline `--key` succeeds and lists the capability
- publishing a tampered manifest with the old signature fails verification
- a signed `--capability-dir` manifest loads at startup, an unsigned one fails
  closed, and the signed persisted manifest reloads after Teamserver restart

`TestM4P2PTopologyAndCascadeCancel` establishes a parent/child L3 RELAY session
tree and queues a task on the child (which sleeps 30s):

- `sessions ls` shows `parent_session_id` for the relayed child
- `sessions cancel-tasks --cascade=false` on the parent leaves the child task
  queued
- `sessions cancel-tasks --cascade` lists root+child sessions and moves the
  child task to `CANCELLED_LOCAL`; task state events confirm the transition
- unit tests additionally cover `P2P_CHILD_OF` graph edges, `DISPATCHED` →
  `CANCEL_REQUESTED` with a `CANCEL_TASK` control-outbox row, and the legacy
  token auth path disabled in strict mTLS mode

## M4 shared read leases (`TestM4SharedReadLeases`)

Boots a real Teamserver + Workhorse and logs in three distinct operator clients:

- two clients acquire `SHARED_READ` leases on the same session; each gets a
  distinct monotonic fencing token, `lease list` reports both in `HOLDERS`, and
  both can run `linux.whoami` with their own token
- a missing token, wrong holder, and non-holder read task are rejected
- acquiring an exclusive lease while shared readers exist is rejected with a
  lease conflict
- renewing and releasing reader A leaves reader B active; reader B can still
  run `linux.hostname`; releasing B returns the lease to `FREE` and subsequent
  reads no longer need a token
- audit/outbox events include `lease.acquired` / `lease.released`

Unit coverage in `internal/task` additionally verifies same-actor re-acquire
renewal, wrong-holder renewal, double release, per-holder token invalidation,
human-priority preemption of shared AI readers (queued tasks become
`CANCELLED_PREEMPTED`, `lease.preempted` outbox event), and task admission
rules under `SHARED_READ`.

## M4 time-driven lifecycle reconciliation (`TestM4LifecycleReconcileOfflineRecoveryAndLostConvergence`)

Linux-only (`//go:build linux`, because it uses `SIGSTOP`/`SIGCONT` on the real
Workhorse processes). It starts Teamserver with short reconciliation windows
(`--reconcile-interval 200ms --session-offline-grace 500ms
--session-lost-grace 8s`) and a real parent → L3 relay → child P2P pair:

- acquires a 1s exclusive lease on the parent, pauses the parent process, and
  waits until both parent and child become `SUSPENDED_OFFLINE` with no lease RPC
- waits for the background `lease.expired` event and `lease list` returning
  `LEASE_MODE_FREE` for the parent
- creates a child task while both are offline, confirms it remains `QUEUED`,
  then resumes the parent: child returns `ONLINE`, the task commits, and
  `session.offline` / `session.resumed` events are present
- pauses the parent again, queues another task, holds a 2m exclusive child
  lease, and waits past the lost threshold: the lease is reclaimed (`FREE`),
  the never-dispatched task becomes `CANCELLED_LOCAL`, and `diagnose --session`
  exposes `transport.session_lost`
- resumes the parent once more: the child returns `ONLINE` without
  resurrecting the terminal task

Unit coverage in `internal/task` and `internal/lifecycle` uses a fake clock for
threshold boundaries, recursive P2P offline cascade without flicker, resume
probing (AT_MOST_ONCE original tasks are never re-dispatched), all-or-nothing
lost convergence (tasks, approvals, lease fencing), TTL expiry only for online
sessions, exclusive/shared lease expiry, slow-beacon probe windows, and
idempotent repeated ticks.

## M5 (`TestM5BuildFactoryAnalyzerAndCleanup`)

Builds real `teamserver`, `c2ctl`, `workhorse`, `builder`, `analyzer` and
`analyzer-worker` binaries and verifies the factory/offline-parse loop:

- builder and analyzer authenticate over the control-plane mTLS listener with
  least-privilege role certificates issued by `c2ctl pki issue-role`
- `builder` compiles a BuildSpec with L2 mutations, runs the network-isolated
  `--self-test` sandbox, passes static preflight, records payload lineage and
  produces functional output; a second seed produces different bytes, sha256
  and mutation summary
- `lab_fault: crash` with `max_attempts: 2` is caught by the sandbox with
  structured diagnostics (`verification.sandbox` FAIL + panic detail), leaves
  no output file and does not record lineage
- hygiene `forbidden_strings` (`linux.whoami`) and `forbidden_domains`
  (`github.com`) fail static preflight and block issuance
- `linux.cat` of a >16 KiB JSON config creates an `ArtifactCreated` blob; the
  analyzer worker unwraps the `FileContentResult`, parses the JSON config and
  emits a strict Graph Diff (4 facts: host, endpoint, identity, secret
  fingerprint; 1 `VALID_ACCESS` edge); `ApplyGraphDiff` writes observations,
  graph nodes/edges and outbox events; the plaintext password never appears in
  the Graph Diff, world graph or report
- rerunning the analyzer with the same state dir does nothing; a fresh state
  dir re-parses and gets `duplicate=true` from the server with no duplicate
  events
- malicious ZIP (path traversal) and malformed minidump (huge stream count)
  artifacts are rejected inside the sandboxed worker as failed records; no
  escaped file is created and no Graph Diff is applied
- two uploads produce footprints; `cleanup plan` lists them in reverse creation
  order; `cleanup run` succeeds and appends `linux.stat` secondary verification
  (`exists=false`) for each; target files are gone and the ledger is
  `VERIFIED_CLEANED`
- `c2ctl report --format md|json` renders sessions, graph labels/edges, tasks,
  footprint cleanup, payload lineage, events and JSON summary without leaking
  the plaintext secret

Skipped with `-short`.


## M6 (`TestM6MCPAndAgentRuntime`)

Builds real `teamserver`, `c2ctl`, `workhorse` and `agentd` binaries and
verifies the AI/MCP boundary end to end:

- `agentd` rejects a non-AI (builder) role certificate and only accepts
  short-lived `role=ai` mTLS certificates
- native MCP over stdio: `initialize`, deterministic sorted `tools/list`
  (executor sees dynamic `cap_*` tools, no revoke/shred/publish/approve tool),
  redacted `resources/read world://vrf/<vrf>/graph` with synthetic `SESS_*`
  token and fenced untrusted payload, no raw session id
- capability tool returns an async `TaskTicket` in well under the 2-second
  beacon sleep; `wait_for_events` wakes on settlement and returns
  `COMMITTED`; the task is attributed to `ACTOR_KIND_AI_AGENT`
- high-noise `linux.upload` via AI returns `PENDING_APPROVAL` with an
  approval card id/rule and does not touch the target; human `approvals
  approve` then commits it, human reject returns `REJECTED_HUMAN` with the
  rejection reason and no target write
- hallucinated `SESS_999` is rejected as `E_UNMAPPED_REDACTION_TOKEN`,
  `force` is rejected as `E_FORBIDDEN`, and an out-of-scope RoE session
  returns `REJECTED_POLICY` / `HARD_DENY` / `roe.scope.strict_boundary`
- async stdio server notification `notifications/task_settled` is observed
- `agentd` orchestration against a scripted OpenAI-compatible HTTP model:
  projection → model tool call → async ticket → park → wake on event → stop;
  checkpoint reload finds the committed AI task and JSONL trajectory contains
  `model_decision`, `ticket_pending`, `wake`, `stop`
- a second orchestration run with `--max-steps 2` auto-suspends with
  `status=SUSPENDED`, `suspend_reason=budget.steps_exhausted`, and only two
  model calls

Skipped with `-short`. Unit coverage lives in `internal/redact`,
`internal/board`, `internal/mcp` and `internal/ai`.


## M7 (`TestM7HardeningDiagnosticsChaosAndRunbooks`)

Builds real `teamserver`/`c2ctl`/`workhorse` and verifies hardening and
pre-engagement acceptance:

- `c2ctl diagnose --task` Markdown view and `--trace --format json` show
  findings, transitions, events, audit and `probable_layer`; HITL pending task
  reports `governance.hitl`; after rejection the view shows `REJECTED_HUMAN`
- 8 concurrent `linux.whoami --wait` tasks through real gRPC/SQLite all commit
- chaos drill: SIGSTOP the implant, create a queued task, SIGKILL/restart the
  Teamserver on the same encrypted data directory, resume the implant and
  verify the persisted task eventually commits and diagnoses cleanly
- `c2ctl incident list/show teamserver` expose the five runbooks and
  hardware-shred requirements; `key shred --confirm` without the second phrase
  is rejected locally
- AI incident response: mTLS AI certificate + exclusive lease + pending task
  -> `c2ctl incident run ai` revokes the certificate, human-preempts the lease
  and leaves the task `CANCELLED_PREEMPTED`; revoked AI cert cannot connect
- reversible `incident run teamserver --mode freeze` exits the server while
  preserving `key_envelope.sealed`; restarting with the same passphrase
  recovers the session and diagnostics

Unit coverage: `internal/store/stress_test.go` (16x25 concurrent outbox+audit
write pressure with `PRAGMA integrity_check`), sandbox network namespace has
only `lo`, `internal/harden` RLIMIT_CORE=0, `internal/pki` public key loader,
`internal/runbook` five-scenario invariants, and M3 hardware-key shred e2e.

## M3 strict mTLS Web console (`TestM3StrictMTLSWebConsole`)

Boots Teamserver once with the token admin port to issue an operator and a
builder role certificate, then restarts with `--admin-addr - --web-mtls-addr`:

- the operator certificate loads `/ui/` over mutual TLS, `/api/web/session`
  reports `mode=mtls role=operator` with the certificate common name, and
  Connect JSON (`ListSessions`) succeeds
- the builder certificate can call its allowed `GetServerInfo` RPC but gets
  `403 permission_denied` on `ListSessions` and on `/api/web/build/info`
- a TLS client without a role certificate cannot complete the handshake
- revoking the operator serial invalidates the very next request (`401
  revoked`)

Unit coverage in `internal/server` additionally verifies per-request
certificate revalidation, unknown serial rejection, token-mode `/api/web/session`,
security headers and the SSE stream (`TestWebEventStream...`: backfill, live
fan-out, `since` replay, unauthenticated 401, and stream closure when the
certificate serial is revoked).

## M4 cancel convergence (`TestM4CancelAfterDispatchConverges`)

Linux-only (`//go:build linux`, because it uses a FIFO to hold the capability
open). A real Workhorse dispatches `linux.cat` on a FIFO path and blocks in the
read while the poll loop keeps running; `c2ctl task cancel` moves the task to
`CANCEL_REQUESTED`, the implant cancels the running capability and replies
`TaskCancelled`, and the task converges to `CANCELLED_ON_TARGET`. Releasing the
FIFO afterwards lets the abandoned read finish in the background without
changing the terminal state.

Unit coverage in `implant/workhorse` additionally verifies the target-side
control replies: `CancelTask` for an unknown task emits `TaskCancelled` and
suppresses a late dispatch, `CancelTask` for an already-finished task emits
nothing (the cached result converges the server to `COMPLETED_AFTER_CANCEL`),
`ProbeTaskState` answers `RUNNING` for queued/running tasks, `ALREADY_EXECUTED`
with the cached result, `UNKNOWN_EVICTED` for a task that left the ring's
bounded eviction window, and `NOT_RECEIVED` otherwise.

## M8 implant runtime and capability pack (`TestM8ConcurrentTasksKeepBeaconResponsive`, `TestM8CapabilityPackV1`)

Linux-only (`//go:build linux`). Both boot a real Teamserver, Workhorse and a
4-worker runtime (`--max-concurrent 4`).

- `TestM8ConcurrentTasksKeepBeaconResponsive`: while `linux.cat` is blocked on
  a FIFO, a second task (`linux.whoami`) submitted to the same session still
  completes, proving the poll loop/heartbeat is not blocked by capability
  execution; cancelling the blocked task converges it to `CANCELLED_ON_TARGET`.
- `TestM8CapabilityPackV1`: `linux.hash` returns the expected SHA-256 for a
  known file; `linux.env`, `linux.users`, `linux.sysinfo` and `linux.netstat`
  complete and decode into their new structured payloads; `linux.exec` (high
  noise, `ai_allowed:false`) lands in `PENDING_APPROVAL`, runs after
  `c2ctl approvals approve`, and returns stdout plus `exit_code: 0`.

Unit coverage in `implant/workhorse`: `runtime_test.go` (concurrent execution
and sleeper wake-up, duplicate dispatch, cancel for unknown/queued/running/
finished tasks, dispatch deadline → TIMEOUT, queue-full immediate error,
`AbortAll` allowing fresh redispatch, RUNNING probe), `exec_command_test.go`
(argv execution, non-zero exit code, `timeout_sec`, invalid params),
`hash_test.go`/`env.go` tests, Windows-tagged netstat table parser and
library-smoke tests, and Linux-tagged `/proc/net`, users and sysinfo parser
tests.

## M8-3 in-band blob streaming (`TestM8LargeResultBlobStreaming`)

Linux-only (`//go:build linux`). Uses the real Teamserver/Workhorse binaries
from `m8StartEnv`. A 600 KiB file is read via `linux.cat`, producing a result
payload above the 256 KiB streaming threshold so the implant uploads it as
`FRAME_TYPE_BLOB` chunks instead of an inline `TaskResult`:

- the first task converges to `COMMITTED` with an artifact id; the
  `blob_transfers` row is `COMMITTED` with `received_bytes == total_bytes`,
  multiple chunks, and the staging directory has no leftover `.part` file;
- `c2ctl artifact get` returns the protobuf payload, which decodes to
  `FileContentResult` with the original bytes and path;
- a second identical `linux.cat` produces byte-identical payload and hits the
  SHA-256 dedup path: same artifact id and an all-zero chunk bitmap on its
  `blob_transfers` row (no chunk frames were needed).

Unit coverage for the transfer layer lives in `internal/blobxfer` (SACK
out-of-order acks, duplicate chunks, checksum/offset/length validation,
checkpoint resume across a rebuilt Service, dedup, task-not-active abort,
parameter/session validation), `internal/gateway/blob_test.go` (blob control
and chunk frame routing), `internal/transfer` (`Bytes`/`SACKFromBytes`), and
`implant/workhorse/blobout_test.go` (init/chunk/finalize state machine,
out-of-order bitmap retransmit, transport-loss resync, dedup, timeout, bounded
held set).

## M8-4 high-noise capability pack (`TestM8HighNoiseCapabilityPack`)

Linux-only (`//go:build linux`). Boots a real Teamserver + Workhorse session
via `m8StartEnv` and exercises the default governance loop for every M8-4
capability (all require HITL approval; `c2ctl approvals approve` queues them):

- `linux.token_enum`: `PENDING_APPROVAL` -> approved -> `COMMITTED`; result
  JSON contains `supported: true`, `os: linux` and capabilities/uid facts.
- `linux.cred_collect`: collects a seeded `aws_credentials` file with
  `max_bytes=4096`, returns its SHA-256 (`cloud_token` kind) and projects a
  `secret_ref` anchor (`cred:<path>`) plus the `task.result.linux.cred_collect`
  observation into SQLite.
- `linux.persist_install` (`mechanism=file`) writes the entry, registers a
  `PENDING_CLEANUP` footprint bound to `linux.persist_remove`; `cleanup plan`
  lists it; approving `linux.persist_remove` with the mapped name/path deletes
  the file, removes the pending plan entry and marks the footprint
  `VERIFIED_CLEANED`, with `footprint.created`/`footprint.cleaned` outbox
  events and `approval.approve` audit entries present.
- `linux.inject` carries the approval gate and on Linux returns
  `supported: false` without executing anything.

Unit coverage: `internal/capability/builtin_test.go`
(`TestM84HighNoisePackMatrix`: aliases, metadata matrix, linter, parameter
validation for all five capabilities), `internal/capability/manifest_test.go`
(`TestLinterHighNoiseAIDisallowedGates`), `internal/policy/policy_test.go`
(AI-disallowed hard-deny rule even with an envelope), `internal/task/governance_test.go`
(`TestM84HighNoiseCapabilitiesGovernanceAndCleanup`: human HITL, AI hard deny,
envelope allow-for-human/reject-for-AI, footprint register/verify with cleanup
params map, outbox/audit), `internal/worldmodel/capability_projection_test.go`
(`TestNormalizeResultProjectsM8HighNoiseShapes`), and
`implant/workhorse/caps_m8_test.go` plus `caps_m8_windows_test.go` (credential
collection/truncation, file/cron install/remove idempotency, Windows Run key
round-trip with registry cleanup, token metadata, and Windows self-injection
of `xor eax,eax; ret` returning exit code 0).

## M9 transport hardening (`TestM9HeartbeatWorkWindow`, `TestM9SessionRekeyServerTrigger`, `TestM9SessionRekeyImplantTrigger`, `TestM9ServerKeyRotation`)

Linux-only (`//go:build linux`). They use the real Teamserver/Workhorse
binaries via `m9StartEnv` (which forwards extra teamserver flags and
`c2ctl implant enroll` flags) and read session/outbox state from SQLite.

- `TestM9HeartbeatWorkWindow`: starts the teamserver with
  `--reconcile-interval 500ms --session-offline-grace 1s --session-lost-grace 2s`;
  asserts an invalid window is rejected, `c2ctl sessions heartbeat --sleep 1
  --jitter 0 --work-window '<day> HH:MM-HH:MM UTC' --long-tail 100` (same UTC
  day, starting ~14s out, skipped near UTC midnight) prints generation 1 and
  the window appears in `sessions ls` with `long_tail=100%`, the `hb_*`
  columns (including `hb_long_tail_pct=100`) are stored, workhorse logs
  `heartbeat policy applied` with `long_tail_pct=100`, `last_seen_at` stays
  frozen for 4s off-window while the session remains `ONLINE` despite the 1s
  offline grace, then advances once the window opens, and `--clear` resets
  `hb_sleep_sec=0` / `hb_long_tail_pct=0` / empty window / generation 2.
- `TestM9SessionRekeyServerTrigger`: teamserver runs with
  `--transport-rekey-age 4s`; within ~20s `key_epoch` reaches >= 2, the session
  stays `ONLINE` with the same id and a single row, `session.online` outbox
  count stays 1, workhorse logs `transport rekeyed`, and `linux.whoami` still
  reaches `COMMITTED` with a username result.
- `TestM9SessionRekeyImplantTrigger`: teamserver uses default thresholds;
  `c2ctl implant enroll --rekey-after-sec 2` makes the implant self-trigger the
  rekey (epoch >= 2, session continuity, `linux.whoami` still completes).
- `TestM9ServerKeyRotation`: generates an offline cold root, starts the
  teamserver with `--cold-root-pubkey` and `--server-key-retire-grace 1s`,
  prepares epoch 2, signs offline with `c2ctl server-key sign`, activates it,
  and asserts the running session adopts the signed `ServerKeyUpdate` and
  rekeys the same session (`key_epoch`/`server_key_epoch` both 2, session count
  and `session.online` count stay 1, workhorse logs `server key update
  adopted`); then verifies new `implant enroll` configs embed
  `server_key_epoch=2`, the new public key and the cold-root verify key, and
  retires epoch 1 after grace.

Unit coverage: `internal/hbpolicy` (window grammar, timezones, `ActiveElapsed`
across days, `Override.Effective`), `internal/gateway/rekey_test.go` (epoch
resolution branches, rekey notification threshold, `HeartbeatPolicy` generation
frames including clear and new-transport resend), `internal/lifecycle`
(fake-clock work-window liveness and effective sleep), `internal/task`
(effective-heartbeat deadline, off-window gap extension, `ProbeOverdue`
counting only in-window time), `internal/worldmodel` (`Rekey` skips duplicate
`session.online` and audits `session.rekey`), `internal/provision` (rekey
threshold defaults/round-trip), and `implant/workhorse/heartbeat_policy_test.go`
(apply/clear/invalid policy, `nextIdleSleep`, `shouldRekey`, `resetTransport`),
`internal/serverkey` (canonical rotation message, sign/verify matrix),
`internal/server/control_m9_keys_test.go` (legacy key file migration, pending
not accepted for handshake, bad signature/epoch/cold-root rejections,
persistence across reload, grace/active-session/force retirement with private
key wipe, RPC audit/outbox/role checks), `internal/gateway/rekey_test.go`
(dual-slot handshake selection, `ServerKeyUpdate` frame per transport epoch),
`internal/provision` (server key epoch/cold-root fields and validation), and
`implant/workhorse/server_key_update_test.go` (verified adoption, duplicate /
older / bad-epoch / tampered / missing cold-root handling).

## M9 WebSocket carrier (`TestM9WebSocketCarrier`)

Linux-only (`//go:build linux`). Uses `m9StartEnvWith` to pass
`--server-url ws://<implant-addr>` to `c2ctl implant enroll` while the
teamserver runs with `--transport-rekey-age 4s`. It asserts the enrolled
`implant.json` embeds the `ws://` URL, the session comes online over `/v1/ws`
with `key_epoch=1`, a server-triggered rekey advances the same session to
epoch >= 2 while keeping the session `ONLINE`, the session row count and
`session.online` outbox count stay 1, the Workhorse log contains
`transport rekeyed`, and `linux.whoami` still reaches `COMMITTED` over the
rekeyed WebSocket transport.

## M10 platform (`TestM10PlatformPlaybookCapsDataPlaneOOB`)

Linux-only (`//go:build linux`). Starts a real Teamserver + Workhorse session
with an isolated `HOME` containing `.ssh/id_rsa` and `.aws/credentials`, then
discovers the Web address from the teamserver log (`web_addr=...`) and logs in
as the operator token.

- Playbook: `POST /api/web/playbook` with `{"playbookId":"recon-5"}` returns
  five submitted steps sharing one non-empty `traceId`; every step task
  reaches `TASK_STATE_COMMITTED` and SQLite shows 5 committed tasks for that
  trace.
- Capabilities v2: `linux.port_check` against a real local TCP listener
  commits and projects an `endpoint_port` anchor plus an
  `EDGE_TYPE_CAN_REACH` canonical edge; `linux.cron` and `linux.cred_enum`
  commit with `task.result.linux.*` observations and at least two
  `secret_ref` anchors (`clue:*`) from the seeded credential files.
- Data plane / OOB: `GET /api/web/data-plane` exposes `oobEnabled`,
  `oobOffers`, `blobTransfers`, `pivotStreams` and `pivotQueues`;
  `POST /api/web/oob/offers` issues an offer whose endpoint points at the
  listener's `/oob/<transfer>` URL; chunk PUT/GET on that endpoint succeeds
  with the bearer token and returns 403 without/with a wrong token; the
  data-plane snapshot lists the transfer without leaking the bearer token;
  `POST /api/web/oob/burn` removes the offer and the chunk endpoint returns
  404.

## Platform unit coverage added with the update

- `internal/worldmodel/capability_projection_test.go`:
  `TestNormalizeResultProjectsCronRegistryAndCredShapes` covers cron string
  and object entries, registry value/subkey/matches shapes, and `cred_enum`
  SSH file clues (artifact/security-control/secret anchors and edge counts
  match the projection tables).
- `implant/workhorse/caps_v2_test.go`: `TestCapsV2PortCheck` (reachable local
  listener, closed port, missing target), `TestCapsV2PersistenceAndCredEnumShapes`
  (cron entries/count shape, cred_enum shape without secret leakage) and
  `TestCapsV2RegistryQuery` (non-Windows `supported:false`, Windows invalid
  hive rejection).
- `internal/buildfactory/preflight_embedded_test.go`: `TestBlockedBytes` and
  `TestEmbeddedConfigChecksDetectsDomainAndPrivateKey` (embedded-config domain,
  forbidden string and private-key evidence; clean binary passes).
- `internal/server/webdataplane_test.go`: `TestWebOOBBaseURLSelection`
  (default endpoint uses the latest active listener URL, explicit `base_url`
  override, invalid scheme rejected) on top of the existing OOB offer/burn
  API test; `internal/server/oob_cleanup_test.go`
  (`TestRunOOBCleanupRemovesExpiredOffers`) verifies periodic expiry cleanup
  and goroutine shutdown.
- `internal/provision/config_test.go`: `TestParseConfigAcceptsWebSocketAndMixedEndpoints`
  accepts `ws://`/`wss://` server URLs and trims mixed endpoint entries.

## M9 carriers, shaping, OOB handoff and edge WebSocket

Linux-only (`//go:build linux`). `tests/e2e/m9_carriers_test.go` adds:

- `TestM9TCPCarrier`: starts the teamserver with
  `--implant-tcp-addr 127.0.0.1:<free>` and `--transport-rekey-age 4s`,
  enrolls `--server-url tcp://...`, asserts the config embeds the TCP URL,
  waits for the session `ONLINE` at `key_epoch>=2` (server-triggered rekey over
  the length-prefixed carrier), keeps a single session row and single
  `session.online` event, and runs `linux.whoami` to `COMMITTED`.
- `TestM9DoHCarrier`: enrolls `--server-url doh+http://<implant-addr>`, waits
  for epoch >= 2 over the RFC 8484 `/dns-query` carrier, and checks
  `linux.whoami` completion.
- `TestM9BeaconShapingDirect`: publishes an active profile on the listener via
  `c2ctl profile publish ...` (`POST /api/v2/telemetry` style), builds payloads
  with `c2ctl build --beacon-shaping --server-url http://...` and `ws://...`,
  starts both against the Teamserver gateway without any edge, waits for two
  distinct new sessions (one per transport) and confirms shaped HTTP/WS
  traffic works end-to-end (`linux.whoami` COMMITTED).
- `TestM9BeaconShapingHeaderAndCookie`
  (`tests/e2e/m9_beacon_shaping_header_test.go`): publishes a shaping profile
  with header upstream placement, cookie (`Set-Cookie`) downstream placement,
  `route_mode=random`, and two methods/paths; builds a `--beacon-shaping` Rust
  payload against the real Teamserver gateway, waits for it to come online and
  runs `linux.whoami` to `COMMITTED`.
- `TestM9OOBHandoffLargeResult`: starts the teamserver with
  `--oob-handoff-bytes 300000`, creates a 600 KiB file on the implant host,
  runs `linux.cat` on it, waits for `blob_transfers.state=COMMITTED` with
  `chunks>=5` and `received==total`, asserts the Workhorse log contains
  `blob oob handoff offered`, and downloads/compares the artifact bytes
  through `c2ctl artifact get`.
- `TestM9EdgeWebSocketCarrier` (`tests/e2e/m9_edge_ws_test.go`): starts
  teamserver + edge with a published shaping profile and `--edge-transport ws`
  payload, waits for the session `ONLINE` through the edge, and runs
  `linux.whoami` to `COMMITTED`.

Unit coverage: `internal/gateway/carrier_test.go` (TCP carrier handshake/poll,
DoH handshake/poll, beacon HTTP and beacon WS shaping), `internal/shaping`
(`TestHeaderCookieQueryPlacementsAndRandomRoutes`, transforms/form/template/raw,
dry-run/diff/lint), Rust `implant/workhorse-rs/src/tests.rs`
(`shaping_header_cookie_query_placements_and_random_routes`), `internal/edge`
(`TestGatewayDoHPassthrough`, `TestGatewayWebSocketImplantActionFrames`),
`internal/gateway` (`TestGatewayWebSocketImplantActionFrames`,
`TestHandleWSBackhaulPOSTAcceptedWithoutUpgrade`), `internal/dohwire`
(encode/decode roundtrip small/large and malformed frames),
`implant/workhorse/carriers_test.go` (TCP action frames, DoH request/response,
beacon HTTP/WS shaping, beacon config load), `implant/workhorse/ws_edge_test.go`
(edge WS shaped action frames and error status), `implant/workhorse/sleepmask_test.go`
(`protectSensitiveBytes` zero-on-release, seal/restore of client + ring, tamper
rejection), `implant/workhorse/blobout_test.go` (OOB upload/finalize and
fallback to in-band), `internal/blobxfer/service_test.go`
(`TestOOBHandoffUploadFinalizeExpandAndFallback`: bad-token rejection, out-of-order
upload, wrong-key finalize failure, correct-key commit + burn, expired-offer
fallback), `internal/hbpolicy` (`TestMaxIntervalAndLongTailDelay`),
`internal/lifecycle` (long-tail expected interval), `internal/task`
(`TestTaskDeadlineWindowIncludesLongTail`, `TestTaskDeadlineUsesLongTailHeartbeat`),
`internal/server/control_m9_test.go` (`TestSetSessionHeartbeatPolicyLongTail`),
`internal/gateway/rekey_test.go` (policy frame echoes `LongTailPct`),
`internal/provision/config_test.go` (beacon shaping validation, tcp/doh/ws
endpoint scheme defaults), and `implant/workhorse/heartbeat_policy_test.go`
(`TestJitteredSleepLongTailBounds`).

## M10 governance, vault, AI runtime, factory and analyzer unit coverage

M10 additions are covered by fast unit/integration tests (no new Linux e2e
binary is required for these slices):

- `internal/playbook`: strict template whitelist (`{{params.X}}`,
  `{{steps.UPSTREAM.task_id|state}}`; downstream/self/unknown namespaces
  rejected, caller values never re-expanded, helper params consumed) and
  persistent repository tests (custom Upsert/reload/Delete, builtin
  immutability, `playbook_runs`, `playbook.run`/`playbook.step.*` audit +
  outbox + shared trace).
- `internal/server`: `TestM10PlaybookGovernanceCRUDAndRunLedger` (RPC CRUD,
  template run, trace tasks, ledger rows, audit/outbox, immutable builtin),
  `TestM10PlaybookMCPRoleGatesAndAIActor` (RoleMCP may only List/Run; AI
  Playbook run records `AI_AGENT`, AI-disallowed high-noise step reaches
  `REJECTED_POLICY`; same playbook as human reaches `PENDING_APPROVAL`),
  `TestWebCredentialVaultEncryptedUnlockRevealAndAudit` (sealed DB blob,
  metadata-only list, second unlock via bootstrap token, reveal requires
  `X-Vault-Unlock`, no plaintext in audit/outbox, lock invalidation, delete),
  `TestWebCredentialVaultMTLSSecondUnlockConfirmation`, and
  `TestWebAIRuntimeSnapshotReadOnlyAndMutedWithoutAI` (muted with no AI
  activity; traces/tasks/runs/audits/catalog after an MCP-role playbook run).
- `internal/mcp`: `TestMCPPlaybookListProposeAndRoleFiltering` (executor vs
  recon vs planner tool exposure, AI-disallowed playbook filtered/rejected,
  synthetic session token restored before `RunPlaybook`, result redacted).
- `internal/buildfactory/m10_factory_test.go`: deterministic C/ASM template
  rendering, real `x86_64-w64-mingw32-gcc` compile + execution of both
  `c-stage0` and `asm-stub` PE outputs (self-test marker + mutation summary),
  embedded forbidden-domain detection through `preflight.embedded_config`,
  YARA subset engine conditions/preflight FAIL/WARN/PASS and ParseSpec
  validation, behavior scorecard markers/forbidden/duration/evidence.
- `internal/analyzer/parsers_ad_cloud_test.go`: AD JSON (users/groups/
  computers + redacted password/ntlm), cloud IAM JSON (users/roles/bindings/
  policies + redacted keys), AWS credential CSV, AD LDIF (base64 password,
  ordered group/user membership), strict `validateDiff`, and applying both
  AD/cloud diffs through `worldmodel.ApplyGraphDiffTx` with canonical graph
  counts and no plaintext secret leakage.

The existing Linux-only `TestM10PlatformPlaybookCapsDataPlaneOOB` continues to
verify the Web Playbook flow on a real Teamserver + Workhorse. The full
`tests/e2e` package remains Linux-only at compile time because of the existing
`syscall.SIGSTOP`/`SIGCONT` process-control tests; on Windows it was checked via
`GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go test -c ./tests/e2e`.

## M11 operations unit coverage

- `internal/backup/backup_test.go`: plaintext online snapshot via `VACUUM INTO`
  while a second DB handle is open, manifest verification, tamper detection,
  path-traversal and symlink rejection, restore refusal on non-empty targets
  and `--force` replacement; encrypted data-dir online snapshot with
  `--passphrase-file` plus offline raw-copy round-trip restored and opened
  with the original envelope passphrase.
- `internal/soak/soak_test.go`: `TestScaleBaseline200Sessions5000Tasks`
  (skipped in `-short`) registers 200 real world-model sessions, submits 5000
  governed tasks across 16 workers through `task.Engine.Create` and drains
  the outbox through the real `events.Dispatcher` + projection, asserting
  zero failures and complete publication; small-run/config validation test.
- `internal/server/control_m11_test.go`: project workspace discovery/upsert
  validation and audit/outbox rows, archive gate blocking `CreateListener`,
  `EnrollImplant`, `CreateEnvelope` and `CreateTask` with `FailedPrecondition`,
  unarchive recovery, and the Web `/api/web/projects` list/upsert/archive API.
- `cmd/soak` (`make soak`) exposes the same 200-session/5000-task baseline as
  JSON metrics for CI/ops baselines.

## M11 named operator accounts / RBAC unit coverage

- `internal/server/control_m11_operators_test.go`:
  `TestM11OperatorAccountsRBACAndProjectScope` creates a vrf-1 scoped operator
  via the admin session, verifies the one-time `csop_` token is stored only as
  SHA-256, logs in as the account, checks the admin/operator/auditor method
  matrix (gRPC token validator helper), project-scoped ListSessions/ListProjects/
  GetWorldGraph and ProjectDenied CreateTask/CreateListener/SetSessionHeartbeatPolicy
  boundaries, operator direct CreateOperator denial, auditor read-only Web
  GET success and POST/Connect mutation 403s, and disable/revoke/rotate/delete
  session invalidation. Audit rows (`operator.create/update/token_rotate/delete`)
  are asserted and ListOperators never returns token material.

## M11 project-scoped events and artifacts

`TestM11OperatorAccountsRBACAndProjectScope` additionally verifies a vrf-1
scoped operator cannot see vrf-2 `session.online`/task events via
`ListEvents`, that `projectEventFilter` rejects vrf-2 session/task/artifact/
global operator aggregates while allowing vrf-1 and admin/unrestricted views,
and that `GetArtifact` rejects a vrf-2 blob artifact with `PermissionDenied`.

## PTY glass-cabinet plugin (`TestM8PtyGlassCabinet`)

`tests/e2e/m8_pty_test.go` boots a real Linux Teamserver + Workhorse session
and verifies the human-only interactive PTY plugin end to end over the L3
PIVOT mux: without `--force` the default high-noise policy rejects with
`requires explicit human confirmation`; `c2ctl pty <session_id> --force` with
piped stdin runs `echo PTY_GLASS_MARKER_42` inside a real `/dev/ptmx` shell and
exits cleanly (reporting the OPSEC warning); the close output names a 64-hex
`recording_artifact` whose `blobs` row has `mime_type=application/x-asciicast`,
`source_session_id`/`vrf_id`, Asciicast v2 JSONL content with the marker, and
matching `pty.open`/`pty.close` audit rows plus a `pty.closed` outbox event.


## M9 shaping canary rollout (`TestM9ShapingCanaryRollout`)

`tests/e2e/m9_canary_test.go` boots a real Linux Teamserver with direct
`--beacon-shaping` Workhorse payloads and drives the four-step rollout through
`c2ctl profile rollout`:

- **HTTP success path**: v1 beacon session is online; `profile rollout start`
  activates candidate v2 alongside baseline v1 (dual mount), enqueues STAGE,
  Workhorse probes v2 on its next poll, reports success, and the rollout
  auto-commits (`all_canary_probes_passed`). After the 1s drain grace v1 is
  inactive, v2 remains active, the Workhorse log shows probe/commit markers,
  `profile.rollout.{start,probe_ok,committed,drained}` audit rows exist, a
  `SHAPING_COMMIT` control_outbox row was queued, and the session stays online
  and executes `linux.whoami` over the committed profile.
- **WebSocket rollback path**: a WS beacon session built from v2 receives a
  POST-only candidate v3; Workhorse rejects it locally with
  `E_PROFILE_UNSUPPORTED`, the rollout auto-rolls back (`reason=probe_rejected`),
  v3 is deactivated, v2 stays active, and the session remains online and
  executes `linux.whoami` after rollback.


## Native Ghost chain and timer sleep tests (Windows-native, outside e2e package)

`TestM2GhostStage0NativeLoader` continues to cover the legacy sealed-PIC +
hex-key Stage-0 mode under Wine. The packaged native chain
(`c2ctl build --ghost-native`: env-bound/lab key derivation, Stage-0 package
reader, in-memory W^X Stage-1 PE mapping, Stage-1 BCrypt core decrypt and
`CreateProcessW` launch, tamper rejection, silent env mismatch) is covered on
Windows by `go test ./internal/ghostbuild -count=1 -v`
(`TestGhostNativeChainBuildAndRun`, `TestLegacyStage0LoaderNative`,
`TestDeriveEnvMasterVector`). Rust Ghost profile sleep/mask rotation is covered by
`cargo test --manifest-path implant/workhorse-rs/Cargo.toml --locked --features ghost`.


## Client SDK and TUI tests (outside e2e package)

`pkg/sdk/sdk_test.go` covers the Go SDK against an in-process bufconn gRPC
server (credentials validation, bearer auth, sessions/tasks/approvals/artifacts,
`RunTask` polling + `TaskError`, `WatchEvents` reconnection/ordering/dedup and
handler-error stop). `internal/tui/tui_test.go` covers snapshot/render widths,
tab/filter/prompt/completion/detail state transitions, command emission,
key parsing (CSI sequences, UTF-8 split reads, lone ESC), `Run` alt-screen
enter/exit and backend command paths. `sdk/python/tests/test_client.py` runs a
stdlib local HTTP/SSE fake server for Login, CreateTask base64 params, WaitTask,
approvals, artifacts, error mapping and SSE events. A live Windows smoke run
verified `c2ctl tui --snapshot` and the Python SDK (Login, run_task, ListEvents,
SSE watch, credentials round-trip) against a real Teamserver + Workhorse.

## M10 analyzer config/source/IaC audit unit coverage

`internal/analyzer/parsers_config_audit_test.go` covers `config-audit`
(SSH/nginx/TLS rules + secret scanner coexistence and no plaintext leakage),
`source-audit` (Python subprocess shell=True/os.system/pickle.loads),
`iac-audit` (Docker Compose privileged/host network/docker.sock/capabilities
and multi-document Kubernetes Deployment/ClusterRole hostPath/hostNetwork/
hostPID/privileged/root/wildcard RBAC), `validateDiff`, and clean text
falling back to the `text-secrets` detector.

## Cloud metadata capability (`TestM10CloudMetadataCapability`, Linux)

Starts the M8 Linux lab environment with a fake loopback AWS IMDS server and
verifies `linux.cloud_metadata`: external endpoints are rejected before task
creation, high-noise metadata collection lands in `PENDING_APPROVAL`, explicit
human approval queues and commits it, the IMDSv2 token header is used, the
structured result contains provider/instance/role/credential fields, and raw
credential values never appear in the `events` output.

## Rust Workhorse default/Ghost smoke (`TestRustWorkhorseDefaultBuildSmoke`)

Opt-in (`CYBERSTRIKE_RUST_E2E=1`) end-to-end check for the Phase 4 default Rust
Workhorse on Windows/Linux amd64 hosts with `cargo` and a working host linker:
it builds a payload with no `--implant-lang`, asserts `payloads show` records
`implant_lang=rust` and `ghost=true`, runs the default and `--ghost` payloads
against a real Teamserver, verifies `linux.whoami` commits on both, and asserts
Ghost-profile `linux.p2p_listen` fails with the Ghost build profile message.
All other e2e tests now run against the Rust Workhorse by default: the shared
helper (`rust_workhorse_helper_test.go`) builds the release binary once per
test process and copies it for `-config` launches, payload builds omit
`--implant-lang` (default Rust), and Wine tests on non-Windows hosts request
`--rust-target x86_64-pc-windows-gnu` (requires that Rust target and a
MinGW-w64 linker). Phase 2 removed the Go build paths (`--implant-lang go` is
rejected by `c2ctl build`, BuildFactory and Web build/preflight); Phase 3
deleted the Go Workhorse source completely, so Rust is the only implant. The smoke test also reads each built binary
and asserts it does not embed Cargo registry source paths (`.cargo/registry`,
`index.crates.io`, or the host Cargo home path). On Linux/WSL2 the full `tests/e2e` package now runs against the Rust
Workhorse and took 1220.16s (~20m20s) on a 2-vCPU VM (39 passed, 0 failed,
4 skipped; run with `-timeout 30m`/`40m` or run M5 separately — M5 alone takes
about 4 minutes). Wine-dependent cases skip when the local Wine runtime (and
for Windows payloads the `x86_64-pc-windows-gnu` Rust target) is absent.

## Software inventory capability (`TestM10SoftwareEnumCapability`, Linux)

Starts the M8 Linux lab environment and verifies `linux.software_enum`: invalid
`max_items` is rejected before task creation; the low-noise read-only task is
queued without HITL approval and commits; when the host has `/var/lib/dpkg/status`
the result reports the `dpkg` source and includes the `bash` package (and the
`apk` source when `/var/lib/apk/db/installed` exists).

## Firewall rule enumeration capability (`TestM10FirewallEnumCapability`, Linux)

Starts the M8 Linux lab environment and verifies `linux.firewall_enum`: invalid
`max_items` and unknown parameters are rejected before task creation; the
low-noise read-only task is queued without HITL approval and commits; when the
host has iptables/ufw/nftables configuration files the result reports the
matching source, and when none exist the host returns an empty rule list.

## Share enumeration capability (`TestM10ShareEnumCapability`, Linux)

Starts the M8 Linux lab environment and verifies `linux.share_enum`: invalid
`max_items` and unknown parameters are rejected before task creation; the
low-noise read-only task is queued without HITL approval and commits; when the
host has `/etc/samba/smb.conf`, `/etc/exports` or `/etc/exports.d/*.exports`
the result reports the matching `samba`/`nfs` source, and when none exist the
host returns an empty share list.

## Driver enumeration capability (`TestM10DriverEnumCapability`, Linux)

Starts the M8 Linux lab environment and verifies `linux.driver_enum`: invalid
`max_items` and unknown parameters are rejected before task creation; the
low-noise read-only task is queued without HITL approval and commits; the
structured result contains the expected top-level fields and reports the
`proc_modules` source when `/proc/modules` exists.

## Disk/mount enumeration capability (`TestM10DiskEnumCapability`, Linux)

Starts the M8 Linux lab environment and verifies `linux.disk_enum`: invalid
`max_items` and unknown parameters are rejected before task creation; the
low-noise read-only task is queued without HITL approval and commits; the
result contains the expected top-level fields and reports the `proc_mounts` /
`proc_partitions` sources when the corresponding `/proc` files exist.

## ARP cache enumeration capability (`TestM10ArpEnumCapability`, Linux)

Starts the M8 Linux lab environment and verifies `linux.arp_enum`: invalid
`max_items` and unknown parameters are rejected before task creation; the
low-noise read-only task is queued without HITL approval and commits; the
result contains the expected top-level fields and reports the `proc_arp` source
when `/proc/net/arp` exists.

## Routing table enumeration capability (`TestM10RouteEnumCapability`, Linux)

Starts the M8 Linux lab environment and verifies `linux.route_enum`: invalid
`max_items` and unknown parameters are rejected before task creation; the
low-noise read-only task is queued without HITL approval and commits; the
result contains the expected top-level fields and reports the `proc_route`
source when `/proc/net/route` exists.

## Loaded module enumeration capability (`TestM10ModuleEnumCapability`, Linux)

Starts the M8 Linux lab environment and verifies `linux.module_enum`: invalid
`max_items`, negative `pid`, and unknown parameters are rejected before task
creation; the low-noise read-only task is queued without HITL approval and
commits; the result contains the expected top-level fields and reports the
`proc_maps` source when `/proc` maps are readable.

## Network interface enumeration capability (`TestM10InterfaceEnumCapability`, Linux)

Starts the M8 Linux lab environment and verifies `linux.interface_enum`: invalid
`max_items` and unknown parameters are rejected before task creation; the
low-noise read-only task is queued without HITL approval and commits; the
result contains the expected top-level fields, reports the `getifaddrs` source
and includes the loopback interface.

## DNS and hosts enumeration capability (`TestM10DNSEnumCapability`, Linux)

Starts the M8 Linux lab environment and verifies `linux.dns_enum`: invalid
`max_items` and unknown parameters are rejected before task creation; the
low-noise read-only task is queued without HITL approval and commits; the
result contains the expected top-level fields and reports the `hosts_file` /
`resolv_conf` sources when `/etc/hosts` and `/etc/resolv.conf` exist.

## Unix domain socket enumeration capability (`TestM10UnixSocketEnumCapability`, Linux)

Starts the M8 Linux lab environment and verifies `linux.unix_socket_enum`:
invalid `max_items` and unknown parameters are rejected before task creation;
the low-noise read-only task is queued without HITL approval and commits; the
result contains the expected top-level fields and reports the `proc_net_unix`
source when `/proc/net/unix` exists.

## systemd unit enumeration capability (`TestM10SystemdUnitEnumCapability`, Linux)

Starts the M8 Linux lab environment and verifies `linux.systemd_unit_enum`:
invalid `max_items` and unknown parameters are rejected before task creation;
the low-noise read-only task is queued without HITL approval and commits; the
result contains the expected top-level fields and reports a unit source when
systemd unit directories contain files.

## setuid/setgid enumeration capability (`TestM10SuidEnumCapability`, Linux)

Starts the M8 Linux lab environment and verifies `linux.suid_enum`: invalid
`max_items` and unknown parameters are rejected before task creation; the
low-noise read-only task is queued without HITL approval and commits; the
result contains the expected top-level fields and reports the `usr_bin` source
when `/usr/bin` contains a setuid regular file.

## sysctl enumeration capability (`TestM10SysctlEnumCapability`, Linux)

Starts the M8 Linux lab environment and verifies `linux.sysctl_enum`: invalid
`max_items` and unknown parameters are rejected before task creation; the
low-noise read-only task is queued without HITL approval and commits; the
result contains the expected top-level fields and reports the `proc_sys`
source when `/proc/sys` exists.

## PAM configuration enumeration capability (`TestM10PamEnumCapability`, Linux)

Starts the M8 Linux lab environment and verifies `linux.pam_enum`: invalid
`max_items` and unknown parameters are rejected before task creation; the
low-noise read-only task is queued without HITL approval and commits; the
result contains the expected top-level fields and reports the `pam_d` source
when `/etc/pam.d` contains regular files.

## kernel configuration enumeration capability (`TestM10KernelConfigEnumCapability`, Linux)

Starts the M8 Linux lab environment and verifies `linux.kernel_config_enum`:
invalid `max_items` and unknown parameters are rejected before task creation;
the low-noise read-only task is queued without HITL approval and commits; the
result contains the expected top-level fields and reports `proc_config_gz` or
`boot_config` when `/proc/config.gz` or `/boot/config*` exists.

## container indicator enumeration capability (`TestM10ContainerEnumCapability`, Linux)

Starts the M8 Linux lab environment and verifies `linux.container_enum`:
invalid `max_items` and unknown parameters are rejected before task creation;
the low-noise read-only task is queued without HITL approval and commits; the
result contains the expected top-level fields and reports `dockerenv` /
`containerenv` indicators when those marker files exist.

## checkin delay configuration (`TestM10CheckinDelayConfig`, Linux)

Starts the M10 lab environment and verifies the stealth-baseline pre-check-in
quiet period, Drip Loading and env_guard config: `implant enroll
--checkin-delay-sec 2 --drip-delay-ms 25 --env-guard sandbox` persists
`checkin_delay_sec: 2`, `drip_delay_ms: 25` and `env_guard: "sandbox"` in the
embedded config, an invalid `--env-guard paranoid` is rejected before
connecting, the Workhorse stays offline at 700ms, the first session comes
online only after the ~2s delay, and a subsequent `linux.whoami` task commits.

## Pure-memory Ghost native loading (`TestRustWorkhorseDefaultBuildSmoke`, opt-in)

When `CYBERSTRIKE_RUST_E2E=1` is set, `TestRustWorkhorseDefaultBuildSmoke` also
covers `c2ctl build --ghost-native` on the host platform: Windows wraps the
Rust Ghost core in the C Stage-0/Stage-1 reflective PE chain (no temporary
executable), and Linux builds the Rust Ghost core as a cdylib and loads it in
the same Go loader process via a sealed `memfd_create` + `dlopen("/proc/self/fd/N")`
+ `ghost_entry` (no exec/no temporary file). The Linux branch additionally
builds with `--text-self-encrypt --sleep 6`, waits through a deep idle sleep,
asserts the payload log contains `text self-encrypt sleep_ms=` and `text self-encrypt restored`, and commits
`linux.whoami` after wake. In both cases the built payload must connect to the
real Teamserver and commit a `linux.whoami` task. Unit-level coverage for the
same chains lives in `internal/ghostbuild` (`TestGhostNativeChainBuildAndRun`,
`TestGhostLinuxMemfdBuildAndRun` verifying same-process `/proc/self/exe`,
`TestGhostNativeDelayImportResolution` for reflectively resolved delay-load
imports, and `TestGhostNativeLoadConfigCFGRegistration` for synthetic Load
Config CFG registration) plus the Linux loader tests in
`implant/ghost/loader-linux/protect_test.go` for text-page encrypt/sleep/restore.

## Module repository signed dispatch (`TestM10ModuleRepositoryDispatch`, Linux)

Starts the M8 Linux lab environment (real Teamserver + Rust Workhorse),
compiles a bytecode module in-process, publishes it unsigned into the module
repository (the e2e Teamserver has no capability public key configured),
verifies `module list` exposes metadata without artifact bytes, and runs
`c2ctl module run --wait` with `params_json`/`max_steps`. The task commits via
the governed task pipeline and returns the VM result (42). Invalid bytecode
args and a missing package are rejected. Signed-module verification is covered
by `internal/server/control_module_dispatch_test.go` with an Ed25519 key and
encrypted blob store.

## Async BOF sensor jobs and in-process crash guards

- Linux: `TestM10BofAsyncJobLifecycle` starts the M8 lab environment (real
  Teamserver + Rust Workhorse), starts a `linux.bof_async` job with
  `bof_demo.o` and polls it to `COMPLETED` (`return_value=15`), stops a
  `bof_spin.o` job (`STOPPED`), verifies a `timeout_ms=1000` spin job becomes
  `FAILED` with a timeout error, checks `list` active count/history and a
  missing job id (`NOT_FOUND`). Server job-registry integration is checked via
  `c2ctl jobs list --kind bof_async --all --json`: completed, explicitly
  stopped, and timed-out jobs reach `COMPLETED`, `CANCELLED`, and `FAILED`; a
  running spin job cancelled with `c2ctl jobs kill` moves to `CANCELLED` and a
  subsequent `bof_async poll` reports `STOPPED`; a second `bof_demo.o` job that
  is never polled reaches `COMPLETED` through Workhorse telemetry, and a
  timed-out spin job that is never polled is closed as `FAILED` without
  operator polling (telemetry `timed out`, with the server deadline reaper as
  offline fallback). Async BOF job rows are also persisted in the
  `async_bof_jobs` SQLite table (exercise by the server unit tests). It also
  verifies the Linux
  in-process signal crash guard: `linux.bof` with `bof_crash.o` and
  `in_process:true` returns `SEMANTIC_ERROR_CODE_PLUGIN_CRASHED` with
  `signal 11`, the session survives (`linux.whoami` commits), and a subsequent
  `bof_demo.o` with `in_process:true` commits `return_value=15`.
- Windows: `TestWindowsBofAsyncStreamingAndInProcessCrashGuard` (build tag
  `windows`) enrolls the implant with `--indirect-syscall --telemetry-evasion
  --api-unhook --call-stack-spoof` (asserting `indirect_syscall:true`,
  `telemetry_evasion:true`, `api_unhook:true` and `call_stack_spoof:true` in
  the persisted config, so BOF/BOF-PE loader memory operations use the Windows
  indirect syscall path with spoofed ntdll return-address frames, startup
  restores ntdll export entry bytes and applies the ETW/AMSI patches), runs the real release
  Workhorse and verifies streamed Beacon output from `bof_beacon_demo.o`
  through `linux.bof_async` start/poll, stopping `bof_spin.o`, and `linux.bof`
  with `in_process:true` on `bof_crash.o` returning
  `SEMANTIC_ERROR_CODE_PLUGIN_CRASHED` while the session stays alive and a
  subsequent in-process BOF returns 15.

Rebuild the fixtures with mingw-w64 if the C sources change:

```bash
x86_64-w64-mingw32-gcc -c -O2 -fno-stack-protector \
  -fno-asynchronous-unwind-tables -fno-ident -mno-stack-arg-probe \
  -o tests/e2e/testdata/bof_spin.o tests/e2e/testdata/bof_spin.c
x86_64-w64-mingw32-gcc -c -O2 -fno-stack-protector \
  -fno-asynchronous-unwind-tables -fno-ident -mno-stack-arg-probe \
  -o tests/e2e/testdata/bof_crash.o tests/e2e/testdata/bof_crash.c
```

## file capability enumeration capability (`TestM10FileCapEnumCapability`, Linux)

Starts the M8 Linux lab environment and verifies `linux.file_cap_enum`:
invalid `max_items` and unknown parameters are rejected before task creation;
the low-noise read-only task is queued without HITL approval and commits; the
result contains the expected top-level fields (`supported`, `os`, `sources`,
`entries`, `count`), and any standard executable directory that currently holds
`security.capability` xattrs is reported under its matching source label.

## sudoers configuration enumeration capability (`TestM10SudoersEnumCapability`, Linux)

Starts the M8 Linux lab environment and verifies `linux.sudoers_enum`: invalid
`max_items` and unknown parameters are rejected before task creation; the
low-noise read-only task is queued without HITL approval and commits; the
result contains `supported`, `os`, `sources`, `entries` and `count`, and when
`/etc/sudoers` is readable with non-comment content the `sudoers` source is
reported.
