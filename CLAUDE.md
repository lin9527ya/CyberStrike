# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project scope

CyberStrike is a Go C2/red-team platform implementing the architecture in `Docs/` (Chinese design docs). **Authorized red-team/pentest use only.** The hard product constraint is that AI is optional: everything in the manual Teamserver + `c2ctl` + implant + Web flow must work with no LLM and no `agentd` process. `agentd`, `builder`, and `analyzer*` are separate optional processes.

M0–M7 are implemented; follow-up hardening (strict mTLS, capability manifest signatures, P2P topology/cascade cancel, shared-read leases) is also in place. `README.md` is the living status and quick-verification reference; `Docs/M0-M7最终验收报告.md` sections 8–9 record the follow-up hardening work.

## Commands

Requires Go 1.26+, `buf` 1.76+, Node 24+ (and `x86_64-w64-mingw32-gcc` for Stage-0/Wine tests).

```bash
make proto        # buf generate -> gen/go and web/src/gen (Go + TS)
make lint         # buf lint
make breaking     # buf breaking
make test         # go test ./... (includes real-binary e2e; ~2-3 min)
make build        # go build ./...
make web-build    # cd web && npm run build (Vite -> web/dist, embedded in Teamserver)
make typecheck    # tsc --noEmit for the React workbench + generated web contracts
make check        # lint + test + build + typecheck
make e2e          # verbose tests/e2e only
make stage0       # native C Ghost Stage-0 loader (lab prototype)
```

Targeted development:

```bash
go test ./internal/task -run TestSharedReadLeaseHoldersAndPreemption -count=1 -v
go test ./tests/e2e -run TestM1ManualLifecycle -count=1 -v
go test ./tests/e2e -run 'TestM3StrictMTLSOnly|TestM4CapabilityColdRootSignature' -count=1 -v
go test -short ./...          # skip heavy e2e cases
go test -race ./...           # full race run, including e2e (~2-3 min)
```

E2E tests in `tests/e2e` build real binaries into temp dirs and use ephemeral ports; they are ordinary Go tests included in `go test ./...`. Tests in `tests/e2e/README.md` describe what each test covers. Windows/Wine tests skip if the local rootless Wine install is absent (`~/.local/share/cyberstrike/wine-root`, override with `CYBERSTRIKE_WINE_ROOT`); run PE tests with `scripts/wine-local.sh` or let e2e invoke it.

Cross-platform checks to run after touching `implant/workhorse` or Windows code:

```bash
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o /tmp/workhorse.exe ./implant/workhorse
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -tags ghost -o /tmp/ghost.exe ./implant/workhorse
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o /tmp/c2ctl.exe ./cmd/c2ctl
./scripts/supply-chain-check.sh   # required after go.mod/go.sum or sandbox/envelope changes
buf breaking --against '.git#branch=main'
```

## Local run / frontend

```bash
go build -o bin/teamserver ./cmd/teamserver
go build -o bin/c2ctl ./cmd/c2ctl
go build -o bin/workhorse ./implant/workhorse

./bin/teamserver --data-dir ./var/teamserver --operator-token devtoken
# default listeners: legacy token gRPC :7443, mTLS :7445, Web UI :7446, implant HTTP :8080, edge backhaul :7444
./bin/c2ctl login --server 127.0.0.1:7443 --token devtoken
# Web governance console: http://127.0.0.1:7446/ui/  (token login uses the operator token)
```

`--admin-addr -` enters strict mTLS mode: the legacy token gRPC listener is not bound and token auth/Login (including Web `Login`) is rejected; an mTLS role certificate is required. At least one of `--admin-addr` / `--admin-mtls-addr` must remain enabled. In strict mode the Web workbench is served on `--web-mtls-addr` (control-plane CA server cert + required client role certificate; same `controlRoleAllowed` matrix, per-request revocation checks, `/api/web/*` operator-only). The Web event stream is SSE at `/api/web/events/stream` (`since`/`Last-Event-ID` resume; revocation cancels it). Seed a demo session with `c2ctl build`/`implant enroll` or the e2e helpers if needed.

## Architecture

### Contracts and generated code

- Protobuf contracts live in `proto/cyberstrike/v1/` (`wire`, `control`, `task`, `worldmodel`, `capability`, `policy`, `edge`, `agent`, `analyzer`, `plugin`, `common`). They are the first interface to change for a feature.
- `make proto` regenerates `gen/go/cyberstrike/v1/` and `web/src/gen/cyberstrike/v1/`. **Never hand-edit generated files.** Run `buf lint` and `buf breaking`; new fields should be additive.
- The operator workbench lives in `web/src` (Vite 7 + React 19 + TypeScript + Tailwind v4 + Zustand) and builds with `cd web && npm run build` into `web/dist`, embedded via `web/embed.go` (`//go:embed all:dist`). `web/dist` and `web/package-lock.json` are committed so `go build`/`go test` work without Node; run `make web-build` after frontend edits. `web/src/gen` (protobuf TS contracts) is typechecked with `npm run typecheck`. Strict CSP (`script-src 'self'`) is set in `internal/server/web.go`: keep `web/index.html` and React code free of inline scripts/handlers. `/ui/` serves the SPA with `index.html` fallback (missing `assets/*` still 404). Dev server: `cd web && VITE_API_TARGET=http://127.0.0.1:7446 npm run dev`. Shell layout is in `App.tsx` (top bar + 64px rail + main/`InspectorPanel`/`ConsoleDock`) driven by `store.ts` (`layout` persisted to `localStorage` `cs_layout_v1`, plus `inspector` and `dockTabs` — console sessions plus `tasks`/`events` page tabs). The sessions workspace (`views/SessionsView.tsx`) renders `components/SessionTabStrip.tsx` above one `views/session/SessionWorkspace.tsx` pane or two side-by-side panes (`SplitPanes`): `sessionTabs` holds the open tabs (active = `selectedSessionId`, split partner = `splitSessionId`, per-session sub-tab in `workspaceTabBySession`, split ratio in `layout.splitRatio`), and file-browser state is per session in `fileStates` (`fileStateOf`/`patchFileState`). Navigation is mirrored to the URL hash by `router.ts` (`#/sessions/<id>/<tab>[?split=<id2>]`, `#/world`, `#/tasks`, `#/<page>/<tab>`, `?inspect=task:<id>|entity:<id>`). SSE events are coalesced (~120ms) and dispatched by `topic` prefix to the matching `load*` loader (unknown topics fall back to `refreshLive`), and the event buffer is newest-first, deduped by `seq`, capped at 500 (`views/EventsView.tsx` relies on newest-first order). `components/TaskLedger.tsx` (used by `views/TasksView.tsx` and the dock's 任务台账 tab) renders via `components/VirtualList.tsx`, and `components/EventStream.tsx` backs both `views/EventsView.tsx` and the dock's 事件流 tab; the world graph is `components/WorldGraphCanvas.tsx` + `views/WorldView.tsx` + `components/EntityInspector.tsx`. The session overview shows the effective heartbeat override/work window/key epoch and hosts `HeartbeatPolicyDialog.tsx` (calls `SetSessionHeartbeatPolicy`); `c2ctl sessions ls` prints `EPOCH`/`WINDOW`. No extra npm deps were added: splitters, virtual list, router and hotkeys are hand-written in `web/src/{router.ts,lib/hotkeys.ts,components/{Splitter,VirtualList,ShortcutHelp}.tsx}`.
- Operator CRUD RPCs added for the workbench: `UpdateListener` / `DeleteListener` (dynamic port bind/release via `implantListenerManager.ReleaseURL`; delete refused with 412 while active sessions/implants exist, cascades `listener_endpoints` + `shaping_profiles`), `UpdateEdgeNode` (revoked nodes immutable), `DeleteShapingProfile` + `EdgeProfile.active`; Web-only `PATCH/DELETE /api/web/builds/{buildId}` for build-record rename/delete (keeps blob, implant, payload lineage). `c2ctl listener update/delete` mirrors the listener RPCs.

### Teamserver and control plane (`internal/server`, `cmd/teamserver`)

- `internal/server/app.go` wires the whole monolithic Teamserver: SQLite store, world model/projection, task engine, policy holder, blob store, Noise gateway, control gRPC servers (legacy token and mTLS), Web JSON server, edge backhaul hub, PKI, envelope, dispatcher, dead-man switch, and freeze/shred lifecycle.
- `ControlService` RPCs are split across `control.go` (M1/M2), `control_m3.go`, `control_m4.go`, `control_m5.go`, `control_m7.go`, `control_m9.go` (`SetSessionHeartbeatPolicy`), `control_m9_keys.go` (server static key rotation RPCs — all operator-only, not in the AI/builder/analyzer allow-lists); mTLS certificate checks and role method matrix live in `control_mtls.go`. `operator` has unrestricted access (`nil` map); AI/builder/analyzer roles are deny-by-default allow-lists. **When adding an RPC, update the matrix for non-operator roles and update `web.go` if the Web console should expose it.**
- `internal/server/web.go` serves `/ui/` and maps Connect-compatible unary JSON at `/cyberstrike.v1.ControlService/<Method>` to the same `ControlServer` methods. Strict mTLS disables token auth here too.
- Auth credentials for `c2ctl` live at `$CYBERSTRIKE_CREDENTIALS` or `$XDG_CONFIG_HOME/cyberstrike/credentials.json`; e2e runs isolate `XDG_CONFIG_HOME`.
- Capability manifests loaded at startup (persisted DB rows or `--capability-dir`) must verify against `--capability-pubkey` when configured; `.sig` sidecars are detached Ed25519 signatures over exact manifest bytes. Runtime publish verifies the same key. Capability signing helpers are in `internal/capability/sign.go`.

### Storage, events, and consistency (`internal/store`, `internal/events`, `internal/worldmodel`)

- One SQLite DB (`modernc.org/sqlite`) is the source of truth. `store.Store.Write(ctx, fn)` serializes every write through one goroutine/transaction. **Never call `Write` from inside another `Write` callback (deadlock), and do not write through `DB()`.** Reads use `Store.DB()`. The connection pool is `MaxOpenConns(1)`: do not issue another query on `DB()` while a `Rows` is still open.
- Schema migrations are embedded `internal/store/migrations/NNNN_name.sql`, applied in order and tracked in `schema_migrations`. Add a new numbered migration rather than editing an old one; `internal/store/migrate_test.go` validates idempotency. M9 migration 0012 adds `hb_sleep_sec`, `hb_jitter_pct`, `hb_work_window`, `hb_generation`, `key_epoch` to `sessions` (reported values stay in `sleep_sec`/`jitter_pct`; `hb_generation>0 && hb_sleep_sec>0` means the override is active). Shared work-window/override/active-time math lives in `internal/hbpolicy` (`import _ "time/tzdata"`), used by gateway, lifecycle, task and Workhorse. M9 migration 0013 adds `sessions.server_key_epoch` (the Teamserver static key epoch the session last handshook with). `server_key.{json,sealed}` now stores a dual-slot key ring (`current`/`previous`/`pending` + rotation signature/timestamps; legacy single-key files migrate on load, `server_id` stays stable). Cold-root signed rotation payloads use `internal/serverkey.RotationMessage`.
- State changes append an `outbox` row in the same transaction (`store.AppendOutbox`). `events.Dispatcher` polls unpublished outbox rows, calls the registered handler (`worldmodel.Projection.HandleEvent` in Teamserver), marks them published, then fans out on `events.Bus` for `WatchEvents`/MCP notifications. `audit_ledger` is separate from outbox events.
- `internal/worldmodel` models append-only `observations`, reversible `entity_anchors`, canonical nodes/edges, and an in-memory read-only projection. Session registration (`RegisterCheckin`) upserts host/session/identity/endpoints and topology (`P2P_CHILD_OF` for relayed child sessions). `sessions.parent_session_id` is set from the L3 RELAY parent context in the gateway.

### Transport and implant protocol (`internal/gateway`, `internal/wire`, `internal/noisechan`, `internal/provision`, `implant/workhorse`)

- `internal/gateway` terminates implant HTTP `/v1/handshake` and `/v1/poll`: Noise_IK handshake, per-session monotonic nonce replay check, frame bundle dispatch, task results, heartbeat updates, PIVOT/RELAY handling. M9 transport hardening: `sessions.key_epoch` tracks a per-transport monotonic key epoch — handshake `KeyEpoch` 0 adopts the server epoch, N reconnects, N+1 rekeys (anything else 409); `--transport-rekey-age` / `--transport-rekey-bytes` (default 6h / 64 MiB) trigger one `KeyEpochNotice{epoch+1}` per transport; poll responses echo `SealedEnvelope.KeyEpoch`, reject mismatches with 409 `stale key epoch`, drop older transports of the same session, and push `HeartbeatPolicy` frames whenever `hb_generation` advances (see `internal/gateway/rekey.go`). Server static key dual-slot rotation: handshake tries each accepted slot from `ServerKeySource.HandshakeSlots()` (current then previous) via `acceptNoiseHandshake` and echoes `HandshakeMessage.server_key_epoch`; migrations persist `sessions.server_key_epoch`; while a transport's `serverKeyEpoch` lags the announced current epoch, `serverKeyUpdateFrame` re-sends a P0 signed `ServerKeyUpdate` every poll until the implant adopts it and rekeys. `--cold-root-pubkey` (verify key PEM, embedded into new payloads via `GetServerInfo`) gates `PrepareServerKeyRotation`/`ActivateServerKeyRotation`, and `--server-key-retire-grace` (default 24h) bounds `RetireServerKey` (also requires no non-closed sessions on the old epoch unless `force`).
- M8-3 in-band blob transfers: large task results (>256 KiB on the implant, `implant/workhorse/blobout.go`) stream as `FRAME_TYPE_BLOB` `BlobChunk` frames (64 KiB chunks, SACK bitmap acks, `BLOB_INIT`/`BLOB_FINALIZE` control messages) instead of one inline `TaskResult`. The Teamserver side is `internal/blobxfer` (staging files under `<data-dir>/blobs-staging`, `blob_transfers` table in migration 0011 with low-frequency checkpointing, SHA-256 dedup and verification, commit through `task.Engine.HandleResults`); `gateway.New` takes an optional `BlobHandler` and routes blob frames via `handleBlobControl`/`handleBlobChunkFrame`. Chunk bytes never enter SQLite.
- L2 is Noise_IK (`internal/noisechan`); L3 framing lives in `internal/wire` + `proto/wire.proto`. `internal/pivot` implements SOCKS/PIVOT streams with credit-window flow control, plus the L3 `FRAME_TYPE_RELAY` gateway path used by Relay P2P. Child sessions are enrolled separately and connect through a parent relay; the parent's authenticated poll channel carries the RELAY frames.
- `c2ctl build` compiles `./implant/workhorse` and injects enrollment config into `main.embeddedConfigB64` via `-ldflags -X`; it also records payload lineage. Config schema is in `internal/provision`. Workhorse speaks structured protobuf task results; the core has no interactive shell. `linux.exec` is a separately governed high-noise capability (noise tier 3, AT_MOST_ONCE, `ai_allowed:false`, HITL approval or envelope) that runs an explicit argv without a shell; PTY sessions belong to the glass-cabinet plugin. M9: `provision.ImplantConfig.RekeyAfterSec/RekeyAfterBytes` (`c2ctl build` / `implant enroll --rekey-after-sec` / `--rekey-after-bytes`, 0 = defaults 6h / 64 MiB via `EffectiveRekeyAfterSec/Bytes`) let the implant self-rekey; `implant/workhorse/heartbeat.go` applies `HeartbeatPolicy` frames (off-window idle sleep jumps to `NextStart`, in-window uses effective sleep ± jitter) and `resetTransport` keeps the applied policy across reconnects. `provision.ImplantConfig` also embeds `server_key_epoch` and `cold_root_public_key`; `client.go:applyServerKeyUpdate` verifies `ServerKeyUpdate` signatures (rejecting/ignoring without a cold-root key), swaps `peerStatic` and sets `rekeyTo=epoch+1` so the poll loop re-handshakes under the new server key. Tasks execute concurrently in a bounded worker pool (`implant/workhorse/runtime.go`); the poll loop must stay responsive to heartbeats/cancel/probe frames, and `runCapability` handlers must honour `context.Context` (use `runWithWatchdog` for uninterruptible native calls).
- Workhorse capabilities dispatch in `implant/workhorse/exec.go`; host-specific code uses Go build tags (`windows`, `linux`). **`-tags ghost` strips Pivot/P2P/relay runtime** (stubs in `relay_ghost.go`, `p2p_ghost.go`, `profile_ghost*.go`); keep Linux, Windows, and Windows+ghost builds working. Windows named pipe support is split between `pipe_windows.go` (shared client/stream) and `pipe_server_windows.go` (`windows && !ghost`).
- `internal/coffload` is the x86-64 COFF loader (Linux and Windows); `internal/beacon` implements the Windows Beacon API callback surface. BOF fixtures/objects used by e2e live in `tests/e2e/testdata/`. The native C Windows Ghost Stage-0 loader is the lab prototype in `implant/ghost/stage0/stage0.c` (built by `scripts/build-ghost-stage0.sh`); it is not wired into `c2ctl build`.
- `internal/transfer` implements bitmap SACK; `internal/oob` implements the XChaCha20-Poly1305 OOB chunk hub/client with `c2ctl oob serve/offer/put/get`.

### Governance, tasks, policy, leases (`internal/task`, `internal/policy`, `internal/capability`)

- `internal/task` is the persisted task state machine (`state.go`/`engine.go`/`governance.go`): idempotency keys, policy verdicts, HITL approvals, tactical envelopes, dispatch/result normalization/footprint lifecycle, cancellation/probing, leases/fencing, and cross-hop `CancelSessionTasks`.
- Policy is deterministic Go/CEL in `internal/policy`: five stages (contract checks, RoE hard guardrails, deception gates, velocity guard, OPSEC CEL). **RoE hard denials can never be bypassed by `--force` or AI; `--force` only downgrades OPSEC to ALLOW_WITH_WARNING.** Add regression cases for any policy change; policy hot-reload validates regression before activation.
- Capability definitions and YAML manifests are in `internal/capability`: linter enforces three hard gates (stateful -> cleanup recipe/param map; stateful or noise >= 3 -> AT_MOST_ONCE; output normalizer or blob route). Manifests can be signed by the offline cold-root Ed25519 key; `capability sign` makes the detached signature.
- Leases: `session_leases` stores the session mode and monotonic fencing counter; `session_lease_holders` stores per-holder shared-read tokens. `EXCLUSIVE_MUTATE` checks holder + token; `SHARED_READ` permits multiple holders and read tasks must present a holder's token. Higher-priority actors (lower numeric priority; human 1 > AI 3) can preempt, increment fencing, cancel queued/pending tasks to `CANCELLED_PREEMPTED`, and emit `lease.preempted`. Never loosen token/fencing checks without understanding `Create`/`RenewLease`/`ReleaseLease` invariants.

### Optional services and hardening

- **Edge**: `edge/gateway` + `internal/edge` is a stateless HTTP/1.1, HTTP/2, WebSocket L1 gateway with Host/JA3/CIDR/nonce admission, replay bloom filter, uniform decoy failure path, and outbound mTLS `EdgeBackhaulService.Connect` stream that carries raw L2 ciphertext and profile updates. Edge certs are a separate PKI domain.
- **M5 factory/analyzer**: `cmd/builder` + `internal/buildfactory` build BuildSpec variants with `GOPROXY=off/GOTOOLCHAIN=local/CGO_ENABLED=0`, preflight checks, and sandbox self-test. `cmd/analyzer` polls `artifact.created` and runs `cmd/analyzer-worker` inside `internal/sandbox` (`unshare`/`prlimit`, fail-closed, no network) to emit strict Graph Diffs applied via `ApplyGraphDiff`; `internal/report` renders reports.
- **M6 AI/MCP**: `cmd/agentd` authenticates with a `role=ai` short-lived mTLS cert and exposes MCP stdio/HTTP+SSE via `internal/mcp`; tools/resources are role-filtered and redacted (`internal/redact`, `internal/board`), tickets are async, and administrative/shred/revoke/approval-decide tools are never exposed. `internal/ai` owns checkpoints, intent preflight, budgets/loop detection, model routing, and JSONL traces. AI must never become a dependency of manual flows.
- **PKI/envelope/hardening**: `internal/pki` splits control and edge CAs and keeps the cold-root Ed25519 key offline; `internal/envelope` derives KEK with Argon2id, seals DB/blob/vault DEKs, uses XTS for SQLite and HKDF+XChaCha20-Poly1305 for blobs. `--passphrase-file` enables envelope encryption; `--shred-pubkey` gates irreversible shredding; dead-man freeze is reversible (key header retained). `internal/harden.DisableCoreDumps` is called by long-lived binaries. `internal/runbook` backs `c2ctl incident`.
- **M7 diagnostics**: `internal/server/control_m7.go` implements operator-only `GetDiagnostics`/`FreezeServer`/shred; `c2ctl diagnose` and `c2ctl incident` expose them. `scripts/supply-chain-check.sh` checks `deps.lock` hashes, `go mod verify`, no `replace`/`exclude`, sandbox zero-egress tests, and secret/memory hygiene tests.

## Repo-specific working rules

- Preserve the AI-optional property and the deterministic policy/RoE boundary; do not make tests or runtime paths silently depend on an LLM or `agentd`.
- When changing a capability, update its `internal/capability` definition/validation, implant execution path, policy/lease metadata if needed, and matching e2e/unit tests.
- When changing protobufs, run `make proto`, `buf lint`, `make check`, and `buf breaking --against '.git#branch=main'`; also update `web/src/gen` (generated, not hand-written).
- Add new SQL migrations as `internal/store/migrations/NNNN_name.sql`; migration tests verify idempotency.
- For Windows-touching changes, build the normal and `-tags ghost` Windows targets; if a Wine test is added or changed, keep the skip path when Wine is unavailable and verify with `scripts/wine-local.sh` when available.
- E2E tests are the contract-level acceptance path. Reuse helpers in `tests/e2e/m1_test.go` (`e2eEnv`, `repoRoot`, `buildBinary`, `waitTCP`, `waitForNewSession`) and `tests/e2e/m3_test.go` (`m3StartLogged`, `m3Kill`, `m3RunCtlXDG`) and document new coverage in `tests/e2e/README.md` plus the acceptance report when appropriate.
- Run `./scripts/supply-chain-check.sh` after dependency, sandbox, envelope, memlock, or harden changes; `deps.lock` must stay in sync with `go.mod`/`go.sum`.
- Repository documentation/status is primarily in Chinese; update `README.md` (and relevant `Docs/`/acceptance report sections) when changing user-visible capabilities or milestone status.
