# End-to-end lab tests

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

## Remaining M2 / lab work

Native C/ASM Windows Ghost Stage-0 and anti-EDR/sleep-obfuscation layers, a
broader Beacon API/WinAPI BOF surface, L3 `RELAY`-based isolated P2P / SMB
Named Pipe, full credit-window flow control and OOB/SACK handoff remain
tracked as later M2/lab work.
