#!/usr/bin/env bash
# M7 supply-chain and zero-egress regression gate.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$(go env GOPATH)/bin:${PATH}"

echo "[1/5] verifying committed dependency lock hashes (go.mod, go.sum, Rust Cargo.lock)"
sha256sum -c deps.lock

echo "[2/5] verifying Go module cache contents against go.sum"
go mod verify

echo "[3/5] verifying sandbox zero-egress + fail-closed isolation"
go test ./internal/sandbox -run 'TestSandbox(NetworkIsolationHasNoExternalInterfaces|FailsClosedWithoutIsolationHelpers|SuccessTimeoutAndCrash)' -count=1

echo "[4/5] verifying secret hygiene, mlock, core-dump suppression and offline build preflight"
go test ./internal/envelope ./internal/memlock ./internal/harden ./internal/buildfactory ./internal/analyzer -count=1

echo "[5/5] confirming no mutable dependency overrides in go.mod / Cargo.lock"
if grep -Eq '^[[:space:]]*(replace|exclude)[[:space:]]' go.mod; then
  echo "ERROR: replace/exclude directive found in go.mod" >&2
  exit 1
fi
if [ -f implant/workhorse-rs/Cargo.lock ] && grep -Eq '^source = "git\+' implant/workhorse-rs/Cargo.lock; then
  echo "ERROR: git dependency source found in Rust Cargo.lock" >&2
  exit 1
fi
echo "supply-chain checks passed"
cat deps.lock
