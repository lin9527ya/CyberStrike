SHELL := /bin/bash
GO ?= go
BUF ?= $(shell go env GOPATH)/bin/buf
BUF_BASELINE ?= .git#branch=main

export PATH := $(shell go env GOPATH)/bin:$(PATH)

.PHONY: help proto proto-rust lint breaking test web-build build typecheck check e2e stage0 soak rust-build rust-test

help:
	@echo "make proto      - regenerate Go + TypeScript contracts with buf"
	@echo "make lint       - buf lint"
	@echo "make breaking   - buf breaking against $(BUF_BASELINE)"
	@echo "make test       - go test ./..."
	@echo "make web-build  - build the embedded React workbench (web/dist)"
	@echo "make build      - build the web workbench + go build ./..."
	@echo "make typecheck  - tsc --noEmit for web generated contracts"
	@echo "make check      - lint + test + build + typecheck"
	@echo "make e2e        - build and run the real-binary e2e suite"
	@echo "make stage0     - build the native Windows Ghost Stage-0 loader (mingw-w64)"
	@echo "make soak       - run the 200-session/5000-task in-process scale baseline"
	@echo "make proto-rust - regenerate Rust protobuf modules (implant/workhorse-rs)"
	@echo "make rust-build - build the Rust Workhorse crate (cargo release)"
	@echo "make rust-test  - run Rust Workhorse unit tests"

proto:
	$(BUF) generate

proto-rust:
	cargo run --manifest-path implant/workhorse-rs/tools/proto-gen/Cargo.toml

rust-build:
	cargo build --release --manifest-path implant/workhorse-rs/Cargo.toml --locked

rust-test:
	cargo test --manifest-path implant/workhorse-rs/Cargo.toml --locked

lint:
	$(BUF) lint

breaking:
	$(BUF) breaking --against '$(BUF_BASELINE)'

test:
	$(GO) test ./...

web-build:
	cd web && npm run build

build: web-build
	$(GO) build ./...

typecheck:
	cd web && npm run --silent typecheck

check: lint test build typecheck

e2e:
	$(GO) test ./tests/e2e -count=1 -v

stage0:
	./scripts/build-ghost-stage0.sh bin/stage0.exe

soak:
	$(GO) run ./cmd/soak --sessions 200 --tasks 5000
