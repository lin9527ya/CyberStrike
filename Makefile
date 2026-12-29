SHELL := /bin/bash
GO ?= go
BUF ?= $(shell go env GOPATH)/bin/buf
BUF_BASELINE ?= .git#branch=main

export PATH := $(shell go env GOPATH)/bin:$(PATH)

.PHONY: help proto lint breaking test web-build build typecheck check e2e stage0 soak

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

proto:
	$(BUF) generate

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
