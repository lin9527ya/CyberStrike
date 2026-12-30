// Package bofpe loads and invokes an x86-64 Windows DLL/PE image in memory for
// the EXEC_UNIT_BOF_PE prototype. The loader rebases the image, resolves its
// import table, applies per-page W^X section protections and calls a named
// exported entry point using the Windows x64 calling convention.
//
// It is intentionally narrow: only PE32+ (AMD64) images with a standard export
// directory are accepted, forwarded exports and writable+executable sections
// are rejected, and no TLS callbacks or DllMain are invoked.
package bofpe

import "errors"

const (
	MaxImageBytes = 16 << 20

	DefaultEntry = "go"
)

var ErrUnsupported = errors.New("bofpe: in-memory PE loading is only supported on windows/amd64")

// Options configures one in-memory module invocation.
type Options struct {
	Entry string
	Args  string
}

// Result reports the outcome of one export call and loader bookkeeping.
type Result struct {
	Entry       string
	ReturnValue uint64
	ImageBase   uint64
	ImageSize   uint64
	Relocations uint32
	Imports     uint32
}
