//go:build !windows || !amd64

package bofpe

// Module is unavailable on non-Windows-amd64 platforms.
type Module struct{}

// Supported reports whether in-memory PE loading is available.
func Supported() bool { return false }

// Load returns ErrUnsupported outside windows/amd64.
func Load(image []byte) (*Module, error) { return nil, ErrUnsupported }

// Entry returns ErrUnsupported outside windows/amd64.
func (m *Module) Entry(name string) (uintptr, error) { return 0, ErrUnsupported }

// Call returns ErrUnsupported outside windows/amd64.
func (m *Module) Call(opts Options) (Result, error) { return Result{}, ErrUnsupported }

// Close is a no-op outside windows/amd64.
func (m *Module) Close() error { return nil }
