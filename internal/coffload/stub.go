//go:build !(linux && amd64) && !(windows && amd64)

package coffload

import "errors"

// ErrUnsupported is returned on platforms without the M2 COFF loader.
var ErrUnsupported = errors.New("coffload: unsupported platform")

type Module struct{}

func Load(data []byte) (*Module, error) { return nil, ErrUnsupported }

func LoadWithResolver(data []byte, resolve Resolver) (*Module, error) {
	return nil, ErrUnsupported
}

func (m *Module) CallBOF(entry string, args []byte) (uintptr, error) {
	return 0, ErrUnsupported
}

func (m *Module) Close() error { return nil }
