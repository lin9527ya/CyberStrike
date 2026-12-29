//go:build windows && !ghost

package main

import (
	"net"
	"sync"

	"golang.org/x/sys/windows"
)

// Windows named pipe relay acceptor used by the SMB Named Pipe P2P transport.
// The parent listens on \\.\pipe\<name>; child implants use the pipe path as
// their local HTTP carrier, and requests travel over L3 RELAY.
type pipeAcceptor struct {
	path string

	mu     sync.Mutex
	closed bool
	active windows.Handle
}

func listenNamedPipe(name string) (relayAcceptor, string, error) {
	path, err := normalizePipePath(name)
	if err != nil {
		return nil, "", err
	}
	return &pipeAcceptor{path: path}, path, nil
}

func (a *pipeAcceptor) Addr() string { return a.path }

func (a *pipeAcceptor) Close() error {
	a.mu.Lock()
	a.closed = true
	h := a.active
	a.active = 0
	a.mu.Unlock()
	if h != 0 {
		cancelHandleIo(h)
		return windows.CloseHandle(h)
	}
	return nil
}

func (a *pipeAcceptor) Accept() (relayStream, error) {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return nil, net.ErrClosed
	}
	pathUTF16, err := windows.UTF16PtrFromString(a.path)
	if err != nil {
		a.mu.Unlock()
		return nil, err
	}
	const (
		pipeAccessDuplex       = 0x00000003
		pipeTypeByte           = 0x00000000
		pipeReadModeByte       = 0x00000000
		pipeWait               = 0x00000000
		pipeRejectRemote       = 0x00000008
		pipeUnlimitedInstances = 255
	)
	h, err := windows.CreateNamedPipe(pathUTF16, pipeAccessDuplex|pipeRejectRemote,
		pipeTypeByte|pipeReadModeByte|pipeWait,
		pipeUnlimitedInstances, 64*1024, 64*1024, 0, nil)
	if err != nil {
		a.mu.Unlock()
		return nil, err
	}
	a.active = h
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		if a.active == h {
			a.active = 0
		}
		a.mu.Unlock()
	}()
	if err := windows.ConnectNamedPipe(h, nil); err != nil && err != windows.ERROR_PIPE_CONNECTED {
		_ = windows.CloseHandle(h)
		a.mu.Lock()
		closed := a.closed
		a.mu.Unlock()
		if closed {
			return nil, net.ErrClosed
		}
		return nil, err
	}
	a.mu.Lock()
	closed := a.closed
	if closed {
		a.mu.Unlock()
		_ = windows.CloseHandle(h)
		return nil, net.ErrClosed
	}
	a.active = 0
	a.mu.Unlock()
	return &pipeStream{h: h}, nil
}
