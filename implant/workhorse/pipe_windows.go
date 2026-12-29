//go:build windows

package main

import (
	"errors"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"
)

// Windows named pipe relay acceptor used by the SMB Named Pipe P2P transport.
// The parent listens on \\.\pipe\<name>; child implants use the corresponding
// pipe path as their local HTTP carrier, and requests travel over L3 RELAY.
type pipeStream struct {
	h windows.Handle

	mu            sync.Mutex
	readDeadline  time.Time
	writeDeadline time.Time
	readTimer     *time.Timer
	writeTimer    *time.Timer
}

var procCancelIoEx = windows.NewLazySystemDLL("kernel32.dll").NewProc("CancelIoEx")

func cancelHandleIo(h windows.Handle) {
	_, _, _ = procCancelIoEx.Call(uintptr(h), 0)
}

func deadlineExpired(deadline time.Time) bool {
	return !deadline.IsZero() && !time.Now().Before(deadline)
}

func (p *pipeStream) armDeadline(isRead bool, deadline time.Time) (*time.Timer, time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if isRead {
		p.readDeadline = deadline
		if p.readTimer != nil {
			p.readTimer.Stop()
			p.readTimer = nil
		}
	} else {
		p.writeDeadline = deadline
		if p.writeTimer != nil {
			p.writeTimer.Stop()
			p.writeTimer = nil
		}
	}
	if deadline.IsZero() {
		return nil, deadline
	}
	wait := time.Until(deadline)
	if wait <= 0 {
		cancelHandleIo(p.h)
		return nil, deadline
	}
	h := p.h
	timer := time.AfterFunc(wait, func() { cancelHandleIo(h) })
	if isRead {
		p.readTimer = timer
	} else {
		p.writeTimer = timer
	}
	return timer, deadline
}

func (p *pipeStream) stopTimer(timer *time.Timer) {
	if timer != nil {
		timer.Stop()
	}
}

func (p *pipeStream) Read(b []byte) (int, error) {
	p.mu.Lock()
	deadline := p.readDeadline
	p.mu.Unlock()
	if deadlineExpired(deadline) {
		return 0, os.ErrDeadlineExceeded
	}
	timer, dl := p.armDeadline(true, deadline)
	defer p.stopTimer(timer)
	var n uint32
	err := windows.ReadFile(p.h, b, &n, nil)
	if err != nil {
		if deadlineExpired(dl) {
			return 0, os.ErrDeadlineExceeded
		}
		return 0, err
	}
	if n == 0 {
		return 0, windows.ERROR_BROKEN_PIPE
	}
	return int(n), nil
}

func (p *pipeStream) Write(b []byte) (int, error) {
	p.mu.Lock()
	deadline := p.writeDeadline
	p.mu.Unlock()
	if deadlineExpired(deadline) {
		return 0, os.ErrDeadlineExceeded
	}
	timer, dl := p.armDeadline(false, deadline)
	defer p.stopTimer(timer)
	var n uint32
	err := windows.WriteFile(p.h, b, &n, nil)
	if err != nil {
		if deadlineExpired(dl) {
			return 0, os.ErrDeadlineExceeded
		}
		return 0, err
	}
	return int(n), nil
}

func (p *pipeStream) Close() error {
	p.mu.Lock()
	if p.readTimer != nil {
		p.readTimer.Stop()
		p.readTimer = nil
	}
	if p.writeTimer != nil {
		p.writeTimer.Stop()
		p.writeTimer = nil
	}
	p.mu.Unlock()
	cancelHandleIo(p.h)
	return windows.CloseHandle(p.h)
}
func (p *pipeStream) LocalAddr() net.Addr  { return pipeAddr("pipe-local") }
func (p *pipeStream) RemoteAddr() net.Addr { return pipeAddr("pipe-remote") }
func (p *pipeStream) SetDeadline(t time.Time) error {
	_ = p.SetReadDeadline(t)
	return p.SetWriteDeadline(t)
}
func (p *pipeStream) SetReadDeadline(t time.Time) error {
	_, _ = p.armDeadline(true, t)
	return nil
}
func (p *pipeStream) SetWriteDeadline(t time.Time) error {
	_, _ = p.armDeadline(false, t)
	return nil
}

var errEmptyPipeName = errors.New("empty pipe name")

type pipeAddr string

func (a pipeAddr) Network() string { return "pipe" }
func (a pipeAddr) String() string  { return string(a) }

func normalizePipePath(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", errEmptyPipeName
	}
	if strings.HasPrefix(strings.ToLower(name), `\\.\pipe\`) {
		return name, nil
	}
	return `\\.\pipe\` + name, nil
}

// dialNamedPipe connects a Windows child implant's HTTP carrier to the
// parent's named pipe endpoint.
func dialNamedPipe(name string) (net.Conn, error) {
	path, err := normalizePipePath(name)
	if err != nil {
		return nil, err
	}
	pathUTF16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	const (
		genericRead  = 0x80000000
		genericWrite = 0x40000000
		openExisting = 3
	)
	var h windows.Handle
	deadline := time.Now().Add(10 * time.Second)
	for {
		h, err = windows.CreateFile(pathUTF16, genericRead|genericWrite, 0, nil, openExisting, 0, 0)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			return nil, err
		}
		time.Sleep(50 * time.Millisecond)
	}
	return &pipeStream{h: h}, nil
}
