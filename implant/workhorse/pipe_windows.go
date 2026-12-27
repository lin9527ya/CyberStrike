//go:build windows

package main

import (
	"errors"
	"net"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

// Windows named pipe relay acceptor used by the SMB Named Pipe P2P transport.
// The parent listens on \\.\pipe\<name>; child implants use the corresponding
// pipe path as their local HTTP carrier, and requests travel over L3 RELAY.
type pipeStream struct{ h windows.Handle }

func (p *pipeStream) Read(b []byte) (int, error) {
	var n uint32
	if err := windows.ReadFile(p.h, b, &n, nil); err != nil {
		return 0, err
	}
	if n == 0 {
		return 0, windows.ERROR_BROKEN_PIPE
	}
	return int(n), nil
}

func (p *pipeStream) Write(b []byte) (int, error) {
	var n uint32
	if err := windows.WriteFile(p.h, b, &n, nil); err != nil {
		return 0, err
	}
	return int(n), nil
}

func (p *pipeStream) Close() error                     { return windows.CloseHandle(p.h) }
func (p *pipeStream) LocalAddr() net.Addr              { return pipeAddr("pipe-local") }
func (p *pipeStream) RemoteAddr() net.Addr             { return pipeAddr("pipe-remote") }
func (p *pipeStream) SetDeadline(time.Time) error      { return nil }
func (p *pipeStream) SetReadDeadline(time.Time) error  { return nil }
func (p *pipeStream) SetWriteDeadline(time.Time) error { return nil }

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
