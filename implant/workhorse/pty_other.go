//go:build !ghost && !linux && !windows

package main

import (
	"errors"
	"net"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

type ptyMeta struct {
	PID   uint32
	Shell string
}

func openPTYConn(*pb.PivotOpen) (net.Conn, ptyMeta, error) {
	return nil, ptyMeta{}, errors.New("pty plugin is supported on Linux implants only")
}

func isPTYConn(net.Conn) bool { return false }
