//go:build !windows

package main

import (
	"errors"
	"net"
)

func dialNamedPipe(_ string) (net.Conn, error) {
	return nil, errors.New("smb named pipe transport is only available on Windows")
}

func normalizePipePath(_ string) (string, error) {
	return "", errors.New("smb named pipe transport is only available on Windows")
}
