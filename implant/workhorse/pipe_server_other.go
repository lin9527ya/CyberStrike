//go:build !windows && !ghost

package main

import "errors"

func listenNamedPipe(_ string) (relayAcceptor, string, error) {
	return nil, "", errors.New("smb named pipe transport is only available on Windows")
}
