//go:build !(linux && amd64 && cgo)

package main

import "errors"

func sharedLoaderSupported() bool { return false }

func callSharedCore(_ string) (int, error) {
	return -1, errors.New("shared ghost core loader unavailable")
}
