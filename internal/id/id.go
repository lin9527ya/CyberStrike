// Package id provides the ULID and random-handle generators used across the
// control plane.
package id

import (
	"crypto/rand"
	"encoding/base64"

	"github.com/oklog/ulid/v2"
)

// New returns a sortable ULID string.
func New() string { return ulid.Make().String() }

// Random returns n cryptographically random bytes as unpadded base64url.
func Random(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("id: crypto/rand failed: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
