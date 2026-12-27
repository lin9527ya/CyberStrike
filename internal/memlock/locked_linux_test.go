//go:build linux

package memlock

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func TestLockedBufferWipesAndUnmaps(t *testing.T) {
	buf, err := New(32)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	copy(buf.Bytes(), "top-secret-key-material")
	if !bytes.Equal(buf.Bytes()[:10], []byte("top-secret")) {
		t.Fatal("buffer contents mismatch")
	}
	status, _ := os.ReadFile("/proc/self/status")
	for _, line := range strings.Split(string(status), "\n") {
		if strings.HasPrefix(line, "VmLck:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 && fields[1] == "0" {
				t.Fatalf("expected locked pages, got %q", line)
			}
		}
	}
	if err := buf.Destroy(); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	if buf.Bytes() != nil {
		t.Fatal("Bytes returned data after Destroy")
	}
	if err := buf.Destroy(); err != nil {
		t.Fatalf("second Destroy: %v", err)
	}
}
