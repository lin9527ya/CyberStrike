//go:build !ghost && linux

package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func TestOpenPTYConnRunsShellAndResizes(t *testing.T) {
	conn, meta, err := openPTYConn(&pb.PivotOpen{Cols: 80, Rows: 24, Shell: "/bin/sh", Term: "xterm-256color"})
	if err != nil {
		t.Fatalf("openPTYConn: %v", err)
	}
	defer conn.Close()
	if meta.PID == 0 || meta.Shell == "" {
		t.Fatalf("pty meta = %+v", meta)
	}
	if !isPTYConn(conn) {
		t.Fatal("pty conn not recognized by isPTYConn")
	}
	resizer, ok := conn.(interface{ Resize(uint32, uint32) error })
	if !ok || resizer.Resize(100, 40) != nil {
		t.Fatal("pty resize failed")
	}
	if _, err := conn.Write([]byte("echo PTY_UNIT_MARKER_7\nexit\n")); err != nil {
		t.Fatalf("write pty: %v", err)
	}
	output := make(chan []byte, 1)
	go func() {
		var buf bytes.Buffer
		tmp := make([]byte, 4096)
		deadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(deadline) {
			n, readErr := conn.Read(tmp)
			if n > 0 {
				buf.Write(tmp[:n])
				if bytes.Contains(buf.Bytes(), []byte("PTY_UNIT_MARKER_7")) {
					break
				}
			}
			if readErr != nil {
				break
			}
		}
		output <- buf.Bytes()
	}()
	select {
	case got := <-output:
		if !strings.Contains(string(got), "PTY_UNIT_MARKER_7") {
			t.Fatalf("pty output missing marker: %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out reading pty output")
	}
}
