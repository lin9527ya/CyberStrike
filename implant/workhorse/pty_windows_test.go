//go:build windows && !ghost

package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func TestOpenPTYConnWindowsConPTY(t *testing.T) {
	conn, meta, err := openPTYConn(&pb.PivotOpen{Cols: 100, Rows: 30, Shell: "cmd.exe"})
	if err != nil {
		t.Fatalf("openPTYConn(ConPTY): %v", err)
	}
	defer conn.Close()
	if meta.PID == 0 || meta.Shell == "" {
		t.Fatalf("pty meta = %+v", meta)
	}
	if !isPTYConn(conn) {
		t.Fatal("ConPTY conn not recognized by isPTYConn")
	}
	resizer, ok := conn.(interface{ Resize(uint32, uint32) error })
	if !ok {
		t.Fatal("ConPTY conn has no Resize")
	}
	if err := resizer.Resize(110, 34); err != nil {
		t.Fatalf("ConPTY resize: %v", err)
	}
	if err := resizer.Resize(0, 0); err == nil {
		t.Fatal("ConPTY accepted invalid resize")
	}
	if _, err := conn.Write([]byte("echo CS_CONPTY_MARKER_7\r\nexit\r\n")); err != nil {
		t.Fatalf("write ConPTY: %v", err)
	}
	chunks := make(chan []byte, 16)
	go func() {
		tmp := make([]byte, 4096)
		for {
			n, readErr := conn.Read(tmp)
			if n > 0 {
				chunks <- append([]byte(nil), tmp[:n]...)
			}
			if readErr != nil {
				close(chunks)
				return
			}
		}
	}()
	var buf bytes.Buffer
	deadline := time.After(8 * time.Second)
	for !bytes.Contains(buf.Bytes(), []byte("CS_CONPTY_MARKER_7")) {
		select {
		case chunk, ok := <-chunks:
			if !ok {
				t.Fatalf("ConPTY output closed before marker: %q", buf.String())
			}
			buf.Write(chunk)
		case <-deadline:
			t.Fatalf("timed out reading ConPTY output: %q", buf.String())
		}
	}
	if !strings.Contains(buf.String(), "CS_CONPTY_MARKER_7") {
		t.Fatalf("ConPTY output missing marker: %q", buf.String())
	}
}
