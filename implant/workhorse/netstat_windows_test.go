//go:build windows

package main

import (
	"context"
	"encoding/binary"
	"testing"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func TestParseWindowsTCP4Table(t *testing.T) {
	buf := make([]byte, 4+24)
	binary.LittleEndian.PutUint32(buf[0:4], 1)
	row := buf[4:]
	binary.LittleEndian.PutUint32(row[0:4], 5) // ESTABLISHED
	row[4], row[5], row[6], row[7] = 127, 0, 0, 1
	binary.BigEndian.PutUint16(row[8:10], 8080)
	row[12], row[13], row[14], row[15] = 10, 0, 0, 5
	binary.BigEndian.PutUint16(row[16:18], 443)
	binary.LittleEndian.PutUint32(row[20:24], 4321)

	conns := parseWindowsTCP4(buf)
	if len(conns) != 1 {
		t.Fatalf("conns=%d, want 1", len(conns))
	}
	c := conns[0]
	if c.GetProtocol() != "tcp" || c.GetLocalAddress() != "127.0.0.1" || c.GetLocalPort() != 8080 ||
		c.GetRemoteAddress() != "10.0.0.5" || c.GetRemotePort() != 443 ||
		c.GetState() != "ESTABLISHED" || c.GetPid() != 4321 {
		t.Fatalf("unexpected connection: %+v", c)
	}
}

func TestParseWindowsUDP4Table(t *testing.T) {
	buf := make([]byte, 4+12)
	binary.LittleEndian.PutUint32(buf[0:4], 1)
	row := buf[4:]
	row[0], row[1], row[2], row[3] = 0, 0, 0, 0
	binary.BigEndian.PutUint16(row[4:6], 53)
	binary.LittleEndian.PutUint32(row[8:12], 99)

	conns := parseWindowsUDP4(buf)
	if len(conns) != 1 {
		t.Fatalf("conns=%d, want 1", len(conns))
	}
	c := conns[0]
	if c.GetProtocol() != "udp" || c.GetLocalPort() != 53 || c.GetState() != "UNCONN" || c.GetPid() != 99 {
		t.Fatalf("unexpected udp connection: %+v", c)
	}
}

func TestRunNetstatWindowsSmoke(t *testing.T) {
	res, err := runNetstat(context.Background())
	if err != nil {
		t.Fatalf("runNetstat: %v", err)
	}
	out, ok := res.msg.(*pb.NetstatResult)
	if !ok || out == nil {
		t.Fatalf("unexpected message %T", res.msg)
	}
}
