//go:build linux

package main

import "testing"

func TestParseProcNetTCP(t *testing.T) {
	sample := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 100 0 0 10 0
   1: 0100007F:9C40 0100007F:1F90 01 00000000:00000000 00:00000000 00000000  1000        0 23456 1 0000000000000000 20 4 30 10 -1
`
	rows := parseProcNet(sample, "tcp")
	if len(rows) != 2 {
		t.Fatalf("rows=%d, want 2", len(rows))
	}
	first := rows[0]
	if first.localIP != "127.0.0.1" || first.localPort != 8080 ||
		first.remoteIP != "0.0.0.0" || first.remotePort != 0 ||
		first.state != "LISTEN" || first.inode != "12345" {
		t.Fatalf("first row = %+v", first)
	}
	second := rows[1]
	if second.localPort != 40000 || second.remoteIP != "127.0.0.1" || second.remotePort != 8080 ||
		second.state != "ESTABLISHED" || second.inode != "23456" {
		t.Fatalf("second row = %+v", second)
	}
}

func TestParseProcNetIPv6AndUDP(t *testing.T) {
	sample := `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 555 1 0 100 0 0 10 0
`
	rows := parseProcNet(sample, "tcp6")
	if len(rows) != 1 {
		t.Fatalf("rows=%d, want 1", len(rows))
	}
	if rows[0].localIP != "::1" || rows[0].localPort != 80 || rows[0].state != "LISTEN" {
		t.Fatalf("tcp6 row = %+v", rows[0])
	}

	// State 07 on UDP means an unconnected socket.
	udp := "  0: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000 0 0 777 1 0\n"
	udpRows := parseProcNet(udp, "udp")
	if len(udpRows) != 1 || udpRows[0].state != "UNCONN" || udpRows[0].localPort != 53 {
		t.Fatalf("udp rows = %+v", udpRows)
	}
}

func TestProcNetStateMapping(t *testing.T) {
	cases := map[string]string{
		"01": "ESTABLISHED", "06": "TIME_WAIT", "0A": "LISTEN", "08": "CLOSE_WAIT",
	}
	for code, want := range cases {
		if got := procNetState("tcp", code); got != want {
			t.Fatalf("state %s = %q, want %q", code, got, want)
		}
	}
}
