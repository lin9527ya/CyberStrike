package e2e

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestM2CreditFlowAndL3Relay(t *testing.T) {
	if testing.Short() {
		t.Skip("M2 remaining e2e skipped in -short")
	}
	root := repoRoot(t)
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	e := &e2eEnv{
		t: t, root: root, dir: dir, dataDir: filepath.Join(dir, "data"), xdg: filepath.Join(dir, "xdg"),
		tsLog: filepath.Join(dir, "teamserver.log"), whLog: filepath.Join(dir, "workhorse.log"),
	}
	e.teamserver = buildBinary(t, root, binDir, "./cmd/teamserver", "teamserver")
	e.c2ctl = buildBinary(t, root, binDir, "./cmd/c2ctl", "c2ctl")
	e.workhorse = buildBinary(t, root, binDir, "./implant/workhorse", "workhorse")
	e.adminAddr = fmt.Sprintf("127.0.0.1:%d", freePort(t))
	e.implantAddr = fmt.Sprintf("127.0.0.1:%d", freePort(t))

	var extraProcs []*exec.Cmd
	t.Cleanup(func() {
		for _, p := range extraProcs {
			m3Kill(p)
		}
		e.stopTeamserver()
		if t.Failed() {
			if b, err := os.ReadFile(e.tsLog); err == nil {
				t.Logf("teamserver log:\n%s", b)
			}
			if b, err := os.ReadFile(e.whLog); err == nil {
				t.Logf("workhorse log:\n%s", b)
			}
		}
	})
	e.startTeamserver()
	e.login()

	listenerArgs := []string{"listener", "create", "--name", "m2lab", "--url", "http://" + e.implantAddr, "--vrf", "vrf-m2"}
	for _, sc := range testScopes() {
		listenerArgs = append(listenerArgs, "--scope", sc)
	}
	listenerID := strings.Fields(e.mustCtl(listenerArgs...))[1]

	parentCfg := filepath.Join(dir, "parent.json")
	e.mustCtl("implant", "enroll", "--listener", listenerID, "--name", "parent", "--out", parentCfg, "--sleep", "1", "--jitter", "10")
	parentLog, err := os.OpenFile(e.whLog, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	parentCmd := exec.Command(e.workhorse, "-config", parentCfg)
	parentCmd.Stdout = parentLog
	parentCmd.Stderr = parentLog
	if err := parentCmd.Start(); err != nil {
		t.Fatal(err)
	}
	extraProcs = append(extraProcs, parentCmd)
	parentSession := e.waitForNewSession()

	// Isolated L3 RELAY: parent accepts child's HTTP carrier requests locally
	// and tunnels them over its authenticated poll channel to Teamserver.
	relayPort := freePort(t)
	relayAddr := fmt.Sprintf("127.0.0.1:%d", relayPort)
	p2pOut := e.mustCtl("run", parentSession, "linux.p2p_listen",
		"--param", "listen="+relayAddr, "--param", "transport=relay", "--wait", "--timeout", "30s")
	if !strings.Contains(p2pOut, "COMMITTED") || !strings.Contains(p2pOut, "l3-relay") {
		t.Fatalf("L3 relay listen failed:\n%s", p2pOut)
	}
	childPath := filepath.Join(dir, "l3-child")
	childBuild := e.mustCtl("build", "--implant-lang", "go", "--listener", listenerID, "--out", childPath,
		"--source", root, "--server-url", "http://"+relayAddr, "--sleep", "1", "--jitter", "10",
		"--kill-date", time.Now().UTC().Add(24*time.Hour).Format(time.RFC3339))
	parseBuildOutput(t, childBuild)
	childLogPath := filepath.Join(dir, "l3-child.log")
	childLog, err := os.OpenFile(childLogPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	childCmd := exec.Command(childPath)
	childCmd.Stdout = childLog
	childCmd.Stderr = childLog
	if err := childCmd.Start(); err != nil {
		t.Fatal(err)
	}
	extraProcs = append(extraProcs, childCmd)
	childSession := e.waitForNewSession(parentSession)
	childOut := e.mustCtl("run", childSession, "linux.whoami", "--wait", "--timeout", "30s")
	if !strings.Contains(childOut, "COMMITTED") || !strings.Contains(childOut, `"username"`) {
		if b, err := os.ReadFile(childLogPath); err == nil {
			t.Logf("child log:\n%s", b)
		}
		t.Fatalf("L3-relayed child task failed:\n%s", childOut)
	}

	// Credit-window flow control: push well beyond the 64 KiB initial window
	// in both directions through the pivot multiplexer.
	socksAddr := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	socksLogPath := filepath.Join(dir, "socks.log")
	socksLog, err := os.OpenFile(socksLogPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	socksCmd := exec.Command(e.c2ctl, "socks", "--session", childSession, "--listen", socksAddr)
	socksCmd.Env = append(os.Environ(), "XDG_CONFIG_HOME="+e.xdg)
	socksCmd.Stdout = socksLog
	socksCmd.Stderr = socksLog
	if err := socksCmd.Start(); err != nil {
		t.Fatal(err)
	}
	extraProcs = append(extraProcs, socksCmd)
	waitTCP(t, socksAddr, 10*time.Second)

	payload := bytes.Repeat([]byte("credit-window-flow-"), 12000) // 216 KiB
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = echoLn.Close() })
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, len(payload))
				if _, err := io.ReadFull(c, buf); err != nil {
					return
				}
				_, _ = c.Write(buf)
			}(c)
		}
	}()
	conn := socks5Connect(t, socksAddr, "127.0.0.1", echoLn.Addr().(*net.TCPAddr).Port)
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	writeErr := make(chan error, 1)
	go func() {
		_, err := conn.Write(payload)
		writeErr <- err
	}()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("large pivot echo read: %v (writeErr=%v)", err, <-writeErr)
	}
	if err := <-writeErr; err != nil {
		t.Fatalf("large pivot write: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("large pivot echo mismatch: got %d bytes", len(got))
	}
	_ = conn.Close()
}
