package e2e

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	_ "modernc.org/sqlite"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

type e2eEnv struct {
	t            *testing.T
	root         string
	dir          string
	dataDir      string
	xdg          string
	teamserver   string
	c2ctl        string
	workhorse    string
	adminAddr    string
	implantAddr  string
	tsLog, whLog string
	tsCmd, whCmd *exec.Cmd
	tsLogFile    *os.File
	tsExtraArgs  []string
}

func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("repo root: %v", err)
	}
	return root
}

func buildBinary(t *testing.T, root, outDir, pkg, name string) string {
	t.Helper()
	out := filepath.Join(outDir, name)
	cmd := exec.Command("go", "build", "-o", out, pkg)
	cmd.Dir = root
	if combined, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build %s: %v\n%s", pkg, err, combined)
	}
	return out
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("free port: %v", err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func waitTCP(t *testing.T, addr string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", addr)
}

func (e *e2eEnv) startTeamserver() {
	e.t.Helper()
	logFile, err := os.OpenFile(e.tsLog, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		e.t.Fatalf("teamserver log: %v", err)
	}
	args := []string{
		"--data-dir", e.dataDir,
		"--admin-addr", e.adminAddr,
		"--admin-mtls-addr", "127.0.0.1:0", "--web-addr", "127.0.0.1:0",
		"--implant-addr", e.implantAddr,
		"--edge-addr", "127.0.0.1:0",
		"--operator-token", "e2e-operator-token",
	}
	args = append(args, e.tsExtraArgs...)
	cmd := exec.Command(e.teamserver, args...)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		e.t.Fatalf("start teamserver: %v", err)
	}
	e.tsCmd = cmd
	e.tsLogFile = logFile
	waitTCP(e.t, e.adminAddr, 10*time.Second)
	waitTCP(e.t, e.implantAddr, 10*time.Second)
}

func (e *e2eEnv) stopTeamserver() {
	if e.tsCmd == nil || e.tsCmd.Process == nil {
		return
	}
	_ = e.tsCmd.Process.Kill()
	_, _ = e.tsCmd.Process.Wait()
	e.tsCmd = nil
	if e.tsLogFile != nil {
		_ = e.tsLogFile.Close()
		e.tsLogFile = nil
	}
}

func (e *e2eEnv) ctl(args ...string) (string, error) {
	cmd := exec.Command(e.c2ctl, args...)
	cmd.Env = append(os.Environ(), "XDG_CONFIG_HOME="+e.xdg)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (e *e2eEnv) mustCtl(args ...string) string {
	e.t.Helper()
	out, err := e.ctl(args...)
	if err != nil {
		e.t.Fatalf("c2ctl %s failed: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

func (e *e2eEnv) login() {
	e.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := e.ctl("login", "--server", e.adminAddr, "--token", "e2e-operator-token", "--name", "e2e"); err == nil {
			return
		}
		if time.Now().After(deadline) {
			logText, _ := os.ReadFile(e.tsLog)
			e.t.Fatalf("c2ctl login timed out; teamserver log:\n%s", logText)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func (e *e2eEnv) waitForSession() string {
	e.t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		out, err := e.ctl("sessions", "ls")
		if err == nil {
			lines := strings.Split(strings.TrimSpace(out), "\n")
			if len(lines) >= 2 && strings.Contains(lines[1], "ONLINE") {
				fields := strings.Fields(lines[1])
				if len(fields) > 0 {
					return fields[0]
				}
			}
		}
		time.Sleep(300 * time.Millisecond)
	}
	whLog, _ := os.ReadFile(e.whLog)
	e.t.Fatalf("session did not come online; workhorse log:\n%s", whLog)
	return ""
}

func parseRunHeader(t *testing.T, out string) (taskID, traceID string) {
	t.Helper()
	line := strings.Split(strings.TrimSpace(out), "\n")[0]
	for _, field := range strings.Fields(line) {
		if strings.HasPrefix(field, "task=") {
			taskID = strings.TrimPrefix(field, "task=")
		}
		if strings.HasPrefix(field, "trace=") {
			traceID = strings.TrimPrefix(field, "trace=")
		}
	}
	if taskID == "" || traceID == "" {
		t.Fatalf("could not parse run header %q", line)
	}
	return taskID, traceID
}

func testScopes() []string {
	seen := map[string]bool{"127.0.0.0/8": true}
	scopes := []string{"127.0.0.0/8"}
	ifaces, err := net.Interfaces()
	if err != nil {
		return scopes
	}
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4 == nil || ipNet.IP.IsLinkLocalUnicast() {
				continue
			}
			scope := ip4.String() + "/32"
			if !seen[scope] {
				seen[scope] = true
				scopes = append(scopes, scope)
			}
		}
	}
	return scopes
}

func artifactIDFromOutput(out string) string {
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "Artifact:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				return fields[1]
			}
		}
	}
	return ""
}

func socks5Connect(t *testing.T, socksAddr, host string, port int) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", socksAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial socks: %v", err)
	}
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		t.Fatalf("socks greeting: %v", err)
	}
	greet := make([]byte, 2)
	if _, err := io.ReadFull(c, greet); err != nil || greet[0] != 5 || greet[1] != 0 {
		t.Fatalf("socks greeting reply = %v, err=%v", greet, err)
	}
	ip := net.ParseIP(host).To4()
	if ip == nil {
		t.Fatalf("socks test target must be IPv4, got %q", host)
	}
	req := []byte{5, 1, 0, 1}
	req = append(req, ip...)
	req = append(req, byte(port>>8), byte(port))
	if _, err := c.Write(req); err != nil {
		t.Fatalf("socks connect request: %v", err)
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(c, reply); err != nil {
		t.Fatalf("socks connect reply: %v", err)
	}
	if reply[0] != 5 || reply[1] != 0 {
		_ = c.Close()
		t.Fatalf("socks connect failed: code=%d", reply[1])
	}
	_ = binary.BigEndian
	return c
}

func TestM1ManualLifecycle(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test skipped in -short")
	}
	root := repoRoot(t)
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	e := &e2eEnv{
		t: t, root: root, dir: dir,
		dataDir: filepath.Join(dir, "data"), xdg: filepath.Join(dir, "xdg"),
		tsLog: filepath.Join(dir, "teamserver.log"), whLog: filepath.Join(dir, "workhorse.log"),
	}
	e.teamserver = buildBinary(t, root, binDir, "./cmd/teamserver", "teamserver")
	e.c2ctl = buildBinary(t, root, binDir, "./cmd/c2ctl", "c2ctl")
	e.workhorse = buildBinary(t, root, binDir, "./implant/workhorse", "workhorse")
	e.adminAddr = fmt.Sprintf("127.0.0.1:%d", freePort(t))
	e.implantAddr = fmt.Sprintf("127.0.0.1:%d", freePort(t))

	t.Cleanup(func() {
		if e.whCmd != nil && e.whCmd.Process != nil {
			_ = e.whCmd.Process.Kill()
			_, _ = e.whCmd.Process.Wait()
		}
		e.stopTeamserver()
		if t.Failed() {
			tsLog, _ := os.ReadFile(e.tsLog)
			whLog, _ := os.ReadFile(e.whLog)
			t.Logf("teamserver log:\n%s", tsLog)
			t.Logf("workhorse log:\n%s", whLog)
		}
	})

	e.startTeamserver()
	e.login()

	scopeArgs := []string{"listener", "create", "--name", "lab",
		"--url", "http://" + e.implantAddr, "--vrf", "vrf-lab"}
	for _, scope := range testScopes() {
		scopeArgs = append(scopeArgs, "--scope", scope)
	}
	listenerOut := e.mustCtl(scopeArgs...)
	fields := strings.Fields(listenerOut)
	if len(fields) < 2 || fields[0] != "listener" {
		t.Fatalf("unexpected listener output: %q", listenerOut)
	}
	listenerID := fields[1]

	cfgPath := filepath.Join(e.dir, "implant.json")
	e.mustCtl("implant", "enroll", "--listener", listenerID, "--name", "e2e-implant",
		"--out", cfgPath, "--sleep", "1", "--jitter", "10")

	whLogFile, err := os.OpenFile(e.whLog, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	e.whCmd = exec.Command(e.workhorse, "-config", cfgPath)
	e.whCmd.Stdout = whLogFile
	e.whCmd.Stderr = whLogFile
	if err := e.whCmd.Start(); err != nil {
		t.Fatalf("start workhorse: %v", err)
	}

	sessionID := e.waitForSession()
	if caps := e.mustCtl("capabilities"); !strings.Contains(caps, "linux.whoami") {
		t.Fatalf("capabilities missing linux.whoami:\n%s", caps)
	}

	// whoami --wait must reach COMMITTED and print a structured result.
	runOut := e.mustCtl("run", sessionID, "linux.whoami", "--wait", "--timeout", "30s")
	taskID, traceID := parseRunHeader(t, runOut)
	if !strings.Contains(runOut, "COMMITTED") || !strings.Contains(runOut, `"username"`) {
		t.Fatalf("whoami run did not commit with a structured result:\n%s", runOut)
	}

	// hostname, ls, cat and ps exercise the other native capabilities.
	hostOut := e.mustCtl("run", sessionID, "linux.hostname", "--wait", "--timeout", "30s")
	if !strings.Contains(hostOut, "COMMITTED") || !strings.Contains(hostOut, `"hostname"`) {
		t.Fatalf("hostname run failed:\n%s", hostOut)
	}
	lsOut := e.mustCtl("run", sessionID, "linux.ls", "--param", "path=/", "--wait", "--timeout", "30s")
	if !strings.Contains(lsOut, "COMMITTED") || !strings.Contains(lsOut, `"entries"`) {
		t.Fatalf("ls run failed:\n%s", lsOut)
	}
	samplePath := filepath.Join(e.dir, "sample.txt")
	if err := os.WriteFile(samplePath, []byte("m1-sample-content\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	catOut := e.mustCtl("run", sessionID, "linux.cat", "--param", "path="+samplePath, "--wait", "--timeout", "30s")
	if !strings.Contains(catOut, "COMMITTED") || !strings.Contains(catOut, `"data"`) {
		t.Fatalf("cat run failed:\n%s", catOut)
	}
	// SOCKS5 pivot: local c2ctl socks -> gRPC Tunnel -> L3 PIVOT -> implant dial.
	socksAddr := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	socksLogPath := filepath.Join(e.dir, "socks.log")
	socksLog, err := os.OpenFile(socksLogPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	socksCmd := exec.Command(e.c2ctl, "socks", "--session", sessionID, "--listen", socksAddr)
	socksCmd.Env = append(os.Environ(), "XDG_CONFIG_HOME="+e.xdg)
	socksCmd.Stdout = socksLog
	socksCmd.Stderr = socksLog
	if err := socksCmd.Start(); err != nil {
		t.Fatalf("start c2ctl socks: %v", err)
	}
	t.Cleanup(func() {
		if socksCmd.Process != nil {
			_ = socksCmd.Process.Kill()
			_, _ = socksCmd.Process.Wait()
		}
		if t.Failed() {
			if b, err := os.ReadFile(socksLogPath); err == nil {
				t.Logf("socks log:\n%s", b)
			}
		}
	})
	waitTCP(t, socksAddr, 10*time.Second)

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
				buf := make([]byte, 4096)
				n, _ := c.Read(buf)
				if n > 0 {
					_, _ = c.Write(buf[:n])
				}
			}(c)
		}
	}()
	echoPort := echoLn.Addr().(*net.TCPAddr).Port
	pivotConn := socks5Connect(t, socksAddr, "127.0.0.1", echoPort)
	pivotPayload := []byte("hello-through-pivot")
	if _, err := pivotConn.Write(pivotPayload); err != nil {
		t.Fatalf("socks write: %v", err)
	}
	_ = pivotConn.SetReadDeadline(time.Now().Add(10 * time.Second))
	got := make([]byte, len(pivotPayload))
	if _, err := io.ReadFull(pivotConn, got); err != nil {
		t.Fatalf("socks read echo: %v", err)
	}
	if string(got) != string(pivotPayload) {
		t.Fatalf("socks echo = %q, want %q", got, pivotPayload)
	}
	_ = pivotConn.Close()

	halfLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = halfLn.Close() })
	go func() {
		for {
			c, err := halfLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				data, _ := io.ReadAll(c)
				_, _ = c.Write(append([]byte("echo:"), data...))
			}(c)
		}
	}()
	halfPort := halfLn.Addr().(*net.TCPAddr).Port
	halfConn := socks5Connect(t, socksAddr, "127.0.0.1", halfPort)
	halfPayload := "half-close-payload"
	if _, err := halfConn.Write([]byte(halfPayload)); err != nil {
		t.Fatalf("half-close write: %v", err)
	}
	tcpConn, ok := halfConn.(*net.TCPConn)
	if !ok {
		t.Fatal("client connection is not *net.TCPConn")
	}
	if err := tcpConn.CloseWrite(); err != nil {
		t.Fatalf("half-close CloseWrite: %v", err)
	}
	_ = halfConn.SetReadDeadline(time.Now().Add(10 * time.Second))
	halfGot, err := io.ReadAll(halfConn)
	if err != nil {
		t.Fatalf("half-close read: %v", err)
	}
	if string(halfGot) != "echo:"+halfPayload {
		t.Fatalf("half-close echo = %q", halfGot)
	}
	_ = halfConn.Close()
	_ = socksCmd.Process.Kill()
	_, _ = socksCmd.Process.Wait()

	psOut := e.mustCtl("run", sessionID, "linux.ps", "--wait", "--timeout", "30s")
	if !strings.Contains(psOut, "COMMITTED") {
		t.Fatalf("ps run failed:\n%s", psOut)
	}
	if strings.Contains(psOut, `"processes"`) {
		// Small process table stayed inline.
	} else {
		artifactID := artifactIDFromOutput(psOut)
		if artifactID == "" {
			t.Fatalf("ps run has neither inline result nor artifact:\n%s", psOut)
		}
		artPath := filepath.Join(e.dir, "ps.pb")
		e.mustCtl("artifact", "get", artifactID, "--out", artPath)
		data, err := os.ReadFile(artPath)
		if err != nil {
			t.Fatalf("read ps artifact: %v", err)
		}
		var list pb.ProcessListResult
		if err := proto.Unmarshal(data, &list); err != nil {
			t.Fatalf("decode ps artifact: %v", err)
		}
		if len(list.GetProcesses()) == 0 {
			t.Fatal("ps artifact contains no processes")
		}
	}

	// The normalized task result is visible in the append-only observation layer.
	dsn := "file:" + filepath.Join(e.dataDir, "teamserver.db") + "?mode=ro"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()
	var obsCount int
	if err := db.QueryRow(`SELECT COUNT(1) FROM observations WHERE claim_key = 'task.result.linux.whoami'`).Scan(&obsCount); err != nil {
		t.Fatalf("query observations: %v", err)
	}
	if obsCount == 0 {
		t.Fatal("whoami result was not normalized into observations")
	}
	var hostCount int
	if err := db.QueryRow(`SELECT COUNT(1) FROM canonical_nodes WHERE entity_type = 2`).Scan(&hostCount); err != nil {
		t.Fatalf("query hosts: %v", err)
	}
	if hostCount == 0 {
		t.Fatal("check-in did not create a host entity")
	}

	eventsOut := e.mustCtl("events", "--since", "0", "--limit", "200")
	if !strings.Contains(eventsOut, "task.state_changed") || !strings.Contains(eventsOut, "session.online") {
		t.Fatalf("events missing expected topics:\n%s", eventsOut)
	}
	traceOut := e.mustCtl("trace", traceID)
	if !strings.Contains(traceOut, "COMMITTED") || !strings.Contains(traceOut, "task.state_changed") {
		t.Fatalf("trace view incomplete:\n%s", traceOut)
	}
	taskOut := e.mustCtl("task", "get", taskID)
	if !strings.Contains(taskOut, "COMMITTED") || !strings.Contains(taskOut, `"username"`) {
		t.Fatalf("task get incomplete:\n%s", taskOut)
	}

	// Hard-kill the teamserver, restart it on the same addresses and verify
	// persisted state plus transparent implant re-handshake.
	e.stopTeamserver()
	e.startTeamserver()
	e.login()
	afterRestartTask := e.mustCtl("task", "get", taskID)
	if !strings.Contains(afterRestartTask, "COMMITTED") || !strings.Contains(afterRestartTask, `"username"`) {
		t.Fatalf("task state did not survive restart:\n%s", afterRestartTask)
	}
	againOut := e.mustCtl("run", sessionID, "linux.hostname", "--wait", "--timeout", "30s")
	if !strings.Contains(againOut, "COMMITTED") || !strings.Contains(againOut, `"hostname"`) {
		t.Fatalf("task after restart failed (implant did not re-handshake?):\n%s", againOut)
	}

	// M2 builder v0: compile an embedded-config payload with a kill date and record lineage.
	builtPath := filepath.Join(e.dir, "built-workhorse")
	buildOut := e.mustCtl("build", "--implant-lang", "go", "--listener", listenerID, "--out", builtPath,
		"--source", root, "--sleep", "1", "--jitter", "10",
		"--kill-date", time.Now().UTC().Add(24*time.Hour).Format(time.RFC3339))
	payloadID, implantUUID := parseBuildOutput(t, buildOut)
	if payloadsOut := e.mustCtl("payloads"); !strings.Contains(payloadsOut, payloadID) {
		t.Fatalf("payload lineage missing %s:\n%s", payloadID, payloadsOut)
	}

	builtLog, err := os.OpenFile(filepath.Join(e.dir, "built-workhorse.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	builtCmd := exec.Command(builtPath)
	builtCmd.Stdout = builtLog
	builtCmd.Stderr = builtLog
	if err := builtCmd.Start(); err != nil {
		t.Fatalf("start built payload: %v", err)
	}
	t.Cleanup(func() {
		if builtCmd.Process != nil {
			_ = builtCmd.Process.Kill()
			_, _ = builtCmd.Process.Wait()
		}
	})
	secondSession := e.waitForNewSession(sessionID)

	uploadPath := filepath.Join(e.dir, "m2-uploaded.txt")
	uploadData := []byte("m2-uploaded-content\n")
	uploadOut := e.mustCtl("run", secondSession, "linux.upload",
		"--param", "path="+uploadPath,
		"--param", "data_base64="+base64.StdEncoding.EncodeToString(uploadData),
		"--force", "--wait", "--timeout", "30s")
	if !strings.Contains(uploadOut, "COMMITTED") || !strings.Contains(uploadOut, "sha256") {
		t.Fatalf("upload failed:\n%s", uploadOut)
	}
	stored, err := os.ReadFile(uploadPath)
	if err != nil || string(stored) != string(uploadData) {
		t.Fatalf("uploaded file mismatch: data=%q err=%v", stored, err)
	}

	planOut := e.mustCtl("cleanup", "plan", "--session", secondSession)
	if !strings.Contains(planOut, uploadPath) || !strings.Contains(planOut, "linux.rm") {
		t.Fatalf("cleanup plan missing footprint:\n%s", planOut)
	}
	cleanOut := e.mustCtl("cleanup", "run", "--session", secondSession, "--timeout", "30s", "--force")
	if !strings.Contains(cleanOut, "verified") {
		t.Fatalf("cleanup run did not verify:\n%s", cleanOut)
	}
	if _, err := os.Stat(uploadPath); !os.IsNotExist(err) {
		t.Fatalf("uploaded file still exists after cleanup: %v", err)
	}
	if planOut = e.mustCtl("cleanup", "plan", "--session", secondSession); strings.Contains(planOut, uploadPath) {
		t.Fatalf("footprint still pending after cleanup:\n%s", planOut)
	}

	// Chunked, resumable download through the task engine (64KiB chunks are
	// offloaded to the blob store and fetched with artifact get).
	largeData := bytes.Repeat([]byte("0123456789abcdef"), 9000)[:132072]
	largePath := filepath.Join(e.dir, "large-source.bin")
	if err := os.WriteFile(largePath, largeData, 0o600); err != nil {
		t.Fatal(err)
	}
	downloadOut := filepath.Join(e.dir, "large-download.bin")
	dlCmd := e.mustCtl("download", sessionID, largePath, "--out", downloadOut, "--chunk-size", "65536")
	if !strings.Contains(dlCmd, "downloaded") {
		t.Fatalf("download output unexpected:\n%s", dlCmd)
	}
	gotLarge, err := os.ReadFile(downloadOut)
	if err != nil || !bytes.Equal(gotLarge, largeData) {
		t.Fatalf("downloaded content mismatch: len=%d err=%v", len(gotLarge), err)
	}
	if _, err := os.Stat(downloadOut + ".part"); !os.IsNotExist(err) {
		t.Fatal("partial file left after successful download")
	}

	resumeOut := filepath.Join(e.dir, "large-resume.bin")
	resumePart := resumeOut + ".part"
	if err := os.WriteFile(resumePart, largeData[:65536], 0o600); err != nil {
		t.Fatal(err)
	}
	state, _ := json.Marshal(map[string]any{
		"remote_path": largePath, "offset": 65536, "download_id": "resume-e2e",
	})
	if err := os.WriteFile(resumePart+".json", state, 0o600); err != nil {
		t.Fatal(err)
	}
	resumeCmd := e.mustCtl("download", sessionID, largePath, "--out", resumeOut, "--chunk-size", "65536")
	if !strings.Contains(resumeCmd, "resuming download at offset 65536") {
		t.Fatalf("download did not resume:\n%s", resumeCmd)
	}
	gotResume, err := os.ReadFile(resumeOut)
	if err != nil || !bytes.Equal(gotResume, largeData) {
		t.Fatalf("resumed content mismatch: len=%d err=%v", len(gotResume), err)
	}
	if _, err := os.Stat(resumePart + ".json"); !os.IsNotExist(err) {
		t.Fatal("resume state file left after completion")
	}

	// Chunked upload with resume, and exactly one pending footprint per target.
	uploadRemote := filepath.Join(e.dir, "chunked-uploaded.bin")
	upCmd := e.mustCtl("upload", sessionID, largePath, uploadRemote, "--chunk-size", "65536", "--force")
	if !strings.Contains(upCmd, "uploaded") {
		t.Fatalf("chunked upload output unexpected:\n%s", upCmd)
	}
	gotUp, err := os.ReadFile(uploadRemote)
	if err != nil || !bytes.Equal(gotUp, largeData) {
		t.Fatalf("chunked upload mismatch: len=%d err=%v", len(gotUp), err)
	}
	planChunk := e.mustCtl("cleanup", "plan", "--session", sessionID)
	if c := strings.Count(planChunk, uploadRemote); c != 1 {
		t.Fatalf("chunked upload created %d pending footprints, want 1:\n%s", c, planChunk)
	}

	uploadResumeRemote := filepath.Join(e.dir, "chunked-resume.bin")
	if err := os.WriteFile(uploadResumeRemote, largeData[:65536], 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(largePath)
	if err != nil {
		t.Fatal(err)
	}
	upStatePath := filepath.Join(e.dir, "upload-resume.state.json")
	upState, _ := json.Marshal(map[string]any{
		"local_path": largePath, "remote_path": uploadResumeRemote,
		"upload_id": "resume-upload-e2e", "offset": 65536,
		"size": info.Size(), "mod_time_unix": info.ModTime().Unix(),
	})
	if err := os.WriteFile(upStatePath, upState, 0o600); err != nil {
		t.Fatal(err)
	}
	upResumeCmd := e.mustCtl("upload", sessionID, largePath, uploadResumeRemote,
		"--chunk-size", "65536", "--state", upStatePath, "--force")
	if !strings.Contains(upResumeCmd, "resuming upload at offset 65536") {
		t.Fatalf("upload did not resume:\n%s", upResumeCmd)
	}
	gotUpResume, err := os.ReadFile(uploadResumeRemote)
	if err != nil || !bytes.Equal(gotUpResume, largeData) {
		t.Fatalf("resumed upload mismatch: len=%d err=%v", len(gotUpResume), err)
	}
	if _, err := os.Stat(upStatePath); !os.IsNotExist(err) {
		t.Fatal("upload state file left after completion")
	}

	// BOF core: load and execute a real x86-64 COFF object on linux/amd64.
	if runtime.GOOS == "linux" && runtime.GOARCH == "amd64" {
		coffPath := filepath.Join(root, "internal", "coffload", "testdata", "bof_demo.o")
		bofOut := e.mustCtl("run", sessionID, "linux.bof", "--param", "path="+coffPath,
			"--force", "--wait", "--timeout", "30s")
		if !strings.Contains(bofOut, "COMMITTED") || !strings.Contains(bofOut, `"return_value"`) {
			t.Fatalf("BOF run failed:\n%s", bofOut)
		}
		// Default args are the 4-byte BeaconDataParse length header, so the
		// fixture computes helper2(4) + data(7) = 15.
		if !strings.Contains(bofOut, `"return_value"`) || !strings.Contains(bofOut, `"15"`) {
			t.Fatalf("BOF return value was not 15:\n%s", bofOut)
		}
	}

	// P2P relay: parent session listens and forwards raw TCP to Teamserver; a
	// child payload is built with its server URL pointed at the parent relay.
	p2pPort := freePort(t)
	p2pAddr := fmt.Sprintf("127.0.0.1:%d", p2pPort)
	p2pOut := e.mustCtl("run", sessionID, "linux.p2p_listen",
		"--param", "listen="+p2pAddr, "--param", "target="+e.implantAddr,
		"--wait", "--timeout", "30s")
	if !strings.Contains(p2pOut, "COMMITTED") || !strings.Contains(p2pOut, "listen_addr") {
		t.Fatalf("p2p listen failed:\n%s", p2pOut)
	}
	childPath := filepath.Join(e.dir, "p2p-child")
	childBuild := e.mustCtl("build", "--implant-lang", "go", "--listener", listenerID, "--out", childPath,
		"--source", root, "--server-url", "http://"+p2pAddr, "--sleep", "1", "--jitter", "10",
		"--kill-date", time.Now().UTC().Add(24*time.Hour).Format(time.RFC3339))
	parseBuildOutput(t, childBuild)
	childLog, err := os.OpenFile(filepath.Join(e.dir, "p2p-child.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	childCmd := exec.Command(childPath)
	childCmd.Stdout = childLog
	childCmd.Stderr = childLog
	if err := childCmd.Start(); err != nil {
		t.Fatalf("start p2p child: %v", err)
	}
	t.Cleanup(func() {
		if childCmd.Process != nil {
			_ = childCmd.Process.Kill()
			_, _ = childCmd.Process.Wait()
		}
	})
	childSession := e.waitForNewSession(sessionID, secondSession)
	childTask := e.mustCtl("run", childSession, "linux.hostname", "--wait", "--timeout", "30s")
	if !strings.Contains(childTask, "COMMITTED") || !strings.Contains(childTask, `"hostname"`) {
		t.Fatalf("task over P2P child failed:\n%s", childTask)
	}

	revokeOut := e.mustCtl("implant", "revoke", implantUUID)
	if !strings.Contains(revokeOut, "REVOKED") {
		t.Fatalf("revoke did not report REVOKED:\n%s", revokeOut)
	}
	deadline := time.Now().Add(5 * time.Second)
	revoked := false
	for time.Now().Before(deadline) {
		allOut := e.mustCtl("sessions", "ls", "--all")
		for _, line := range strings.Split(allOut, "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 2 && fields[0] == secondSession && fields[1] == "CLOSED" {
				revoked = true
			}
		}
		if revoked {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if !revoked {
		t.Fatalf("session %s not CLOSED after revoke", secondSession)
	}
}

func parseBuildOutput(t *testing.T, out string) (payloadID, implantUUID string) {
	t.Helper()
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "payload" {
			payloadID = fields[1]
		}
		if len(fields) >= 2 && fields[0] == "implant:" {
			implantUUID = fields[1]
		}
	}
	if payloadID == "" || implantUUID == "" {
		t.Fatalf("could not parse build output:\n%s", out)
	}
	return payloadID, implantUUID
}

func (e *e2eEnv) waitForNewSession(excludes ...string) string {
	e.t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		out, err := e.ctl("sessions", "ls")
		if err == nil {
			for _, line := range strings.Split(strings.TrimSpace(out), "\n")[1:] {
				fields := strings.Fields(line)
				if len(fields) < 2 || fields[1] != "ONLINE" {
					continue
				}
				skip := false
				for _, ex := range excludes {
					if fields[0] == ex {
						skip = true
						break
					}
				}
				if !skip {
					return fields[0]
				}
			}
		}
		time.Sleep(300 * time.Millisecond)
	}
	e.t.Fatalf("built payload session did not come online")
	return ""
}
