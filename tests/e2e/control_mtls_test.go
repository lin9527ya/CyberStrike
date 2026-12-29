package e2e

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	grpccreds "google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func m3RunCtlXDG(e *e2eEnv, xdg string, args ...string) (string, error) {
	cmd := exec.Command(e.c2ctl, args...)
	cmd.Env = append(os.Environ(), "XDG_CONFIG_HOME="+xdg)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func m3DialMTLSGRPC(t *testing.T, addr, prefix string) *grpc.ClientConn {
	t.Helper()
	cert, err := tls.LoadX509KeyPair(prefix+".crt", prefix+".key")
	if err != nil {
		t.Fatalf("load client cert: %v", err)
	}
	caRaw, err := os.ReadFile(prefix + "-ca.crt")
	if err != nil {
		t.Fatalf("read CA: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caRaw) {
		t.Fatal("bad CA PEM")
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(grpccreds.NewTLS(&tls.Config{
		RootCAs: pool, Certificates: []tls.Certificate{cert}, ServerName: host,
		MinVersion: tls.VersionTLS12,
	})))
	if err != nil {
		t.Fatalf("grpc mTLS client: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func TestM3ControlMTLS(t *testing.T) {
	if testing.Short() {
		t.Skip("M3 control mTLS e2e skipped in -short")
	}
	root := repoRoot(t)
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	teamserver := buildBinary(t, root, binDir, "./cmd/teamserver", "teamserver")
	c2ctl := buildBinary(t, root, binDir, "./cmd/c2ctl", "c2ctl")

	dataDir := filepath.Join(dir, "data")
	passPath := filepath.Join(dir, "passphrase")
	if err := os.WriteFile(passPath, []byte("m3-mtls-passphrase\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	adminAddr := "127.0.0.1:" + itoa(freePort(t))
	mtlsAddr := "127.0.0.1:" + itoa(freePort(t))
	implantAddr := "127.0.0.1:" + itoa(freePort(t))
	tsLog := filepath.Join(dir, "teamserver.log")
	e := &e2eEnv{
		t: t, root: root, dir: dir, dataDir: dataDir, xdg: filepath.Join(dir, "xdg-admin"),
		teamserver: teamserver, c2ctl: c2ctl, adminAddr: adminAddr, implantAddr: implantAddr, tsLog: tsLog,
	}
	tsCmd := m3StartLogged(t, teamserver, []string{
		"--data-dir", dataDir, "--admin-addr", adminAddr, "--admin-mtls-addr", mtlsAddr, "--web-addr", "127.0.0.1:0",
		"--implant-addr", implantAddr, "--edge-addr", "127.0.0.1:0",
		"--operator-token", "mtls-operator-token", "--passphrase-file", passPath,
	}, tsLog)
	t.Cleanup(func() { m3Kill(tsCmd) })
	waitTCP(t, adminAddr, 10*time.Second)
	waitTCP(t, mtlsAddr, 10*time.Second)
	waitTCP(t, implantAddr, 10*time.Second)
	e.mustCtl("login", "--server", adminAddr, "--token", "mtls-operator-token", "--name", "admin")

	issueRole := func(role, name, prefix string) string {
		t.Helper()
		out := e.mustCtl("pki", "issue-role", "--role", role, "--name", name,
			"--ttl", "1h", "--out-prefix", prefix)
		fields := strings.Fields(strings.Split(out, "\n")[0])
		if len(fields) < 2 || fields[0] != "certificate" {
			t.Fatalf("unexpected issue-role output: %q", out)
		}
		return fields[1]
	}
	opPrefix := filepath.Join(dir, "op-alice")
	opSerial := issueRole("operator", "alice", opPrefix)
	aiPrefix := filepath.Join(dir, "ai-recon")
	aiSerial := issueRole("ai", "recon", aiPrefix)
	mcpPrefix := filepath.Join(dir, "mcp-recon")
	mcpSerial := issueRole("mcp", "mcp-recon", mcpPrefix)
	builderPrefix := filepath.Join(dir, "builder")
	builderSerial := issueRole("builder", "builder", builderPrefix)
	analyzerPrefix := filepath.Join(dir, "analyzer")
	analyzerSerial := issueRole("analyzer", "parser", analyzerPrefix)
	op2Prefix := filepath.Join(dir, "op-revoke")
	op2Serial := issueRole("operator", "revoke-me", op2Prefix)
	_ = opSerial
	_ = aiSerial
	_ = builderSerial
	_ = analyzerSerial
	_ = mcpSerial

	// The mTLS port must not accept plaintext gRPC.
	plainConn, err := grpc.NewClient(mtlsAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	plainCtx, plainCancel := context.WithTimeout(context.Background(), 2*time.Second)
	_, plainErr := pb.NewControlServiceClient(plainConn).GetServerInfo(plainCtx, &pb.GetServerInfoRequest{})
	plainCancel()
	_ = plainConn.Close()
	if plainErr == nil {
		t.Fatal("plaintext client succeeded on mTLS port")
	}

	// Each role uses its own credential file and logs in with --cert/--key/--ca.
	loginMTLS := func(xdg, prefix, name string) {
		t.Helper()
		out, err := m3RunCtlXDG(e, xdg, "login", "--server", mtlsAddr,
			"--cert", prefix+".crt", "--key", prefix+".key", "--ca", prefix+"-ca.crt", "--name", name)
		if err != nil {
			t.Fatalf("mTLS login %s failed: %v\n%s", name, err, out)
		}
		if !strings.Contains(out, "(mTLS)") {
			t.Fatalf("unexpected mTLS login output: %s", out)
		}
	}
	mustMTLS := func(xdg string, args ...string) string {
		t.Helper()
		out, err := m3RunCtlXDG(e, xdg, args...)
		if err != nil {
			t.Fatalf("c2ctl %s failed: %v\n%s", strings.Join(args, " "), err, out)
		}
		return out
	}
	mustDenied := func(xdg string, args ...string) string {
		t.Helper()
		out, err := m3RunCtlXDG(e, xdg, args...)
		if err == nil {
			t.Fatalf("c2ctl %s unexpectedly allowed:\n%s", strings.Join(args, " "), out)
		}
		if !strings.Contains(out, "PermissionDenied") && !strings.Contains(out, "not permitted") {
			t.Fatalf("c2ctl %s denied with unexpected error: %v\n%s", strings.Join(args, " "), err, out)
		}
		return out
	}

	opXDG := filepath.Join(dir, "xdg-op")
	aiXDG := filepath.Join(dir, "xdg-ai")
	mcpXDG := filepath.Join(dir, "xdg-mcp")
	builderXDG := filepath.Join(dir, "xdg-builder")
	analyzerXDG := filepath.Join(dir, "xdg-analyzer")
	loginMTLS(opXDG, opPrefix, "alice")
	loginMTLS(aiXDG, aiPrefix, "recon")
	loginMTLS(mcpXDG, mcpPrefix, "mcp-recon")
	loginMTLS(builderXDG, builderPrefix, "builder")
	loginMTLS(analyzerXDG, analyzerPrefix, "parser")

	// Operator role has full ControlService access without a bearer token.
	listenerOut := mustMTLS(opXDG, "listener", "create", "--name", "mtls-listener",
		"--url", "http://"+implantAddr, "--vrf", "vrf-mtls", "--scope", "127.0.0.0/8")
	if !strings.Contains(listenerOut, "listener ") || !strings.Contains(listenerOut, "created") {
		t.Fatalf("operator mTLS listener create unexpected: %s", listenerOut)
	}
	listenerFields := strings.Fields(strings.Split(listenerOut, "\n")[0])
	listenerID := listenerFields[1]
	if out := mustMTLS(opXDG, "listener", "list"); !strings.Contains(out, "mtls-listener") {
		t.Fatalf("operator mTLS listener list missing listener:\n%s", out)
	}

	// Bare AI role cannot bypass MCP redaction: raw read/exec RPCs are denied.
	mustDenied(aiXDG, "capabilities")
	mustDenied(aiXDG, "listener", "list")
	mustDenied(aiXDG, "sessions", "ls")
	mustDenied(aiXDG, "listener", "create", "--name", "ai-nope",
		"--url", "http://"+implantAddr, "--vrf", "vrf-mtls", "--scope", "127.0.0.0/8")
	mustDenied(aiXDG, "pki", "list")

	// MCP adapter role may read projections/submit governed tasks but cannot
	// mutate infrastructure or policy.
	if out := mustMTLS(mcpXDG, "capabilities"); !strings.Contains(out, "linux.whoami") {
		t.Fatalf("mcp capabilities missing expected capability:\n%s", out)
	}
	if out := mustMTLS(mcpXDG, "listener", "list"); !strings.Contains(out, "mtls-listener") {
		t.Fatalf("mcp listener list missing listener:\n%s", out)
	}
	mustDenied(mcpXDG, "listener", "create", "--name", "mcp-nope",
		"--url", "http://"+implantAddr, "--vrf", "vrf-mtls", "--scope", "127.0.0.0/8")
	mustDenied(mcpXDG, "pki", "list")

	// Builder/analyzer roles are minimum-privilege: no session/world or
	// infrastructure management access.
	mustDenied(builderXDG, "sessions", "ls")
	mustDenied(builderXDG, "artifact", "get", strings.Repeat("0", 64), "--out", "-")
	// M5: builder may read listeners/edge bundles for BuildSpec assembly.
	if out := mustMTLS(builderXDG, "listener", "list"); !strings.Contains(out, "mtls-listener") {
		t.Fatalf("builder listener list missing listener:\n%s", out)
	}
	mustDenied(analyzerXDG, "sessions", "ls")
	mustDenied(analyzerXDG, "listener", "list")

	// Enroll an implant (through the legacy token listener for bootstrap),
	// then verify builder can RecordPayload but still cannot read sessions.
	enrollOut := e.mustCtl("implant", "enroll", "--listener", listenerID,
		"--out", filepath.Join(dir, "mtls-implant.json"))
	enrollFields := strings.Fields(strings.Split(enrollOut, "\n")[0])
	if len(enrollFields) < 2 || enrollFields[0] != "implant" {
		t.Fatalf("unexpected enroll output: %s", enrollOut)
	}
	implantUUID := enrollFields[1]

	builderConn := m3DialMTLSGRPC(t, mtlsAddr, builderPrefix)
	builderClient := pb.NewControlServiceClient(builderConn)
	bctx, bcancel := context.WithTimeout(context.Background(), 5*time.Second)
	recResp, recErr := builderClient.RecordPayload(bctx, &pb.RecordPayloadRequest{
		ImplantUuid: implantUUID, ListenerId: listenerID, Name: "builder-lineage",
		Sha256: strings.Repeat("a", 64), BuildSpecJson: "{}",
	})
	bcancel()
	if recErr != nil || recResp.GetPayload().GetPayloadId() == "" {
		t.Fatalf("builder RecordPayload failed: %v resp=%v", recErr, recResp)
	}
	bctx, bcancel = context.WithTimeout(context.Background(), 5*time.Second)
	_, recErr = builderClient.ListSessions(bctx, &pb.ListSessionsRequest{})
	bcancel()
	if status.Code(recErr) != codes.PermissionDenied {
		t.Fatalf("builder ListSessions code=%v err=%v, want PermissionDenied", status.Code(recErr), recErr)
	}

	// Analyzer may fetch artifacts (NotFound for an unknown id is an authz
	// pass) but cannot touch sessions.
	analyzerConn := m3DialMTLSGRPC(t, mtlsAddr, analyzerPrefix)
	analyzerClient := pb.NewControlServiceClient(analyzerConn)
	actx, acancel := context.WithTimeout(context.Background(), 5*time.Second)
	_, artErr := analyzerClient.GetArtifact(actx, &pb.GetArtifactRequest{ArtifactId: strings.Repeat("0", 64)})
	acancel()
	if status.Code(artErr) != codes.NotFound {
		t.Fatalf("analyzer GetArtifact code=%v err=%v, want NotFound", status.Code(artErr), artErr)
	}
	actx, acancel = context.WithTimeout(context.Background(), 5*time.Second)
	_, artErr = analyzerClient.ListSessions(actx, &pb.ListSessionsRequest{})
	acancel()
	if status.Code(artErr) != codes.PermissionDenied {
		t.Fatalf("analyzer ListSessions code=%v err=%v, want PermissionDenied", status.Code(artErr), artErr)
	}

	// Immediate revocation: keep one gRPC connection and a long-lived stream,
	// revoke the certificate through the bootstrap admin listener, and verify
	// both subsequent unary calls and the active stream are cut immediately.
	op2Conn := m3DialMTLSGRPC(t, mtlsAddr, op2Prefix)
	op2Client := pb.NewControlServiceClient(op2Conn)
	rctx, rcancel := context.WithTimeout(context.Background(), 5*time.Second)
	if _, err := op2Client.ListListeners(rctx, &pb.ListListenersRequest{}); err != nil {
		rcancel()
		t.Fatalf("pre-revoke ListListeners failed: %v", err)
	}
	rcancel()

	streamCtx, streamCancel := context.WithCancel(context.Background())
	defer streamCancel()
	stream, err := op2Client.WatchEvents(streamCtx, &pb.WatchEventsRequest{})
	if err != nil {
		t.Fatalf("open WatchEvents stream: %v", err)
	}
	streamDone := make(chan error, 1)
	go func() {
		_, recvErr := stream.Recv()
		streamDone <- recvErr
	}()
	time.Sleep(300 * time.Millisecond)

	e.mustCtl("pki", "revoke", op2Serial)

	postCtx, postCancel := context.WithTimeout(context.Background(), 5*time.Second)
	_, postErr := op2Client.ListListeners(postCtx, &pb.ListListenersRequest{})
	postCancel()
	if status.Code(postErr) != codes.PermissionDenied {
		t.Fatalf("post-revoke RPC on existing connection: code=%v err=%v, want PermissionDenied", status.Code(postErr), postErr)
	}
	select {
	case recvErr := <-streamDone:
		if recvErr == nil {
			t.Fatal("WatchEvents stream stayed open after revocation")
		}
		if !errors.Is(recvErr, io.EOF) && status.Code(recvErr) != codes.Canceled && status.Code(recvErr) != codes.PermissionDenied {
			t.Fatalf("unexpected stream end after revocation: %v", recvErr)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("WatchEvents stream was not canceled after revocation")
	}

	// A fresh connection with the revoked certificate must fail at TLS auth.
	revokedConn := m3DialMTLSGRPC(t, mtlsAddr, op2Prefix)
	revokedClient := pb.NewControlServiceClient(revokedConn)
	rctx, rcancel = context.WithTimeout(context.Background(), 3*time.Second)
	_, revokedErr := revokedClient.GetServerInfo(rctx, &pb.GetServerInfoRequest{})
	rcancel()
	if revokedErr == nil {
		t.Fatal("revoked certificate established a new mTLS session")
	}
}
