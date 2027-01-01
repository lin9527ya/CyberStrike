package e2e

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cyberstrike/cyberstrike/internal/buildfactory"
)

type m5Lab struct {
	t             *testing.T
	e             *e2eEnv
	root, dir     string
	adminAddr     string
	implantAddr   string
	mtlsAddr      string
	webAddr       string
	builder       string
	analyzer      string
	analyzerWork  string
	listenerID    string
	sessionID     string
	builderPrefix string
	analyzerPfx   string
}

func (l *m5Lab) hasCheck(sc *buildfactory.Scorecard, id, status string) bool {
	if sc == nil {
		return false
	}
	for _, c := range sc.Checks {
		if c.ID == id && c.Status == status {
			return true
		}
	}
	return false
}

func (l *m5Lab) runBuilder(specPath, outPath string) (buildfactory.Result, string, error) {
	l.t.Helper()
	cmd := exec.Command(l.builder,
		"--server", l.mtlsAddr,
		"--cert", l.builderPrefix+".crt", "--key", l.builderPrefix+".key", "--ca", l.builderPrefix+"-ca.crt",
		"--spec", specPath, "--out", outPath, "--timeout", "4m", "--allow-lab-fault")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	var res buildfactory.Result
	if raw := strings.TrimSpace(stdout.String()); raw != "" {
		if jerr := json.Unmarshal([]byte(raw), &res); jerr != nil {
			l.t.Logf("builder stdout not JSON: %v\n%s", jerr, raw)
		}
	}
	return res, stderr.String() + stdout.String(), err
}

func (l *m5Lab) writeSpec(name, body string) string {
	l.t.Helper()
	p := filepath.Join(l.dir, name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		l.t.Fatal(err)
	}
	return p
}

func m5SpecBOF(listenerID, source string, seed int64, level int, maxAttempts int, extra string) string {
	return fmt.Sprintf(`spec_version: "1"
listener_id: %s
source: %s
target:
  goos: linux
  goarch: amd64
mutation:
  level: %d
  seed: %d
verification:
  timeout_sec: 20
  max_attempts: %d
sleep_sec: 1
jitter_pct: 10
kill_date_hours: 24
%s
`, listenerID, source, level, seed, maxAttempts, extra)
}

func (l *m5Lab) runAnalyzer(dataDir, parserVersion string, extra ...string) (string, error) {
	l.t.Helper()
	args := []string{
		"--server", l.mtlsAddr,
		"--cert", l.analyzerPfx + ".crt", "--key", l.analyzerPfx + ".key", "--ca", l.analyzerPfx + "-ca.crt",
		"--data-dir", dataDir, "--worker", l.analyzerWork, "--parser-version", parserVersion,
		"--timeout", "20s", "--once",
	}
	args = append(args, extra...)
	cmd := exec.Command(l.analyzer, args...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (l *m5Lab) readAnalyzerState(dataDir string) map[string]any {
	l.t.Helper()
	raw, err := os.ReadFile(filepath.Join(dataDir, "state.json"))
	if err != nil {
		l.t.Fatalf("read analyzer state: %v", err)
	}
	var st map[string]any
	if err := json.Unmarshal(raw, &st); err != nil {
		l.t.Fatalf("decode analyzer state: %v", err)
	}
	return st
}

func parseArtifactLine(t *testing.T, taskGet string) string {
	t.Helper()
	for _, line := range strings.Split(taskGet, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "Artifact:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 && len(fields[1]) == 64 {
				return fields[1]
			}
		}
	}
	t.Fatalf("no artifact line in task detail:\n%s", taskGet)
	return ""
}

func TestM5BuildFactoryAnalyzerAndCleanup(t *testing.T) {
	if testing.Short() {
		t.Skip("M5 e2e skipped in -short")
	}
	root := repoRoot(t)
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	teamserver := buildBinary(t, root, binDir, "./cmd/teamserver", "teamserver")
	c2ctl := buildBinary(t, root, binDir, "./cmd/c2ctl", "c2ctl")
	workhorse := buildBinary(t, root, binDir, "./implant/workhorse", "workhorse")
	builder := buildBinary(t, root, binDir, "./cmd/builder", "builder")
	analyzerBin := buildBinary(t, root, binDir, "./cmd/analyzer", "analyzer")
	analyzerWorker := buildBinary(t, root, binDir, "./cmd/analyzer-worker", "analyzer-worker")

	adminAddr := "127.0.0.1:" + itoa(freePort(t))
	mtlsAddr := "127.0.0.1:" + itoa(freePort(t))
	implantAddr := "127.0.0.1:" + itoa(freePort(t))
	webAddr := "127.0.0.1:" + itoa(freePort(t))
	tsLog := filepath.Join(dir, "teamserver.log")
	passPath := filepath.Join(dir, "passphrase")
	if err := os.WriteFile(passPath, []byte("m5-factory-passphrase\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := &e2eEnv{
		t: t, root: root, dir: dir, dataDir: filepath.Join(dir, "data"), xdg: filepath.Join(dir, "xdg"),
		teamserver: teamserver, c2ctl: c2ctl, workhorse: workhorse,
		adminAddr: adminAddr, implantAddr: implantAddr, tsLog: tsLog,
		whLog: filepath.Join(dir, "workhorse.log"),
	}
	tsCmd := m3StartLogged(t, teamserver, []string{
		"--data-dir", e.dataDir, "--admin-addr", adminAddr, "--admin-mtls-addr", mtlsAddr, "--web-addr", webAddr,
		"--implant-addr", implantAddr, "--edge-addr", "127.0.0.1:0",
		"--operator-token", "m5-operator-token", "--passphrase-file", passPath,
	}, tsLog)
	t.Cleanup(func() { m3Kill(tsCmd) })
	for _, addr := range []string{adminAddr, mtlsAddr, implantAddr, webAddr} {
		waitTCP(t, addr, 10*time.Second)
	}
	e.mustCtl("login", "--server", adminAddr, "--token", "m5-operator-token", "--name", "m5admin")

	// Issue least-privilege builder and analyzer mTLS certificates.
	issue := func(role, name, prefix string) {
		t.Helper()
		out := e.mustCtl("pki", "issue-role", "--role", role, "--name", name, "--ttl", "1h", "--out-prefix", prefix)
		if !strings.Contains(out, prefix) {
			t.Fatalf("unexpected issue-role output: %s", out)
		}
	}
	builderPfx := filepath.Join(dir, "builder-m5")
	analyzerPfx := filepath.Join(dir, "analyzer-m5")
	issue("builder", "m5-builder", builderPfx)
	issue("analyzer", "m5-analyzer", analyzerPfx)

	// Listener + session for artifacts and cleanup.
	args := []string{"listener", "create", "--name", "m5lab", "--url", "http://" + implantAddr, "--vrf", "vrf-m5"}
	for _, scope := range testScopes() {
		args = append(args, "--scope", scope)
	}
	listenerOut := e.mustCtl(args...)
	listenerID := strings.Fields(listenerOut)[1]
	cfgPath := filepath.Join(dir, "worker-m5.json")
	e.mustCtl("implant", "enroll", "--listener", listenerID, "--name", "worker-m5", "--out", cfgPath, "--sleep", "1", "--jitter", "10")
	whLogFile, err := os.OpenFile(e.whLog, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	whCmd := exec.Command(workhorse, "-config", cfgPath)
	whCmd.Stdout = whLogFile
	whCmd.Stderr = whLogFile
	if err := whCmd.Start(); err != nil {
		t.Fatalf("start workhorse: %v", err)
	}
	t.Cleanup(func() { m3Kill(whCmd) })
	sessionID := e.waitForNewSession()

	l := &m5Lab{
		t: t, e: e, root: root, dir: dir, adminAddr: adminAddr, implantAddr: implantAddr,
		mtlsAddr: mtlsAddr, webAddr: webAddr, builder: builder, analyzer: analyzerBin, analyzerWork: analyzerWorker,
		listenerID: listenerID, sessionID: sessionID, builderPrefix: builderPfx, analyzerPfx: analyzerPfx,
	}

	// ------------------------- Builder factory -------------------------
	t.Run("builder", func(t *testing.T) {
		specA := l.writeSpec("spec-a.yaml", m5SpecBOF(listenerID, root, 111, 2, 1, ""))
		outA := filepath.Join(dir, "payload-a.bin")
		resA, logA, err := l.runBuilder(specA, outA)
		if err != nil {
			t.Fatalf("build A failed: %v\n%s", err, logA)
		}
		if resA.SHA256 == "" || resA.Attempts != 1 || resA.Scorecard == nil || !resA.Scorecard.Passed {
			t.Fatalf("unexpected build A result: %+v\n%s", resA, logA)
		}
		for _, id := range []string{"build.compile", "preflight.source_path", "preflight.forbidden_strings", "preflight.forbidden_domains", "preflight.rules", "verification.sandbox"} {
			if !l.hasCheck(resA.Scorecard, id, "PASS") {
				t.Errorf("scorecard missing %s PASS: %+v", id, resA.Scorecard.Checks)
			}
		}
		if !strings.HasPrefix(resA.MutationSummary, "L2/") {
			t.Errorf("mutation summary = %q", resA.MutationSummary)
		}
		dataA, err := os.ReadFile(outA)
		if err != nil {
			t.Fatal(err)
		}
		if sum := sha256.Sum256(dataA); hex.EncodeToString(sum[:]) != resA.SHA256 {
			t.Errorf("payload sha256 mismatch")
		}
		if bytes.Contains(dataA, []byte(root)) {
			t.Errorf("payload leaks source root path %s", root)
		}

		// Different seed => different bytes and distinct mutation summary.
		specB := l.writeSpec("spec-b.yaml", m5SpecBOF(listenerID, root, 222, 2, 1, ""))
		outB := filepath.Join(dir, "payload-b.bin")
		resB, logB, err := l.runBuilder(specB, outB)
		if err != nil {
			t.Fatalf("build B failed: %v\n%s", err, logB)
		}
		if resB.SHA256 == resA.SHA256 || resB.MutationSummary == resA.MutationSummary || !resB.Scorecard.Passed {
			t.Fatalf("seed change did not alter payload: A=%s/%s B=%s/%s", resA.SHA256, resA.MutationSummary, resB.SHA256, resB.MutationSummary)
		}
		dataB, _ := os.ReadFile(outB)
		if bytes.Equal(dataA, dataB) {
			t.Fatal("different seeds produced identical payload bytes")
		}
		if out := e.mustCtl("payloads"); !strings.Contains(out, resA.SHA256) || !strings.Contains(out, resB.SHA256) {
			t.Fatalf("payload lineage missing builds:\n%s", out)
		}

		// Over-mutation crash is detected by the sandbox and reported with diagnostics.
		crashBody := strings.Replace(m5SpecBOF(listenerID, root, 333, 3, 2, ""), "  seed: 333\n", "  seed: 333\n  lab_fault: crash\n", 1)
		specCrash := l.writeSpec("spec-crash.yaml", crashBody)
		outCrash := filepath.Join(dir, "payload-crash.bin")
		resCrash, logCrash, errCrash := l.runBuilder(specCrash, outCrash)
		if errCrash == nil {
			t.Fatalf("crash build unexpectedly succeeded:\n%s", logCrash)
		}
		if resCrash.Attempts != 2 || resCrash.Scorecard == nil || !resCrash.Scorecard.HasFailure("verification.sandbox") {
			t.Fatalf("crash diagnostics missing: %+v\n%s", resCrash, logCrash)
		}
		joinedDiag := strings.Join(resCrash.Scorecard.Diagnostics, "\n")
		if !strings.Contains(joinedDiag, "panic") && !strings.Contains(joinedDiag, "simulated over-mutation crash") {
			t.Fatalf("crash diagnostic lacks panic detail: %s", joinedDiag)
		}
		if _, statErr := os.Stat(outCrash); !os.IsNotExist(statErr) {
			t.Fatalf("crash build left an output file: %v", statErr)
		}

		// Static preflight blocks forbidden string and plaintext domain leaks.
		// Rust payloads embed the cyberstrike.v1 proto namespace (dotted,
		// domain-shaped pattern) and Go payloads embed github.com module paths;
		// Cargo registry source paths are remapped out by rustbuild.
		hygiene := "hygiene:\n  forbidden_strings: [\"linux.whoami\"]\n  forbidden_domains: [\"cyberstrike.v1\", \"github.com\"]\n"
		specLeak := l.writeSpec("spec-leak.yaml", m5SpecBOF(listenerID, root, 444, 1, 1, hygiene))
		outLeak := filepath.Join(dir, "payload-leak.bin")
		resLeak, logLeak, errLeak := l.runBuilder(specLeak, outLeak)
		if errLeak == nil {
			t.Fatalf("leak build unexpectedly succeeded:\n%s", logLeak)
		}
		if resLeak.Scorecard == nil || !resLeak.Scorecard.HasFailure("preflight.forbidden_strings") {
			t.Fatalf("forbidden string not caught: %+v\n%s", resLeak, logLeak)
		}
		if !resLeak.Scorecard.HasFailure("preflight.forbidden_domains") {
			t.Fatalf("forbidden plaintext domain not caught: %+v\n%s", resLeak, logLeak)
		}
		if _, statErr := os.Stat(outLeak); !os.IsNotExist(statErr) {
			t.Fatalf("leak build left an output file: %v", statErr)
		}
	})

	// --------------------- Offline analyzer loop ----------------------
	configPath := filepath.Join(dir, "artifact-config.json")
	configJSON := fmt.Sprintf(`{"host":"artifact-host.internal","ip":"10.20.30.40","port":8443,"username":"svc-artifact","password":"ArtifactSecret-42!","padding":"%s"}`,
		strings.Repeat("A", 20000))
	if err := os.WriteFile(configPath, []byte(configJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	catOut := e.mustCtl("run", sessionID, "linux.cat", "--param", "path="+configPath, "--wait", "--timeout", "30s")
	catTaskID, _ := parseRunHeader(t, catOut)
	catDetail := e.mustCtl("task", "get", catTaskID)
	if !strings.Contains(catDetail, "COMMITTED") {
		t.Fatalf("cat task not committed:\n%s", catDetail)
	}
	artifactID := parseArtifactLine(t, catDetail)
	if len(artifactID) != 64 {
		t.Fatalf("artifact id = %q", artifactID)
	}

	analyzerData := filepath.Join(dir, "analyzer-data")
	anOut, err := l.runAnalyzer(analyzerData, "m5.0")
	if err != nil {
		t.Fatalf("analyzer run failed: %v\n%s", err, anOut)
	}
	if !strings.Contains(anOut, "analyzer: graph diff applied") || !strings.Contains(anOut, "facts=4") ||
		!strings.Contains(anOut, "edges=1") {
		t.Fatalf("analyzer did not apply expected graph diff:\n%s", anOut)
	}
	st := l.readAnalyzerState(analyzerData)
	recRaw, _ := json.Marshal(st["records"])
	if !strings.Contains(string(recRaw), `"status":"applied"`) || !strings.Contains(string(recRaw), `"detector":"json-config"`) {
		t.Fatalf("analyzer state record unexpected: %s", recRaw)
	}

	// World graph contains structured entities, fingerprint only, no plaintext secret.
	client := &http.Client{Timeout: 10 * time.Second}
	baseURL := "http://" + webAddr
	statusCode, decoded, raw := webPost(t, client, baseURL, "Login", "", map[string]any{
		"token": "m5-operator-token", "clientName": "m5-web",
	})
	if statusCode != 200 {
		t.Fatalf("web login status=%d body=%s", statusCode, raw)
	}
	webToken, _ := decoded["accessToken"].(string)
	statusCode, _, raw = webPost(t, client, baseURL, "GetWorldGraph", webToken, map[string]any{"vrfId": "vrf-m5"})
	if statusCode != 200 {
		t.Fatalf("GetWorldGraph status=%d body=%s", statusCode, raw)
	}
	for _, want := range []string{"artifact-host.internal", "10.20.30.40", "svc-artifact", "ENTITY_TYPE_SECRET", "ENTITY_TYPE_HOST"} {
		if !strings.Contains(raw, want) {
			t.Errorf("world graph missing %q: %s", want, raw)
		}
	}
	if strings.Contains(raw, "ArtifactSecret-42!") {
		t.Fatal("plaintext secret leaked into the world graph")
	}
	if !strings.Contains(raw, "EDGE_TYPE_VALID_ACCESS") {
		t.Errorf("world graph missing VALID_ACCESS edge: %s", raw)
	}
	events := e.mustCtl("events", "--limit", "500")
	if !strings.Contains(events, "analyzer.graph_diff.applied") || !strings.Contains(events, "config_host") {
		t.Fatalf("events missing analyzer closure:\n%s", events)
	}
	appliedCount := strings.Count(events, "analyzer.graph_diff.applied")

	// Same state dir: no work; fresh state dir: idempotent duplicate at server.
	again, err := l.runAnalyzer(analyzerData, "m5.0")
	if err != nil || strings.Contains(again, "graph diff applied") {
		t.Fatalf("analyzer rerun not idempotent: err=%v\n%s", err, again)
	}
	freshData := filepath.Join(dir, "analyzer-data-fresh")
	dupOut, err := l.runAnalyzer(freshData, "m5.0")
	if err != nil {
		t.Fatalf("fresh analyzer rerun failed: %v\n%s", err, dupOut)
	}
	if !strings.Contains(dupOut, "duplicate=true") {
		t.Fatalf("fresh-state rerun did not record server duplicate:\n%s", dupOut)
	}
	eventsAfter := e.mustCtl("events", "--limit", "500")
	if got := strings.Count(eventsAfter, "analyzer.graph_diff.applied"); got != appliedCount {
		t.Fatalf("duplicate parse appended events: before=%d after=%d", appliedCount, got)
	}

	// Malicious archive (path traversal) is rejected inside the parser worker;
	// it neither escapes nor produces a Graph Diff.
	escapeName := "m5-escape.txt"
	escapePath := filepath.Join(filepath.Dir(dir), escapeName)
	_ = os.Remove(escapePath)
	zipPath := filepath.Join(dir, "malicious.zip")
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	hdr := &zip.FileHeader{Name: "../" + escapeName, Method: zip.Deflate}
	w, err := zw.CreateHeader(hdr)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("escaped"))
	pad := make([]byte, 24000)
	rand.New(rand.NewSource(7)).Read(pad)
	w2, err := zw.Create("padding.bin")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w2.Write(pad)
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(zipPath, zipBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	malOut := e.mustCtl("run", sessionID, "linux.cat", "--param", "path="+zipPath, "--wait", "--timeout", "30s")
	malTaskID, _ := parseRunHeader(t, malOut)
	malDetail := e.mustCtl("task", "get", malTaskID)
	malArtifact := parseArtifactLine(t, malDetail)
	if malArtifact == "" {
		t.Fatal("malicious zip did not produce an artifact")
	}
	malAnOut, err := l.runAnalyzer(analyzerData, "m5.0")
	if err != nil {
		t.Fatalf("analyzer crashed on malicious archive: %v\n%s", err, malAnOut)
	}
	// The zip entry was rejected by the parser. Depending on whether Go's zip
	// reader surfaces the raw name first, the traversal/parse error is recorded
	// as a failed artifact; no graph diff and no escaped file may exist.
	stMal := l.readAnalyzerState(analyzerData)
	stateRaw, _ := json.Marshal(stMal["records"])
	if !strings.Contains(string(stateRaw), malArtifact) || !strings.Contains(string(stateRaw), `"status":"failed"`) ||
		!strings.Contains(string(stateRaw), "unsafe path") {
		t.Fatalf("malicious archive was not rejected as failed: %s", stateRaw)
	}
	if _, statErr := os.Stat(escapePath); !os.IsNotExist(statErr) {
		t.Fatalf("archive escaped the sandbox at %s", escapePath)
	}
	if _, statErr := os.Stat(filepath.Join(dir, escapeName)); !os.IsNotExist(statErr) {
		t.Fatalf("archive wrote %s inside the work dir", escapeName)
	}

	// Malformed minidump (huge stream count) is also rejected safely.
	mdmpPath := filepath.Join(dir, "malicious.dmp")
	mdmp := make([]byte, 24000)
	copy(mdmp[0:4], []byte("MDMP"))
	binary.LittleEndian.PutUint32(mdmp[4:8], 0xA793)
	binary.LittleEndian.PutUint32(mdmp[8:12], 0xFFFFFFFF)
	binary.LittleEndian.PutUint32(mdmp[12:16], 0)
	rand.New(rand.NewSource(9)).Read(mdmp[32:])
	if err := os.WriteFile(mdmpPath, mdmp, 0o600); err != nil {
		t.Fatal(err)
	}
	mdOut := e.mustCtl("run", sessionID, "linux.cat", "--param", "path="+mdmpPath, "--wait", "--timeout", "30s")
	mdTaskID, _ := parseRunHeader(t, mdOut)
	mdDetail := e.mustCtl("task", "get", mdTaskID)
	mdArtifact := parseArtifactLine(t, mdDetail)
	if mdArtifact == "" {
		t.Fatal("malformed dump did not produce an artifact")
	}
	mdAnOut, err := l.runAnalyzer(analyzerData, "m5.0")
	if err != nil {
		t.Fatalf("analyzer crashed on malformed dump: %v\n%s", err, mdAnOut)
	}
	stMd := l.readAnalyzerState(analyzerData)
	mdRaw, _ := json.Marshal(stMd["records"])
	if !strings.Contains(string(mdRaw), mdArtifact) || !strings.Contains(string(mdRaw), `"status":"failed"`) ||
		!strings.Contains(string(mdRaw), "stream count") {
		t.Fatalf("malformed dump was not rejected as failed: %s", mdRaw)
	}

	// --------------------- Cleanup ordering + verification -------------
	cleanA := filepath.Join(dir, "cleanup-a.txt")
	cleanB := filepath.Join(dir, "cleanup-b.txt")
	up := func(path, data string) {
		t.Helper()
		out := e.mustCtl("run", sessionID, "linux.upload",
			"--param", "path="+path,
			"--param", "data_base64="+base64.StdEncoding.EncodeToString([]byte(data)),
			"--force", "--wait", "--timeout", "30s")
		if !strings.Contains(out, "COMMITTED") {
			t.Fatalf("upload %s failed:\n%s", path, out)
		}
	}
	up(cleanA, "clean-a")
	up(cleanB, "clean-b")
	plan := e.mustCtl("cleanup", "plan", "--session", sessionID)
	idxA, idxB := strings.Index(plan, cleanA), strings.Index(plan, cleanB)
	if idxA < 0 || idxB < 0 {
		t.Fatalf("cleanup plan missing uploads:\n%s", plan)
	}
	if idxB > idxA {
		t.Fatalf("cleanup plan is not reverse-created order (B should precede A):\n%s", plan)
	}
	cleanOut := e.mustCtl("cleanup", "run", "--session", sessionID, "--force", "--timeout", "30s")
	if c := strings.Count(cleanOut, "secondary verification passed"); c < 2 {
		t.Fatalf("cleanup secondary verification not reported (%d):\n%s", c, cleanOut)
	}
	if !strings.Contains(cleanOut, "linux.stat exists=false") {
		t.Fatalf("cleanup missing stat verification detail:\n%s", cleanOut)
	}
	for _, p := range []string{cleanA, cleanB} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("cleanup left file %s: %v", p, err)
		}
	}
	if after := e.mustCtl("cleanup", "plan", "--session", sessionID); strings.Contains(after, cleanA) || strings.Contains(after, cleanB) {
		t.Fatalf("pending footprints remain after cleanup:\n%s", after)
	}

	// Deterministic report export consumes the same read models.
	rep := e.mustCtl("report", "--vrf", "vrf-m5")
	for _, want := range []string{"# CyberStrike Engagement Report", "artifact-host.internal", "EDGE_TYPE_VALID_ACCESS",
		"VERIFIED_CLEANED", "PAYLOAD LINEAGE", "analyzer.graph_diff.applied"} {
		if !strings.Contains(strings.ToUpper(rep), strings.ToUpper(want)) {
			t.Errorf("report missing %q\nreport:\n%s", want, rep)
		}
	}
	if strings.Contains(rep, "ArtifactSecret-42!") {
		t.Fatal("plaintext secret leaked into the report")
	}
	reportJSON := filepath.Join(dir, "report.json")
	if out := e.mustCtl("report", "--vrf", "vrf-m5", "--format", "json", "--out", reportJSON); !strings.Contains(out, "report written") {
		t.Fatalf("report json output: %s", out)
	}
	var reportDecoded struct {
		Summary map[string]any `json:"summary"`
	}
	rawJSON, err := os.ReadFile(reportJSON)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(rawJSON, &reportDecoded); err != nil || reportDecoded.Summary == nil {
		t.Fatalf("invalid report JSON: %v %s", err, rawJSON)
	}
}
