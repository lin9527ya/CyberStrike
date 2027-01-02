package server

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/buildfactory"
	"github.com/cyberstrike/cyberstrike/internal/id"
	"github.com/cyberstrike/cyberstrike/internal/noisechan"
	"github.com/cyberstrike/cyberstrike/internal/pki"
	"github.com/cyberstrike/cyberstrike/internal/provision"
	"github.com/cyberstrike/cyberstrike/internal/rustbuild"
	"github.com/cyberstrike/cyberstrike/internal/store"
)

const (
	webBuildMaxBodyBytes   = 64 << 10
	webBuildMaxBinaryBytes = 128 << 20
)

var webBuildFileNameUnsafe = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

type webBuildRequest struct {
	ListenerID       string  `json:"listener_id"`
	Name             string  `json:"name"`
	GOOS             string  `json:"goos"`
	GOARCH           string  `json:"goarch"`
	Ghost            bool    `json:"ghost"`
	MutationLevel    int     `json:"mutation_level"`
	MutationSeed     int64   `json:"seed"`
	SleepSec         uint32  `json:"sleep_sec"`
	JitterPct        *uint32 `json:"jitter_pct"`
	CheckinDelaySec  uint32  `json:"checkin_delay_sec"`
	DripDelayMs      uint32  `json:"drip_delay_ms"`
	EnvGuard         string  `json:"env_guard"`
	IndirectSyscall  bool    `json:"indirect_syscall"`
	TelemetryEvasion bool    `json:"telemetry_evasion"`
	ApiUnhook        bool    `json:"api_unhook"`
	CallStackSpoof   bool    `json:"call_stack_spoof"`
	KillDate         string  `json:"kill_date"`
	ServerURL        string  `json:"server_url"`
	ImplantLang      string  `json:"implant_lang"`
}

type webPayloadBuild struct {
	BuildID     string `json:"buildId"`
	PayloadID   string `json:"payloadId"`
	ImplantUUID string `json:"implantUuid"`
	ListenerID  string `json:"listenerId"`
	Name        string `json:"name"`
	GOOS        string `json:"goos"`
	GOARCH      string `json:"goarch"`
	Ghost       bool   `json:"ghost"`
	ImplantLang string `json:"implantLang,omitempty"`
	Sha256      string `json:"sha256"`
	SizeBytes   int64  `json:"sizeBytes"`
	CreatedAt   string `json:"createdAt"`
	DownloadURL string `json:"downloadUrl"`
}

func (w *connectWeb) authorizeAPI(r *http.Request) (context.Context, string, error) {
	ctx := r.Context()
	if _, ok := controlPrincipalFromContext(ctx); !ok {
		if auth := r.Header.Get("Authorization"); auth != "" {
			ctx = metadata.NewIncomingContext(ctx, metadata.Pairs("authorization", auth))
		}
	}
	who, err := w.control.auth(ctx)
	return ctx, who, err
}

// authorizeOperatorAPI guards the browser-only operator workbench endpoints
// (payload builds, decoded task results). Token callers are always operators;
// certificate callers must present an operator role certificate.
func requestBearerToken(r *http.Request) string {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(auth) >= 7 && strings.EqualFold(auth[:7], "Bearer ") {
		return strings.TrimSpace(auth[7:])
	}
	return strings.TrimSpace(auth)
}

func (w *connectWeb) tokenPrincipalFromRequest(r *http.Request) (tokenPrincipal, bool) {
	if w.app == nil || w.app.tokens == nil {
		return tokenPrincipal{}, false
	}
	token := requestBearerToken(r)
	if token == "" {
		return tokenPrincipal{}, false
	}
	return w.app.tokens.ValidatePrincipal(token)
}

func (w *connectWeb) authorizeOperatorAPI(r *http.Request) (context.Context, string, error) {
	ctx, who, err := w.authorizeAPI(r)
	if err != nil {
		return ctx, who, err
	}
	if p, ok := controlPrincipalFromContext(ctx); ok {
		if p.Role != pki.RoleOperator {
			return ctx, who, status.Errorf(codes.PermissionDenied,
				"role %q is not permitted to use operator Web endpoints", p.Role)
		}
		return ctx, who, nil
	}
	if tp, ok := w.tokenPrincipalFromRequest(r); ok {
		switch tp.Role {
		case roleAdmin, roleOperator:
			return ctx, who, nil
		case roleAuditor:
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				return ctx, who, status.Error(codes.PermissionDenied, "auditor role is read-only on Web endpoints")
			}
			return ctx, who, nil
		default:
			return ctx, who, status.Errorf(codes.PermissionDenied, "account role %q is not permitted to use Web endpoints", tp.Role)
		}
	}
	return ctx, who, nil
}

func writeWebJSON(rw http.ResponseWriter, code int, payload any) {
	rw.Header().Set("Content-Type", "application/json; charset=utf-8")
	rw.Header().Set("Cache-Control", "no-store")
	rw.WriteHeader(code)
	_ = json.NewEncoder(rw).Encode(payload)
}

func writeWebAuthError(rw http.ResponseWriter, err error) {
	httpStatus := http.StatusInternalServerError
	switch status.Code(err) {
	case codes.Unauthenticated:
		httpStatus = http.StatusUnauthorized
	case codes.PermissionDenied:
		httpStatus = http.StatusForbidden
	}
	writeWebJSON(rw, httpStatus, map[string]any{"error": err.Error()})
}

func normalizeWebImplantLang(raw string) (string, error) {
	implantLang := strings.ToLower(strings.TrimSpace(raw))
	if implantLang == "" {
		implantLang = "rust"
	}
	if implantLang == "go" {
		return "", errors.New("implant_lang=go 已移除：Go 构建路径已删除，当前仅支持 rust")
	}
	if implantLang != "rust" {
		return "", errors.New("implant_lang 仅支持 rust")
	}
	return implantLang, nil
}

func validateCheckinDelaySec(v uint32) error {
	if v > provision.MaxCheckinDelaySec {
		return fmt.Errorf("首次回连延迟不能超过 %d 秒", provision.MaxCheckinDelaySec)
	}
	return nil
}

func validateDripDelayMs(v uint32) error {
	if v > provision.MaxDripDelayMs {
		return fmt.Errorf("分滴加载延迟不能超过 %d 毫秒", provision.MaxDripDelayMs)
	}
	return nil
}

func normalizeWebEnvGuard(raw string) (string, error) {
	mode, err := provision.NormalizeEnvGuard(raw)
	if err != nil {
		return "", errors.New("环境守卫模式仅支持 off/debugger/sandbox/strict")
	}
	return mode, nil
}

func (w *connectWeb) webBuildEnvironment() (sourceDir string, enabled bool, reason string) {
	if w.app == nil {
		return "", false, "Teamserver 实例不可用"
	}
	sourceDir = strings.TrimSpace(w.app.cfg.WebBuildSource)
	if sourceDir == "" {
		return "", false, "Web 载荷构建未启用：启动 Teamserver 时设置 --web-build-source 指向 CyberStrike 源码目录"
	}
	abs, err := filepath.Abs(sourceDir)
	if err != nil {
		return "", false, "Web 载荷构建源目录无效"
	}
	if _, err := os.Stat(filepath.Join(abs, "implant", "workhorse-rs", "Cargo.toml")); err != nil {
		return "", false, "Web 载荷构建未启用：源目录缺少 implant/workhorse-rs/Cargo.toml"
	}
	if err := rustbuild.Available(abs, ""); err != nil {
		return "", false, "Web 载荷构建未启用：" + err.Error()
	}
	return abs, true, ""
}

func (w *connectWeb) handleWebBuildInfo(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeWebJSON(rw, http.StatusMethodNotAllowed, map[string]any{"error": "仅支持 GET"})
		return
	}
	if _, _, err := w.authorizeOperatorAPI(r); err != nil {
		writeWebAuthError(rw, err)
		return
	}
	_, enabled, reason := w.webBuildEnvironment()
	timeout := w.app.cfg.WebBuildTimeout
	if timeout <= 0 {
		timeout = 3 * time.Minute
	}
	writeWebJSON(rw, http.StatusOK, map[string]any{
		"enabled": enabled, "reason": reason, "goos": []string{"windows", "linux"},
		"goarch": []string{"amd64"}, "timeoutSeconds": int(timeout.Seconds()),
	})
}

func (w *connectWeb) handleWebBuilds(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeWebJSON(rw, http.StatusMethodNotAllowed, map[string]any{"error": "仅支持 GET"})
		return
	}
	ctx, _, err := w.authorizeOperatorAPI(r)
	if err != nil {
		writeWebAuthError(rw, err)
		return
	}
	builds, err := w.listWebPayloadBuilds(ctx)
	if err != nil {
		writeWebJSON(rw, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeWebJSON(rw, http.StatusOK, map[string]any{"builds": builds})
}

func (w *connectWeb) handleWebBuild(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeWebJSON(rw, http.StatusMethodNotAllowed, map[string]any{"error": "仅支持 POST"})
		return
	}
	ctx, _, err := w.authorizeOperatorAPI(r)
	if err != nil {
		writeWebAuthError(rw, err)
		return
	}
	select {
	case w.buildSem <- struct{}{}:
		defer func() { <-w.buildSem }()
	default:
		writeWebJSON(rw, http.StatusTooManyRequests, map[string]any{"error": "已有载荷构建任务正在运行，请稍后重试"})
		return
	}
	var req webBuildRequest
	r.Body = http.MaxBytesReader(rw, r.Body, webBuildMaxBodyBytes)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeWebJSON(rw, http.StatusBadRequest, map[string]any{"error": "构建请求 JSON 无效：" + err.Error()})
		return
	}
	build, code, err := w.buildWebPayload(ctx, req)
	if err != nil {
		writeWebJSON(rw, code, map[string]any{"error": err.Error()})
		return
	}
	writeWebJSON(rw, http.StatusCreated, map[string]any{"build": build})
}

func (w *connectWeb) buildWebPayload(ctx context.Context, req webBuildRequest) (*webPayloadBuild, int, error) {
	sourceDir, enabled, reason := w.webBuildEnvironment()
	if !enabled {
		return nil, http.StatusServiceUnavailable, errors.New(reason)
	}
	listenerID := strings.TrimSpace(req.ListenerID)
	if listenerID == "" {
		return nil, http.StatusBadRequest, errors.New("必须选择监听器")
	}
	var listenerURL, listenerStatus string
	err := w.app.store.DB().QueryRowContext(ctx, `SELECT url, status FROM listeners WHERE listener_id = ?`, listenerID).
		Scan(&listenerURL, &listenerStatus)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && listenerStatus != "ACTIVE") {
		return nil, http.StatusBadRequest, errors.New("监听器不存在或未启用")
	}
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	goos := strings.ToLower(strings.TrimSpace(req.GOOS))
	if goos == "" {
		goos = "windows"
	}
	if goos != "windows" && goos != "linux" {
		return nil, http.StatusBadRequest, errors.New("目标系统仅支持 windows 或 linux")
	}
	goarch := strings.ToLower(strings.TrimSpace(req.GOARCH))
	if goarch == "" {
		goarch = "amd64"
	}
	if goarch != "amd64" {
		return nil, http.StatusBadRequest, errors.New("目标架构当前仅支持 amd64")
	}
	if req.Ghost && goos != "windows" {
		return nil, http.StatusBadRequest, errors.New("Ghost 裁剪档当前仅支持 Windows")
	}
	implantLang, langErr := normalizeWebImplantLang(req.ImplantLang)
	if langErr != nil {
		return nil, http.StatusBadRequest, langErr
	}
	if err := rustbuild.ValidateTarget(goos, goarch, req.Ghost, false, ""); err != nil {
		return nil, http.StatusBadRequest, err
	}
	if req.MutationLevel < 0 || req.MutationLevel > 3 {
		return nil, http.StatusBadRequest, errors.New("mutation_level 必须在 0 到 3 之间")
	}
	if req.MutationSeed < 0 {
		return nil, http.StatusBadRequest, errors.New("seed 必须为正整数")
	}
	sleepSec := req.SleepSec
	if sleepSec == 0 {
		sleepSec = 5
	}
	if sleepSec > 86400 {
		return nil, http.StatusBadRequest, errors.New("休眠秒数过大")
	}
	jitterPct := uint32(20)
	if req.JitterPct != nil {
		jitterPct = *req.JitterPct
	}
	if jitterPct > 100 {
		return nil, http.StatusBadRequest, errors.New("抖动百分比必须在 0 到 100 之间")
	}
	if err := validateCheckinDelaySec(req.CheckinDelaySec); err != nil {
		return nil, http.StatusBadRequest, err
	}
	if err := validateDripDelayMs(req.DripDelayMs); err != nil {
		return nil, http.StatusBadRequest, err
	}
	envGuardMode, envGuardErr := normalizeWebEnvGuard(req.EnvGuard)
	if envGuardErr != nil {
		return nil, http.StatusBadRequest, envGuardErr
	}
	envGuardCfg := envGuardMode
	if envGuardCfg == provision.EnvGuardOff {
		envGuardCfg = ""
	}
	serverURL := strings.TrimSpace(req.ServerURL)
	if serverURL == "" {
		serverURL = listenerURL
	} else {
		normalized, _, parseErr := normalizeListenerURL(serverURL)
		if parseErr != nil {
			return nil, http.StatusBadRequest, fmt.Errorf("服务器地址必须是受支持的载体 URL（%v）", parseErr)
		}
		serverURL = normalized
	}
	serverURL = strings.TrimRight(serverURL, "/")
	killDate := time.Now().UTC().Add(7 * 24 * time.Hour)
	if raw := strings.TrimSpace(req.KillDate); raw != "" {
		parsed, parseErr := time.Parse(time.RFC3339, raw)
		if parseErr != nil {
			return nil, http.StatusBadRequest, errors.New("失效时间必须是 RFC3339 格式")
		}
		killDate = parsed.UTC()
		if !killDate.After(time.Now()) {
			return nil, http.StatusBadRequest, errors.New("失效时间必须晚于当前时间")
		}
	}

	buildID := id.New()
	implantUUID := id.New()
	keyID := id.Random(12)
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "web-" + goos + "-" + buildID[len(buildID)-6:]
	}
	if len(name) > 120 {
		name = name[:120]
	}
	key, err := noisechan.GenerateStatic()
	if err != nil {
		return nil, http.StatusInternalServerError, fmt.Errorf("生成植入体密钥失败：%w", err)
	}
	cfg := provision.ImplantConfig{
		ListenerID: listenerID, ServerURL: serverURL, ImplantUUID: implantUUID, KeyID: keyID,
		PrivateKey:        base64.StdEncoding.EncodeToString(key.Private),
		ServerPublicKey:   base64.StdEncoding.EncodeToString(w.app.ServerPublicKey()),
		ServerKeyEpoch:    w.app.ServerKeyEpoch(),
		ColdRootPublicKey: base64.StdEncoding.EncodeToString(w.app.ColdRootPublicKey()),
		SleepSec:          sleepSec, JitterPct: jitterPct,
		CheckinDelaySec:  req.CheckinDelaySec,
		DripDelayMs:      req.DripDelayMs,
		EnvGuard:         envGuardCfg,
		IndirectSyscall:  req.IndirectSyscall,
		TelemetryEvasion: req.TelemetryEvasion,
		ApiUnhook:        req.ApiUnhook,
		CallStackSpoof:   req.CallStackSpoof,
		KillDateUnix:     killDate.Unix(),
	}
	cfgBytes, err := provision.MarshalConfig(cfg)
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	embeddedConfig := base64.StdEncoding.EncodeToString(cfgBytes)

	timeout := w.app.cfg.WebBuildTimeout
	if timeout <= 0 {
		timeout = 3 * time.Minute
	}
	buildCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	buildDir := filepath.Join(w.app.cfg.DataDir, "web-builds")
	if err := os.MkdirAll(buildDir, 0o700); err != nil {
		return nil, http.StatusInternalServerError, fmt.Errorf("创建构建目录失败：%w", err)
	}
	ext := ""
	if goos == "windows" {
		ext = ".exe"
	}
	outPath := filepath.Join(buildDir, buildID+ext)
	defer func() { _ = os.Remove(outPath) }()
	salt := ""
	if req.MutationLevel >= 1 {
		if req.MutationSeed != 0 {
			salt = strconv.FormatInt(req.MutationSeed, 10)
		} else {
			salt = "0"
		}
	}
	output, buildErr := rustbuild.Build(buildCtx, rustbuild.Options{
		SourceRoot: sourceDir, OutPath: outPath, EmbeddedConfigB64: embeddedConfig,
		MutationSalt: salt, MutationLevel: uint32(req.MutationLevel), Ghost: req.Ghost, Offline: true,
	})
	if buildErr != nil {
		detail := strings.TrimSpace(output)
		if len(detail) > 4096 {
			detail = detail[len(detail)-4096:]
		}
		if buildCtx.Err() == context.DeadlineExceeded {
			return nil, http.StatusGatewayTimeout, fmt.Errorf("载荷构建超时（%s）", timeout)
		}
		return nil, http.StatusInternalServerError, fmt.Errorf("载荷构建失败：%v\n%s", buildErr, detail)
	}
	info, err := os.Stat(outPath)
	if err != nil {
		return nil, http.StatusInternalServerError, fmt.Errorf("读取构建产物失败：%w", err)
	}
	if info.Size() <= 0 || info.Size() > webBuildMaxBinaryBytes {
		return nil, http.StatusInternalServerError, errors.New("构建产物大小超出允许范围")
	}
	binary, err := os.ReadFile(outPath)
	if err != nil {
		return nil, http.StatusInternalServerError, fmt.Errorf("读取构建产物失败：%w", err)
	}
	artifactID, sizeBytes, err := w.app.blobs.Put(binary)
	if err != nil {
		return nil, http.StatusInternalServerError, fmt.Errorf("保存构建产物失败：%w", err)
	}
	// Run the same static preflight scorecard before enrolling lineage so a
	// hygiene/format failure blocks issuance consistently with buildfactory.
	preflightSpec := buildfactory.Spec{
		SpecVersion: "1", ListenerID: listenerID,
		Target:   buildfactory.TargetSpec{GOOS: goos, GOARCH: goarch, Ghost: req.Ghost, ImplantLang: implantLang},
		Mutation: buildfactory.MutationSpec{Level: req.MutationLevel, Seed: req.MutationSeed},
		SleepSec: sleepSec, JitterPct: jitterPct, CheckinDelaySec: req.CheckinDelaySec, DripDelayMs: req.DripDelayMs,
	}
	preCheck := &buildfactory.Scorecard{Target: goos + "/" + goarch, Seed: req.MutationSeed}
	checks := buildfactory.RunPreflight(binary, sourceDir, preflightSpec)
	preCheck.Checks = checks
	preCheck.Passed = !preCheck.Failed()
	if preCheck.Failed() {
		for _, c := range checks {
			if c.Status == "FAIL" {
				preCheck.Diagnostics = append(preCheck.Diagnostics, c.ID+": "+c.Detail)
			}
		}
		return nil, http.StatusBadRequest, fmt.Errorf("静态预检失败：%s", strings.Join(preCheck.Diagnostics, "; "))
	}
	if _, err := w.control.EnrollImplant(ctx, &pb.EnrollImplantRequest{
		ImplantUuid: implantUUID, KeyId: keyID, StaticPublicKey: key.Public,
		ListenerId: listenerID, Name: name, ProfileJson: "{}",
	}); err != nil {
		return nil, statusToWebCode(err), fmt.Errorf("注册植入体失败：%w", err)
	}
	specJSON, _ := json.Marshal(map[string]any{
		"implant_lang": implantLang, "goos": goos, "goarch": goarch, "ghost": req.Ghost,
		"mutation_level": req.MutationLevel, "seed": req.MutationSeed,
		"sleep_sec": sleepSec, "jitter_pct": jitterPct, "checkin_delay_sec": req.CheckinDelaySec,
		"drip_delay_ms": req.DripDelayMs,
		"env_guard":     envGuardMode, "indirect_syscall": req.IndirectSyscall, "telemetry_evasion": req.TelemetryEvasion, "api_unhook": req.ApiUnhook, "call_stack_spoof": req.CallStackSpoof,
		"kill_date_unix": killDate.Unix(), "source": "web-build", "listener_id": listenerID,
		"scorecard": preCheck,
	})
	recorded, err := w.control.RecordPayload(ctx, &pb.RecordPayloadRequest{
		ImplantUuid: implantUUID, ListenerId: listenerID, Name: name,
		Sha256: artifactID, BuildSpecJson: string(specJSON), KillDate: timestamppb.New(killDate),
		Origin: "web-build", SizeBytes: sizeBytes,
	})
	if err != nil {
		_, _ = w.control.RevokeImplant(ctx, &pb.RevokeImplantRequest{ImplantUuid: implantUUID})
		return nil, statusToWebCode(err), fmt.Errorf("登记载荷血缘失败：%w", err)
	}
	now := time.Now().UTC()
	if err := w.app.store.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
INSERT INTO web_payload_builds
  (build_id, payload_id, implant_uuid, listener_id, name, goos, goarch, ghost,
   artifact_id, sha256, size_bytes, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			buildID, recorded.GetPayload().GetPayloadId(), implantUUID, listenerID, name, goos, goarch,
			boolInt(req.Ghost), artifactID, artifactID, sizeBytes, now.UnixMilli())
		return err
	}); err != nil {
		return nil, http.StatusInternalServerError, fmt.Errorf("保存构建记录失败：%w", err)
	}
	return &webPayloadBuild{
		BuildID: buildID, PayloadID: recorded.GetPayload().GetPayloadId(), ImplantUUID: implantUUID,
		ListenerID: listenerID, Name: name, GOOS: goos, GOARCH: goarch, Ghost: req.Ghost, ImplantLang: implantLang,
		Sha256: artifactID, SizeBytes: sizeBytes, CreatedAt: now.Format(time.RFC3339),
		DownloadURL: "/api/web/builds/" + buildID + "/download",
	}, http.StatusCreated, nil
}

func statusToWebCode(err error) int {
	switch status.Code(err) {
	case codes.InvalidArgument, codes.FailedPrecondition, codes.AlreadyExists:
		return http.StatusBadRequest
	case codes.NotFound:
		return http.StatusNotFound
	case codes.Unauthenticated:
		return http.StatusUnauthorized
	case codes.PermissionDenied:
		return http.StatusForbidden
	default:
		return http.StatusInternalServerError
	}
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func (w *connectWeb) listWebPayloadBuilds(ctx context.Context) ([]webPayloadBuild, error) {
	rows, err := w.app.store.DB().QueryContext(ctx, `
SELECT build_id, payload_id, implant_uuid, listener_id, name, goos, goarch, ghost,
       sha256, size_bytes, created_at
FROM web_payload_builds ORDER BY created_at DESC LIMIT 100`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	builds := make([]webPayloadBuild, 0)
	for rows.Next() {
		var b webPayloadBuild
		var ghost int
		var created int64
		if err := rows.Scan(&b.BuildID, &b.PayloadID, &b.ImplantUUID, &b.ListenerID, &b.Name,
			&b.GOOS, &b.GOARCH, &ghost, &b.Sha256, &b.SizeBytes, &created); err != nil {
			return nil, err
		}
		b.Ghost = ghost != 0
		b.CreatedAt = time.UnixMilli(created).UTC().Format(time.RFC3339)
		b.DownloadURL = "/api/web/builds/" + b.BuildID + "/download"
		builds = append(builds, b)
	}
	return builds, rows.Err()
}

// handleWebBuildItem routes /api/web/builds/{buildId} and
// /api/web/builds/{buildId}/download. Build records can be renamed or removed
// from the workbench; deleting a record never deletes the content-addressed
// artifact, the implant identity, or the payload lineage kept for audit.
func (w *connectWeb) handleWebBuildItem(rw http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/web/builds/")
	parts := strings.Split(rest, "/")
	if len(parts) == 0 || parts[0] == "" || len(parts) > 2 {
		writeWebJSON(rw, http.StatusNotFound, map[string]any{"error": "构建记录不存在"})
		return
	}
	buildID := parts[0]
	if len(parts) == 2 {
		if parts[1] != "download" {
			writeWebJSON(rw, http.StatusNotFound, map[string]any{"error": "构建记录不存在"})
			return
		}
		w.handleWebBuildDownload(rw, r, buildID)
		return
	}
	switch r.Method {
	case http.MethodGet:
		w.handleWebBuildGet(rw, r, buildID)
	case http.MethodPatch:
		w.handleWebBuildRename(rw, r, buildID)
	case http.MethodDelete:
		w.handleWebBuildDelete(rw, r, buildID)
	default:
		writeWebJSON(rw, http.StatusMethodNotAllowed, map[string]any{"error": "仅支持 GET、PATCH 或 DELETE"})
	}
}

func (w *connectWeb) getWebPayloadBuild(ctx context.Context, buildID string) (*webPayloadBuild, error) {
	var b webPayloadBuild
	var ghost int
	var created int64
	err := w.app.store.DB().QueryRowContext(ctx, `
SELECT build_id, payload_id, implant_uuid, listener_id, name, goos, goarch, ghost,
       sha256, size_bytes, created_at
FROM web_payload_builds WHERE build_id = ?`, buildID).
		Scan(&b.BuildID, &b.PayloadID, &b.ImplantUUID, &b.ListenerID, &b.Name,
			&b.GOOS, &b.GOARCH, &ghost, &b.Sha256, &b.SizeBytes, &created)
	if err != nil {
		return nil, err
	}
	b.Ghost = ghost != 0
	b.CreatedAt = time.UnixMilli(created).UTC().Format(time.RFC3339)
	b.DownloadURL = "/api/web/builds/" + b.BuildID + "/download"
	return &b, nil
}

func (w *connectWeb) handleWebBuildGet(rw http.ResponseWriter, r *http.Request, buildID string) {
	ctx, _, err := w.authorizeOperatorAPI(r)
	if err != nil {
		writeWebAuthError(rw, err)
		return
	}
	build, err := w.getWebPayloadBuild(ctx, buildID)
	if errors.Is(err, sql.ErrNoRows) {
		writeWebJSON(rw, http.StatusNotFound, map[string]any{"error": "构建记录不存在"})
		return
	}
	if err != nil {
		writeWebJSON(rw, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeWebJSON(rw, http.StatusOK, map[string]any{"build": build})
}

func normalizeWebBuildName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return "", errors.New("名称不能为空")
	}
	if utf8.RuneCountInString(name) > 120 {
		return "", errors.New("名称不能超过 120 个字符")
	}
	if strings.ContainsFunc(name, unicode.IsControl) {
		return "", errors.New("名称不能包含控制字符")
	}
	return name, nil
}

func (w *connectWeb) handleWebBuildRename(rw http.ResponseWriter, r *http.Request, buildID string) {
	ctx, who, err := w.authorizeOperatorAPI(r)
	if err != nil {
		writeWebAuthError(rw, err)
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	r.Body = http.MaxBytesReader(rw, r.Body, webBuildMaxBodyBytes)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeWebJSON(rw, http.StatusBadRequest, map[string]any{"error": "请求 JSON 无效：" + err.Error()})
		return
	}
	name, err := normalizeWebBuildName(req.Name)
	if err != nil {
		writeWebJSON(rw, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	var payloadID string
	err = w.app.store.DB().QueryRowContext(ctx, `
SELECT payload_id FROM web_payload_builds WHERE build_id = ?`, buildID).Scan(&payloadID)
	if errors.Is(err, sql.ErrNoRows) {
		writeWebJSON(rw, http.StatusNotFound, map[string]any{"error": "构建记录不存在"})
		return
	}
	if err != nil {
		writeWebJSON(rw, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	now := time.Now().UTC()
	traceID := id.New()
	detail, _ := json.Marshal(map[string]any{"name": name})
	err = w.app.store.Write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE web_payload_builds SET name = ? WHERE build_id = ?`, name, buildID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return sql.ErrNoRows
		}
		if payloadID != "" {
			if _, err := tx.ExecContext(ctx, `UPDATE payloads SET name = ? WHERE payload_id = ?`, name, payloadID); err != nil {
				return err
			}
		}
		return store.AppendAudit(ctx, tx, traceID, "HUMAN", who, "payload.build.rename", "payload_build", buildID, detail, now.UnixMilli())
	})
	if errors.Is(err, sql.ErrNoRows) {
		writeWebJSON(rw, http.StatusNotFound, map[string]any{"error": "构建记录不存在"})
		return
	}
	if err != nil {
		writeWebJSON(rw, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	build, err := w.getWebPayloadBuild(ctx, buildID)
	if err != nil {
		writeWebJSON(rw, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeWebJSON(rw, http.StatusOK, map[string]any{"build": build})
}

func (w *connectWeb) handleWebBuildDelete(rw http.ResponseWriter, r *http.Request, buildID string) {
	ctx, who, err := w.authorizeOperatorAPI(r)
	if err != nil {
		writeWebAuthError(rw, err)
		return
	}
	var name string
	err = w.app.store.DB().QueryRowContext(ctx, `
SELECT name FROM web_payload_builds WHERE build_id = ?`, buildID).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		writeWebJSON(rw, http.StatusNotFound, map[string]any{"error": "构建记录不存在"})
		return
	}
	if err != nil {
		writeWebJSON(rw, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	now := time.Now().UTC()
	traceID := id.New()
	detail, _ := json.Marshal(map[string]any{"name": name})
	err = w.app.store.Write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM web_payload_builds WHERE build_id = ?`, buildID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return sql.ErrNoRows
		}
		return store.AppendAudit(ctx, tx, traceID, "HUMAN", who, "payload.build.delete", "payload_build", buildID, detail, now.UnixMilli())
	})
	if errors.Is(err, sql.ErrNoRows) {
		writeWebJSON(rw, http.StatusNotFound, map[string]any{"error": "构建记录不存在"})
		return
	}
	if err != nil {
		writeWebJSON(rw, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeWebJSON(rw, http.StatusOK, map[string]any{"deleted": true, "buildId": buildID})
}

func (w *connectWeb) handleWebBuildDownload(rw http.ResponseWriter, r *http.Request, buildID string) {
	if r.Method != http.MethodGet {
		writeWebJSON(rw, http.StatusMethodNotAllowed, map[string]any{"error": "仅支持 GET"})
		return
	}
	ctx, _, err := w.authorizeOperatorAPI(r)
	if err != nil {
		writeWebAuthError(rw, err)
		return
	}
	var artifactID, name, goos string
	err = w.app.store.DB().QueryRowContext(ctx, `
SELECT artifact_id, name, goos FROM web_payload_builds WHERE build_id = ?`, buildID).
		Scan(&artifactID, &name, &goos)
	if errors.Is(err, sql.ErrNoRows) {
		writeWebJSON(rw, http.StatusNotFound, map[string]any{"error": "构建记录不存在"})
		return
	}
	if err != nil {
		writeWebJSON(rw, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	data, err := w.app.blobs.Get(artifactID)
	if err != nil {
		writeWebJSON(rw, http.StatusNotFound, map[string]any{"error": "构建产物不可用：" + err.Error()})
		return
	}
	filename := safeDownloadFilename(name, goos)
	rw.Header().Set("Content-Type", "application/octet-stream")
	rw.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	rw.Header().Set("Content-Length", fmt.Sprint(len(data)))
	rw.Header().Set("Cache-Control", "no-store")
	rw.WriteHeader(http.StatusOK)
	_, _ = rw.Write(data)
}

func safeDownloadFilename(name, goos string) string {
	filename := webBuildFileNameUnsafe.ReplaceAllString(strings.TrimSpace(name), "_")
	filename = strings.Trim(filename, "._-")
	if filename == "" {
		filename = "payload"
	}
	if goos == "windows" && !strings.HasSuffix(strings.ToLower(filename), ".exe") {
		filename += ".exe"
	}
	return filename
}
