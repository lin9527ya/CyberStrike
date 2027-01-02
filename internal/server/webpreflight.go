package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/cyberstrike/cyberstrike/internal/buildfactory"
	"github.com/cyberstrike/cyberstrike/internal/rustbuild"
)

type webPreflightRequest struct {
	GOOS             string `json:"goos"`
	GOARCH           string `json:"goarch"`
	Ghost            bool   `json:"ghost"`
	Mutation         int    `json:"mutation_level"`
	Seed             int64  `json:"seed"`
	SleepSec         uint32 `json:"sleep_sec"`
	JitterPct        uint32 `json:"jitter_pct"`
	CheckinDelaySec  uint32 `json:"checkin_delay_sec"`
	DripDelayMs      uint32 `json:"drip_delay_ms"`
	EnvGuard         string `json:"env_guard"`
	IndirectSyscall  bool   `json:"indirect_syscall"`
	TelemetryEvasion bool   `json:"telemetry_evasion"`
	ApiUnhook        bool   `json:"api_unhook"`
	CallStackSpoof   bool   `json:"call_stack_spoof"`
	ImplantLang      string `json:"implant_lang"`
}

func (w *connectWeb) handleWebPreflight(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeWebJSON(rw, http.StatusMethodNotAllowed, map[string]any{"error": "仅支持 POST"})
		return
	}
	ctx, _, err := w.authorizeOperatorAPI(r)
	if err != nil {
		writeWebAuthError(rw, err)
		return
	}
	sourceDir, enabled, reason := w.webBuildEnvironment()
	if !enabled {
		writeWebJSON(rw, http.StatusServiceUnavailable, map[string]any{"error": reason})
		return
	}
	var req webPreflightRequest
	body, err := io.ReadAll(http.MaxBytesReader(rw, r.Body, 16<<10))
	if err != nil {
		writeWebJSON(rw, http.StatusBadRequest, map[string]any{"error": "请求过大"})
		return
	}
	if len(strings.TrimSpace(string(body))) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			writeWebJSON(rw, http.StatusBadRequest, map[string]any{"error": "无效 JSON：" + err.Error()})
			return
		}
	}
	goos := strings.ToLower(strings.TrimSpace(req.GOOS))
	if goos == "" {
		goos = "windows"
	}
	if goos != "linux" && goos != "windows" {
		writeWebJSON(rw, http.StatusBadRequest, map[string]any{"error": "目标系统仅支持 windows 或 linux"})
		return
	}
	goarch := strings.ToLower(strings.TrimSpace(req.GOARCH))
	if goarch == "" {
		goarch = "amd64"
	}
	if goarch != "amd64" {
		writeWebJSON(rw, http.StatusBadRequest, map[string]any{"error": "目标架构当前仅支持 amd64"})
		return
	}
	if req.Ghost && goos != "windows" {
		writeWebJSON(rw, http.StatusBadRequest, map[string]any{"error": "Ghost 裁剪档当前仅支持 Windows"})
		return
	}
	if err := validateCheckinDelaySec(req.CheckinDelaySec); err != nil {
		writeWebJSON(rw, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if err := validateDripDelayMs(req.DripDelayMs); err != nil {
		writeWebJSON(rw, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	envGuardMode, envGuardErr := normalizeWebEnvGuard(req.EnvGuard)
	if envGuardErr != nil {
		writeWebJSON(rw, http.StatusBadRequest, map[string]any{"error": envGuardErr.Error()})
		return
	}
	envGuardCfg := envGuardMode
	if envGuardCfg == "off" {
		envGuardCfg = ""
	}
	implantLang, langErr := normalizeWebImplantLang(req.ImplantLang)
	if langErr != nil {
		writeWebJSON(rw, http.StatusBadRequest, map[string]any{"error": langErr.Error()})
		return
	}
	if err := rustbuild.ValidateTarget(goos, goarch, req.Ghost, false, ""); err != nil {
		writeWebJSON(rw, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if req.Mutation < 0 || req.Mutation > 3 {
		writeWebJSON(rw, http.StatusBadRequest, map[string]any{"error": "mutation_level 必须在 0 到 3 之间"})
		return
	}
	select {
	case w.buildSem <- struct{}{}:
		defer func() { <-w.buildSem }()
	default:
		writeWebJSON(rw, http.StatusTooManyRequests, map[string]any{"error": "已有载荷构建或预检任务正在运行，请稍后重试"})
		return
	}
	timeout := w.app.cfg.WebBuildTimeout
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	buildCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	tmpFileObj, err := os.CreateTemp("", "cs-preflight-"+goos+"-*")
	if err != nil {
		writeWebJSON(rw, http.StatusInternalServerError, map[string]any{"error": "创建预检临时文件失败：" + err.Error()})
		return
	}
	tmpFile := tmpFileObj.Name()
	_ = tmpFileObj.Close()
	defer func() { _ = os.Remove(tmpFile) }()
	salt := ""
	if req.Mutation >= 1 {
		if req.Seed != 0 {
			salt = strconv.FormatInt(req.Seed, 10)
		} else {
			salt = "0"
		}
	}
	out, buildErr := rustbuild.Build(buildCtx, rustbuild.Options{
		SourceRoot: sourceDir, OutPath: tmpFile, EmbeddedConfigB64: "",
		MutationSalt: salt, MutationLevel: uint32(req.Mutation), Ghost: req.Ghost, Offline: true,
	})
	if buildErr != nil {
		if buildCtx.Err() == context.DeadlineExceeded {
			writeWebJSON(rw, http.StatusGatewayTimeout, map[string]any{"error": "预检编译超时", "output": out})
			return
		}
		writeWebJSON(rw, http.StatusInternalServerError, map[string]any{"error": "预检编译失败：" + buildErr.Error(), "output": out})
		return
	}
	binary, err := os.ReadFile(tmpFile)
	if err != nil {
		writeWebJSON(rw, http.StatusInternalServerError, map[string]any{"error": "读取预检产物失败：" + err.Error()})
		return
	}
	spec := buildfactory.Spec{
		SpecVersion:      "1",
		ListenerID:       "preflight",
		Target:           buildfactory.TargetSpec{GOOS: goos, GOARCH: goarch, Ghost: req.Ghost, ImplantLang: implantLang},
		Mutation:         buildfactory.MutationSpec{Level: req.Mutation, Seed: req.Seed},
		SleepSec:         req.SleepSec,
		JitterPct:        req.JitterPct,
		CheckinDelaySec:  req.CheckinDelaySec,
		DripDelayMs:      req.DripDelayMs,
		EnvGuard:         envGuardCfg,
		IndirectSyscall:  req.IndirectSyscall,
		TelemetryEvasion: req.TelemetryEvasion,
		ApiUnhook:        req.ApiUnhook,
		CallStackSpoof:   req.CallStackSpoof,
	}
	if spec.SleepSec == 0 {
		spec.SleepSec = 5
	}
	if spec.JitterPct == 0 {
		spec.JitterPct = 20
	}
	checks := buildfactory.RunPreflight(binary, sourceDir, spec)
	failed := false
	for _, c := range checks {
		if c.Status == "FAIL" {
			failed = true
			break
		}
	}
	scorecard := &buildfactory.Scorecard{
		Target: goos + "/" + goarch, Seed: req.Seed, Checks: checks, Passed: !failed,
	}
	writeWebJSON(rw, http.StatusOK, map[string]any{
		"passed":           !failed,
		"implantLang":      implantLang,
		"goos":             goos,
		"goarch":           goarch,
		"ghost":            req.Ghost,
		"checkinDelaySec":  req.CheckinDelaySec,
		"dripDelayMs":      req.DripDelayMs,
		"envGuard":         envGuardMode,
		"indirectSyscall":  req.IndirectSyscall,
		"telemetryEvasion": req.TelemetryEvasion,
		"apiUnhook":        req.ApiUnhook,
		"callStackSpoof":   req.CallStackSpoof,
		"sizeBytes":        len(binary),
		"checks":           checks,
		"scorecard":        scorecard,
		"mutation":         req.Mutation,
		"seed":             req.Seed,
	})
}
