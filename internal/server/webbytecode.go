package server

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/cyberstrike/cyberstrike/internal/bytecode"
)

type webBytecodeRequest struct {
	Source      string `json:"source"`
	MaxSteps    uint32 `json:"max_steps,omitempty"`
	Disassemble bool   `json:"disassemble,omitempty"`
}

func (w *connectWeb) readBytecodeRequest(r *http.Request) (webBytecodeRequest, int, string) {
	if r.Method != http.MethodPost {
		return webBytecodeRequest{}, http.StatusMethodNotAllowed, "仅支持 POST"
	}
	body, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, 96<<10))
	if err != nil {
		return webBytecodeRequest{}, http.StatusRequestEntityTooLarge, "请求体过大"
	}
	var req webBytecodeRequest
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return webBytecodeRequest{}, http.StatusBadRequest, "请求 JSON 无效：" + err.Error()
	}
	if strings.TrimSpace(req.Source) == "" {
		return webBytecodeRequest{}, http.StatusBadRequest, "source 不能为空"
	}
	if len(req.Source) > 64*1024 {
		return webBytecodeRequest{}, http.StatusBadRequest, "source 超过 64 KiB"
	}
	if req.MaxSteps > bytecode.MaxStepsHard {
		return webBytecodeRequest{}, http.StatusBadRequest, "max_steps 超过上限 1000000"
	}
	return req, http.StatusOK, ""
}

// handleWebBytecodeLint parses/compiles and reports diagnostics for a
// restricted pure-data VM DSL source without executing anything.
func (w *connectWeb) handleWebBytecodeLint(rw http.ResponseWriter, r *http.Request) {
	if _, _, err := w.authorizeOperatorAPI(r); err != nil {
		writeWebAuthError(rw, err)
		return
	}
	req, code, msg := w.readBytecodeRequest(r)
	if code != http.StatusOK {
		if code == http.StatusMethodNotAllowed {
			rw.Header().Set("Allow", http.MethodPost)
		}
		writeWebJSON(rw, code, map[string]any{"ok": false, "error": msg})
		return
	}
	res := bytecode.Lint(req.Source)
	writeWebJSON(rw, http.StatusOK, res)
}

// handleWebBytecodeCompile compiles a restricted DSL source to compact .csb
// bytecode and returns base64 plus metadata (and optional disassembly).
func (w *connectWeb) handleWebBytecodeCompile(rw http.ResponseWriter, r *http.Request) {
	if _, _, err := w.authorizeOperatorAPI(r); err != nil {
		writeWebAuthError(rw, err)
		return
	}
	req, code, msg := w.readBytecodeRequest(r)
	if code != http.StatusOK {
		if code == http.StatusMethodNotAllowed {
			rw.Header().Set("Allow", http.MethodPost)
		}
		writeWebJSON(rw, code, map[string]any{"ok": false, "error": msg})
		return
	}
	prog, info, warnings, err := bytecode.CompileWithOptions(req.Source, bytecode.CompileOptions{MaxSteps: req.MaxSteps})
	if err != nil {
		writeWebJSON(rw, http.StatusBadRequest, map[string]any{
			"ok": false, "error": err.Error(), "warnings": warnings,
		})
		return
	}
	enc, err := prog.Encode()
	if err != nil {
		writeWebJSON(rw, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	resp := map[string]any{
		"ok": true, "info": info, "warnings": warnings,
		"bytecode_base64": base64.StdEncoding.EncodeToString(enc), "bytecode_size": len(enc),
	}
	if req.Disassemble {
		if dis, derr := bytecode.Disassemble(enc); derr == nil {
			resp["disassembly"] = dis
		}
	}
	writeWebJSON(rw, http.StatusOK, resp)
}
