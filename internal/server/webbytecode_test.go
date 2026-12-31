package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cyberstrike/cyberstrike/internal/bytecode"
)

func TestWebBytecodeCompileAndLintEndpoints(t *testing.T) {
	env := newWebTestEnv(t)
	token, _ := env.app.tokens.Issue("bytecode-test", time.Hour)
	handler := env.web.handler()
	do := func(target, body, tok string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, target, bytes.NewBufferString(body))
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	src := `function main(params) { return {"double": params.x * 2, "items": [1, 2, 3]}; }`
	body, _ := json.Marshal(map[string]any{"source": src, "max_steps": 10000, "disassemble": true})
	rec := do("/api/web/bytecode/compile", string(body), token)
	if rec.Code != http.StatusOK {
		t.Fatalf("compile status=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		OK       bool                 `json:"ok"`
		Base64   string               `json:"bytecode_base64"`
		Size     int                  `json:"bytecode_size"`
		Info     bytecode.CompileInfo `json:"info"`
		Warnings []string             `json:"warnings"`
		Disasm   string               `json:"disassembly"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode compile response: %v body=%s", err, rec.Body.String())
	}
	if !resp.OK || resp.Base64 == "" || resp.Size == 0 || resp.Info.MaxSteps != 10000 || resp.Info.Locals != 0 {
		t.Fatalf("compile response = %+v", resp)
	}
	if !strings.Contains(resp.Disasm, "MAKE_OBJECT") || !strings.Contains(resp.Disasm, "MUL") {
		t.Fatalf("disassembly = %q", resp.Disasm)
	}
	enc, err := base64.StdEncoding.DecodeString(resp.Base64)
	if err != nil {
		t.Fatal(err)
	}
	res, err := bytecode.Run(httptest.NewRequest(http.MethodGet, "/", nil).Context(), enc, map[string]any{"x": float64(21)}, bytecode.RunOptions{})
	if err != nil {
		t.Fatalf("compiled module run: %v", err)
	}
	val := res.Value.(map[string]any)
	if val["double"] != float64(42) {
		t.Fatalf("value = %+v", val)
	}

	lintBody, _ := json.Marshal(map[string]any{"source": src})
	rec = do("/api/web/bytecode/lint", string(lintBody), token)
	if rec.Code != http.StatusOK {
		t.Fatalf("lint status=%d", rec.Code)
	}
	var lintResp bytecode.LintResult
	if err := json.Unmarshal(rec.Body.Bytes(), &lintResp); err != nil || !lintResp.OK || lintResp.Info.ParamsUsed[0] != "x" {
		t.Fatalf("lint response = %+v err=%v body=%s", lintResp, err, rec.Body.String())
	}

	badSrc, _ := json.Marshal(map[string]any{"source": `function main(params) { return exec(1); }`})
	rec = do("/api/web/bytecode/compile", string(badSrc), token)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad source compile status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = do("/api/web/bytecode/lint", string(badSrc), token)
	if rec.Code != http.StatusOK {
		t.Fatalf("bad source lint status=%d", rec.Code)
	}
	var badLint bytecode.LintResult
	_ = json.Unmarshal(rec.Body.Bytes(), &badLint)
	if badLint.OK || len(badLint.Errors) == 0 {
		t.Fatalf("bad lint = %+v", badLint)
	}

	if rec = do("/api/web/bytecode/compile", string(body), ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated compile status=%d", rec.Code)
	}
	if rec = do("/api/web/bytecode/compile", `{"source":"function main(params){return 1;}","unknown":1}`, token); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown field compile status=%d", rec.Code)
	}
	if rec = do("/api/web/bytecode/compile", `{"source":"function main(params){return 1;}","max_steps":2000000}`, token); rec.Code != http.StatusBadRequest {
		t.Fatalf("max_steps oversized status=%d", rec.Code)
	}
	getReq := httptest.NewRequest(http.MethodGet, "/api/web/bytecode/compile", nil)
	getReq.Header.Set("Authorization", "Bearer "+token)
	getRec := httptest.NewRecorder()
	handler.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET compile status=%d", getRec.Code)
	}
}
