package buildfactory

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const (
	// TemplateCStage0 is a generated C stage-0-style native template.
	TemplateCStage0 = "c-stage0"
	// TemplateASMStub is a generated x86-64 assembly template.
	TemplateASMStub = "asm-stub"
)

func templateSeedPad(seed int64) []byte {
	return mutationBytes(seed, 32)
}

func byteList(pad []byte) string {
	parts := make([]string, len(pad))
	for i, b := range pad {
		parts[i] = fmt.Sprintf("0x%02x", b)
	}
	return strings.Join(parts, ", ")
}

func asmByteList(pad []byte) string {
	parts := make([]string, len(pad))
	for i, b := range pad {
		parts[i] = fmt.Sprintf("0x%02x", b)
	}
	return strings.Join(parts, ", ")
}

// TemplateMutationSummary is the deterministic fingerprint printed by the
// generated template self-test and recorded in the payload lineage.
func TemplateMutationSummary(templateName string, seed int64) string {
	h := sha256.New()
	h.Write([]byte("cyberstrike-template-v1:"))
	h.Write([]byte(templateName))
	h.Write([]byte{0})
	h.Write(mutationBytes(seed, 32))
	return "T-" + templateName + "/" + hex.EncodeToString(h.Sum(nil)[:4])
}

// RenderTemplateSource deterministically renders one built-in C or ASM
// template. The embedded config blob is a base64 JSON string so preflight's
// embedded-config hygiene scan applies identically to Go and native builds.
func RenderTemplateSource(templateName, targetGOOS string, seed int64, summary, configB64 string) (string, string, error) {
	if strings.TrimSpace(configB64) == "" {
		return "", "", errors.New("buildfactory: template config blob is required")
	}
	pad := templateSeedPad(seed)
	if summary == "" {
		summary = TemplateMutationSummary(templateName, seed)
	}
	switch templateName {
	case TemplateCStage0:
		src := fmt.Sprintf(`/* CyberStrike generated native C template (%s). Deterministic for seed %d. */
#include <stdio.h>
#include <stdint.h>

static volatile char cs_config_b64[] = "%s";
static const unsigned char cs_seed_pad[%d] = {%s};

int main(int argc, char **argv) {
    volatile char *cfg = cs_config_b64;
    volatile unsigned char pad = cs_seed_pad[0];
    (void)argv;
    (void)pad;
    if (cfg[0] == '\0' || cfg[1] == '\0') {
        return 1;
    }
    if (argc > 1) {
        printf("self-test ok template=%s mutation=%s\n");
    }
    return 0;
}
`, TemplateCStage0, seed, configB64, len(pad), byteList(pad), TemplateCStage0, summary)
		return src, ".c", nil
	case TemplateASMStub:
		rodata := ".rodata"
		mainBody := `    sub $8, %rsp
    lea cs_msg(%rip), %rdi
    call puts
    lea cs_config_b64(%rip), %rax
    cmpb $0, (%rax)
    sete %al
    movzbl %al, %eax
    lea cs_seed_pad(%rip), %rdx
    movzbl (%rdx), %ecx
    add $8, %rsp
    ret`
		if strings.EqualFold(targetGOOS, "windows") {
			rodata = ".rdata"
			mainBody = `    sub $40, %rsp
    lea cs_msg(%rip), %rcx
    call puts
    lea cs_config_b64(%rip), %rax
    cmpb $0, (%rax)
    sete %al
    movzbl %al, %eax
    lea cs_seed_pad(%rip), %rdx
    movzbl (%rdx), %ecx
    add $40, %rsp
    ret`
		}
		src := fmt.Sprintf(`# CyberStrike generated native ASM template (%s). Deterministic for seed %d.
.section %s
cs_config_b64:
    .asciz "%s"
cs_msg:
    .asciz "self-test ok template=%s mutation=%s"
cs_seed_pad:
    .byte %s
.text
.global main
main:
%s
`, TemplateASMStub, seed, rodata, configB64, TemplateASMStub, summary, asmByteList(pad), mainBody)
		return src, ".S", nil
	default:
		return "", "", fmt.Errorf("buildfactory: unsupported native template %q", templateName)
	}
}

func resolveTemplateCompiler(spec Spec) (string, error) {
	if explicit := strings.TrimSpace(spec.Template.Compiler); explicit != "" {
		return explicit, nil
	}
	if env := strings.TrimSpace(os.Getenv("CYBERSTRIKE_TEMPLATE_CC")); env != "" {
		return env, nil
	}
	var candidates []string
	if strings.EqualFold(spec.Target.GOOS, "windows") {
		candidates = []string{"x86_64-w64-mingw32-gcc"}
	} else {
		candidates = []string{"gcc", "cc", "clang"}
	}
	for _, candidate := range candidates {
		if path, err := exec.LookPath(candidate); err == nil {
			return path, nil
		}
	}
	return "", fmt.Errorf("no C/ASM compiler found for %s (looked for %s; set template.compiler or CYBERSTRIKE_TEMPLATE_CC)",
		spec.Target.GOOS, strings.Join(candidates, ", "))
}

// compileTemplate renders and compiles one native template attempt.
func compileTemplate(ctx context.Context, spec Spec, attemptDir, outPath string, seed int64, summary, configB64 string) (string, string, error) {
	compiler, err := resolveTemplateCompiler(spec)
	if err != nil {
		return "", "", err
	}
	source, ext, err := RenderTemplateSource(spec.Template.Name, spec.Target.GOOS, seed, summary, configB64)
	if err != nil {
		return "", "", err
	}
	srcPath := filepath.Join(attemptDir, "template"+ext)
	if err := os.WriteFile(srcPath, []byte(source), 0o600); err != nil {
		return compiler, "", err
	}
	args := []string{"-O2", "-s"}
	if strings.EqualFold(spec.Target.GOOS, "windows") {
		args = append(args, "-static")
	}
	args = append(args, "-o", outPath, srcPath)
	cmd := exec.CommandContext(ctx, compiler, args...)
	cmd.Dir = attemptDir
	var out limitedBuffer
	out.limit = 256 << 10
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return compiler, tail(out.String(), 2000), fmt.Errorf("template compile canceled: %w", ctx.Err())
		}
		return compiler, tail(out.String(), 2000), fmt.Errorf("template compile: %w: %s", err, tail(out.String(), 800))
	}
	if _, statErr := os.Stat(outPath); statErr != nil {
		return compiler, tail(out.String(), 2000), fmt.Errorf("template compile produced no output: %w", statErr)
	}
	return compiler, tail(out.String(), 2000), nil
}
