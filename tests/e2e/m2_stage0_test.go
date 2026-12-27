package e2e

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestM2GhostStage0NativeLoader builds the native C Stage-0 loader with
// mingw-w64, protects a tiny x64 assembly Stage-1 stub with AES-256-GCM and
// runs the W^X loader under Wine. A successful call returns exit code 42 from
// the decrypted PIC/shellcode entry.
func TestM2GhostStage0NativeLoader(t *testing.T) {
	if testing.Short() {
		t.Skip("native Ghost Stage-0 e2e skipped in -short")
	}
	root := repoRoot(t)
	wineScript := wineLauncher(t, root)
	cc, err := exec.LookPath("x86_64-w64-mingw32-gcc")
	if err != nil {
		t.Skip("mingw-w64 gcc not available")
	}
	objcopy, err := exec.LookPath("x86_64-w64-mingw32-objcopy")
	if err != nil {
		objcopy, err = exec.LookPath("objcopy")
		if err != nil {
			t.Skip("objcopy not available")
		}
	}
	dir := t.TempDir()
	stage0 := filepath.Join(dir, "stage0.exe")
	if out, err := exec.Command(cc, "-O2", "-Wall", "-Wextra", "-fno-ident",
		"-fno-asynchronous-unwind-tables", "-o", stage0,
		filepath.Join(root, "implant", "ghost", "stage0", "stage0.c"), "-lbcrypt").CombinedOutput(); err != nil {
		t.Fatalf("build stage0: %v\n%s", err, out)
	}
	asmPath := filepath.Join(dir, "stage1.S")
	asm := ".text\n.globl stage1_entry\nstage1_entry:\n    movl $42, %eax\n    ret\n"
	if err := os.WriteFile(asmPath, []byte(asm), 0o600); err != nil {
		t.Fatal(err)
	}
	objPath := filepath.Join(dir, "stage1.o")
	binPath := filepath.Join(dir, "stage1.bin")
	if out, err := exec.Command(cc, "-c", "-o", objPath, asmPath).CombinedOutput(); err != nil {
		t.Fatalf("assemble stage1: %v\n%s", err, out)
	}
	if out, err := exec.Command(objcopy, "-O", "binary", "-j", ".text", objPath, binPath).CombinedOutput(); err != nil {
		t.Fatalf("extract stage1 text: %v\n%s", err, out)
	}
	shellcode, err := os.ReadFile(binPath)
	if err != nil || len(shellcode) == 0 {
		t.Fatalf("read shellcode: %v", err)
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	sealed := gcm.Seal(nil, nonce, shellcode, []byte("cyberstrike:stage1"))
	tag := sealed[len(sealed)-16:]
	ct := sealed[:len(sealed)-16]
	blob := append(append(append([]byte{}, nonce...), tag...), ct...)
	blobPath := filepath.Join(dir, "stage1.sealed")
	if err := os.WriteFile(blobPath, blob, 0o600); err != nil {
		t.Fatal(err)
	}
	runLoader := func(b []byte) (int, string) {
		p := filepath.Join(dir, "run.sealed")
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(wineScript, stage0, p, hex.EncodeToString(key))
		out, err := cmd.CombinedOutput()
		if err == nil {
			return 0, string(out)
		}
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode(), string(out)
		}
		t.Fatalf("wine stage0: %v\n%s", err, out)
		return -1, ""
	}
	if code, out := runLoader(blob); code != 42 {
		t.Fatalf("stage0 exit code = %d, want 42; output=%s", code, out)
	}
	// Tampering with the GCM tag/ciphertext must fail authentication.
	tampered := append([]byte(nil), blob...)
	tampered[len(tampered)-1] ^= 0x5a
	if code, out := runLoader(tampered); code == 0 || code == 42 {
		t.Fatalf("tampered stage1 accepted: code=%d output=%s", code, out)
	}
}
