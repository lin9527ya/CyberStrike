package backup

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cyberstrike/cyberstrike/internal/envelope"
	"github.com/cyberstrike/cyberstrike/internal/store"
)

func seedPlainDataDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	ctx := context.Background()
	db, err := store.Open(filepath.Join(dir, "teamserver.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO listeners (listener_id, name, kind, url, vrf_id, allowed_cidrs_json, status, created_at, updated_at)
VALUES ('listener-b1','lab','HTTP','http://127.0.0.1:8080','vrf-1','["127.0.0.0/8"]','ACTIVE',1,1)`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(dir, "server_key.json"), []byte(`{"server_id":"srv-b1"}`), 0o600)
	mustWrite(t, filepath.Join(dir, "operator.token"), []byte("tok-b1"), 0o600)
	mustWrite(t, filepath.Join(dir, "pki", "ca.pem"), []byte("pki-data"), 0o644)
	mustWrite(t, filepath.Join(dir, "blobs", "ab", "abcdef"), []byte("blob-payload"), 0o600)
	mustWrite(t, filepath.Join(dir, "blobs-staging", "partial.part"), []byte("staging-must-not-copy"), 0o600)
	return dir
}

func mustWrite(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatal(err)
	}
}

func queryListenerName(t *testing.T, dbPath string) string {
	t.Helper()
	db, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var name string
	if err := db.QueryRow(`SELECT name FROM listeners WHERE listener_id = 'listener-b1'`).Scan(&name); err != nil {
		t.Fatal(err)
	}
	return name
}

func TestCreateVerifyRestorePlainOnlineSnapshot(t *testing.T) {
	dir := seedPlainDataDir(t)
	// Keep a second connection open to prove online VACUUM INTO snapshot works.
	live, err := store.Open(filepath.Join(dir, "teamserver.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	out := filepath.Join(t.TempDir(), "backup.tar.gz")
	manifest, err := Create(CreateOptions{DataDir: dir, OutPath: out, Now: time.Unix(1700000000, 0).UTC()})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if manifest.FormatVersion != FormatVersion || manifest.Encrypted || !manifest.Online {
		t.Fatalf("manifest = %+v", manifest)
	}
	if len(manifest.Files) != 6 { // db, server_key, operator.token, pki/ca.pem, 2 blob path segments? see below
		// files: teamserver.db, server_key.json, operator.token, pki/ca.pem, blobs/ab/abcdef => 5
		if len(manifest.Files) != 5 {
			t.Fatalf("files = %d: %+v", len(manifest.Files), manifest.Files)
		}
	}
	var paths []string
	for _, f := range manifest.Files {
		paths = append(paths, f.Path)
		if strings.Contains(f.Path, "blobs-staging") || strings.Contains(f.Path, ".part") || strings.Contains(f.Path, ".wal") {
			t.Fatalf("unexpected staging/WAL file in manifest: %v", paths)
		}
		if len(f.SHA256) != 64 {
			t.Fatalf("bad sha for %s: %s", f.Path, f.SHA256)
		}
	}
	if !containsString(paths, "teamserver.db") || !containsString(paths, "pki/ca.pem") || !containsString(paths, "blobs/ab/abcdef") {
		t.Fatalf("manifest paths = %v", paths)
	}
	// Output archive exists and refuses overwrite unless Force.
	if _, err := Create(CreateOptions{DataDir: dir, OutPath: out}); err == nil {
		t.Fatal("Create overwrote existing archive without Force")
	}
	if _, err := Create(CreateOptions{DataDir: dir, OutPath: out, Force: true}); err != nil {
		t.Fatalf("Create Force: %v", err)
	}

	verify, err := Verify(out)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if verify.FileCount != len(manifest.Files) || verify.TotalBytes != manifest.TotalBytes {
		t.Fatalf("verify = %+v, manifest = %+v", verify, manifest)
	}

	restored := filepath.Join(t.TempDir(), "restored")
	res, err := Restore(RestoreOptions{ArchivePath: out, TargetDir: restored})
	if err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if res.FileCount != verify.FileCount {
		t.Fatalf("restore result = %+v", res)
	}
	if got := queryListenerName(t, filepath.Join(restored, "teamserver.db")); got != "lab" {
		t.Fatalf("restored listener name = %q", got)
	}
	if data, err := os.ReadFile(filepath.Join(restored, "pki", "ca.pem")); err != nil || string(data) != "pki-data" {
		t.Fatalf("restored pki = %q err=%v", data, err)
	}
	if data, err := os.ReadFile(filepath.Join(restored, "blobs", "ab", "abcdef")); err != nil || string(data) != "blob-payload" {
		t.Fatalf("restored blob = %q err=%v", data, err)
	}
	if _, err := os.Stat(filepath.Join(restored, "blobs-staging")); !os.IsNotExist(err) {
		t.Fatalf("staging dir should not be restored: %v", err)
	}
	// Existing non-empty target refused without Force; Force replaces it.
	mustWrite(t, filepath.Join(restored, "stale.txt"), []byte("stale"), 0o600)
	if _, err := Restore(RestoreOptions{ArchivePath: out, TargetDir: restored}); err == nil {
		t.Fatal("Restore overwrote non-empty target without Force")
	}
	if _, err := Restore(RestoreOptions{ArchivePath: out, TargetDir: restored, Force: true}); err != nil {
		t.Fatalf("Restore Force: %v", err)
	}
	if _, err := os.Stat(filepath.Join(restored, "stale.txt")); !os.IsNotExist(err) {
		t.Fatal("stale file survived forced restore")
	}
}

func TestVerifyDetectsTamperingAndUnsafePaths(t *testing.T) {
	dir := seedPlainDataDir(t)
	out := filepath.Join(t.TempDir(), "backup.tar.gz")
	if _, err := Create(CreateOptions{DataDir: dir, OutPath: out}); err != nil {
		t.Fatal(err)
	}
	// Flip one byte of a payload (blobs/ab/abcdef) while keeping manifest.
	tampered := filepath.Join(t.TempDir(), "tampered.tar.gz")
	rewriteArchive(t, out, tampered, func(entries map[string][]byte) {
		entries["blobs/ab/abcdef"] = []byte("blob-PAYLOAD") // same length, different hash
	})
	if _, err := Verify(tampered); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("tampered Verify err = %v", err)
	}
	if _, err := Restore(RestoreOptions{ArchivePath: tampered, TargetDir: filepath.Join(t.TempDir(), "r")}); err == nil {
		t.Fatal("Restore accepted tampered archive")
	}
	// Manifest with path traversal must be rejected even if hashes match.
	bad := filepath.Join(t.TempDir(), "traversal.tar.gz")
	writeRawArchive(t, bad, map[string][]byte{
		"manifest.json": []byte(`{"format_version":1,"created_at":"2026-01-01T00:00:00Z","files":[{"path":"../evil.txt","size":4,"sha256":"` + hashBytes([]byte("evil")) + `","mode":420}],"total_bytes":4}`),
		"../evil.txt":   []byte("evil"),
	})
	if _, err := Verify(bad); err == nil || !strings.Contains(err.Error(), "path traversal") {
		t.Fatalf("traversal Verify err = %v", err)
	}
	// Non-regular (symlink) entry is refused.
	symlinkArchive := filepath.Join(t.TempDir(), "symlink.tar.gz")
	writeSymlinkArchive(t, symlinkArchive, "link", "manifest.json")
	if _, err := Verify(symlinkArchive); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("symlink Verify err = %v", err)
	}
}

func TestEncryptedDatabaseOnlineSnapshotAndOfflineCopy(t *testing.T) {
	dir := t.TempDir()
	pass := []byte("test-backup-passphrase")
	envPath := filepath.Join(dir, "key_envelope.sealed")
	env, err := envelope.Create(envPath, pass)
	if err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(dir, "teamserver.db")
	db, closer, err := store.OpenEncrypted(dbPath, env.DBKey())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Migrate(context.Background(), db); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO listeners (listener_id, name, kind, url, vrf_id, allowed_cidrs_json, status, created_at, updated_at)
VALUES ('listener-enc','enc-lab','HTTP','http://127.0.0.1:8080','vrf-e','["127.0.0.0/8"]','ACTIVE',1,1)`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := closer(); err != nil {
		t.Fatal(err)
	}
	env.Destroy()
	mustWrite(t, filepath.Join(dir, "server_key.sealed"), []byte("sealed-key"), 0o600)

	// Without passphrase an online snapshot is refused.
	if _, err := Create(CreateOptions{DataDir: dir, OutPath: filepath.Join(t.TempDir(), "no-pass.tar.gz")}); err == nil {
		t.Fatal("encrypted online backup without passphrase succeeded")
	}
	// Online snapshot with passphrase writes an encrypted snapshot DB + sealed envelope.
	out := filepath.Join(t.TempDir(), "enc-online.tar.gz")
	m, err := Create(CreateOptions{DataDir: dir, OutPath: out, Passphrase: pass})
	if err != nil {
		t.Fatalf("encrypted Create: %v", err)
	}
	if !m.Encrypted || !m.Online {
		t.Fatalf("encrypted manifest = %+v", m)
	}
	if _, err := Verify(out); err != nil {
		t.Fatalf("verify encrypted: %v", err)
	}
	restored := filepath.Join(t.TempDir(), "restored-enc")
	if _, err := Restore(RestoreOptions{ArchivePath: out, TargetDir: restored}); err != nil {
		t.Fatalf("restore encrypted: %v", err)
	}
	env2, err := envelope.Open(filepath.Join(restored, "key_envelope.sealed"), pass)
	if err != nil {
		t.Fatalf("open restored envelope: %v", err)
	}
	defer env2.Destroy()
	rdb, rcloser, err := store.OpenEncrypted(filepath.Join(restored, "teamserver.db"), env2.DBKey())
	if err != nil {
		t.Fatalf("open restored encrypted DB: %v", err)
	}
	defer rcloser()
	var name string
	if err := rdb.QueryRow(`SELECT name FROM listeners WHERE listener_id='listener-enc'`).Scan(&name); err != nil || name != "enc-lab" {
		t.Fatalf("restored encrypted listener=%q err=%v", name, err)
	}
	_ = rdb.Close()

	// Offline raw copy works without passphrase and restores identically.
	offline := filepath.Join(t.TempDir(), "enc-offline.tar.gz")
	om, err := Create(CreateOptions{DataDir: dir, OutPath: offline, Offline: true})
	if err != nil {
		t.Fatalf("offline encrypted Create: %v", err)
	}
	if !om.Encrypted || om.Online {
		t.Fatalf("offline manifest = %+v", om)
	}
	restored2 := filepath.Join(t.TempDir(), "restored-offline")
	if _, err := Restore(RestoreOptions{ArchivePath: offline, TargetDir: restored2}); err != nil {
		t.Fatalf("restore offline: %v", err)
	}
	env3, err := envelope.Open(filepath.Join(restored2, "key_envelope.sealed"), pass)
	if err != nil {
		t.Fatal(err)
	}
	defer env3.Destroy()
	rdb3, rcloser3, err := store.OpenEncrypted(filepath.Join(restored2, "teamserver.db"), env3.DBKey())
	if err != nil {
		t.Fatal(err)
	}
	defer rcloser3()
	if err := rdb3.QueryRow(`SELECT name FROM listeners WHERE listener_id='listener-enc'`).Scan(&name); err != nil || name != "enc-lab" {
		t.Fatalf("offline restored listener=%q err=%v", name, err)
	}
	if err := rdb3.Close(); err != nil {
		t.Fatal(err)
	}
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

func hashBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func readArchiveEntries(t *testing.T, path string) map[string][]byte {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	out := map[string][]byte{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		out[hdr.Name] = data
	}
	return out
}

func writeRawArchive(t *testing.T, path string, entries map[string][]byte) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	// deterministic order: manifest first if present
	for i := 0; i < len(names); i++ {
		for j := i + 1; j < len(names); j++ {
			if names[j] < names[i] {
				names[i], names[j] = names[j], names[i]
			}
		}
	}
	if m, ok := entries["manifest.json"]; ok {
		writeOne(t, tw, "manifest.json", m)
	}
	for _, name := range names {
		if name == "manifest.json" {
			continue
		}
		writeOne(t, tw, name, entries[name])
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func writeOne(t *testing.T, tw *tar.Writer, name string, data []byte) {
	t.Helper()
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(data)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(data); err != nil {
		t.Fatal(err)
	}
}

func rewriteArchive(t *testing.T, in, out string, mutate func(map[string][]byte)) {
	t.Helper()
	entries := readArchiveEntries(t, in)
	mutate(entries)
	writeRawArchive(t, out, entries)
}

func writeSymlinkArchive(t *testing.T, out, linkName, target string) {
	t.Helper()
	f, err := os.Create(out)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	manifest := Manifest{FormatVersion: FormatVersion, CreatedAt: "2026-01-01T00:00:00Z", Files: []FileEntry{}}
	raw, _ := json.Marshal(manifest)
	writeOne(t, tw, "manifest.json", raw)
	if err := tw.WriteHeader(&tar.Header{Name: linkName, Linkname: target, Typeflag: tar.TypeSymlink, Mode: 0o777}); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestEncryptedDatabaseOnlineSnapshotWithUnlockedDBKey(t *testing.T) {
	dir := t.TempDir()
	pass := []byte("backup-inproc-passphrase")
	envPath := filepath.Join(dir, "key_envelope.sealed")
	env, err := envelope.Create(envPath, pass)
	if err != nil {
		t.Fatal(err)
	}
	defer env.Destroy()
	dbPath := filepath.Join(dir, "teamserver.db")
	db, closer, err := store.OpenEncrypted(dbPath, env.DBKey())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Migrate(context.Background(), db); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO listeners (listener_id, name, kind, url, vrf_id, allowed_cidrs_json, status, created_at, updated_at)
VALUES ('listener-inproc','inproc-lab','HTTP','http://127.0.0.1:8080','vrf-i','["127.0.0.0/8"]','ACTIVE',1,1)`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := closer(); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "inproc.tar.gz")
	m, err := Create(CreateOptions{DataDir: dir, OutPath: out, DBKey: env.DBKey()})
	if err != nil {
		t.Fatalf("Create with unlocked DBKey: %v", err)
	}
	if !m.Encrypted || !m.Online {
		t.Fatalf("manifest = %+v", m)
	}
	if _, err := Verify(out); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	restored := filepath.Join(t.TempDir(), "restored")
	if _, err := Restore(RestoreOptions{ArchivePath: out, TargetDir: restored}); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	renv, err := envelope.Open(filepath.Join(restored, "key_envelope.sealed"), pass)
	if err != nil {
		t.Fatal(err)
	}
	defer renv.Destroy()
	rdb, rcloser, err := store.OpenEncrypted(filepath.Join(restored, "teamserver.db"), renv.DBKey())
	if err != nil {
		t.Fatal(err)
	}
	defer rcloser()
	var name string
	if err := rdb.QueryRow(`SELECT name FROM listeners WHERE listener_id='listener-inproc'`).Scan(&name); err != nil || name != "inproc-lab" {
		t.Fatalf("restored listener=%q err=%v", name, err)
	}
	_ = rdb.Close()
	// Bad key length is rejected explicitly.
	if _, err := Create(CreateOptions{DataDir: dir, OutPath: filepath.Join(t.TempDir(), "bad.tar.gz"), DBKey: []byte("short")}); err == nil {
		t.Fatal("short DBKey accepted")
	}
}
