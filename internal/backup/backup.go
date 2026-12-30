// Package backup implements consistent data-directory backups and verified
// restores for CyberStrike Teamserver instances. It snapshots SQLite via
// VACUUM INTO (including XTS-encrypted databases when the envelope passphrase
// is supplied), captures key material/PKI/blob stores, and writes a hashed
// manifest inside a gzip-compressed tar archive.
package backup

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/cyberstrike/cyberstrike/internal/envelope"
	"github.com/cyberstrike/cyberstrike/internal/store"
)

const (
	FormatVersion = 1
	manifestName  = "manifest.json"
	maxManifest   = 4 << 20 // 4 MiB
)

// FileEntry describes one regular file stored in the archive.
type FileEntry struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
	Mode   uint32 `json:"mode"`
}

// Manifest is the signed-by-hash inventory embedded in every backup.
type Manifest struct {
	FormatVersion int         `json:"format_version"`
	CreatedAt     string      `json:"created_at"`
	ToolVersion   string      `json:"tool_version"`
	Encrypted     bool        `json:"encrypted"`
	Online        bool        `json:"online_snapshot"`
	Files         []FileEntry `json:"files"`
	TotalBytes    int64       `json:"total_bytes"`
}

// CreateOptions controls Create.
type CreateOptions struct {
	DataDir    string
	OutPath    string
	Passphrase []byte
	// DBKey optionally supplies an already-unlocked envelope DB DEK (32 bytes)
	// so an in-process Teamserver can take an online encrypted snapshot without
	// re-reading the passphrase file. It is only used when key_envelope.sealed
	// exists and must not be logged or retained by callers.
	DBKey   []byte
	Offline bool
	Force   bool
	Now     time.Time
}

// RestoreOptions controls Restore.
type RestoreOptions struct {
	ArchivePath string
	TargetDir   string
	Force       bool
}

// VerifyResult summarizes a verified archive.
type VerifyResult struct {
	Manifest   Manifest
	FileCount  int
	TotalBytes int64
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func safeArchivePath(name string) (string, error) {
	if name == "" {
		return "", errors.New("backup: empty archive path")
	}
	if strings.ContainsAny(name, "\\\x00") {
		return "", fmt.Errorf("backup: unsafe archive path %q", name)
	}
	if strings.HasPrefix(name, "/") {
		return "", fmt.Errorf("backup: absolute archive path %q", name)
	}
	clean := filepath.ToSlash(filepath.Clean(name))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(clean, "/../") {
		return "", fmt.Errorf("backup: path traversal in %q", name)
	}
	parts := strings.Split(clean, "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." || strings.Contains(part, ":") {
			return "", fmt.Errorf("backup: unsafe archive path %q", name)
		}
	}
	return clean, nil
}

func stageDatabase(stageDir, dataDir string, passphrase, dbKey []byte, offline bool) (encrypted bool, online bool, err error) {
	dbPath := filepath.Join(dataDir, "teamserver.db")
	st, statErr := os.Stat(dbPath)
	if statErr != nil {
		return false, false, fmt.Errorf("backup: teamserver.db not found in %s: %w", dataDir, statErr)
	}
	if st.IsDir() {
		return false, false, errors.New("backup: teamserver.db is a directory")
	}
	envPath := filepath.Join(dataDir, "key_envelope.sealed")
	_, envErr := os.Stat(envPath)
	hasEnvelope := envErr == nil
	dest := filepath.Join(stageDir, "teamserver.db")
	if len(dbKey) > 0 && len(dbKey) != 32 {
		return hasEnvelope, false, errors.New("backup: DBKey must be 32 bytes")
	}
	if hasEnvelope && len(passphrase) == 0 && len(dbKey) == 0 {
		if !offline {
			return true, false, errors.New("backup: encrypted data directory needs --passphrase-file for an online snapshot, or --offline while Teamserver is stopped")
		}
		if err := copyFileExact(dbPath, dest, 0o600); err != nil {
			return true, false, fmt.Errorf("backup: copy encrypted database: %w", err)
		}
		return true, false, nil
	}
	ctx := context.Background()
	if hasEnvelope {
		key := dbKey
		if len(key) == 0 {
			env, err := envelope.Open(envPath, passphrase)
			if err != nil {
				return true, false, fmt.Errorf("backup: open key envelope: %w", err)
			}
			defer env.Destroy()
			key = env.DBKey()
		}
		db, closer, err := store.OpenEncrypted(dbPath, key)
		if err != nil {
			return true, false, fmt.Errorf("backup: open encrypted database: %w", err)
		}
		if _, err := db.ExecContext(ctx, `VACUUM INTO ?`, dest); err != nil {
			_ = db.Close()
			_ = closer()
			return true, false, fmt.Errorf("backup: vacuum encrypted database: %w", err)
		}
		if err := db.Close(); err != nil {
			_ = closer()
			return true, false, err
		}
		if err := closer(); err != nil {
			return true, false, err
		}
		_ = os.Chmod(dest, 0o600)
		return true, true, nil
	}
	db, err := store.Open(dbPath)
	if err != nil {
		return false, false, fmt.Errorf("backup: open database: %w", err)
	}
	if _, err := db.ExecContext(ctx, `VACUUM INTO ?`, dest); err != nil {
		_ = db.Close()
		return false, false, fmt.Errorf("backup: vacuum database: %w", err)
	}
	if err := db.Close(); err != nil {
		return false, false, err
	}
	_ = os.Chmod(dest, 0o600)
	return false, true, nil
}

func copyFileExact(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, cpErr := io.Copy(out, in)
	closeErr := out.Close()
	if cpErr != nil {
		return cpErr
	}
	return closeErr
}

func copyRegularFile(src, dst string) error {
	info, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("backup: refusing non-regular file %s", src)
	}
	mode := info.Mode().Perm()
	if mode == 0 {
		mode = 0o600
	}
	if err := copyFileExact(src, dst, mode); err != nil {
		return err
	}
	return os.Chmod(dst, mode)
}

func stageTree(stageDir, dataDir, rel string, skipPart bool) error {
	root := filepath.Join(dataDir, rel)
	info, err := os.Stat(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("backup: %s is not a directory", rel)
	}
	return filepath.WalkDir(root, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == root {
			return nil
		}
		sub, relErr := filepath.Rel(dataDir, path)
		if relErr != nil {
			return relErr
		}
		sub = filepath.ToSlash(sub)
		if d.IsDir() {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("backup: refusing symlink in data directory: %s", sub)
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("backup: refusing special file in data directory: %s", sub)
		}
		if skipPart && (strings.HasSuffix(strings.ToLower(sub), ".part") || strings.HasSuffix(strings.ToLower(sub), ".tmp")) {
			return nil
		}
		return copyRegularFile(path, filepath.Join(stageDir, filepath.FromSlash(sub)))
	})
}

func stageDirectory(dataDir, stageDir string, passphrase, dbKey []byte, offline bool) (encrypted, online bool, err error) {
	encrypted, online, err = stageDatabase(stageDir, dataDir, passphrase, dbKey, offline)
	if err != nil {
		return false, false, err
	}
	for _, name := range []string{
		"key_envelope.sealed", "server_key.json", "server_key.sealed",
		"operator.token", "operator.token.sealed",
	} {
		src := filepath.Join(dataDir, name)
		info, statErr := os.Lstat(src)
		if errors.Is(statErr, os.ErrNotExist) {
			continue
		}
		if statErr != nil {
			return false, false, statErr
		}
		if !info.Mode().IsRegular() {
			return false, false, fmt.Errorf("backup: %s is not a regular file", name)
		}
		if err := copyRegularFile(src, filepath.Join(stageDir, name)); err != nil {
			return false, false, err
		}
	}
	for _, dir := range []string{"pki", "blobs"} {
		if err := stageTree(stageDir, dataDir, dir, false); err != nil {
			return false, false, err
		}
	}
	// Staging files are intentionally excluded: only committed DB rows/blobs
	// belong to a backup.
	return encrypted, online, nil
}

func buildManifest(stageDir string, encrypted, online bool, now time.Time) (Manifest, error) {
	manifest := Manifest{
		FormatVersion: FormatVersion,
		CreatedAt:     now.UTC().Format(time.RFC3339),
		ToolVersion:   "0.1.0-m11",
		Encrypted:     encrypted,
		Online:        online,
		Files:         []FileEntry{},
	}
	err := filepath.WalkDir(stageDir, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == stageDir {
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("backup: staging contains non-regular file %s", path)
		}
		rel, err := filepath.Rel(stageDir, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		h := sha256.New()
		n, cpErr := io.Copy(h, f)
		_ = f.Close()
		if cpErr != nil {
			return cpErr
		}
		mode := uint32(info.Mode().Perm())
		if mode == 0 {
			mode = 0o600
		}
		manifest.Files = append(manifest.Files, FileEntry{
			Path: rel, Size: n, SHA256: hex.EncodeToString(h.Sum(nil)), Mode: mode,
		})
		manifest.TotalBytes += n
		return nil
	})
	if err != nil {
		return Manifest{}, err
	}
	sort.Slice(manifest.Files, func(i, j int) bool { return manifest.Files[i].Path < manifest.Files[j].Path })
	return manifest, nil
}

// Create stages and archives one data directory. Plaintext SQLite databases
// are always snapshotted online via VACUUM INTO; encrypted databases require
// either the envelope passphrase or an explicit --offline raw copy.
func Create(opts CreateOptions) (*Manifest, error) {
	if strings.TrimSpace(opts.DataDir) == "" || strings.TrimSpace(opts.OutPath) == "" {
		return nil, errors.New("backup: data-dir and out are required")
	}
	dataDir, err := filepath.Abs(opts.DataDir)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(dataDir)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("backup: data-dir %s is not a directory", dataDir)
	}
	outPath, err := filepath.Abs(opts.OutPath)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(outPath); err == nil && !opts.Force {
		return nil, fmt.Errorf("backup: output %s already exists (use --force to replace)", outPath)
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0o700); err != nil {
		return nil, err
	}
	stageDir, err := os.MkdirTemp("", "cs-backup-stage-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(stageDir)
	encrypted, online, err := stageDirectory(dataDir, stageDir, opts.Passphrase, opts.DBKey, opts.Offline)
	if err != nil {
		return nil, err
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	manifest, err := buildManifest(stageDir, encrypted, online, now)
	if err != nil {
		return nil, err
	}
	manifestRaw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, err
	}
	tmpOut := outPath + ".tmp"
	_ = os.Remove(tmpOut)
	out, err := os.OpenFile(tmpOut, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	cleanup := true
	defer func() {
		_ = out.Close()
		if cleanup {
			_ = os.Remove(tmpOut)
		}
	}()
	gz := gzip.NewWriter(out)
	tw := tar.NewWriter(gz)
	writeEntry := func(name string, mode os.FileMode, size int64, r io.Reader) error {
		hdr := &tar.Header{Name: name, Mode: int64(mode.Perm()), Size: size, ModTime: now.UTC(), Typeflag: tar.TypeReg}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if r != nil {
			if _, err := io.Copy(tw, r); err != nil {
				return err
			}
		}
		return nil
	}
	if err := writeEntry(manifestName, 0o600, int64(len(manifestRaw)), strings.NewReader(string(manifestRaw))); err != nil {
		return nil, err
	}
	for _, entry := range manifest.Files {
		path := filepath.Join(stageDir, filepath.FromSlash(entry.Path))
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		err = writeEntry(entry.Path, os.FileMode(entry.Mode), entry.Size, f)
		_ = f.Close()
		if err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	if err := out.Sync(); err != nil {
		return nil, err
	}
	if err := out.Close(); err != nil {
		return nil, err
	}
	if err := os.Rename(tmpOut, outPath); err != nil {
		return nil, err
	}
	cleanup = false
	_ = os.Chmod(outPath, 0o600)
	return &manifest, nil
}

type archiveHashes struct {
	manifest *Manifest
	files    map[string]FileEntry
}

func scanArchive(archivePath string) (*archiveHashes, error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, fmt.Errorf("backup: open gzip: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	out := &archiveHashes{files: map[string]FileEntry{}}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("backup: read archive: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			return nil, fmt.Errorf("backup: archive entry %q is not a regular file", hdr.Name)
		}
		if hdr.Size < 0 {
			return nil, fmt.Errorf("backup: archive entry %q has negative size", hdr.Name)
		}
		if hdr.Name == manifestName {
			if out.manifest != nil {
				return nil, errors.New("backup: duplicate manifest.json")
			}
			if hdr.Size > maxManifest {
				return nil, errors.New("backup: manifest too large")
			}
			raw, err := io.ReadAll(io.LimitReader(tr, maxManifest+1))
			if err != nil {
				return nil, err
			}
			var m Manifest
			if err := json.Unmarshal(raw, &m); err != nil {
				return nil, fmt.Errorf("backup: parse manifest: %w", err)
			}
			out.manifest = &m
			continue
		}
		name, err := safeArchivePath(hdr.Name)
		if err != nil {
			return nil, err
		}
		if _, dup := out.files[name]; dup {
			return nil, fmt.Errorf("backup: duplicate archive entry %q", name)
		}
		h := sha256.New()
		n, err := io.Copy(h, tr)
		if err != nil {
			return nil, fmt.Errorf("backup: hash %s: %w", name, err)
		}
		if n != hdr.Size {
			return nil, fmt.Errorf("backup: truncated entry %s", name)
		}
		mode := uint32(hdr.Mode) & 0o777
		if mode == 0 {
			mode = 0o600
		}
		out.files[name] = FileEntry{Path: name, Size: n, SHA256: hex.EncodeToString(h.Sum(nil)), Mode: mode}
	}
	if out.manifest == nil {
		return nil, errors.New("backup: archive has no manifest.json")
	}
	return out, nil
}

func verifyArchiveHashes(scanned *archiveHashes) (*VerifyResult, error) {
	m := scanned.manifest
	if m.FormatVersion != FormatVersion {
		return nil, fmt.Errorf("backup: unsupported format_version %d", m.FormatVersion)
	}
	if len(m.Files) == 0 {
		return nil, errors.New("backup: manifest lists no files")
	}
	expected := map[string]FileEntry{}
	var total int64
	for _, entry := range m.Files {
		clean, err := safeArchivePath(entry.Path)
		if err != nil {
			return nil, err
		}
		if clean != entry.Path {
			return nil, fmt.Errorf("backup: manifest path %q is not canonical", entry.Path)
		}
		if _, dup := expected[clean]; dup {
			return nil, fmt.Errorf("backup: duplicate manifest entry %q", clean)
		}
		if len(entry.SHA256) != 64 {
			return nil, fmt.Errorf("backup: manifest entry %q has invalid sha256", clean)
		}
		expected[clean] = entry
		total += entry.Size
	}
	if total != m.TotalBytes {
		return nil, fmt.Errorf("backup: manifest total_bytes %d does not match file sum %d", m.TotalBytes, total)
	}
	if len(scanned.files) != len(expected) {
		return nil, fmt.Errorf("backup: archive has %d payload files, manifest lists %d", len(scanned.files), len(expected))
	}
	for path, want := range expected {
		got, ok := scanned.files[path]
		if !ok {
			return nil, fmt.Errorf("backup: archive missing file %q", path)
		}
		if got.Size != want.Size || got.SHA256 != want.SHA256 {
			return nil, fmt.Errorf("backup: checksum mismatch for %q", path)
		}
	}
	return &VerifyResult{Manifest: *m, FileCount: len(expected), TotalBytes: total}, nil
}

// Verify reads the archive and validates the manifest, entry names, sizes and
// SHA-256 digests without extracting anything.
func Verify(archivePath string) (*VerifyResult, error) {
	scanned, err := scanArchive(archivePath)
	if err != nil {
		return nil, err
	}
	return verifyArchiveHashes(scanned)
}

func extractArchive(archivePath, stagingDir string, manifest Manifest) error {
	expected := map[string]FileEntry{}
	for _, entry := range manifest.Files {
		expected[entry.Path] = entry
	}
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	seen := 0
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if hdr.Name == manifestName {
			continue
		}
		name, err := safeArchivePath(hdr.Name)
		if err != nil {
			return err
		}
		want, ok := expected[name]
		if !ok {
			return fmt.Errorf("backup: unexpected archive entry %q", name)
		}
		dest := filepath.Join(stagingDir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
			return err
		}
		mode := os.FileMode(want.Mode).Perm()
		if mode == 0 {
			mode = 0o600
		}
		out, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_EXCL, mode)
		if err != nil {
			return err
		}
		h := sha256.New()
		n, cpErr := io.Copy(io.MultiWriter(out, h), tr)
		closeErr := out.Close()
		if cpErr != nil {
			return cpErr
		}
		if closeErr != nil {
			return closeErr
		}
		if n != want.Size || hex.EncodeToString(h.Sum(nil)) != want.SHA256 {
			return fmt.Errorf("backup: extracted file %q failed verification", name)
		}
		if err := os.Chmod(dest, mode); err != nil {
			return err
		}
		seen++
	}
	if seen != len(expected) {
		return fmt.Errorf("backup: extracted %d files, expected %d", seen, len(expected))
	}
	return nil
}

// Restore verifies and extracts a backup into TargetDir. Existing non-empty
// targets are refused unless Force is set; extraction happens in a staging
// directory and is only renamed into place after full verification.
func Restore(opts RestoreOptions) (*VerifyResult, error) {
	if strings.TrimSpace(opts.ArchivePath) == "" || strings.TrimSpace(opts.TargetDir) == "" {
		return nil, errors.New("backup: archive path and target directory are required")
	}
	archivePath, err := filepath.Abs(opts.ArchivePath)
	if err != nil {
		return nil, err
	}
	res, err := Verify(archivePath)
	if err != nil {
		return nil, err
	}
	target, err := filepath.Abs(opts.TargetDir)
	if err != nil {
		return nil, err
	}
	if target == string(filepath.Separator) || target == filepath.VolumeName(target)+string(filepath.Separator) {
		return nil, errors.New("backup: refusing to restore into a filesystem root")
	}
	if info, statErr := os.Stat(target); statErr == nil {
		if !info.IsDir() {
			return nil, fmt.Errorf("backup: target %s exists and is not a directory", target)
		}
		entries, rerr := os.ReadDir(target)
		if rerr != nil {
			return nil, rerr
		}
		if len(entries) > 0 && !opts.Force {
			return nil, fmt.Errorf("backup: target %s is not empty (use --force to replace it)", target)
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return nil, statErr
	}
	parent := filepath.Dir(target)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return nil, err
	}
	staging, err := os.MkdirTemp(parent, ".cs-restore-*")
	if err != nil {
		return nil, err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(staging)
		}
	}()
	if err := extractArchive(archivePath, staging, res.Manifest); err != nil {
		return nil, err
	}
	if _, err := os.Stat(target); err == nil {
		if err := os.RemoveAll(target); err != nil {
			return nil, err
		}
	}
	if err := os.Rename(staging, target); err != nil {
		return nil, fmt.Errorf("backup: move restored directory into place: %w", err)
	}
	cleanup = false
	return res, nil
}
