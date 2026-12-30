package server

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/cyberstrike/cyberstrike/internal/backup"
)

const (
	defaultBackupRetention = 7
	backupFilePrefix       = "teamserver-"
	backupFileSuffix       = ".tar.gz"
)

// createScheduledBackup writes one hashed backup archive into cfg.BackupDir
// and prunes older archives beyond cfg.BackupRetention. Plaintext databases
// use an online VACUUM INTO snapshot; encrypted data directories reuse the
// Teamserver's unlocked DB DEK so the passphrase file is not read again.
func (a *App) createScheduledBackup(now time.Time) (string, error) {
	if a == nil {
		return "", errors.New("backup: app unavailable")
	}
	outDir := strings.TrimSpace(a.cfg.BackupDir)
	if outDir == "" {
		return "", errors.New("backup: scheduled backup directory not configured")
	}
	dataDir := strings.TrimSpace(a.cfg.DataDir)
	if dataDir == "" {
		return "", errors.New("backup: data directory not configured")
	}
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return "", fmt.Errorf("backup: create backup dir: %w", err)
	}
	base := fmt.Sprintf("%s%s%s", backupFilePrefix, now.UTC().Format("20060102-150405"), backupFileSuffix)
	outPath := filepath.Join(outDir, base)
	for i := 1; ; i++ {
		if _, err := os.Stat(outPath); errors.Is(err, os.ErrNotExist) {
			break
		}
		trimmed := strings.TrimSuffix(base, backupFileSuffix)
		outPath = filepath.Join(outDir, fmt.Sprintf("%s-%d%s", trimmed, i, backupFileSuffix))
	}
	opts := backup.CreateOptions{DataDir: dataDir, OutPath: outPath, Now: now}
	if a.envelopeEncrypted && a.envelope != nil {
		opts.DBKey = a.envelope.DBKey()
	}
	if _, err := backup.Create(opts); err != nil {
		return "", err
	}
	retention := a.cfg.BackupRetention
	if retention <= 0 {
		retention = defaultBackupRetention
	}
	removed, pruneErr := pruneScheduledBackups(outDir, retention)
	if pruneErr != nil && a.logger != nil {
		a.logger.Warn("prune scheduled backups failed", "dir", outDir, "err", pruneErr)
	}
	if a.logger != nil {
		a.logger.Info("scheduled backup created", "path", outPath, "pruned", removed, "retention", retention)
	}
	return outPath, nil
}

// pruneScheduledBackups retains the newest keep archives matching
// teamserver-*.tar.gz by modification time (name breaks ties) and deletes the
// rest. Only files created by the scheduler pattern are touched.
func pruneScheduledBackups(dir string, keep int) (int, error) {
	if keep <= 0 {
		return 0, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, err
	}
	type candidate struct {
		name    string
		modTime time.Time
	}
	var candidates []candidate
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasPrefix(name, backupFilePrefix) || !strings.HasSuffix(name, backupFileSuffix) {
			continue
		}
		info, ierr := entry.Info()
		if ierr != nil {
			continue
		}
		candidates = append(candidates, candidate{name: name, modTime: info.ModTime()})
	}
	if len(candidates) <= keep {
		return 0, nil
	}
	sort.Slice(candidates, func(i, j int) bool {
		if !candidates[i].modTime.Equal(candidates[j].modTime) {
			return candidates[i].modTime.After(candidates[j].modTime)
		}
		return candidates[i].name > candidates[j].name
	})
	removed := 0
	var firstErr error
	for _, c := range candidates[keep:] {
		if err := os.Remove(filepath.Join(dir, c.name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		removed++
	}
	return removed, firstErr
}

// runBackupScheduler periodically snapshots the data directory until ctx is
// cancelled. With no BackupDir configured it closes done immediately.
func runBackupScheduler(ctx context.Context, app *App, interval time.Duration, done chan struct{}) {
	defer close(done)
	if app == nil || strings.TrimSpace(app.cfg.BackupDir) == "" || interval <= 0 {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := app.createScheduledBackup(time.Now().UTC()); err != nil && app.logger != nil {
				app.logger.Error("scheduled backup failed", "dir", app.cfg.BackupDir, "err", err)
			}
		}
	}
}
