// Package store owns the embedded SQLite schema and the single-writer
// migration path used by the teamserver.
package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver
	"modernc.org/sqlite/vfs/xts"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

type migration struct {
	version int
	name    string
	sql     string
}

// Open opens the teamserver database with the pragmas required by the
// single-writer design. V1 keeps one writer connection; read pools can be
// added later without changing the migration contract.
func Open(dbPath string) (*sql.DB, error) {
	if strings.TrimSpace(dbPath) == "" {
		return nil, errors.New("store: empty database path")
	}
	return openAt(dbPath, dbPath, []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA foreign_keys=ON;",
		"PRAGMA busy_timeout=5000;",
	})
}

// OpenEncrypted opens the database through the modernc XTS-AES-256 VFS. The
// key must be 32 bytes. The returned closer unregisters the VFS and must be
// called after closing the database. XTS does not support WAL, so encrypted
// databases use a rollback journal with synchronous=FULL.
func OpenEncrypted(dbPath string, key []byte) (*sql.DB, func() error, error) {
	if strings.TrimSpace(dbPath) == "" {
		return nil, nil, errors.New("store: empty database path")
	}
	if len(key) != xts.KeySize {
		return nil, nil, fmt.Errorf("store: encryption key must be %d bytes", xts.KeySize)
	}
	abs, err := filepath.Abs(dbPath)
	if err != nil {
		return nil, nil, err
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0o700); err != nil {
		return nil, nil, err
	}
	vfsName, closer, err := xts.Register("", key)
	if err != nil {
		return nil, nil, fmt.Errorf("store: register encrypted VFS: %w", err)
	}
	dsnPath := filepath.ToSlash(abs)
	if !strings.HasPrefix(dsnPath, "/") {
		// Windows drive paths (C:/...) must be rooted in a file URI as
		// file:///C:/...; otherwise C: is parsed as a URI authority.
		dsnPath = "/" + dsnPath
	}
	u := &url.URL{Scheme: "file", Path: dsnPath}
	q := u.Query()
	q.Set("vfs", vfsName)
	u.RawQuery = q.Encode()
	db, err := openAt(dbPath, u.String(), []string{
		"PRAGMA journal_mode=DELETE;",
		"PRAGMA synchronous=FULL;",
		"PRAGMA temp_store=MEMORY;",
		"PRAGMA foreign_keys=ON;",
		"PRAGMA busy_timeout=5000;",
	})
	if err != nil {
		_ = closer.Close()
		return nil, nil, err
	}
	return db, closer.Close, nil
}

func openAt(dbPath, dsn string, pragmas []string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("store: open %s: %w", dbPath, err)
	}
	db.SetMaxOpenConns(1)
	for _, pragma := range pragmas {
		if _, err := db.Exec(pragma); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("store: %s: %w", pragma, err)
		}
	}
	return db, nil
}

// Migrate applies every embedded migration newer than schema_migrations, in
// version order, one transaction each. It is safe to call repeatedly.
func Migrate(ctx context.Context, db *sql.DB) error {
	if db == nil {
		return errors.New("store: nil db")
	}
	if _, err := db.ExecContext(ctx, `
CREATE TABLE IF NOT EXISTS schema_migrations (
    version    INTEGER PRIMARY KEY,
    name       TEXT NOT NULL,
    applied_at INTEGER NOT NULL
);`); err != nil {
		return fmt.Errorf("store: create schema_migrations: %w", err)
	}
	migrations, err := loadMigrations()
	if err != nil {
		return err
	}
	for _, m := range migrations {
		var applied int
		if err := db.QueryRowContext(ctx,
			`SELECT COUNT(1) FROM schema_migrations WHERE version = ?`, m.version,
		).Scan(&applied); err != nil {
			return fmt.Errorf("store: check migration %04d: %w", m.version, err)
		}
		if applied > 0 {
			continue
		}
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("store: begin migration %04d: %w", m.version, err)
		}
		if _, err := tx.ExecContext(ctx, m.sql); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("store: apply migration %04d (%s): %w", m.version, m.name, err)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)`,
			m.version, m.name, time.Now().UTC().UnixMilli(),
		); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("store: record migration %04d: %w", m.version, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("store: commit migration %04d: %w", m.version, err)
		}
	}
	return nil
}

func loadMigrations() ([]migration, error) {
	files, err := fs.Glob(migrationFS, "migrations/*.sql")
	if err != nil {
		return nil, fmt.Errorf("store: list migrations: %w", err)
	}
	sort.Strings(files)
	seen := make(map[int]string, len(files))
	out := make([]migration, 0, len(files))
	for _, file := range files {
		base := path.Base(file)
		stem := strings.TrimSuffix(base, ".sql")
		parts := strings.SplitN(stem, "_", 2)
		if len(parts) != 2 || parts[1] == "" {
			return nil, fmt.Errorf("store: migration %q must be named NNNN_name.sql", base)
		}
		version, err := strconv.Atoi(parts[0])
		if err != nil || version <= 0 {
			return nil, fmt.Errorf("store: migration %q has invalid version", base)
		}
		if prev, ok := seen[version]; ok {
			return nil, fmt.Errorf("store: duplicate migration version %d (%s, %s)", version, prev, base)
		}
		seen[version] = base
		body, err := migrationFS.ReadFile(file)
		if err != nil {
			return nil, fmt.Errorf("store: read migration %q: %w", base, err)
		}
		out = append(out, migration{version: version, name: parts[1], sql: string(body)})
	}
	return out, nil
}
