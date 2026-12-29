package main

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/cyberstrike/cyberstrike/internal/backup"
	"github.com/cyberstrike/cyberstrike/internal/envelope"
)

var backupCmd = &cobra.Command{
	Use:   "backup",
	Short: "Create, verify and restore consistent Teamserver data-directory backups",
}

var backupCreateFlags struct {
	dataDir  string
	out      string
	passFile string
	offline  bool
	force    bool
}

var backupCreateCmd = &cobra.Command{
	Use:   "create --data-dir <dir> --out <backup.tar.gz>",
	Short: "Snapshot SQLite, key material, PKI and blob stores into a hashed archive",
	Long: `Creates a gzip-compressed tar archive with a SHA-256 manifest. Plaintext
databases are snapshotted online through SQLite VACUUM INTO; encrypted data
directories need --passphrase-file for an online snapshot, or --offline while
Teamserver is stopped. The archive contains sealed key material and must be
stored with restrictive permissions.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		if strings.TrimSpace(backupCreateFlags.dataDir) == "" || strings.TrimSpace(backupCreateFlags.out) == "" {
			return errors.New("--data-dir and --out are required")
		}
		var pass []byte
		if strings.TrimSpace(backupCreateFlags.passFile) != "" {
			raw, err := envelope.ReadPassphraseFile(backupCreateFlags.passFile)
			if err != nil {
				return err
			}
			pass = raw
			defer clear(pass)
		}
		manifest, err := backup.Create(backup.CreateOptions{
			DataDir: backupCreateFlags.dataDir, OutPath: backupCreateFlags.out,
			Passphrase: pass, Offline: backupCreateFlags.offline, Force: backupCreateFlags.force,
		})
		if err != nil {
			return err
		}
		fmt.Printf("backup created: %s\n", backupCreateFlags.out)
		printBackupManifest(*manifest)
		return nil
	},
}

var backupVerifyFlags struct{ in string }

var backupVerifyCmd = &cobra.Command{
	Use:   "verify --in <backup.tar.gz>",
	Short: "Verify archive structure, manifest paths and every SHA-256 digest",
	RunE: func(cmd *cobra.Command, args []string) error {
		if strings.TrimSpace(backupVerifyFlags.in) == "" {
			return errors.New("--in is required")
		}
		res, err := backup.Verify(backupVerifyFlags.in)
		if err != nil {
			return err
		}
		fmt.Printf("backup verified: %s (%d files, %d bytes)\n", backupVerifyFlags.in, res.FileCount, res.TotalBytes)
		printBackupManifest(res.Manifest)
		return nil
	},
}

var backupRestoreFlags struct {
	in    string
	into  string
	force bool
}

var backupRestoreCmd = &cobra.Command{
	Use:   "restore --in <backup.tar.gz> --into <dir>",
	Short: "Verify and restore a backup into an empty or new data directory",
	RunE: func(cmd *cobra.Command, args []string) error {
		if strings.TrimSpace(backupRestoreFlags.in) == "" || strings.TrimSpace(backupRestoreFlags.into) == "" {
			return errors.New("--in and --into are required")
		}
		res, err := backup.Restore(backup.RestoreOptions{
			ArchivePath: backupRestoreFlags.in, TargetDir: backupRestoreFlags.into, Force: backupRestoreFlags.force,
		})
		if err != nil {
			return err
		}
		fmt.Printf("backup restored to %s (%d files, %d bytes)\n", backupRestoreFlags.into, res.FileCount, res.TotalBytes)
		printBackupManifest(res.Manifest)
		fmt.Println("next: start Teamserver with --data-dir pointing at the restored directory; keep key material protected")
		return nil
	},
}

func printBackupManifest(m backup.Manifest) {
	created := m.CreatedAt
	if ts, err := time.Parse(time.RFC3339, m.CreatedAt); err == nil {
		created = ts.UTC().Format(time.RFC3339)
	}
	fmt.Printf("  format=%d created=%s encrypted=%v online=%v files=%d bytes=%d\n",
		m.FormatVersion, created, m.Encrypted, m.Online, len(m.Files), m.TotalBytes)
	for _, f := range m.Files {
		fmt.Printf("  %s  %d bytes  %s\n", f.SHA256[:12], f.Size, f.Path)
	}
}

func init() {
	rootCmd.AddCommand(backupCmd)
	backupCmd.AddCommand(backupCreateCmd, backupVerifyCmd, backupRestoreCmd)
	backupCreateCmd.Flags().StringVar(&backupCreateFlags.dataDir, "data-dir", "", "Teamserver data directory")
	backupCreateCmd.Flags().StringVar(&backupCreateFlags.out, "out", "", "backup archive output path (.tar.gz)")
	backupCreateCmd.Flags().StringVar(&backupCreateFlags.passFile, "passphrase-file", "", "envelope passphrase file for an online encrypted-DB snapshot")
	backupCreateCmd.Flags().BoolVar(&backupCreateFlags.offline, "offline", false, "allow raw copy of an encrypted DB while Teamserver is stopped")
	backupCreateCmd.Flags().BoolVar(&backupCreateFlags.force, "force", false, "overwrite an existing output archive")
	backupVerifyCmd.Flags().StringVar(&backupVerifyFlags.in, "in", "", "backup archive path")
	backupRestoreCmd.Flags().StringVar(&backupRestoreFlags.in, "in", "", "backup archive path")
	backupRestoreCmd.Flags().StringVar(&backupRestoreFlags.into, "into", "", "target data directory (new or empty)")
	backupRestoreCmd.Flags().BoolVar(&backupRestoreFlags.force, "force", false, "replace an existing non-empty target directory after verification")
}
