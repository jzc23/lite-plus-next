package db

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

func createSymlinkOrSkip(t *testing.T, target, linkPath string) {
	t.Helper()
	if err := os.Symlink(target, linkPath); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlink creation unavailable on Windows without privilege: %v", err)
		}
		t.Fatalf("create symlink %s -> %s: %v", linkPath, target, err)
	}
}

func TestLoadExistingMasterKey(t *testing.T) {
	key := make([]byte, crypto.MasterKeyLen)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("rand key: %v", err)
	}
	hexStr := hex.EncodeToString(key)

	t.Run("missing file does not create file or directory", func(t *testing.T) {
		dir := t.TempDir()
		missing := filepath.Join(dir, "nonexistent", "master.key")
		if _, err := crypto.LoadExistingMasterKey(missing, ""); err == nil {
			t.Fatalf("expected error for missing master key file")
		}
		if _, err := os.Lstat(missing); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("missing key file must not be created, stat err=%v", err)
		}
		if _, err := os.Lstat(filepath.Dir(missing)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("missing key parent dir must not be created, stat err=%v", err)
		}
	})

	t.Run("empty path and env rejected", func(t *testing.T) {
		if _, err := crypto.LoadExistingMasterKey("   ", "   "); err == nil {
			t.Fatalf("expected error when both filePath and envHex are empty")
		}
	})

	t.Run("env hex loads without touching file", func(t *testing.T) {
		dir := t.TempDir()
		missing := filepath.Join(dir, "should-not-exist", "master.key")
		got, err := crypto.LoadExistingMasterKey(missing, "  "+hexStr+"\n")
		if err != nil {
			t.Fatalf("load from env hex: %v", err)
		}
		if !bytes.Equal(got, key) {
			t.Fatalf("env hex key mismatch")
		}
		if _, err := os.Lstat(filepath.Dir(missing)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("env hex must not create directory")
		}
	})

	t.Run("hex file loads", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "master.hex")
		if err := os.WriteFile(path, []byte(hexStr+"\n"), 0o600); err != nil {
			t.Fatalf("write hex file: %v", err)
		}
		got, err := crypto.LoadExistingMasterKey(path, "")
		if err != nil {
			t.Fatalf("load hex file: %v", err)
		}
		if !bytes.Equal(got, key) {
			t.Fatalf("hex file key mismatch")
		}
	})

	t.Run("raw 32-byte file loads", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "master.raw")
		if err := os.WriteFile(path, key, 0o600); err != nil {
			t.Fatalf("write raw file: %v", err)
		}
		got, err := crypto.LoadExistingMasterKey(path, "")
		if err != nil {
			t.Fatalf("load raw file: %v", err)
		}
		if !bytes.Equal(got, key) {
			t.Fatalf("raw file key mismatch")
		}
	})

	t.Run("directory rejected", func(t *testing.T) {
		dir := t.TempDir()
		if _, err := crypto.LoadExistingMasterKey(dir, ""); err == nil {
			t.Fatalf("expected error for directory path")
		}
	})

	t.Run("invalid encoding rejected", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "bad.key")
		if err := os.WriteFile(path, []byte("not-a-valid-key"), 0o600); err != nil {
			t.Fatalf("write bad key: %v", err)
		}
		if _, err := crypto.LoadExistingMasterKey(path, ""); err == nil {
			t.Fatalf("expected error for invalid key content")
		}
	})

	t.Run("symlink rejected", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "real.key")
		if err := os.WriteFile(target, []byte(hexStr+"\n"), 0o600); err != nil {
			t.Fatalf("write target key: %v", err)
		}
		link := filepath.Join(dir, "link.key")
		createSymlinkOrSkip(t, target, link)
		if _, err := crypto.LoadExistingMasterKey(link, ""); err == nil {
			t.Fatalf("expected error for symlink key path")
		}
	})
}

func TestOpenExistingNoSideEffectsAndSafety(t *testing.T) {
	ctx := context.Background()

	t.Run("missing file does not create file or directory", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "nope", "panel.db")
		for _, ro := range []bool{true, false} {
			if _, err := OpenExisting(ctx, missing, ro, 0); err == nil {
				t.Fatalf("expected error for missing db (readOnly=%v)", ro)
			}
			if _, err := os.Lstat(filepath.Dir(missing)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("OpenExisting must not create directory (readOnly=%v)", ro)
			}
			if _, err := os.Lstat(missing); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("OpenExisting must not create file (readOnly=%v)", ro)
			}
		}
	})

	t.Run("directory and non-file paths rejected", func(t *testing.T) {
		dir := t.TempDir()
		if _, err := OpenExisting(ctx, dir, true, 5000); err == nil {
			t.Fatalf("expected error for directory path")
		}
		if _, err := OpenExisting(ctx, ":memory:", true, 5000); err == nil {
			t.Fatalf("expected error for :memory:")
		}
		if _, err := OpenExisting(ctx, "file:/tmp/x.db", true, 5000); err == nil {
			t.Fatalf("expected error for file: URI")
		}
	})

	t.Run("readOnly does not modify mtime or schema and rejects writes", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "panel.db")
		store, err := Open(ctx, dbPath)
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		if _, err := store.DB.ExecContext(ctx, `INSERT INTO system_settings(key, value, updated_at) VALUES('k1', 'v1', ?)`, FormatUTC(NowUTC())); err != nil {
			t.Fatalf("seed setting: %v", err)
		}
		if err := store.Close(); err != nil {
			t.Fatalf("close: %v", err)
		}

		// Set an older mtime so any modification is immediately detectable.
		oldTime := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
		if err := os.Chtimes(dbPath, oldTime, oldTime); err != nil {
			t.Fatalf("chtimes: %v", err)
		}

		roStore, err := OpenExisting(ctx, dbPath, true, 0)
		if err != nil {
			t.Fatalf("OpenExisting ro: %v", err)
		}
		var busyTimeout int
		if err := roStore.DB.QueryRowContext(ctx, `PRAGMA busy_timeout`).Scan(&busyTimeout); err != nil {
			_ = roStore.Close()
			t.Fatalf("query busy_timeout: %v", err)
		}
		if busyTimeout != 10000 {
			_ = roStore.Close()
			t.Fatalf("expected default busy_timeout 10000, got %d", busyTimeout)
		}
		var val string
		if err := roStore.DB.QueryRowContext(ctx, `SELECT value FROM system_settings WHERE key = 'k1'`).Scan(&val); err != nil {
			_ = roStore.Close()
			t.Fatalf("read setting: %v", err)
		}
		if val != "v1" {
			_ = roStore.Close()
			t.Fatalf("expected v1, got %q", val)
		}
		if _, err := roStore.DB.ExecContext(ctx, `INSERT INTO system_settings(key, value, updated_at) VALUES('k2', 'v2', ?)`, FormatUTC(NowUTC())); err == nil {
			_ = roStore.Close()
			t.Fatalf("expected write to fail in readOnly mode")
		}
		if _, err := roStore.DB.ExecContext(ctx, `CREATE TABLE should_not_exist(id INT)`); err == nil {
			_ = roStore.Close()
			t.Fatalf("expected DDL to fail in readOnly mode")
		}
		if err := roStore.Close(); err != nil {
			t.Fatalf("close ro: %v", err)
		}

		info, err := os.Stat(dbPath)
		if err != nil {
			t.Fatalf("stat db: %v", err)
		}
		if !info.ModTime().Equal(oldTime) {
			t.Fatalf("readOnly OpenExisting modified db mtime: before=%v after=%v", oldTime, info.ModTime())
		}
	})

	t.Run("Close does not truncate WAL", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "wal-check.db")
		live, err := Open(ctx, dbPath)
		if err != nil {
			t.Fatalf("open live: %v", err)
		}
		defer live.Close()

		// Produce uncheckpointed WAL frames.
		payload := strings.Repeat("x", 4096)
		for i := 0; i < 10; i++ {
			if _, err := live.DB.ExecContext(ctx,
				`INSERT OR REPLACE INTO system_settings(key, value, updated_at) VALUES(?, ?, ?)`,
				"wal_k_"+string(rune('a'+i)), payload, FormatUTC(NowUTC())); err != nil {
				t.Fatalf("seed wal row %d: %v", i, err)
			}
		}

		walPath := dbPath + "-wal"
		walBefore, err := os.Stat(walPath)
		if err != nil {
			t.Fatalf("expected WAL file to exist: %v", err)
		}
		if walBefore.Size() == 0 {
			t.Fatalf("expected non-empty WAL before OpenExisting")
		}

		existingRW, err := OpenExisting(ctx, dbPath, false, 10000)
		if err != nil {
			t.Fatalf("OpenExisting rw: %v", err)
		}
		if err := existingRW.Close(); err != nil {
			t.Fatalf("close existing rw: %v", err)
		}

		existingRO, err := OpenExisting(ctx, dbPath, true, 10000)
		if err != nil {
			t.Fatalf("OpenExisting ro: %v", err)
		}
		if err := existingRO.Close(); err != nil {
			t.Fatalf("close existing ro: %v", err)
		}

		walAfter, err := os.Stat(walPath)
		if err != nil {
			t.Fatalf("stat WAL after close: %v", err)
		}
		if walAfter.Size() == 0 || walAfter.Size() < walBefore.Size() {
			t.Fatalf("OpenExisting.Close must not truncate WAL: before=%d after=%d", walBefore.Size(), walAfter.Size())
		}
	})

	t.Run("symlink db rejected", func(t *testing.T) {
		dir := t.TempDir()
		realDB := filepath.Join(dir, "real.db")
		s, err := Open(ctx, realDB)
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		_ = s.Close()

		linkDB := filepath.Join(dir, "link.db")
		createSymlinkOrSkip(t, realDB, linkDB)
		if _, err := OpenExisting(ctx, linkDB, true, 5000); err == nil {
			t.Fatalf("expected symlink db to be rejected")
		}
	})

	t.Run("symlink wal rejected", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "panel.db")
		s, err := Open(ctx, dbPath)
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		_ = s.Close()
		_ = os.Remove(dbPath + "-wal")

		target := filepath.Join(dir, "decoy.wal")
		if err := os.WriteFile(target, []byte("decoy"), 0o600); err != nil {
			t.Fatalf("write decoy wal: %v", err)
		}
		createSymlinkOrSkip(t, target, dbPath+"-wal")
		if _, err := OpenExisting(ctx, dbPath, true, 5000); err == nil {
			t.Fatalf("expected symlink -wal to be rejected")
		}
	})

	t.Run("symlink shm rejected", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "panel.db")
		s, err := Open(ctx, dbPath)
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		_ = s.Close()
		_ = os.Remove(dbPath + "-shm")

		target := filepath.Join(dir, "decoy.shm")
		if err := os.WriteFile(target, []byte("decoy"), 0o600); err != nil {
			t.Fatalf("write decoy shm: %v", err)
		}
		createSymlinkOrSkip(t, target, dbPath+"-shm")
		if _, err := OpenExisting(ctx, dbPath, true, 5000); err == nil {
			t.Fatalf("expected symlink -shm to be rejected")
		}
	})
}

func TestBackupVACUUMInto(t *testing.T) {
	ctx := context.Background()
	baseDir := t.TempDir()
	dbPath := filepath.Join(baseDir, "panel.db")
	store, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer store.Close()

	if _, err := store.DB.ExecContext(ctx,
		`INSERT INTO system_settings(key, value, updated_at) VALUES('sentinel', 'hello-backup', ?)`,
		FormatUTC(NowUTC())); err != nil {
		t.Fatalf("seed db: %v", err)
	}

	t.Run("creates valid 0600 snapshot and cleans temp dir", func(t *testing.T) {
		backupDir := filepath.Join(baseDir, "bak's dir")
		if err := os.MkdirAll(backupDir, 0o700); err != nil {
			t.Fatalf("mkdir backupDir: %v", err)
		}
		finalPath, err := store.BackupVACUUMInto(ctx, backupDir, "panel-backup.db")
		if err != nil {
			t.Fatalf("BackupVACUUMInto: %v", err)
		}
		expected := filepath.Join(backupDir, "panel-backup.db")
		if finalPath != expected {
			t.Fatalf("expected path %q, got %q", expected, finalPath)
		}

		info, err := os.Stat(finalPath)
		if err != nil {
			t.Fatalf("stat backup: %v", err)
		}
		if info.Size() == 0 {
			t.Fatalf("backup file is empty")
		}
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 backup perm, got %04o", info.Mode().Perm())
		}

		entries, err := os.ReadDir(backupDir)
		if err != nil {
			t.Fatalf("readdir backupDir: %v", err)
		}
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".recovery-bak-") {
				t.Fatalf("temp dir was not cleaned up: %s", e.Name())
			}
		}

		// Verify integrity_check and data presence on snapshot.
		snap, err := sql.Open("sqlite", finalPath)
		if err != nil {
			t.Fatalf("open snapshot: %v", err)
		}
		defer snap.Close()
		var check string
		if err := snap.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&check); err != nil {
			t.Fatalf("integrity_check: %v", err)
		}
		if check != "ok" {
			t.Fatalf("expected integrity_check=ok, got %q", check)
		}
		var val string
		if err := snap.QueryRowContext(ctx, `SELECT value FROM system_settings WHERE key = 'sentinel'`).Scan(&val); err != nil {
			t.Fatalf("query snapshot data: %v", err)
		}
		if val != "hello-backup" {
			t.Fatalf("expected hello-backup, got %q", val)
		}

		// Must refuse to overwrite existing file.
		if _, err := store.BackupVACUUMInto(ctx, backupDir, "panel-backup.db"); err == nil {
			t.Fatalf("expected overwrite refusal for existing backup")
		}
	})

	t.Run("rejects invalid backupDir and finalName", func(t *testing.T) {
		goodDir := filepath.Join(baseDir, "good-bak")
		if err := os.MkdirAll(goodDir, 0o700); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		badNames := []string{
			"",
			".",
			"..",
			"a/b.db",
			`a\b.db`,
			"foo..bar.db",
			"bad\x00.db",
			"bad\n.db",
		}
		for _, name := range badNames {
			if _, err := store.BackupVACUUMInto(ctx, goodDir, name); err == nil {
				t.Fatalf("expected error for invalid finalName %q", name)
			}
		}

		missingDir := filepath.Join(baseDir, "missing-bak")
		if _, err := store.BackupVACUUMInto(ctx, missingDir, "ok.db"); err == nil {
			t.Fatalf("expected error for missing backupDir")
		}

		notDir := filepath.Join(baseDir, "not-a-dir")
		if err := os.WriteFile(notDir, []byte("x"), 0o600); err != nil {
			t.Fatalf("write file: %v", err)
		}
		if _, err := store.BackupVACUUMInto(ctx, notDir, "ok.db"); err == nil {
			t.Fatalf("expected error for non-directory backupDir")
		}
	})

	t.Run("rejects symlink backupDir", func(t *testing.T) {
		targetDir := filepath.Join(baseDir, "real-bak-dir")
		if err := os.MkdirAll(targetDir, 0o700); err != nil {
			t.Fatalf("mkdir target: %v", err)
		}
		linkDir := filepath.Join(baseDir, "link-bak-dir")
		createSymlinkOrSkip(t, targetDir, linkDir)
		if _, err := store.BackupVACUUMInto(ctx, linkDir, "ok.db"); err == nil {
			t.Fatalf("expected error for symlink backupDir")
		}
	})
}
