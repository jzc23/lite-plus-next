package db

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode"

	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// Store wraps a pure-Go SQLite database connection configured with WAL and foreign keys.
type Store struct {
	DB                    *sql.DB
	skipCheckpointOnClose bool
}

// Open opens (or creates) a pure-Go SQLite database at dbPath, applies required PRAGMAs,
// and executes all embedded SQL migrations transactionally.
func Open(ctx context.Context, dbPath string) (*Store, error) {
	if dbPath != ":memory:" && !strings.HasPrefix(dbPath, "file:") {
		if err := os.MkdirAll(filepath.Dir(dbPath), 0o750); err != nil {
			return nil, fmt.Errorf("create db directory: %w", err)
		}
	}

	dsn := dbPath
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	// Ensure foreign_keys and busy_timeout apply on every connection opened by database/sql.
	dsn = dsn + sep + "_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)"
	if dbPath != ":memory:" {
		dsn += "&_pragma=journal_mode(WAL)&_pragma=wal_autocheckpoint(200)&_pragma=journal_size_limit(2097152)"
	}

	sqlDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	// SQLite performs best with a single writer pool in-process to avoid SQLITE_BUSY storms.
	sqlDB.SetMaxOpenConns(1)
	sqlDB.SetMaxIdleConns(1)

	if err := sqlDB.PingContext(ctx); err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("ping sqlite: %w", err)
	}

	// Explicitly verify foreign_keys = 1 on the active connection.
	var fk int
	if err := sqlDB.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&fk); err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("check foreign_keys pragma: %w", err)
	}
	if fk != 1 {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("sqlite foreign_keys pragma is %d, expected 1", fk)
	}

	store := &Store{DB: sqlDB}
	if err := store.Migrate(ctx); err != nil {
		_ = sqlDB.Close()
		return nil, err
	}
	return store, nil
}

// OpenExisting opens an already-existing regular SQLite database file without creating
// directories or files, without running migrations, and without checkpointing/truncating
// the WAL on Close. Symlinks and non-regular files (including companion -wal/-shm) are rejected.
func OpenExisting(ctx context.Context, dbPath string, readOnly bool, busyTimeoutMs int) (*Store, error) {
	if strings.TrimSpace(dbPath) == "" || dbPath == ":memory:" || strings.HasPrefix(dbPath, "file:") {
		return nil, fmt.Errorf("existing database file path is required: %q", dbPath)
	}
	if err := checkRegularNoSymlink(dbPath, true, "database file"); err != nil {
		return nil, err
	}
	if err := checkRegularNoSymlink(dbPath+"-wal", false, "database WAL file"); err != nil {
		return nil, err
	}
	if err := checkRegularNoSymlink(dbPath+"-shm", false, "database SHM file"); err != nil {
		return nil, err
	}

	if busyTimeoutMs <= 0 {
		busyTimeoutMs = 10000
	}

	absPath, err := filepath.Abs(dbPath)
	if err != nil {
		return nil, fmt.Errorf("resolve database path: %w", err)
	}
	slashPath := filepath.ToSlash(absPath)
	if !strings.HasPrefix(slashPath, "/") {
		slashPath = "/" + slashPath
	}

	mode := "rw"
	if readOnly {
		mode = "ro"
	}
	params := []string{
		"mode=" + mode,
		"_pragma=foreign_keys(1)",
		fmt.Sprintf("_pragma=busy_timeout(%d)", busyTimeoutMs),
	}
	if !readOnly {
		params = append(params, "_txlock=immediate")
	}
	u := url.URL{
		Scheme:   "file",
		Path:     slashPath,
		RawQuery: strings.Join(params, "&"),
	}

	sqlDB, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, fmt.Errorf("open existing sqlite: %w", err)
	}
	sqlDB.SetMaxOpenConns(1)
	sqlDB.SetMaxIdleConns(1)

	if err := sqlDB.PingContext(ctx); err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("ping existing sqlite: %w", err)
	}

	var fk int
	if err := sqlDB.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&fk); err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("check foreign_keys pragma: %w", err)
	}
	if fk != 1 {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("sqlite foreign_keys pragma is %d, expected 1", fk)
	}

	return &Store{DB: sqlDB, skipCheckpointOnClose: true}, nil
}

// BackupVACUUMInto creates a standalone SQLite snapshot of s inside a private 0700 temp
// directory under backupDir using VACUUM INTO, sets 0600 permissions, fsyncs, and atomically
// renames it to finalName without overwriting any existing file.
func (s *Store) BackupVACUUMInto(ctx context.Context, backupDir, finalName string) (string, error) {
	if s == nil || s.DB == nil {
		return "", fmt.Errorf("database store is not open")
	}
	if strings.TrimSpace(backupDir) == "" || containsControlOrNUL(backupDir) {
		return "", fmt.Errorf("invalid backup directory")
	}
	dirInfo, err := os.Lstat(backupDir)
	if err != nil {
		return "", fmt.Errorf("stat backup directory: %w", err)
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("refusing symlink backup directory: %s", backupDir)
	}
	if !dirInfo.IsDir() {
		return "", fmt.Errorf("backup directory is not a directory: %s", backupDir)
	}

	if err := validateBackupFileName(finalName); err != nil {
		return "", err
	}

	finalPath := filepath.Join(backupDir, finalName)
	if _, err := os.Lstat(finalPath); err == nil {
		return "", fmt.Errorf("backup destination already exists: %s", finalPath)
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("stat backup destination: %w", err)
	}

	tmpDir, err := os.MkdirTemp(backupDir, ".recovery-bak-*")
	if err != nil {
		return "", fmt.Errorf("create backup temp directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	if err := os.Chmod(tmpDir, 0o700); err != nil {
		return "", fmt.Errorf("chmod backup temp directory: %w", err)
	}

	tmpFile := filepath.Join(tmpDir, "snapshot.db")
	if containsControlOrNUL(tmpFile) {
		return "", fmt.Errorf("backup temp path contains control character or NUL")
	}
	escaped := strings.ReplaceAll(tmpFile, "'", "''")
	if _, err := s.DB.ExecContext(ctx, "VACUUM INTO '"+escaped+"'"); err != nil {
		return "", fmt.Errorf("vacuum into backup snapshot: %w", err)
	}

	if err := os.Chmod(tmpFile, 0o600); err != nil {
		return "", fmt.Errorf("chmod backup snapshot: %w", err)
	}
	f, err := os.OpenFile(tmpFile, os.O_RDWR, 0)
	if err != nil {
		return "", fmt.Errorf("open backup snapshot for fsync: %w", err)
	}
	syncErr := f.Sync()
	closeErr := f.Close()
	if syncErr != nil {
		return "", fmt.Errorf("fsync backup snapshot: %w", syncErr)
	}
	if closeErr != nil {
		return "", fmt.Errorf("close backup snapshot after fsync: %w", closeErr)
	}

	if _, err := os.Lstat(finalPath); err == nil {
		return "", fmt.Errorf("backup destination already exists: %s", finalPath)
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("re-stat backup destination: %w", err)
	}

	if err := os.Rename(tmpFile, finalPath); err != nil {
		return "", fmt.Errorf("rename backup snapshot: %w", err)
	}
	return finalPath, nil
}

func checkRegularNoSymlink(path string, mustExist bool, label string) error {
	info, err := os.Lstat(path)
	if err != nil {
		if !mustExist && os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("stat %s: %w", label, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlink for %s: %s", label, path)
	}
	if info.IsDir() {
		return fmt.Errorf("refusing directory for %s: %s", label, path)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("refusing non-regular file for %s: %s", label, path)
	}
	return nil
}

func validateBackupFileName(name string) error {
	if name == "" || name == "." || name == ".." {
		return fmt.Errorf("invalid backup file name: %q", name)
	}
	if containsControlOrNUL(name) {
		return fmt.Errorf("backup file name contains control character or NUL")
	}
	if strings.Contains(name, "..") {
		return fmt.Errorf("backup file name must not contain '..': %q", name)
	}
	if strings.ContainsAny(name, `/\`) || strings.ContainsRune(name, os.PathSeparator) || filepath.Base(name) != name {
		return fmt.Errorf("backup file name must not contain path separators: %q", name)
	}
	return nil
}

func containsControlOrNUL(s string) bool {
	for _, r := range s {
		if r == 0 || unicode.IsControl(r) {
			return true
		}
	}
	return false
}

// CheckpointWAL truncates the SQLite WAL file back into the main database file.
func (s *Store) CheckpointWAL(ctx context.Context) error {
	if s == nil || s.DB == nil {
		return nil
	}
	_, err := s.DB.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)
	return err
}

// Close closes the underlying database handle.
func (s *Store) Close() error {
	if s == nil || s.DB == nil {
		return nil
	}
	if !s.skipCheckpointOnClose {
		_, _ = s.DB.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	}
	return s.DB.Close()
}

// Migrate runs any unapplied embedded SQL migrations in lexicographical order.
func (s *Store) Migrate(ctx context.Context) error {
	if _, err := s.DB.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version TEXT PRIMARY KEY,
			applied_at TEXT NOT NULL
		)
	`); err != nil {
		return fmt.Errorf("ensure schema_migrations: %w", err)
	}

	entries, err := fs.ReadDir(migrationsFS, "migrations")
	if err != nil {
		return fmt.Errorf("read migrations dir: %w", err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)

	known := make(map[string]struct{}, len(names))
	for _, name := range names {
		known[name] = struct{}{}
	}
	appliedRows, err := s.DB.QueryContext(ctx, `SELECT version FROM schema_migrations`)
	if err != nil {
		return fmt.Errorf("list applied schema_migrations: %w", err)
	}
	var unknownVersions []string
	for appliedRows.Next() {
		var ver string
		if scanErr := appliedRows.Scan(&ver); scanErr != nil {
			_ = appliedRows.Close()
			return fmt.Errorf("scan schema_migrations: %w", scanErr)
		}
		if _, ok := known[ver]; !ok {
			unknownVersions = append(unknownVersions, ver)
		}
	}
	if err := appliedRows.Err(); err != nil {
		_ = appliedRows.Close()
		return fmt.Errorf("iterate schema_migrations: %w", err)
	}
	if err := appliedRows.Close(); err != nil {
		return fmt.Errorf("close schema_migrations rows: %w", err)
	}
	if len(unknownVersions) > 0 {
		sort.Strings(unknownVersions)
		return fmt.Errorf("database schema is newer than this binary (unknown migrations: %s); refusing downgrade", strings.Join(unknownVersions, ", "))
	}

	for _, name := range names {
		var exists int
		if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(1) FROM schema_migrations WHERE version = ?`, name).Scan(&exists); err != nil {
			return fmt.Errorf("check migration %s: %w", name, err)
		}
		if exists > 0 {
			continue
		}

		content, err := migrationsFS.ReadFile("migrations/" + name)
		if err != nil {
			return fmt.Errorf("read migration %s: %w", name, err)
		}

		sqlText := string(content)
		disableFK := strings.HasPrefix(strings.TrimSpace(sqlText), "-- no_foreign_keys")
		if disableFK {
			if _, err := s.DB.ExecContext(ctx, `PRAGMA foreign_keys = OFF`); err != nil {
				return fmt.Errorf("disable foreign_keys for migration %s: %w", name, err)
			}
		}

		tx, err := s.DB.BeginTx(ctx, nil)
		if err != nil {
			if disableFK {
				_, _ = s.DB.ExecContext(ctx, `PRAGMA foreign_keys = ON`)
			}
			return fmt.Errorf("begin migration tx %s: %w", name, err)
		}
		if _, err := tx.ExecContext(ctx, sqlText); err != nil {
			_ = tx.Rollback()
			if disableFK {
				_, _ = s.DB.ExecContext(ctx, `PRAGMA foreign_keys = ON`)
			}
			return fmt.Errorf("exec migration %s: %w", name, err)
		}
		if disableFK {
			rows, fkErr := tx.QueryContext(ctx, `PRAGMA foreign_key_check`)
			if fkErr != nil {
				_ = tx.Rollback()
				_, _ = s.DB.ExecContext(ctx, `PRAGMA foreign_keys = ON`)
				return fmt.Errorf("foreign_key_check after migration %s: %w", name, fkErr)
			}
			hasViolation := rows.Next()
			_ = rows.Close()
			if hasViolation {
				_ = tx.Rollback()
				_, _ = s.DB.ExecContext(ctx, `PRAGMA foreign_keys = ON`)
				return fmt.Errorf("foreign_key_check failed after migration %s", name)
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(version, applied_at) VALUES(?, ?)`, name, FormatUTC(NowUTC())); err != nil {
			_ = tx.Rollback()
			if disableFK {
				_, _ = s.DB.ExecContext(ctx, `PRAGMA foreign_keys = ON`)
			}
			return fmt.Errorf("record migration %s: %w", name, err)
		}
		if err := tx.Commit(); err != nil {
			if disableFK {
				_, _ = s.DB.ExecContext(ctx, `PRAGMA foreign_keys = ON`)
			}
			return fmt.Errorf("commit migration %s: %w", name, err)
		}
		if disableFK {
			if _, err := s.DB.ExecContext(ctx, `PRAGMA foreign_keys = ON`); err != nil {
				return fmt.Errorf("re-enable foreign_keys after migration %s: %w", name, err)
			}
		}
	}
	return nil
}
