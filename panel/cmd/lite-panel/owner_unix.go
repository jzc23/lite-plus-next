//go:build unix

package main

import (
	"fmt"
	"io"
	"os"
	"os/user"
	"strconv"
	"syscall"
)

type fileOwnerSnapshot struct {
	path string
	uid  int
	gid  int
	mode os.FileMode
}

type ownershipGuard struct {
	active    bool
	targetUID int
	targetGID int
	files     []fileOwnerSnapshot
}

func lookupOwnerName(uid int) string {
	u, err := user.LookupId(strconv.Itoa(uid))
	if err == nil && u.Username != "" {
		return u.Username
	}
	return strconv.Itoa(uid)
}

func binaryHintName() string {
	if len(os.Args) > 0 && os.Args[0] != "" {
		return os.Args[0]
	}
	return "lite-panel"
}

func formatReadonlyHint(dbPath, subcommand string) string {
	info, err := os.Lstat(dbPath)
	if err == nil {
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			owner := lookupOwnerName(int(st.Uid))
			return fmt.Sprintf("database is read-only or permission denied; try running as the database owner: sudo -u %s %s admin %s", owner, binaryHintName(), subcommand)
		}
	}
	return fmt.Sprintf("database is read-only or permission denied; try running as the service user: sudo -u lite-panel %s admin %s", binaryHintName(), subcommand)
}

func checkAndSnapshotOwnership(dbPath string, allowRoot bool, subcommand string, _ io.Writer) (*ownershipGuard, error) {
	guard := &ownershipGuard{}
	if os.Geteuid() != 0 {
		return guard, nil
	}

	info, err := os.Lstat(dbPath)
	if err != nil {
		// Let OpenExisting produce the canonical missing-file error with zero side effects.
		return guard, nil
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		// Let OpenExisting reject symlinks/non-regular files.
		return guard, nil
	}

	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return guard, nil
	}
	dbUID := int(st.Uid)
	dbGID := int(st.Gid)
	if dbUID == 0 {
		return guard, nil
	}

	if !allowRoot {
		owner := lookupOwnerName(dbUID)
		return nil, fmt.Errorf("refusing write operation as root on database owned by %s (uid=%d); run as owner: sudo -u %s %s admin %s (or pass --allow-root to snapshot and restore ownership)",
			owner, dbUID, owner, binaryHintName(), subcommand)
	}

	guard.active = true
	guard.targetUID = dbUID
	guard.targetGID = dbGID

	for _, p := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
		fi, err := os.Lstat(p)
		if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			continue
		}
		fst, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			continue
		}
		guard.files = append(guard.files, fileOwnerSnapshot{
			path: p,
			uid:  int(fst.Uid),
			gid:  int(fst.Gid),
			mode: fi.Mode().Perm(),
		})
	}
	return guard, nil
}

func (g *ownershipGuard) restore(backupPath string) error {
	if g == nil || !g.active {
		return nil
	}

	var firstErr error
	seen := make(map[string]struct{}, len(g.files)+2)
	for _, snap := range g.files {
		seen[snap.path] = struct{}{}
		if err := restoreRegularFileOwnerMode(snap.path, snap.uid, snap.gid, snap.mode, true); err != nil && firstErr == nil {
			firstErr = err
		}
	}

	// Also fix ownership of any -wal/-shm files created during the write transaction.
	if len(g.files) > 0 {
		baseDB := g.files[0].path
		baseMode := g.files[0].mode
		for _, suffix := range []string{"-wal", "-shm"} {
			p := baseDB + suffix
			if _, already := seen[p]; already {
				continue
			}
			if err := restoreRegularFileOwnerMode(p, g.targetUID, g.targetGID, baseMode, true); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}

	if backupPath != "" {
		if err := restoreRegularFileOwnerMode(backupPath, g.targetUID, g.targetGID, 0o600, true); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func restoreRegularFileOwnerMode(path string, uid, gid int, mode os.FileMode, chmod bool) error {
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("stat %s for ownership restore: %w", path, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil
	}
	if err := os.Lchown(path, uid, gid); err != nil {
		return fmt.Errorf("restore owner on %s: %w", path, err)
	}
	if chmod {
		if err := os.Chmod(path, mode); err != nil {
			return fmt.Errorf("restore mode on %s: %w", path, err)
		}
	}
	return nil
}
