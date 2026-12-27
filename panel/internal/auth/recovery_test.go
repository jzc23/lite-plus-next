package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
)

func openRecoveryTestDB(t *testing.T) (*db.Store, string) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "panel.db")
	store, err := db.Open(context.Background(), dbPath)
	if err != nil {
		t.Fatalf("open test db: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store, dbPath
}

func seedRecoveryAdmin(t *testing.T, store *db.Store, now time.Time, passwordHash string, passwordEnabled, totpEnabled int) string {
	t.Helper()
	ctx := context.Background()
	adminID := "adm-1"
	nowStr := db.FormatUTC(now)
	if _, err := store.DB.ExecContext(ctx, `
		INSERT INTO admins(id, username, password_hash, password_enabled, totp_enabled, totp_secret_enc, totp_last_counter, created_at, updated_at)
		VALUES(?, 'admin', ?, ?, ?, ?, 42, ?, ?)
	`, adminID, passwordHash, passwordEnabled, totpEnabled, "v1:totp-secret-cipher", nowStr, nowStr); err != nil {
		t.Fatalf("seed admin: %v", err)
	}
	return adminID
}

func seedSessionsAndTokens(t *testing.T, store *db.Store, adminID string, now time.Time) {
	t.Helper()
	ctx := context.Background()
	nowStr := db.FormatUTC(now)
	future := db.FormatUTC(now.Add(2 * time.Hour))
	past := db.FormatUTC(now.Add(-2 * time.Hour))

	// 2 active sessions, 1 expired session.
	for _, s := range []struct {
		id, exp, idle string
	}{
		{"sess-1", future, future},
		{"sess-2", future, future},
		{"sess-exp", past, past},
	} {
		if _, err := store.DB.ExecContext(ctx, `
			INSERT INTO admin_sessions(id, admin_id, token_hash, ip, user_agent, created_at, last_seen_at, expires_at, idle_expires_at)
			VALUES(?, ?, ?, '127.0.0.1', 'test', ?, ?, ?, ?)
		`, s.id, adminID, "hash-"+s.id, nowStr, nowStr, s.exp, s.idle); err != nil {
			t.Fatalf("seed session %s: %v", s.id, err)
		}
	}

	// 1 passkey.
	if _, err := store.DB.ExecContext(ctx, `
		INSERT INTO admin_passkeys(id, admin_id, name, credential_id, credential_json, created_at)
		VALUES('pk-1', ?, 'YubiKey', 'cred-1', '{}', ?)
	`, adminID, nowStr); err != nil {
		t.Fatalf("seed passkey: %v", err)
	}

	// 2 active API tokens (1 NULL expiry, 1 future expiry), 1 revoked, 1 expired.
	if _, err := store.DB.ExecContext(ctx, `
		INSERT INTO api_tokens(id, admin_id, name, prefix, token_hash, scope, expires_at, revoked_at, created_at)
		VALUES
		  ('tok-1', ?, 'active-no-exp', 'lp_1', 'th-1', 'ai:read', NULL, NULL, ?),
		  ('tok-2', ?, 'active-future', 'lp_2', 'th-2', 'ai:admin', ?, NULL, ?),
		  ('tok-rev', ?, 'revoked', 'lp_3', 'th-3', 'ai:read', NULL, ?, ?),
		  ('tok-exp', ?, 'expired', 'lp_4', 'th-4', 'ai:read', ?, NULL, ?)
	`, adminID, nowStr, adminID, future, nowStr, adminID, nowStr, nowStr, adminID, past, nowStr); err != nil {
		t.Fatalf("seed api_tokens: %v", err)
	}
}

func assertNoSecrets(t *testing.T, label, s string, secrets ...string) {
	t.Helper()
	for _, sec := range secrets {
		if sec != "" && strings.Contains(s, sec) {
			t.Fatalf("%s leaked secret %q in: %s", label, sec, s)
		}
	}
}

func assertAuditAndAlert(t *testing.T, store *db.Store, expectedAction string, secrets ...string) string {
	t.Helper()
	ctx := context.Background()
	var actorType, actorID, clientName, action, status, detailJSON string
	if err := store.DB.QueryRowContext(ctx, `
		SELECT actor_type, actor_id, client_name, action, status, detail_json
		FROM audit_logs
		ORDER BY id DESC LIMIT 1
	`).Scan(&actorType, &actorID, &clientName, &action, &status, &detailJSON); err != nil {
		t.Fatalf("query audit_logs: %v", err)
	}
	if actorType != "system" || actorID != "cli-recovery" || clientName != "lite-panel-cli" || status != "ok" || action != expectedAction {
		t.Fatalf("unexpected audit row: actor_type=%q actor_id=%q client=%q status=%q action=%q", actorType, actorID, clientName, status, action)
	}
	assertNoSecrets(t, "audit detail_json", detailJSON, secrets...)

	var kind, severity, title, body string
	if err := store.DB.QueryRowContext(ctx, `
		SELECT kind, severity, title, body
		FROM alert_events
		ORDER BY id DESC LIMIT 1
	`).Scan(&kind, &severity, &title, &body); err != nil {
		t.Fatalf("query alert_events: %v", err)
	}
	if kind != "login" || severity != "warning" {
		t.Fatalf("unexpected alert row: kind=%q severity=%q", kind, severity)
	}
	assertNoSecrets(t, "alert title/body", title+" "+body, secrets...)
	return detailJSON
}

func TestRecoveryZeroAdmins(t *testing.T) {
	ctx := context.Background()
	store, _ := openRecoveryTestDB(t)
	nowFn := func() time.Time { return time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC) }

	if _, err := GetRecoveryStatus(ctx, store.DB); err == nil {
		t.Fatalf("expected error for GetRecoveryStatus with 0 admins")
	}
	if _, err := RecoveryResetPassword(ctx, store.DB, nowFn, "StrongPass123", true, true); err == nil {
		t.Fatalf("expected error for RecoveryResetPassword with 0 admins")
	}
	if _, err := RecoverySetUsername(ctx, store.DB, nowFn, "newadmin", true); err == nil {
		t.Fatalf("expected error for RecoverySetUsername with 0 admins")
	}
	if _, err := RecoveryEnablePassword(ctx, store.DB, nowFn); err == nil {
		t.Fatalf("expected error for RecoveryEnablePassword with 0 admins")
	}
	if _, err := RecoveryDisableTOTP(ctx, store.DB, nowFn, true); err == nil {
		t.Fatalf("expected error for RecoveryDisableTOTP with 0 admins")
	}
	if _, err := RecoveryRevokeSessions(ctx, store.DB, nowFn); err == nil {
		t.Fatalf("expected error for RecoveryRevokeSessions with 0 admins")
	}
}

func TestGetRecoveryStatus(t *testing.T) {
	ctx := context.Background()
	store, _ := openRecoveryTestDB(t)
	now := time.Now().UTC()
	hash, err := HashPassword(ctx, "InitialPass123")
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	adminID := seedRecoveryAdmin(t, store, now, hash, 0, 1)
	seedSessionsAndTokens(t, store, adminID, now)

	// No cf_edge_config row yet.
	st, err := GetRecoveryStatus(ctx, store.DB)
	if err != nil {
		t.Fatalf("GetRecoveryStatus: %v", err)
	}
	if st.AdminID != adminID || st.Username != "admin" || st.PasswordEnabled || !st.TOTPEnabled ||
		st.PasskeyCount != 1 || st.ActiveSessionCount != 2 || st.ActiveAPITokenCount != 2 || st.SSHKVConfigured {
		t.Fatalf("unexpected status: %+v", st)
	}
	raw, _ := json.Marshal(st)
	assertNoSecrets(t, "RecoveryStatus JSON", string(raw), hash, "$argon2id$", "v1:totp-secret-cipher", "hash-sess-1", "th-1")

	// Add cf_edge_config with SSH KV configured.
	if _, err := store.DB.ExecContext(ctx, `
		INSERT INTO cf_edge_config(id, ssh_kv_namespace_id, ssh_totp_synced_at, updated_at)
		VALUES(1, 'ns-123', ?, ?)
	`, db.FormatUTC(now), db.FormatUTC(now)); err != nil {
		t.Fatalf("seed cf_edge_config: %v", err)
	}
	st2, err := GetRecoveryStatus(ctx, store.DB)
	if err != nil {
		t.Fatalf("GetRecoveryStatus with cf_edge_config: %v", err)
	}
	if !st2.SSHKVConfigured {
		t.Fatalf("expected SSHKVConfigured=true")
	}
}

func TestRecoveryResetPassword(t *testing.T) {
	ctx := context.Background()
	store, _ := openRecoveryTestDB(t)
	now := time.Now().UTC()
	nowFn := func() time.Time { return now }
	oldHash, err := HashPassword(ctx, "OldPassword123")
	if err != nil {
		t.Fatalf("hash old: %v", err)
	}
	adminID := seedRecoveryAdmin(t, store, now, oldHash, 0, 1)
	seedSessionsAndTokens(t, store, adminID, now)

	// Weak password rejected.
	if _, err := RecoveryResetPassword(ctx, store.DB, nowFn, "weak", true, true); err == nil {
		t.Fatalf("expected weak password rejection")
	}

	newPass := "NewStrongPass99!"
	res, err := RecoveryResetPassword(ctx, store.DB, nowFn, newPass, false, false)
	if err != nil {
		t.Fatalf("reset password (no enable, no revoke): %v", err)
	}
	if res.PasswordEnabled || res.RevokedSessions != 0 {
		t.Fatalf("unexpected result: %+v", res)
	}

	var storedHash string
	var passEn int
	if err := store.DB.QueryRowContext(ctx, `SELECT password_hash, password_enabled FROM admins WHERE id = ?`, adminID).Scan(&storedHash, &passEn); err != nil {
		t.Fatalf("query admin: %v", err)
	}
	if passEn != 0 {
		t.Fatalf("expected password_enabled=0 when enablePassword=false")
	}
	ok, err := VerifyPassword(ctx, newPass, storedHash)
	if err != nil || !ok {
		t.Fatalf("new password does not verify: ok=%v err=%v", ok, err)
	}
	assertAuditAndAlert(t, store, "admin.recovery.password.reset", newPass, storedHash, oldHash, "$argon2id$")

	// Now enablePassword=true, revokeSessions=true.
	newPass2 := "AnotherStrongPass88!"
	res2, err := RecoveryResetPassword(ctx, store.DB, nowFn, newPass2, true, true)
	if err != nil {
		t.Fatalf("reset password (enable, revoke): %v", err)
	}
	if !res2.PasswordEnabled || res2.RevokedSessions != 2 {
		t.Fatalf("unexpected result2: %+v", res2)
	}
	var sessCnt, pkCnt, tokCnt int
	_ = store.DB.QueryRowContext(ctx, `SELECT COUNT(1) FROM admin_sessions`).Scan(&sessCnt)
	_ = store.DB.QueryRowContext(ctx, `SELECT COUNT(1) FROM admin_passkeys WHERE admin_id = ?`, adminID).Scan(&pkCnt)
	_ = store.DB.QueryRowContext(ctx, `SELECT COUNT(1) FROM api_tokens`).Scan(&tokCnt)
	if sessCnt != 0 || pkCnt != 1 || tokCnt != 4 {
		t.Fatalf("expected sess=0 pk=1 tok=4, got sess=%d pk=%d tok=%d", sessCnt, pkCnt, tokCnt)
	}
	_ = store.DB.QueryRowContext(ctx, `SELECT password_hash FROM admins WHERE id = ?`, adminID).Scan(&storedHash)
	assertAuditAndAlert(t, store, "admin.recovery.password.reset", newPass2, storedHash, "$argon2id$")
}

func TestRecoverySetUsername(t *testing.T) {
	ctx := context.Background()
	store, _ := openRecoveryTestDB(t)
	now := time.Now().UTC()
	nowFn := func() time.Time { return now }
	hash, _ := HashPassword(ctx, "ValidPass123")
	adminID := seedRecoveryAdmin(t, store, now, hash, 1, 0)
	seedSessionsAndTokens(t, store, adminID, now)

	if _, err := RecoverySetUsername(ctx, store.DB, nowFn, "a", false); err == nil {
		t.Fatalf("expected short username rejection")
	}
	if _, err := RecoverySetUsername(ctx, store.DB, nowFn, "bad user", false); err == nil {
		t.Fatalf("expected whitespace username rejection")
	}

	res, err := RecoverySetUsername(ctx, store.DB, nowFn, "owner_ops", true)
	if err != nil {
		t.Fatalf("RecoverySetUsername: %v", err)
	}
	if res.AdminID != adminID || res.OldUsername != "admin" || res.NewUsername != "owner_ops" || res.RevokedSessions != 2 {
		t.Fatalf("unexpected result: %+v", res)
	}

	// Passkey must remain linked to the same admin_id.
	var pkCnt int
	if err := store.DB.QueryRowContext(ctx, `SELECT COUNT(1) FROM admin_passkeys WHERE admin_id = ?`, adminID).Scan(&pkCnt); err != nil {
		t.Fatalf("query passkeys: %v", err)
	}
	if pkCnt != 1 {
		t.Fatalf("expected passkey admin_id preserved, got %d", pkCnt)
	}
	detail := assertAuditAndAlert(t, store, "admin.recovery.username.update", hash, "$argon2id$")
	if !strings.Contains(detail, `"old_username":"admin"`) || !strings.Contains(detail, `"new_username":"owner_ops"`) {
		t.Fatalf("audit detail missing old/new username: %s", detail)
	}
}

func TestRecoveryEnablePassword(t *testing.T) {
	ctx := context.Background()
	store, _ := openRecoveryTestDB(t)
	now := time.Now().UTC()
	nowFn := func() time.Time { return now }

	adminID := seedRecoveryAdmin(t, store, now, "plaintext-not-argon2", 0, 1)
	if _, err := RecoveryEnablePassword(ctx, store.DB, nowFn); err == nil || !strings.Contains(err.Error(), "reset-password") {
		t.Fatalf("expected error mentioning reset-password for non-argon2id hash, got: %v", err)
	}

	// Update to empty hash.
	_, _ = store.DB.ExecContext(ctx, `UPDATE admins SET password_hash = '' WHERE id = ?`, adminID)
	if _, err := RecoveryEnablePassword(ctx, store.DB, nowFn); err == nil || !strings.Contains(err.Error(), "reset-password") {
		t.Fatalf("expected error mentioning reset-password for empty hash, got: %v", err)
	}

	// Update to valid argon2id hash.
	hash, _ := HashPassword(ctx, "ValidPass123")
	_, _ = store.DB.ExecContext(ctx, `UPDATE admins SET password_hash = ? WHERE id = ?`, hash, adminID)

	res, err := RecoveryEnablePassword(ctx, store.DB, nowFn)
	if err != nil {
		t.Fatalf("RecoveryEnablePassword: %v", err)
	}
	if !res.PasswordEnabled {
		t.Fatalf("expected PasswordEnabled=true")
	}
	var passEn int
	_ = store.DB.QueryRowContext(ctx, `SELECT password_enabled FROM admins WHERE id = ?`, adminID).Scan(&passEn)
	if passEn != 1 {
		t.Fatalf("expected db password_enabled=1, got %d", passEn)
	}
	assertAuditAndAlert(t, store, "admin.recovery.password_login.enable", hash, "$argon2id$")
}

func TestRecoveryDisableTOTP(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	nowFn := func() time.Time { return now }
	hash, _ := HashPassword(ctx, "ValidPass123")

	t.Run("cf_edge_config 0 rows", func(t *testing.T) {
		store, _ := openRecoveryTestDB(t)
		adminID := seedRecoveryAdmin(t, store, now, hash, 1, 1)
		seedSessionsAndTokens(t, store, adminID, now)

		res, err := RecoveryDisableTOTP(ctx, store.DB, nowFn, true)
		if err != nil {
			t.Fatalf("RecoveryDisableTOTP (no edge cfg): %v", err)
		}
		if res.SSHKVSyncPending || res.RevokedSessions != 2 {
			t.Fatalf("unexpected result: %+v", res)
		}
		var totpEn int
		var totpSecret string
		var lastCounter int64
		_ = store.DB.QueryRowContext(ctx, `SELECT totp_enabled, totp_secret_enc, totp_last_counter FROM admins WHERE id = ?`, adminID).
			Scan(&totpEn, &totpSecret, &lastCounter)
		if totpEn != 0 || totpSecret != "" || lastCounter != 0 {
			t.Fatalf("totp fields not cleared: en=%d secret=%q counter=%d", totpEn, totpSecret, lastCounter)
		}
		assertAuditAndAlert(t, store, "admin.recovery.totp.disable", "v1:totp-secret-cipher", hash)
	})

	t.Run("cf_edge_config with ssh kv configured", func(t *testing.T) {
		store, _ := openRecoveryTestDB(t)
		adminID := seedRecoveryAdmin(t, store, now, hash, 1, 1)
		seedSessionsAndTokens(t, store, adminID, now)
		if _, err := store.DB.ExecContext(ctx, `
			INSERT INTO cf_edge_config(id, ssh_kv_namespace_id, ssh_totp_secret_enc, ssh_totp_synced_at, updated_at)
			VALUES(1, 'ns-1', 'v1:ssh-totp', ?, ?)
		`, db.FormatUTC(now), db.FormatUTC(now)); err != nil {
			t.Fatalf("seed cf_edge_config: %v", err)
		}

		res, err := RecoveryDisableTOTP(ctx, store.DB, nowFn, false)
		if err != nil {
			t.Fatalf("RecoveryDisableTOTP (with edge cfg): %v", err)
		}
		if !res.SSHKVSyncPending || res.RevokedSessions != 0 {
			t.Fatalf("unexpected result: %+v", res)
		}
		var syncedAt string
		_ = store.DB.QueryRowContext(ctx, `SELECT ssh_totp_synced_at FROM cf_edge_config WHERE id = 1`).Scan(&syncedAt)
		if syncedAt != "" {
			t.Fatalf("expected ssh_totp_synced_at cleared, got %q", syncedAt)
		}
		assertAuditAndAlert(t, store, "admin.recovery.totp.disable", "v1:totp-secret-cipher", "v1:ssh-totp", hash)
	})

	t.Run("cf_edge_config empty ssh kv fields", func(t *testing.T) {
		store, _ := openRecoveryTestDB(t)
		seedRecoveryAdmin(t, store, now, hash, 1, 1)
		if _, err := store.DB.ExecContext(ctx, `
			INSERT INTO cf_edge_config(id, updated_at) VALUES(1, ?)
		`, db.FormatUTC(now)); err != nil {
			t.Fatalf("seed empty cf_edge_config: %v", err)
		}
		res, err := RecoveryDisableTOTP(ctx, store.DB, nowFn, false)
		if err != nil {
			t.Fatalf("RecoveryDisableTOTP (empty edge cfg): %v", err)
		}
		if res.SSHKVSyncPending {
			t.Fatalf("expected SSHKVSyncPending=false when ssh kv fields are empty")
		}
	})
}

func TestRecoveryRevokeSessions(t *testing.T) {
	ctx := context.Background()
	store, _ := openRecoveryTestDB(t)
	now := time.Now().UTC()
	nowFn := func() time.Time { return now }
	hash, _ := HashPassword(ctx, "ValidPass123")
	adminID := seedRecoveryAdmin(t, store, now, hash, 1, 0)
	seedSessionsAndTokens(t, store, adminID, now)

	res, err := RecoveryRevokeSessions(ctx, store.DB, nowFn)
	if err != nil {
		t.Fatalf("RecoveryRevokeSessions: %v", err)
	}
	if res.RevokedSessions != 2 {
		t.Fatalf("expected 2 active revoked sessions, got %d", res.RevokedSessions)
	}
	var sessCnt, tokActiveCnt int
	_ = store.DB.QueryRowContext(ctx, `SELECT COUNT(1) FROM admin_sessions`).Scan(&sessCnt)
	_ = store.DB.QueryRowContext(ctx, `SELECT COUNT(1) FROM api_tokens WHERE revoked_at IS NULL`).Scan(&tokActiveCnt)
	if sessCnt != 0 {
		t.Fatalf("expected 0 sessions left, got %d", sessCnt)
	}
	if tokActiveCnt != 3 {
		t.Fatalf("api_tokens must not be modified, got %d non-revoked", tokActiveCnt)
	}
	assertAuditAndAlert(t, store, "admin.recovery.sessions.revoke", "hash-sess-1", "th-1")
}

func TestRecoveryAuditTriggerRollback(t *testing.T) {
	ctx := context.Background()
	store, _ := openRecoveryTestDB(t)
	now := time.Now().UTC()
	nowFn := func() time.Time { return now }
	hash, _ := HashPassword(ctx, "InitialPass123")
	adminID := seedRecoveryAdmin(t, store, now, hash, 0, 1)
	seedSessionsAndTokens(t, store, adminID, now)
	syncedAt := db.FormatUTC(now)
	if _, err := store.DB.ExecContext(ctx, `
		INSERT INTO cf_edge_config(id, ssh_kv_namespace_id, ssh_totp_synced_at, updated_at)
		VALUES(1, 'ns-1', ?, ?)
	`, syncedAt, syncedAt); err != nil {
		t.Fatalf("seed cf_edge_config: %v", err)
	}

	if _, err := store.DB.ExecContext(ctx, `
		CREATE TRIGGER fail_audit_insert
		BEFORE INSERT ON audit_logs
		BEGIN
			SELECT RAISE(ABORT, 'injected audit failure');
		END
	`); err != nil {
		t.Fatalf("create trigger: %v", err)
	}

	if _, err := RecoveryResetPassword(ctx, store.DB, nowFn, "NewPass12345", true, true); err == nil {
		t.Fatalf("expected rollback error for reset password")
	}
	if _, err := RecoverySetUsername(ctx, store.DB, nowFn, "changedname", true); err == nil {
		t.Fatalf("expected rollback error for set username")
	}
	if _, err := RecoveryEnablePassword(ctx, store.DB, nowFn); err == nil {
		t.Fatalf("expected rollback error for enable password")
	}
	if _, err := RecoveryDisableTOTP(ctx, store.DB, nowFn, true); err == nil {
		t.Fatalf("expected rollback error for disable totp")
	}
	if _, err := RecoveryRevokeSessions(ctx, store.DB, nowFn); err == nil {
		t.Fatalf("expected rollback error for revoke sessions")
	}

	var gotUser, gotHash, gotTOTPSecret, gotSynced string
	var gotPassEn, gotTOTPEn, gotSessCnt, gotAlertCnt int
	if err := store.DB.QueryRowContext(ctx, `
		SELECT username, password_hash, password_enabled, totp_enabled, totp_secret_enc
		FROM admins WHERE id = ?
	`, adminID).Scan(&gotUser, &gotHash, &gotPassEn, &gotTOTPEn, &gotTOTPSecret); err != nil {
		t.Fatalf("query admin: %v", err)
	}
	_ = store.DB.QueryRowContext(ctx, `SELECT ssh_totp_synced_at FROM cf_edge_config WHERE id = 1`).Scan(&gotSynced)
	_ = store.DB.QueryRowContext(ctx, `SELECT COUNT(1) FROM admin_sessions`).Scan(&gotSessCnt)
	_ = store.DB.QueryRowContext(ctx, `SELECT COUNT(1) FROM alert_events`).Scan(&gotAlertCnt)

	if gotUser != "admin" || gotHash != hash || gotPassEn != 0 || gotTOTPEn != 1 || gotTOTPSecret != "v1:totp-secret-cipher" {
		t.Fatalf("admin state mutated despite audit failure: user=%q passEn=%d totpEn=%d secret=%q", gotUser, gotPassEn, gotTOTPEn, gotTOTPSecret)
	}
	if gotSynced != syncedAt || gotSessCnt != 3 || gotAlertCnt != 0 {
		t.Fatalf("side effects not rolled back: synced=%q sess=%d alerts=%d", gotSynced, gotSessCnt, gotAlertCnt)
	}
}

func TestRecoveryConcurrentLiveWAL(t *testing.T) {
	ctx := context.Background()
	live, dbPath := openRecoveryTestDB(t)
	now := time.Now().UTC()
	nowFn := func() time.Time { return now }
	hash, _ := HashPassword(ctx, "InitialPass123")
	adminID := seedRecoveryAdmin(t, live, now, hash, 1, 1)
	seedSessionsAndTokens(t, live, adminID, now)

	stop := make(chan struct{})
	errCh := make(chan error, 1)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		i := 0
		for {
			select {
			case <-stop:
				return
			default:
				i++
				if _, err := live.DB.ExecContext(ctx,
					`INSERT OR REPLACE INTO system_settings(key, value, updated_at) VALUES('heartbeat', ?, ?)`,
					fmt.Sprintf("tick-%d", i), db.FormatUTC(time.Now().UTC())); err != nil {
					select {
					case errCh <- fmt.Errorf("live writer failed at tick %d: %w", i, err):
					default:
					}
					return
				}
				var v string
				if err := live.DB.QueryRowContext(ctx, `SELECT value FROM system_settings WHERE key = 'heartbeat'`).Scan(&v); err != nil {
					select {
					case errCh <- fmt.Errorf("live reader failed at tick %d: %w", i, err):
					default:
					}
					return
				}
				time.Sleep(2 * time.Millisecond)
			}
		}
	}()

	// Give the live writer a head start.
	time.Sleep(25 * time.Millisecond)

	recStore, err := db.OpenExisting(ctx, dbPath, false, 10000)
	if err != nil {
		close(stop)
		wg.Wait()
		t.Fatalf("OpenExisting rw: %v", err)
	}
	if _, err := RecoveryResetPassword(ctx, recStore.DB, nowFn, "ConcurrentPass123!", true, false); err != nil {
		_ = recStore.Close()
		close(stop)
		wg.Wait()
		t.Fatalf("RecoveryResetPassword under WAL load: %v", err)
	}
	if _, err := RecoverySetUsername(ctx, recStore.DB, nowFn, "live_admin", false); err != nil {
		_ = recStore.Close()
		close(stop)
		wg.Wait()
		t.Fatalf("RecoverySetUsername under WAL load: %v", err)
	}
	if _, err := RecoveryDisableTOTP(ctx, recStore.DB, nowFn, false); err != nil {
		_ = recStore.Close()
		close(stop)
		wg.Wait()
		t.Fatalf("RecoveryDisableTOTP under WAL load: %v", err)
	}
	if _, err := RecoveryRevokeSessions(ctx, recStore.DB, nowFn); err != nil {
		_ = recStore.Close()
		close(stop)
		wg.Wait()
		t.Fatalf("RecoveryRevokeSessions under WAL load: %v", err)
	}
	if err := recStore.Close(); err != nil {
		close(stop)
		wg.Wait()
		t.Fatalf("close recStore: %v", err)
	}

	close(stop)
	wg.Wait()
	select {
	case err := <-errCh:
		t.Fatalf("live goroutine error: %v", err)
	default:
	}

	var check string
	if err := live.DB.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&check); err != nil {
		t.Fatalf("integrity_check: %v", err)
	}
	if check != "ok" {
		t.Fatalf("expected integrity_check=ok, got %q", check)
	}
}
