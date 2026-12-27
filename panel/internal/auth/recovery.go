package auth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
)

const (
	recoveryActorType  = "system"
	recoveryActorID    = "cli-recovery"
	recoveryClientName = "lite-panel-cli"
)

// RecoveryStatus summarizes the sole administrator's login and credential state without exposing any secrets.
type RecoveryStatus struct {
	AdminID             string `json:"admin_id"`
	Username            string `json:"username"`
	PasswordEnabled     bool   `json:"password_enabled"`
	TOTPEnabled         bool   `json:"totp_enabled"`
	PasskeyCount        int64  `json:"passkey_count"`
	ActiveSessionCount  int64  `json:"active_session_count"`
	ActiveAPITokenCount int64  `json:"active_api_token_count"`
	SSHKVConfigured     bool   `json:"ssh_kv_configured"`
}

// RecoveryResult summarizes password/session recovery actions.
type RecoveryResult struct {
	AdminID         string `json:"admin_id"`
	Username        string `json:"username"`
	PasswordEnabled bool   `json:"password_enabled"`
	RevokedSessions int64  `json:"revoked_sessions"`
}

// RecoveryUsernameResult summarizes an offline username update.
type RecoveryUsernameResult struct {
	AdminID         string `json:"admin_id"`
	OldUsername     string `json:"old_username"`
	NewUsername     string `json:"new_username"`
	RevokedSessions int64  `json:"revoked_sessions"`
}

// RecoveryDisableTOTPResult summarizes an offline TOTP disable action.
type RecoveryDisableTOTPResult struct {
	AdminID          string `json:"admin_id"`
	Username         string `json:"username"`
	RevokedSessions  int64  `json:"revoked_sessions"`
	SSHKVSyncPending bool   `json:"ssh_kv_sync_pending"`
}

type recoveryAdminRow struct {
	id              string
	username        string
	passwordHash    string
	passwordEnabled bool
	totpEnabled     bool
}

type queryContexter interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func recoveryNow(nowFn func() time.Time) time.Time {
	if nowFn == nil {
		return db.NowUTC()
	}
	return nowFn().UTC()
}

func loadSoleAdmin(ctx context.Context, q queryContexter) (*recoveryAdminRow, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT id, username, password_hash, password_enabled, totp_enabled
		FROM admins
		ORDER BY created_at ASC
		LIMIT 2
	`)
	if err != nil {
		return nil, fmt.Errorf("query administrator: %w", err)
	}
	defer rows.Close()

	var admins []recoveryAdminRow
	for rows.Next() {
		var row recoveryAdminRow
		var passEn, totpEn int
		if err := rows.Scan(&row.id, &row.username, &row.passwordHash, &passEn, &totpEn); err != nil {
			return nil, fmt.Errorf("scan administrator: %w", err)
		}
		row.passwordEnabled = passEn == 1
		row.totpEnabled = totpEn == 1
		admins = append(admins, row)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate administrator rows: %w", err)
	}
	if len(admins) == 0 {
		return nil, errors.New("no administrator account found")
	}
	if len(admins) > 1 {
		return nil, errors.New("multiple administrator accounts found; recovery aborted")
	}
	return &admins[0], nil
}

func isSSHKVConfigured(ctx context.Context, q queryContexter) (bool, error) {
	var nsID, syncedAt, secretEnc string
	err := q.QueryRowContext(ctx, `
		SELECT ssh_kv_namespace_id, ssh_totp_synced_at, ssh_totp_secret_enc
		FROM cf_edge_config
		WHERE id = 1
	`).Scan(&nsID, &syncedAt, &secretEnc)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, fmt.Errorf("query cf_edge_config: %w", err)
	}
	return nsID != "" || syncedAt != "" || secretEnc != "", nil
}

func revokeAllAdminSessionsTx(ctx context.Context, tx *sql.Tx, adminID, nowStr string) (int64, error) {
	var activeCount int64
	if err := tx.QueryRowContext(ctx, `
		SELECT COUNT(1)
		FROM admin_sessions
		WHERE admin_id = ? AND expires_at > ? AND idle_expires_at > ?
	`, adminID, nowStr, nowStr).Scan(&activeCount); err != nil {
		return 0, fmt.Errorf("count active admin sessions: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM admin_sessions WHERE admin_id = ?`, adminID); err != nil {
		return 0, fmt.Errorf("delete admin sessions: %w", err)
	}
	return activeCount, nil
}

func writeRecoveryAuditAndAlertTx(ctx context.Context, tx *sql.Tx, adminID, action string, detail any, alertTitle, alertBody, nowStr string) error {
	detailBytes, err := json.Marshal(detail)
	if err != nil {
		return fmt.Errorf("marshal recovery audit detail: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO audit_logs(actor_type, actor_id, token_id, client_name, action, resource_type, resource_id, ip, status, detail_json, created_at)
		VALUES(?, ?, '', ?, ?, 'admin', ?, '', 'ok', ?, ?)
	`, recoveryActorType, recoveryActorID, recoveryClientName, action, adminID, string(detailBytes), nowStr); err != nil {
		return fmt.Errorf("insert recovery audit log: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO alert_events(kind, node_uuid, severity, title, body, created_at)
		VALUES('login', NULL, 'warning', ?, ?, ?)
	`, alertTitle, alertBody, nowStr); err != nil {
		return fmt.Errorf("insert recovery alert event: %w", err)
	}
	return nil
}

// GetRecoveryStatus returns a strictly read-only summary of the sole administrator account.
func GetRecoveryStatus(ctx context.Context, conn *sql.DB) (*RecoveryStatus, error) {
	if conn == nil {
		return nil, errors.New("database connection is nil")
	}
	admin, err := loadSoleAdmin(ctx, conn)
	if err != nil {
		return nil, err
	}
	nowStr := db.FormatUTC(db.NowUTC())

	var passkeyCount, sessionCount, tokenCount int64
	if err := conn.QueryRowContext(ctx, `SELECT COUNT(1) FROM admin_passkeys WHERE admin_id = ?`, admin.id).Scan(&passkeyCount); err != nil {
		return nil, fmt.Errorf("count admin passkeys: %w", err)
	}
	if err := conn.QueryRowContext(ctx, `
		SELECT COUNT(1)
		FROM admin_sessions
		WHERE admin_id = ? AND expires_at > ? AND idle_expires_at > ?
	`, admin.id, nowStr, nowStr).Scan(&sessionCount); err != nil {
		return nil, fmt.Errorf("count active admin sessions: %w", err)
	}
	if err := conn.QueryRowContext(ctx, `
		SELECT COUNT(1)
		FROM api_tokens
		WHERE admin_id = ? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at = '' OR expires_at > ?)
	`, admin.id, nowStr).Scan(&tokenCount); err != nil {
		return nil, fmt.Errorf("count active api tokens: %w", err)
	}
	sshKVConfigured, err := isSSHKVConfigured(ctx, conn)
	if err != nil {
		return nil, err
	}

	return &RecoveryStatus{
		AdminID:             admin.id,
		Username:            admin.username,
		PasswordEnabled:     admin.passwordEnabled,
		TOTPEnabled:         admin.totpEnabled,
		PasskeyCount:        passkeyCount,
		ActiveSessionCount:  sessionCount,
		ActiveAPITokenCount: tokenCount,
		SSHKVConfigured:     sshKVConfigured,
	}, nil
}

// RecoveryResetPassword resets the sole administrator's password hash (and optionally enables
// password login and revokes all sessions) within a single transaction with audit and alert rows.
func RecoveryResetPassword(ctx context.Context, conn *sql.DB, nowFn func() time.Time, newPassword string, enablePassword, revokeSessions bool) (*RecoveryResult, error) {
	if conn == nil {
		return nil, errors.New("database connection is nil")
	}
	if err := ValidateNewPassword(newPassword); err != nil {
		return nil, err
	}
	argonCtx, cancel := withArgonTimeout(ctx)
	newHash, err := HashPassword(argonCtx, newPassword)
	cancel()
	if err != nil {
		return nil, fmt.Errorf("hash recovery password: %w", err)
	}

	nowStr := db.FormatUTC(recoveryNow(nowFn))
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin recovery reset password tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	admin, err := loadSoleAdmin(ctx, tx)
	if err != nil {
		return nil, err
	}
	resultingPassEnabled := admin.passwordEnabled || enablePassword
	passEnInt := 0
	if resultingPassEnabled {
		passEnInt = 1
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE admins
		SET password_hash = ?, password_enabled = ?, updated_at = ?
		WHERE id = ?
	`, newHash, passEnInt, nowStr, admin.id); err != nil {
		return nil, fmt.Errorf("update admin password: %w", err)
	}

	var revoked int64
	if revokeSessions {
		revoked, err = revokeAllAdminSessionsTx(ctx, tx, admin.id, nowStr)
		if err != nil {
			return nil, err
		}
	}

	detail := struct {
		PasswordEnabled bool  `json:"password_enabled"`
		RevokeSessions  bool  `json:"revoke_sessions"`
		RevokedSessions int64 `json:"revoked_sessions"`
	}{
		PasswordEnabled: resultingPassEnabled,
		RevokeSessions:  revokeSessions,
		RevokedSessions: revoked,
	}
	alertBody := fmt.Sprintf("CLI recovery reset password for admin %q (password_enabled=%t, revoked_sessions=%d).",
		admin.username, resultingPassEnabled, revoked)
	if err := writeRecoveryAuditAndAlertTx(ctx, tx, admin.id, "admin.recovery.password.reset", detail,
		"CLI recovery: administrator password reset", alertBody, nowStr); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit recovery reset password tx: %w", err)
	}
	return &RecoveryResult{
		AdminID:         admin.id,
		Username:        admin.username,
		PasswordEnabled: resultingPassEnabled,
		RevokedSessions: revoked,
	}, nil
}

// RecoverySetUsername updates the sole administrator's username (and optionally revokes all
// sessions) within a single transaction with audit and alert rows.
func RecoverySetUsername(ctx context.Context, conn *sql.DB, nowFn func() time.Time, newUsername string, revokeSessions bool) (*RecoveryUsernameResult, error) {
	if conn == nil {
		return nil, errors.New("database connection is nil")
	}
	trimmed, err := ValidateUsername(newUsername)
	if err != nil {
		return nil, err
	}

	nowStr := db.FormatUTC(recoveryNow(nowFn))
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin recovery set username tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	admin, err := loadSoleAdmin(ctx, tx)
	if err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE admins
		SET username = ?, updated_at = ?
		WHERE id = ?
	`, trimmed, nowStr, admin.id); err != nil {
		return nil, fmt.Errorf("update admin username: %w", err)
	}

	var revoked int64
	if revokeSessions {
		revoked, err = revokeAllAdminSessionsTx(ctx, tx, admin.id, nowStr)
		if err != nil {
			return nil, err
		}
	}

	detail := struct {
		OldUsername     string `json:"old_username"`
		NewUsername     string `json:"new_username"`
		RevokeSessions  bool   `json:"revoke_sessions"`
		RevokedSessions int64  `json:"revoked_sessions"`
	}{
		OldUsername:     admin.username,
		NewUsername:     trimmed,
		RevokeSessions:  revokeSessions,
		RevokedSessions: revoked,
	}
	alertBody := fmt.Sprintf("CLI recovery changed administrator username from %q to %q (revoked_sessions=%d).",
		admin.username, trimmed, revoked)
	if err := writeRecoveryAuditAndAlertTx(ctx, tx, admin.id, "admin.recovery.username.update", detail,
		"CLI recovery: administrator username updated", alertBody, nowStr); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit recovery set username tx: %w", err)
	}
	return &RecoveryUsernameResult{
		AdminID:         admin.id,
		OldUsername:     admin.username,
		NewUsername:     trimmed,
		RevokedSessions: revoked,
	}, nil
}

// RecoveryEnablePassword re-enables password login if the stored hash is a valid $argon2id$ PHC string.
func RecoveryEnablePassword(ctx context.Context, conn *sql.DB, nowFn func() time.Time) (*RecoveryResult, error) {
	if conn == nil {
		return nil, errors.New("database connection is nil")
	}

	nowStr := db.FormatUTC(recoveryNow(nowFn))
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin recovery enable password tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	admin, err := loadSoleAdmin(ctx, tx)
	if err != nil {
		return nil, err
	}
	if admin.passwordHash == "" || !strings.HasPrefix(admin.passwordHash, "$argon2id$") {
		return nil, errors.New("stored password hash is missing or not an $argon2id$ hash; run reset-password instead")
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE admins
		SET password_enabled = 1, updated_at = ?
		WHERE id = ?
	`, nowStr, admin.id); err != nil {
		return nil, fmt.Errorf("enable password login: %w", err)
	}

	detail := struct {
		PreviousEnabled bool `json:"previous_enabled"`
		PasswordEnabled bool `json:"password_enabled"`
	}{
		PreviousEnabled: admin.passwordEnabled,
		PasswordEnabled: true,
	}
	alertBody := fmt.Sprintf("CLI recovery enabled password login for admin %q.", admin.username)
	if err := writeRecoveryAuditAndAlertTx(ctx, tx, admin.id, "admin.recovery.password_login.enable", detail,
		"CLI recovery: password login enabled", alertBody, nowStr); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit recovery enable password tx: %w", err)
	}
	return &RecoveryResult{
		AdminID:         admin.id,
		Username:        admin.username,
		PasswordEnabled: true,
		RevokedSessions: 0,
	}, nil
}

// RecoveryDisableTOTP disables TOTP for the sole administrator, marks SSH KV sync pending when
// configured (without deleting cloud KV state), and optionally revokes all sessions.
func RecoveryDisableTOTP(ctx context.Context, conn *sql.DB, nowFn func() time.Time, revokeSessions bool) (*RecoveryDisableTOTPResult, error) {
	if conn == nil {
		return nil, errors.New("database connection is nil")
	}

	nowStr := db.FormatUTC(recoveryNow(nowFn))
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin recovery disable totp tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	admin, err := loadSoleAdmin(ctx, tx)
	if err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE admins
		SET totp_enabled = 0, totp_secret_enc = '', totp_last_counter = 0, updated_at = ?
		WHERE id = ?
	`, nowStr, admin.id); err != nil {
		return nil, fmt.Errorf("disable admin totp: %w", err)
	}

	sshKVConfigured, err := isSSHKVConfigured(ctx, tx)
	if err != nil {
		return nil, err
	}
	if sshKVConfigured {
		if _, err := tx.ExecContext(ctx, `UPDATE cf_edge_config SET ssh_totp_synced_at = '' WHERE id = 1`); err != nil {
			return nil, fmt.Errorf("clear ssh_totp_synced_at: %w", err)
		}
	}

	var revoked int64
	if revokeSessions {
		revoked, err = revokeAllAdminSessionsTx(ctx, tx, admin.id, nowStr)
		if err != nil {
			return nil, err
		}
	}

	detail := struct {
		PreviousEnabled  bool  `json:"previous_enabled"`
		RevokeSessions   bool  `json:"revoke_sessions"`
		RevokedSessions  int64 `json:"revoked_sessions"`
		SSHKVSyncPending bool  `json:"ssh_kv_sync_pending"`
	}{
		PreviousEnabled:  admin.totpEnabled,
		RevokeSessions:   revokeSessions,
		RevokedSessions:  revoked,
		SSHKVSyncPending: sshKVConfigured,
	}
	alertBody := fmt.Sprintf("CLI recovery disabled TOTP for admin %q (revoked_sessions=%d, ssh_kv_sync_pending=%t).",
		admin.username, revoked, sshKVConfigured)
	if sshKVConfigured {
		alertBody += " Cloud SSH KV was not deleted; re-sync or clear it from the panel."
	}
	if err := writeRecoveryAuditAndAlertTx(ctx, tx, admin.id, "admin.recovery.totp.disable", detail,
		"CLI recovery: administrator TOTP disabled", alertBody, nowStr); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit recovery disable totp tx: %w", err)
	}
	return &RecoveryDisableTOTPResult{
		AdminID:          admin.id,
		Username:         admin.username,
		RevokedSessions:  revoked,
		SSHKVSyncPending: sshKVConfigured,
	}, nil
}

// RecoveryRevokeSessions deletes all admin_sessions for the sole administrator without touching api_tokens.
func RecoveryRevokeSessions(ctx context.Context, conn *sql.DB, nowFn func() time.Time) (*RecoveryResult, error) {
	if conn == nil {
		return nil, errors.New("database connection is nil")
	}

	nowStr := db.FormatUTC(recoveryNow(nowFn))
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin recovery revoke sessions tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	admin, err := loadSoleAdmin(ctx, tx)
	if err != nil {
		return nil, err
	}
	revoked, err := revokeAllAdminSessionsTx(ctx, tx, admin.id, nowStr)
	if err != nil {
		return nil, err
	}

	detail := struct {
		RevokedSessions int64 `json:"revoked_sessions"`
	}{
		RevokedSessions: revoked,
	}
	alertBody := fmt.Sprintf("CLI recovery revoked %d active session(s) for admin %q (API tokens untouched).",
		revoked, admin.username)
	if err := writeRecoveryAuditAndAlertTx(ctx, tx, admin.id, "admin.recovery.sessions.revoke", detail,
		"CLI recovery: administrator sessions revoked", alertBody, nowStr); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit recovery revoke sessions tx: %w", err)
	}
	return &RecoveryResult{
		AdminID:         admin.id,
		Username:        admin.username,
		PasswordEnabled: admin.passwordEnabled,
		RevokedSessions: revoked,
	}, nil
}
