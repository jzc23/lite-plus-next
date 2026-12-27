package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
	"weak"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

const maxSessionUserAgentBytes = 256

// SecurityEvent describes sensitive admin account lifecycle events for security notifications.
type SecurityEvent struct {
	Kind           string // "username_changed" | "password_changed" | "sessions_revoked"
	Username       string
	OldUsername    string
	IP             string
	Scope          string
	RevokedCount   int64
	SessionRotated bool
	CurrentRevoked bool
}

// ChangeUsernameResult is returned by ChangeUsername.
type ChangeUsernameResult struct {
	OldUsername string     `json:"-"`
	Admin       *AdminInfo `json:"admin"`
}

// ChangePasswordResult is returned by ChangePassword.
type ChangePasswordResult struct {
	Username        string       `json:"-"`
	RevokedCount    int64        `json:"revoked_count"`
	CurrentRevoked  bool         `json:"current_revoked"`
	SessionRotated  bool         `json:"session_rotated"`
	NewSessionToken string       `json:"-"`
	NewSession      *SessionInfo `json:"-"`
}

// AdminSessionItem is the public representation of an active admin session (never exposes token_hash).
type AdminSessionItem struct {
	ID               string     `json:"id"`
	IP               string     `json:"ip"`
	UserAgent        string     `json:"user_agent"`
	CreatedAt        time.Time  `json:"created_at"`
	LastSeenAt       time.Time  `json:"last_seen_at"`
	ExpiresAt        time.Time  `json:"expires_at"`
	IdleExpiresAt    time.Time  `json:"idle_expires_at"`
	StepUpVerifiedAt *time.Time `json:"step_up_verified_at,omitempty"`
	IsCurrent        bool       `json:"is_current"`
}

// RevokeSessionsResult summarizes bulk session revocation.
type RevokeSessionsResult struct {
	RevokedCount   int64 `json:"revoked_count"`
	CurrentRevoked bool  `json:"current_revoked"`
}

var (
	securityEventHooksMu sync.RWMutex
	securityEventHooks   = make(map[weak.Pointer[Service]]func(ctx context.Context, ev SecurityEvent))
)

// SetSecurityEventHook registers a callback invoked asynchronously on account security events.
func (s *Service) SetSecurityEventHook(fn func(ctx context.Context, ev SecurityEvent)) {
	wp := weak.Make(s)
	securityEventHooksMu.Lock()
	defer securityEventHooksMu.Unlock()
	if fn == nil {
		delete(securityEventHooks, wp)
		return
	}
	if _, exists := securityEventHooks[wp]; !exists {
		runtime.AddCleanup(s, func(key weak.Pointer[Service]) {
			securityEventHooksMu.Lock()
			delete(securityEventHooks, key)
			securityEventHooksMu.Unlock()
		}, wp)
	}
	securityEventHooks[wp] = fn
}

// EmitSecurityEvent dispatches a security event asynchronously to the registered hook, if any.
func (s *Service) EmitSecurityEvent(ev SecurityEvent) {
	s.emitSecurityEvent(ev)
}

func (s *Service) emitSecurityEvent(ev SecurityEvent) {
	wp := weak.Make(s)
	securityEventHooksMu.RLock()
	fn := securityEventHooks[wp]
	securityEventHooksMu.RUnlock()
	if fn == nil {
		return
	}
	go func() {
		bgCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		fn(bgCtx, ev)
	}()
}

// CheckReauthAllowed exposes the (ip, adminID) re-authentication rate limiter to API handlers.
func (s *Service) CheckReauthAllowed(ip, adminID string) (bool, time.Duration) {
	return s.limiter.CheckReauthAllowed(ip, adminID)
}

// RecordReauthFailure records a failed re-authentication / step-up verification attempt.
func (s *Service) RecordReauthFailure(ip, adminID string) bool {
	return s.limiter.RecordReauthFailure(ip, adminID)
}

// ResetReauthFailures clears re-authentication failure history after a successful verification.
func (s *Service) ResetReauthFailures(ip, adminID string) {
	s.limiter.ResetReauthFailures(ip, adminID)
}

// IsStepUpFresh reports whether sessionID currently holds a fresh step-up verification in SQLite.
func (s *Service) IsStepUpFresh(ctx context.Context, sessionID, adminID string) (bool, error) {
	return s.loadFreshStepUpStatus(ctx, sessionID, adminID)
}

func (s *Service) loadFreshStepUpStatus(ctx context.Context, sessionID, adminID string) (bool, error) {
	if sessionID == "" || adminID == "" {
		return false, nil
	}
	var stepUpStr sql.NullString
	err := s.db.QueryRowContext(ctx, `
		SELECT step_up_verified_at
		FROM admin_sessions
		WHERE id = ? AND admin_id = ?
	`, sessionID, adminID).Scan(&stepUpStr)
	if err != nil {
		if err == sql.ErrNoRows {
			return false, nil
		}
		return false, fmt.Errorf("query session step-up status: %w", err)
	}
	if !stepUpStr.Valid || strings.TrimSpace(stepUpStr.String) == "" {
		return false, nil
	}
	t, err := db.ParseUTC(stepUpStr.String)
	if err != nil {
		return false, nil
	}
	return s.now().Sub(t) <= s.cfg.StepUpTTL, nil
}

func (s *Service) verifyCurrentPasswordForAction(ctx context.Context, adminID, sessionID, currentPassword, ip string) (username, passwordHash string, passwordEnabled bool, err error) {
	var passEn, totpEn int
	err = s.db.QueryRowContext(ctx, `
		SELECT username, password_hash, password_enabled, totp_enabled
		FROM admins
		WHERE id = ?
	`, adminID).Scan(&username, &passwordHash, &passEn, &totpEn)
	if err != nil {
		if err == sql.ErrNoRows {
			return "", "", false, apierr.NotFound(apierr.CodeNotFound, "admin not found")
		}
		return "", "", false, fmt.Errorf("query admin credentials: %w", err)
	}

	if totpEn == 1 || passEn == 0 {
		fresh, err := s.loadFreshStepUpStatus(ctx, sessionID, adminID)
		if err != nil {
			return "", "", false, err
		}
		if !fresh {
			return "", "", false, apierr.Forbidden(apierr.CodeAuthStepUpRequired,
				"step-up verification is required for this sensitive operation").
				WithSuggestion("verify via TOTP or Passkey step-up and retry")
		}
	}

	if passEn == 1 {
		if currentPassword == "" {
			return "", "", true, apierr.BadRequest(apierr.CodeValidationFailed, "current password is required").
				WithField("current_password")
		}
		if allowed, retryAfter := s.limiter.CheckReauthAllowed(ip, adminID); !allowed {
			return "", "", true, apierr.TooManyRequests(apierr.CodeAuthRateLimited,
				fmt.Sprintf("too many failed verification attempts, locked for %ds", int(retryAfter.Seconds()))).
				WithSuggestion("wait 3 minutes before retrying")
		}

		argonCtx, cancel := withArgonTimeout(ctx)
		ok, vErr := VerifyPassword(argonCtx, currentPassword, passwordHash)
		argonTimedOut := errors.Is(argonCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil
		cancel()
		if vErr != nil {
			if argonTimedOut && errors.Is(vErr, context.DeadlineExceeded) {
				return "", "", true, apierr.TooManyRequests(apierr.CodeAuthRateLimited, "authentication worker busy, retry shortly").
					WithSuggestion("retry in a few seconds")
			}
			return "", "", true, fmt.Errorf("verify current password: %w", vErr)
		}
		if !ok {
			s.limiter.RecordReauthFailure(ip, adminID)
			return "", "", true, apierr.Unauthorized(apierr.CodeAuthInvalidCredentials, "current password is incorrect").
				WithField("current_password")
		}
		s.limiter.ResetReauthFailures(ip, adminID)
	}

	return username, passwordHash, passEn == 1, nil
}

// ChangeUsername updates the sole administrator's login username after re-authentication/step-up checks.
func (s *Service) ChangeUsername(ctx context.Context, adminID, sessionID, newUsername, currentPassword, ip string) (*ChangeUsernameResult, error) {
	trimmed, err := ValidateUsername(newUsername)
	if err != nil {
		return nil, err
	}
	if currentPassword != "" && trimmed == currentPassword {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "new username must not match your password").
			WithField("new_username")
	}

	if _, _, _, err := s.verifyCurrentPasswordForAction(ctx, adminID, sessionID, currentPassword, ip); err != nil {
		return nil, err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin change username tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var oldUsername string
	if err := tx.QueryRowContext(ctx, `SELECT username FROM admins WHERE id = ?`, adminID).Scan(&oldUsername); err != nil {
		if err == sql.ErrNoRows {
			return nil, apierr.NotFound(apierr.CodeNotFound, "admin not found")
		}
		return nil, fmt.Errorf("query current username: %w", err)
	}
	if trimmed == oldUsername {
		return nil, apierr.Conflict(apierr.CodeConflict, "new username must be different from current username").
			WithField("new_username")
	}

	res, err := tx.ExecContext(ctx, `
		UPDATE admins
		SET username = ?, updated_at = ?
		WHERE id = ? AND username = ?
	`, trimmed, db.FormatUTC(s.now()), adminID, oldUsername)
	if err != nil {
		return nil, fmt.Errorf("update admin username: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return nil, fmt.Errorf("check update username rows: %w", err)
	}
	if affected == 0 {
		return nil, apierr.Conflict(apierr.CodeConflict, "username was concurrently modified, please retry").
			WithField("new_username")
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit change username tx: %w", err)
	}

	s.clearChallengesForAdmin(adminID)
	admin, err := s.GetAdminByID(ctx, adminID)
	if err != nil {
		return nil, err
	}
	s.emitSecurityEvent(SecurityEvent{
		Kind:        "username_changed",
		Username:    admin.Username,
		OldUsername: oldUsername,
		IP:          ip,
	})
	return &ChangeUsernameResult{
		OldUsername: oldUsername,
		Admin:       admin,
	}, nil
}

// ChangePassword updates the admin's Argon2id password hash, revokes other (or all) sessions,
// and atomically rotates the current session (clearing step_up_verified_at) when revokeAll is false.
func (s *Service) ChangePassword(ctx context.Context, adminID, sessionID, currentPassword, newPassword string, revokeAll bool, ip, userAgent string) (*ChangePasswordResult, error) {
	if err := ValidateNewPassword(newPassword); err != nil {
		return nil, err
	}

	username, oldHash, passwordEnabled, err := s.verifyCurrentPasswordForAction(ctx, adminID, sessionID, currentPassword, ip)
	if err != nil {
		return nil, err
	}
	if passwordEnabled && newPassword == currentPassword {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "new password must be different from current password").
			WithField("new_password")
	}

	argonCtx, cancel := withArgonTimeout(ctx)
	newHash, err := HashPassword(argonCtx, newPassword)
	argonTimedOut := errors.Is(argonCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil
	cancel()
	if err != nil {
		if argonTimedOut && errors.Is(err, context.DeadlineExceeded) {
			return nil, apierr.TooManyRequests(apierr.CodeAuthRateLimited, "authentication worker busy, retry shortly").
				WithSuggestion("retry in a few seconds")
		}
		return nil, fmt.Errorf("hash new password: %w", err)
	}

	now := s.now()
	nowStr := db.FormatUTC(now)

	var newRawTok, newTokenHash, newSessID string
	var absExp, idleExp time.Time
	if !revokeAll {
		newRawTok, err = crypto.RandomHex(32)
		if err != nil {
			return nil, err
		}
		newTokenHash, err = s.keys.HMACToken(crypto.PurposeSessionHMAC, newRawTok)
		if err != nil {
			return nil, err
		}
		newSessID, err = crypto.NewUUIDv4()
		if err != nil {
			return nil, err
		}
		absExp = now.Add(s.cfg.SessionTTL)
		idleExp = now.Add(s.cfg.SessionIdleTTL)
		if idleExp.After(absExp) {
			idleExp = absExp
		}
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin change password tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, `
		UPDATE admins
		SET password_hash = ?, updated_at = ?
		WHERE id = ? AND password_hash = ?
	`, newHash, nowStr, adminID, oldHash)
	if err != nil {
		return nil, fmt.Errorf("update admin password: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return nil, fmt.Errorf("check update password rows: %w", err)
	}
	if affected == 0 {
		return nil, apierr.Conflict(apierr.CodeConflict, "password was concurrently modified, please retry")
	}

	var revokedCount int64
	var newSess *SessionInfo
	if revokeAll {
		if err := tx.QueryRowContext(ctx, `
			SELECT COUNT(1) FROM admin_sessions
			WHERE admin_id = ? AND expires_at > ? AND idle_expires_at > ?
		`, adminID, nowStr, nowStr).Scan(&revokedCount); err != nil {
			return nil, fmt.Errorf("count active sessions: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM admin_sessions WHERE admin_id = ?`, adminID); err != nil {
			return nil, fmt.Errorf("revoke all sessions: %w", err)
		}
	} else {
		var createdStr string
		if err := tx.QueryRowContext(ctx, `
			SELECT created_at FROM admin_sessions WHERE id = ? AND admin_id = ?
		`, sessionID, adminID).Scan(&createdStr); err != nil {
			if err == sql.ErrNoRows {
				return nil, apierr.Unauthorized(apierr.CodeAuthRequired, "session expired or revoked")
			}
			return nil, fmt.Errorf("query current session: %w", err)
		}
		createdAt, _ := db.ParseUTC(createdStr)

		if err := tx.QueryRowContext(ctx, `
			SELECT COUNT(1) FROM admin_sessions
			WHERE admin_id = ? AND id != ? AND expires_at > ? AND idle_expires_at > ?
		`, adminID, sessionID, nowStr, nowStr).Scan(&revokedCount); err != nil {
			return nil, fmt.Errorf("count other active sessions: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM admin_sessions WHERE admin_id = ? AND id != ?`, adminID, sessionID); err != nil {
			return nil, fmt.Errorf("revoke other sessions: %w", err)
		}

		rotRes, err := tx.ExecContext(ctx, `
			UPDATE admin_sessions
			SET id = ?, token_hash = ?, ip = ?, user_agent = ?, last_seen_at = ?,
			    expires_at = ?, idle_expires_at = ?, step_up_verified_at = NULL
			WHERE id = ? AND admin_id = ?
		`, newSessID, newTokenHash, ip, truncateUTF8(userAgent, maxSessionUserAgentBytes), nowStr,
			db.FormatUTC(absExp), db.FormatUTC(idleExp), sessionID, adminID)
		if err != nil {
			return nil, fmt.Errorf("rotate current session: %w", err)
		}
		rotAffected, err := rotRes.RowsAffected()
		if err != nil {
			return nil, fmt.Errorf("check rotate session rows: %w", err)
		}
		if rotAffected == 0 {
			return nil, apierr.Unauthorized(apierr.CodeAuthRequired, "session expired or revoked")
		}
		newSess = &SessionInfo{
			ID:               newSessID,
			AdminID:          adminID,
			Username:         username,
			CreatedAt:        createdAt,
			LastSeenAt:       now,
			ExpiresAt:        absExp,
			IdleExpiresAt:    idleExp,
			StepUpVerifiedAt: nil,
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit change password tx: %w", err)
	}

	s.clearChallengesForAdmin(adminID)
	s.emitSecurityEvent(SecurityEvent{
		Kind:           "password_changed",
		Username:       username,
		IP:             ip,
		RevokedCount:   revokedCount,
		SessionRotated: !revokeAll,
		CurrentRevoked: revokeAll,
	})
	return &ChangePasswordResult{
		Username:        username,
		RevokedCount:    revokedCount,
		CurrentRevoked:  revokeAll,
		SessionRotated:  !revokeAll,
		NewSessionToken: newRawTok,
		NewSession:      newSess,
	}, nil
}

// ListSessions returns all active non-expired sessions for adminID ordered by last_seen_at DESC.
func (s *Service) ListSessions(ctx context.Context, adminID, currentSessionID string) ([]AdminSessionItem, error) {
	nowStr := db.FormatUTC(s.now())
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, ip, user_agent, created_at, last_seen_at, expires_at, idle_expires_at, step_up_verified_at
		FROM admin_sessions
		WHERE admin_id = ? AND expires_at > ? AND idle_expires_at > ?
		ORDER BY last_seen_at DESC
	`, adminID, nowStr, nowStr)
	if err != nil {
		return nil, fmt.Errorf("list admin sessions: %w", err)
	}
	defer rows.Close()

	out := make([]AdminSessionItem, 0)
	for rows.Next() {
		var item AdminSessionItem
		var createdStr, lastSeenStr, expStr, idleExpStr string
		var stepUpStr sql.NullString
		if err := rows.Scan(&item.ID, &item.IP, &item.UserAgent, &createdStr, &lastSeenStr, &expStr, &idleExpStr, &stepUpStr); err != nil {
			return nil, err
		}
		item.UserAgent = truncateUTF8(item.UserAgent, maxSessionUserAgentBytes)
		item.CreatedAt, _ = db.ParseUTC(createdStr)
		item.LastSeenAt, _ = db.ParseUTC(lastSeenStr)
		item.ExpiresAt, _ = db.ParseUTC(expStr)
		item.IdleExpiresAt, _ = db.ParseUTC(idleExpStr)
		if stepUpStr.Valid && stepUpStr.String != "" {
			if t, err := db.ParseUTC(stepUpStr.String); err == nil {
				item.StepUpVerifiedAt = &t
			}
		}
		item.IsCurrent = item.ID == currentSessionID
		out = append(out, item)
	}
	return out, rows.Err()
}

// RevokeSessions revokes either all other sessions ("others") or all sessions including current ("all").
func (s *Service) RevokeSessions(ctx context.Context, adminID, currentSessionID, scope string) (*RevokeSessionsResult, error) {
	scope = strings.TrimSpace(scope)
	if scope != "others" && scope != "all" {
		return nil, apierr.BadRequest(apierr.CodeInvalidArgument, "scope must be 'others' or 'all'").
			WithField("scope")
	}

	nowStr := db.FormatUTC(s.now())
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin revoke sessions tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var count int64
	if scope == "others" {
		if err := tx.QueryRowContext(ctx, `
			SELECT COUNT(1) FROM admin_sessions
			WHERE admin_id = ? AND id != ? AND expires_at > ? AND idle_expires_at > ?
		`, adminID, currentSessionID, nowStr, nowStr).Scan(&count); err != nil {
			return nil, fmt.Errorf("count other sessions: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `
			DELETE FROM admin_sessions WHERE admin_id = ? AND id != ?
		`, adminID, currentSessionID); err != nil {
			return nil, fmt.Errorf("delete other sessions: %w", err)
		}
		if err := tx.Commit(); err != nil {
			return nil, fmt.Errorf("commit revoke others tx: %w", err)
		}
		return &RevokeSessionsResult{RevokedCount: count, CurrentRevoked: false}, nil
	}

	if err := tx.QueryRowContext(ctx, `
		SELECT COUNT(1) FROM admin_sessions
		WHERE admin_id = ? AND expires_at > ? AND idle_expires_at > ?
	`, adminID, nowStr, nowStr).Scan(&count); err != nil {
		return nil, fmt.Errorf("count all sessions: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM admin_sessions WHERE admin_id = ?`, adminID); err != nil {
		return nil, fmt.Errorf("delete all sessions: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit revoke all tx: %w", err)
	}
	s.clearChallengesForAdmin(adminID)
	return &RevokeSessionsResult{RevokedCount: count, CurrentRevoked: true}, nil
}

// RevokeSessionByID deletes a single session belonging to adminID.
func (s *Service) RevokeSessionByID(ctx context.Context, adminID, currentSessionID, targetSessionID string) (currentRevoked bool, err error) {
	res, err := s.db.ExecContext(ctx, `
		DELETE FROM admin_sessions WHERE id = ? AND admin_id = ?
	`, targetSessionID, adminID)
	if err != nil {
		return false, fmt.Errorf("delete session by id: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("check delete session rows: %w", err)
	}
	if affected == 0 {
		return false, apierr.NotFound(apierr.CodeNotFound, "session not found")
	}
	return targetSessionID == currentSessionID, nil
}

// CheckPasswordLoginToggleAuth enforces SEC-06 re-authentication / step-up rules for PUT /api/v1/auth/password-login.
func (s *Service) CheckPasswordLoginToggleAuth(ctx context.Context, adminID, sessionID, currentPassword, ip string) error {
	var passEn, totpEn int
	err := s.db.QueryRowContext(ctx, `
		SELECT password_enabled, totp_enabled FROM admins WHERE id = ?
	`, adminID).Scan(&passEn, &totpEn)
	if err != nil {
		if err == sql.ErrNoRows {
			return apierr.NotFound(apierr.CodeNotFound, "admin not found")
		}
		return fmt.Errorf("query admin auth flags: %w", err)
	}

	fresh, err := s.loadFreshStepUpStatus(ctx, sessionID, adminID)
	if err != nil {
		return err
	}

	if totpEn == 1 || passEn == 0 {
		if !fresh {
			return apierr.Forbidden(apierr.CodeAuthStepUpRequired,
				"step-up verification is required to change password login settings").
				WithSuggestion("verify via TOTP or Passkey step-up and retry")
		}
		return nil
	}

	// password_enabled == 1 && totp_enabled == 0
	if fresh {
		return nil
	}
	if currentPassword != "" {
		_, _, _, err := s.verifyCurrentPasswordForAction(ctx, adminID, sessionID, currentPassword, ip)
		return err
	}
	return apierr.Forbidden(apierr.CodeAuthStepUpRequired,
		"step-up verification or current password is required to change password login settings").
		WithSuggestion("provide current_password or complete step-up verification")
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}
