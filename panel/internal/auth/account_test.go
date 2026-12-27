package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
)

func TestChangeUsernameFlowsAndHardening(t *testing.T) {
	ctx := context.Background()
	svc, store, now := newTestAuthService(t)

	var mu sync.Mutex
	var events []SecurityEvent
	svc.SetSecurityEventHook(func(_ context.Context, ev SecurityEvent) {
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
	})

	admin, err := svc.InitializeAdmin(ctx, "alice", "StrongPass2026")
	if err != nil {
		t.Fatalf("init admin: %v", err)
	}
	_, sess, err := svc.CreateSession(ctx, admin.ID, "198.51.100.1", "ua", false)
	if err != nil {
		t.Fatalf("create session: %v", err)
	}

	// Register a passkey so we can verify it continues to work after rename.
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	credID := []byte("pk-rename-cred-01")
	credIDB64 := base64.RawURLEncoding.EncodeToString(credID)
	credJSON, _ := json.Marshal(webauthn.Credential{
		ID:            credID,
		PublicKey:     encodeCOSEEC2ES256(&priv.PublicKey),
		Authenticator: webauthn.Authenticator{SignCount: 1},
	})
	if _, err := store.DB.ExecContext(ctx, `
		INSERT INTO admin_passkeys(id, admin_id, name, credential_id, credential_json, created_at)
		VALUES('pk-ren', ?, 'Key', ?, ?, ?)
	`, admin.ID, credIDB64, string(credJSON), db.FormatUTC(*now)); err != nil {
		t.Fatalf("insert passkey: %v", err)
	}

	// 1. new_username == current_password must fail with 400 VALIDATION_FAILED without acquiring Argon2id sem.
	globalArgonSem <- struct{}{}
	_, err = svc.ChangeUsername(ctx, admin.ID, sess.ID, "StrongPass2026", "StrongPass2026", "198.51.100.1")
	<-globalArgonSem
	var ae *apierr.Error
	if !errors.As(err, &ae) || ae.HTTPStatus != http.StatusBadRequest || ae.Code != apierr.CodeValidationFailed || ae.Field != "new_username" {
		t.Fatalf("expected 400 VALIDATION_FAILED on field new_username, got %v", err)
	}

	// 2. Unchanged username must return 409 CONFLICT.
	_, err = svc.ChangeUsername(ctx, admin.ID, sess.ID, "alice", "StrongPass2026", "198.51.100.1")
	if !errors.As(err, &ae) || ae.HTTPStatus != http.StatusConflict || ae.Code != apierr.CodeConflict || ae.Field != "new_username" {
		t.Fatalf("expected 409 CONFLICT on unchanged username, got %v", err)
	}

	// Seed login failures and pending challenges; rename must clear challenges but keep loginFails/loginIPFails.
	svc.limiter.RecordLoginFailure("203.0.113.7", "alice")
	svc.limiter.RecordLoginIPFailure("203.0.113.7")
	svc.storeTOTPChallenge("ch-ren", pendingTOTPChallenge{AdminID: admin.ID, ExpiresAt: now.Add(time.Minute)})
	svc.storeWebAuthnChallenge("wa-ren", pendingWebAuthn{AdminID: admin.ID, Purpose: passkeyPurposeStepUp, ExpiresAt: now.Add(time.Minute)})
	svc.mu.Lock()
	svc.pendingTOTPSecrets[admin.ID] = pendingTOTPSecret{SecretEnc: "enc", ExpiresAt: now.Add(time.Minute)}
	svc.mu.Unlock()

	// 3. Normal username change succeeds and emits security event.
	res, err := svc.ChangeUsername(ctx, admin.ID, sess.ID, "  alice_new  ", "StrongPass2026", "198.51.100.1")
	if err != nil {
		t.Fatalf("ChangeUsername failed: %v", err)
	}
	if res.OldUsername != "alice" || res.Admin.Username != "alice_new" {
		t.Fatalf("unexpected ChangeUsernameResult: %+v", res)
	}
	// Pending challenges cleared.
	svc.mu.Lock()
	_, hasTOTP := svc.totpChallenges["ch-ren"]
	_, hasWA := svc.webauthnChallenges["wa-ren"]
	_, hasPending := svc.pendingTOTPSecrets[admin.ID]
	svc.mu.Unlock()
	if hasTOTP || hasWA || hasPending {
		t.Fatalf("expected pending challenges cleared after rename: totp=%v wa=%v pending=%v", hasTOTP, hasWA, hasPending)
	}
	// loginFails and loginIPFails preserved.
	svc.limiter.mu.Lock()
	lfLen := len(svc.limiter.loginFails[loginKey("203.0.113.7", "alice")])
	lipLen := len(svc.limiter.loginIPFails["203.0.113.7"])
	svc.limiter.mu.Unlock()
	if lfLen != 1 || lipLen != 1 {
		t.Fatalf("expected loginFails and loginIPFails preserved, got lf=%d lip=%d", lfLen, lipLen)
	}

	// Passkey login still works after rename.
	chID, loginAssert, err := svc.BeginDiscoverablePasskeyLogin(ctx, "198.51.100.2")
	if err != nil {
		t.Fatalf("BeginDiscoverablePasskeyLogin: %v", err)
	}
	req := buildSoftAssertionRequest(t, priv, credID, admin.ID, loginAssert.Response.Challenge.String(), "http://localhost:5173", "localhost", 2)
	pkAdmin, err := svc.FinishDiscoverablePasskeyLogin(ctx, "198.51.100.2", chID, req)
	if err != nil || pkAdmin.Username != "alice_new" {
		t.Fatalf("passkey login after rename failed: admin=%+v err=%v", pkAdmin, err)
	}

	// Wait briefly for async security event hook.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(events)
		mu.Unlock()
		if n >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(events) != 1 || events[0].Kind != "username_changed" || events[0].OldUsername != "alice" || events[0].Username != "alice_new" {
		t.Fatalf("unexpected security events: %+v", events)
	}

	// 4. With TOTP enabled, ChangeUsername requires DB-fresh step-up.
	setup, err := svc.BeginTOTPSetup(ctx, admin.ID, "alice_new")
	if err != nil {
		t.Fatalf("begin totp: %v", err)
	}
	code, _ := totp.GenerateCodeCustom(setup.Secret, *now, totp.ValidateOpts{
		Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
	})
	if err := svc.ConfirmTOTPSetup(ctx, admin.ID, code); err != nil {
		t.Fatalf("confirm totp: %v", err)
	}
	_, err = svc.ChangeUsername(ctx, admin.ID, sess.ID, "alice_totp", "StrongPass2026", "198.51.100.3")
	if !errors.As(err, &ae) || ae.HTTPStatus != http.StatusForbidden || ae.Code != apierr.CodeAuthStepUpRequired {
		t.Fatalf("expected 403 AUTH_STEP_UP_REQUIRED when TOTP enabled without fresh step-up, got %v", err)
	}
	if err := svc.MarkStepUpVerified(ctx, sess.ID); err != nil {
		t.Fatalf("mark step-up: %v", err)
	}
	res2, err := svc.ChangeUsername(ctx, admin.ID, sess.ID, "alice_totp", "StrongPass2026", "198.51.100.3")
	if err != nil || res2.Admin.Username != "alice_totp" {
		t.Fatalf("expected rename with fresh step-up to succeed, got res=%+v err=%v", res2, err)
	}
	// TOTP remains usable after rename.
	*now = now.Add(30 * time.Second)
	codeNext, _ := totp.GenerateCodeCustom(setup.Secret, *now, totp.ValidateOpts{
		Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
	})
	if err := svc.VerifyTOTP(ctx, admin.ID, codeNext); err != nil {
		t.Fatalf("expected TOTP to remain usable after rename, got %v", err)
	}
}

func TestChangePasswordRotationRevokeAllAndReauthLimiter(t *testing.T) {
	ctx := context.Background()
	svc, store, now := newTestAuthService(t)

	admin, err := svc.InitializeAdmin(ctx, "bob", "OldPass2026")
	if err != nil {
		t.Fatalf("init admin: %v", err)
	}
	tokCur, sessCur, err := svc.CreateSession(ctx, admin.ID, "10.0.0.1", "browser-1", true)
	if err != nil {
		t.Fatalf("create cur session: %v", err)
	}
	tokOther, _, err := svc.CreateSession(ctx, admin.ID, "10.0.0.2", "browser-2", false)
	if err != nil {
		t.Fatalf("create other session: %v", err)
	}

	// 1. Same password rejected with 400 VALIDATION_FAILED field new_password.
	_, err = svc.ChangePassword(ctx, admin.ID, sessCur.ID, "OldPass2026", "OldPass2026", false, "10.0.0.1", "browser-1")
	var ae *apierr.Error
	if !errors.As(err, &ae) || ae.HTTPStatus != http.StatusBadRequest || ae.Code != apierr.CodeValidationFailed || ae.Field != "new_password" {
		t.Fatalf("expected 400 VALIDATION_FAILED field=new_password, got %v", err)
	}

	// 2. reauthFails 5/3m lockout on wrong current password.
	for i := 0; i < 5; i++ {
		_, err = svc.ChangePassword(ctx, admin.ID, sessCur.ID, "WrongPass123", "NewPass2026", false, "10.0.0.9", "ua")
		if !errors.As(err, &ae) || ae.HTTPStatus != http.StatusUnauthorized || ae.Code != apierr.CodeAuthInvalidCredentials {
			t.Fatalf("attempt %d expected 401 AUTH_INVALID_CREDENTIALS, got %v", i+1, err)
		}
	}
	_, err = svc.ChangePassword(ctx, admin.ID, sessCur.ID, "OldPass2026", "NewPass2026", false, "10.0.0.9", "ua")
	if !errors.As(err, &ae) || ae.HTTPStatus != http.StatusTooManyRequests || ae.Code != apierr.CodeAuthRateLimited {
		t.Fatalf("expected 429 AUTH_RATE_LIMITED on 6th attempt, got %v", err)
	}

	// 3. revoke_all=false rotates current session, clears step_up_verified_at, revokes other session.
	res, err := svc.ChangePassword(ctx, admin.ID, sessCur.ID, "OldPass2026", "NewPass2026", false, "10.0.0.1", "browser-1")
	if err != nil {
		t.Fatalf("ChangePassword revoke_all=false failed: %v", err)
	}
	if !res.SessionRotated || res.CurrentRevoked || res.RevokedCount != 1 || res.NewSession == nil || res.NewSessionToken == "" {
		t.Fatalf("unexpected ChangePasswordResult: %+v", res)
	}
	if res.NewSession.ID == sessCur.ID || res.NewSessionToken == tokCur {
		t.Fatalf("expected session ID and raw token to rotate")
	}
	if res.NewSession.StepUpVerifiedAt != nil {
		t.Fatalf("expected rotated session step_up_verified_at == nil")
	}
	if _, err := svc.ValidateSession(ctx, tokCur); err == nil {
		t.Fatalf("old current token must be invalid after rotation")
	}
	if _, err := svc.ValidateSession(ctx, tokOther); err == nil {
		t.Fatalf("other token must be revoked after password change")
	}
	validated, err := svc.ValidateSession(ctx, res.NewSessionToken)
	if err != nil || validated.StepUpVerifiedAt != nil {
		t.Fatalf("expected new token valid with nil step_up_verified_at, got sess=%+v err=%v", validated, err)
	}

	// 4. password_enabled=0 uses fresh step-up and skips current_password & reauthFails.
	if _, err := store.DB.ExecContext(ctx, `
		INSERT INTO admin_passkeys(id, admin_id, name, credential_id, credential_json, created_at)
		VALUES('pk-pw', ?, 'Key', 'cred-pw', '{}', ?)
	`, admin.ID, db.FormatUTC(*now)); err != nil {
		t.Fatalf("insert passkey: %v", err)
	}
	if err := svc.SetPasswordEnabled(ctx, admin.ID, false); err != nil {
		t.Fatalf("disable password: %v", err)
	}
	_, err = svc.ChangePassword(ctx, admin.ID, validated.ID, "", "AnotherPass2026", true, "10.0.0.9", "ua")
	if !errors.As(err, &ae) || ae.HTTPStatus != http.StatusForbidden || ae.Code != apierr.CodeAuthStepUpRequired {
		t.Fatalf("expected 403 AUTH_STEP_UP_REQUIRED when password_enabled=0 without fresh step-up, got %v", err)
	}
	if err := svc.MarkStepUpVerified(ctx, validated.ID); err != nil {
		t.Fatalf("mark step-up: %v", err)
	}
	// Note: IP 10.0.0.9 is still locked in reauthFails, proving password_enabled=0 skips reauthFails!
	resAll, err := svc.ChangePassword(ctx, admin.ID, validated.ID, "", "AnotherPass2026", true, "10.0.0.9", "ua")
	if err != nil {
		t.Fatalf("ChangePassword password_enabled=0 with step-up failed: %v", err)
	}
	if !resAll.CurrentRevoked || resAll.SessionRotated || resAll.RevokedCount != 1 {
		t.Fatalf("unexpected revoke_all=true result: %+v", resAll)
	}
	if _, err := svc.ValidateSession(ctx, res.NewSessionToken); err == nil {
		t.Fatalf("current session must be revoked when revoke_all=true")
	}
}

func TestSessionListAndRevocation(t *testing.T) {
	ctx := context.Background()
	svc, store, now := newTestAuthService(t)

	admin, err := svc.InitializeAdmin(ctx, "carol", "StrongPass2026")
	if err != nil {
		t.Fatalf("init admin: %v", err)
	}

	longUA := strings.Repeat("Z", 400)
	_, s1, err := svc.CreateSession(ctx, admin.ID, "10.1.0.1", longUA, false)
	if err != nil {
		t.Fatalf("create s1: %v", err)
	}
	*now = now.Add(time.Minute)
	_, s2, err := svc.CreateSession(ctx, admin.ID, "10.1.0.2", "ua-2", false)
	if err != nil {
		t.Fatalf("create s2: %v", err)
	}
	*now = now.Add(time.Minute)
	_, s3, err := svc.CreateSession(ctx, admin.ID, "10.1.0.3", "ua-3", false)
	if err != nil {
		t.Fatalf("create s3: %v", err)
	}
	// Insert an already-expired row to verify ListSessions hides it and RevokeSessions sweeps it.
	past := db.FormatUTC(now.Add(-time.Hour))
	if _, err := store.DB.ExecContext(ctx, `
		INSERT INTO admin_sessions(id, admin_id, token_hash, ip, user_agent, created_at, last_seen_at, expires_at, idle_expires_at)
		VALUES('expired-1', ?, 'hash-exp', '10.1.0.9', 'old', ?, ?, ?, ?)
	`, admin.ID, past, past, past, past); err != nil {
		t.Fatalf("insert expired session: %v", err)
	}

	items, err := svc.ListSessions(ctx, admin.ID, s2.ID)
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	if len(items) != 3 {
		t.Fatalf("expected 3 active sessions, got %d", len(items))
	}
	if items[0].ID != s3.ID || items[1].ID != s2.ID || !items[1].IsCurrent || items[2].ID != s1.ID {
		t.Fatalf("unexpected ordering/is_current: %+v", items)
	}
	if len(items[2].UserAgent) > 256 {
		t.Fatalf("expected user_agent truncated to <=256B, got %d", len(items[2].UserAgent))
	}
	raw, _ := json.Marshal(items)
	if strings.Contains(string(raw), "token_hash") {
		t.Fatalf("ListSessions JSON must not contain token_hash")
	}

	// Invalid scope rejected.
	var ae *apierr.Error
	if _, err := svc.RevokeSessions(ctx, admin.ID, s2.ID, "invalid"); !errors.As(err, &ae) || ae.Code != apierr.CodeInvalidArgument {
		t.Fatalf("expected 400 INVALID_ARGUMENT for invalid scope, got %v", err)
	}

	// Single session revoke: missing -> 404, non-current -> currentRevoked=false.
	if _, err := svc.RevokeSessionByID(ctx, admin.ID, s2.ID, "nonexistent"); !errors.As(err, &ae) || ae.HTTPStatus != http.StatusNotFound {
		t.Fatalf("expected 404 NOT_FOUND, got %v", err)
	}
	curRev, err := svc.RevokeSessionByID(ctx, admin.ID, s2.ID, s1.ID)
	if err != nil || curRev {
		t.Fatalf("RevokeSessionByID(s1) expected (false, nil), got (%v, %v)", curRev, err)
	}

	// Revoke others keeps s2, deletes s3 and sweeps expired-1, reports revokedCount=1 (active only).
	revRes, err := svc.RevokeSessions(ctx, admin.ID, s2.ID, "others")
	if err != nil || revRes.RevokedCount != 1 || revRes.CurrentRevoked {
		t.Fatalf("RevokeSessions(others) unexpected: %+v err=%v", revRes, err)
	}
	var expCnt int
	_ = store.DB.QueryRowContext(ctx, `SELECT COUNT(1) FROM admin_sessions WHERE id = 'expired-1'`).Scan(&expCnt)
	if expCnt != 0 {
		t.Fatalf("expected expired row swept on RevokeSessions(others)")
	}

	// Revoke all clears current session and challenges.
	svc.storeTOTPChallenge("ch-all", pendingTOTPChallenge{AdminID: admin.ID, ExpiresAt: now.Add(time.Minute)})
	allRes, err := svc.RevokeSessions(ctx, admin.ID, s2.ID, "all")
	if err != nil || allRes.RevokedCount != 1 || !allRes.CurrentRevoked {
		t.Fatalf("RevokeSessions(all) unexpected: %+v err=%v", allRes, err)
	}
	svc.mu.Lock()
	_, still := svc.totpChallenges["ch-all"]
	svc.mu.Unlock()
	if still {
		t.Fatalf("expected challenges cleared on RevokeSessions(all)")
	}
}

func TestCheckPasswordLoginToggleAuth(t *testing.T) {
	ctx := context.Background()
	svc, _, now := newTestAuthService(t)

	admin, err := svc.InitializeAdmin(ctx, "dave", "StrongPass2026")
	if err != nil {
		t.Fatalf("init admin: %v", err)
	}
	_, sess, err := svc.CreateSession(ctx, admin.ID, "10.2.0.1", "ua", false)
	if err != nil {
		t.Fatalf("create session: %v", err)
	}

	// password_enabled=1, totp_enabled=0, no step-up, no password -> 403 AUTH_STEP_UP_REQUIRED.
	var ae *apierr.Error
	err = svc.CheckPasswordLoginToggleAuth(ctx, admin.ID, sess.ID, "", "10.2.0.1")
	if !errors.As(err, &ae) || ae.Code != apierr.CodeAuthStepUpRequired {
		t.Fatalf("expected AUTH_STEP_UP_REQUIRED, got %v", err)
	}
	// With valid currentPassword -> allowed.
	if err := svc.CheckPasswordLoginToggleAuth(ctx, admin.ID, sess.ID, "StrongPass2026", "10.2.0.1"); err != nil {
		t.Fatalf("expected valid currentPassword to pass toggle auth, got %v", err)
	}
	// With fresh step-up -> allowed.
	if err := svc.MarkStepUpVerified(ctx, sess.ID); err != nil {
		t.Fatalf("mark step-up: %v", err)
	}
	if err := svc.CheckPasswordLoginToggleAuth(ctx, admin.ID, sess.ID, "", "10.2.0.1"); err != nil {
		t.Fatalf("expected fresh step-up to pass toggle auth, got %v", err)
	}

	// Enable TOTP -> even with valid currentPassword, stale step-up must return 403.
	setup, err := svc.BeginTOTPSetup(ctx, admin.ID, admin.Username)
	if err != nil {
		t.Fatalf("begin totp: %v", err)
	}
	code, _ := totp.GenerateCodeCustom(setup.Secret, *now, totp.ValidateOpts{
		Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
	})
	if err := svc.ConfirmTOTPSetup(ctx, admin.ID, code); err != nil {
		t.Fatalf("confirm totp: %v", err)
	}
	*now = now.Add(15 * time.Minute)
	err = svc.CheckPasswordLoginToggleAuth(ctx, admin.ID, sess.ID, "StrongPass2026", "10.2.0.1")
	if !errors.As(err, &ae) || ae.Code != apierr.CodeAuthStepUpRequired {
		t.Fatalf("expected AUTH_STEP_UP_REQUIRED when TOTP enabled and step-up stale, got %v", err)
	}
}
