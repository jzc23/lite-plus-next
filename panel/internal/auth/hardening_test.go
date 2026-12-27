package auth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"golang.org/x/crypto/argon2"

	"github.com/lite-plus/lite-plus-next/shared/apierr"
)

func TestValidateUsername(t *testing.T) {
	valid := []struct {
		in   string
		want string
	}{
		{"admin", "admin"},
		{"  admin  ", "admin"},
		{"abc", "abc"},
		{strings.Repeat("a", 64), strings.Repeat("a", 64)},
		{"管理员", "管理员"}, // 9 UTF-8 bytes
	}
	for _, tc := range valid {
		got, err := ValidateUsername(tc.in)
		if err != nil {
			t.Errorf("ValidateUsername(%q) unexpected error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("ValidateUsername(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	invalid := []struct {
		name string
		in   string
	}{
		{"too short", "ab"},
		{"empty after trim", "   "},
		{"too long 65 bytes", strings.Repeat("a", 65)},
		{"utf8 over 64 bytes", strings.Repeat("管", 22)}, // 66 bytes
		{"internal space", "ad min"},
		{"newline Cc", "admin\n1"},
		{"tab Cc", "admin\t1"},
		{"nul Cc", "admin\x00"},
		{"del Cc", "admin\x7f"},
		{"zero width space Cf", "admin\u200b1"},
		{"bidi override Cf", "admin\u202e1"},
	}
	for _, tc := range invalid {
		_, err := ValidateUsername(tc.in)
		var ae *apierr.Error
		if !errors.As(err, &ae) || ae.Code != apierr.CodeValidationFailed || ae.Field != "username" {
			t.Errorf("ValidateUsername(%s=%q) expected VALIDATION_FAILED on field username, got %v", tc.name, tc.in, err)
		}
	}
}

func TestInitializeAdminUsesValidateUsername(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newTestAuthService(t)

	if _, err := svc.InitializeAdmin(ctx, "ad\u200bmin", "StrongPass2026"); err == nil {
		t.Fatalf("expected InitializeAdmin to reject zero-width char username")
	}
	admin, err := svc.InitializeAdmin(ctx, "  rootadmin  ", "StrongPass2026")
	if err != nil {
		t.Fatalf("InitializeAdmin valid trimmed username failed: %v", err)
	}
	if admin.Username != "rootadmin" {
		t.Fatalf("expected trimmed username rootadmin, got %q", admin.Username)
	}
}

func TestValidateNewPasswordMaxBytes(t *testing.T) {
	if MaxPasswordBytes != 128 {
		t.Fatalf("expected MaxPasswordBytes=128, got %d", MaxPasswordBytes)
	}
	if MaxLoginPasswordBytes != 4096 {
		t.Fatalf("expected MaxLoginPasswordBytes=4096, got %d", MaxLoginPasswordBytes)
	}

	ok128 := "Aa1" + strings.Repeat("x", MaxPasswordBytes-3)
	if err := ValidateNewPassword(ok128); err != nil {
		t.Fatalf("expected 128-byte password to pass, got %v", err)
	}
	tooLong129 := "Aa1" + strings.Repeat("x", MaxPasswordBytes-2)
	err := ValidateNewPassword(tooLong129)
	var ae *apierr.Error
	if !errors.As(err, &ae) || ae.Code != apierr.CodeValidationFailed || ae.Field != "password" {
		t.Fatalf("expected VALIDATION_FAILED for 129-byte password, got %v", err)
	}
	if err := ValidateNewPassword("weak"); err == nil {
		t.Fatalf("expected weak password to fail ValidateNewPassword")
	}
}

func makeCustomPHC(version int, mem, timeCost uint32, threads uint8, saltLen, hashLen int) string {
	salt := make([]byte, saltLen)
	_, _ = rand.Read(salt)
	hash := make([]byte, hashLen)
	_, _ = rand.Read(hash)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		version, mem, timeCost, threads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash),
	)
}

func TestVerifyPasswordHardening(t *testing.T) {
	ctx := context.Background()
	validHash, err := HashPassword(ctx, "StrongPass2026")
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}

	// Password > MaxLoginPasswordBytes must be rejected without running Argon2id.
	// Hold semaphore to prove it doesn't even attempt to acquire Argon2id slot.
	globalArgonSem <- struct{}{}
	ok, err := VerifyPassword(ctx, strings.Repeat("A", MaxLoginPasswordBytes+1), validHash)
	<-globalArgonSem
	if err != nil || ok {
		t.Fatalf("expected (false, nil) for >4096B password without acquiring sem, got ok=%v err=%v", ok, err)
	}

	// PHC parameter bounds checks.
	badHashes := []struct {
		name string
		hash string
	}{
		{"wrong version", makeCustomPHC(argon2.Version-1, 32768, 3, 1, 16, 32)},
		{"zero mem", makeCustomPHC(argon2.Version, 0, 3, 1, 16, 32)},
		{"mem too high", makeCustomPHC(argon2.Version, 262145, 3, 1, 16, 32)},
		{"time zero", makeCustomPHC(argon2.Version, 32768, 0, 1, 16, 32)},
		{"time too high", makeCustomPHC(argon2.Version, 32768, 11, 1, 16, 32)},
		{"threads zero", makeCustomPHC(argon2.Version, 32768, 3, 0, 16, 32)},
		{"threads too high", makeCustomPHC(argon2.Version, 32768, 3, 9, 16, 32)},
		{"salt too short", makeCustomPHC(argon2.Version, 32768, 3, 1, 7, 32)},
		{"salt too long", makeCustomPHC(argon2.Version, 32768, 3, 1, 65, 32)},
		{"hash too short", makeCustomPHC(argon2.Version, 32768, 3, 1, 16, 15)},
		{"hash too long", makeCustomPHC(argon2.Version, 32768, 3, 1, 16, 129)},
		{"trailing junk version", "$argon2id$v=19x$m=32768,t=3,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
		{"trailing junk params", "$argon2id$v=19$m=32768,t=3,p=1x$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
	}
	for _, tc := range badHashes {
		ok, err := VerifyPassword(ctx, "StrongPass2026", tc.hash)
		if err == nil || ok {
			t.Errorf("VerifyPassword(%s) expected error and ok=false, got ok=%v err=%v", tc.name, ok, err)
		}
	}
}

func TestRateLimiterIPReauthAndCapacity(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	rl := NewRateLimiter()
	rl.nowFn = func() time.Time { return now }

	// IP-wide login limit: 20 failures / 3m.
	for i := 0; i < loginIPMaxFailures-1; i++ {
		if locked := rl.RecordLoginIPFailure("198.51.100.1"); locked {
			t.Fatalf("did not expect lock on failure %d", i+1)
		}
	}
	if allowed, _ := rl.CheckLoginIPAllowed("198.51.100.1"); !allowed {
		t.Fatalf("expected IP still allowed at 19 failures")
	}
	if locked := rl.RecordLoginIPFailure("198.51.100.1"); !locked {
		t.Fatalf("expected lock on 20th failure")
	}
	if allowed, retry := rl.CheckLoginIPAllowed("198.51.100.1"); allowed || retry <= 0 {
		t.Fatalf("expected IP blocked after 20 failures, got allowed=%v retry=%v", allowed, retry)
	}
	// Resetting a single user's failures must not affect loginIPFails.
	rl.ResetLoginFailures("198.51.100.1", "admin")
	if allowed, _ := rl.CheckLoginIPAllowed("198.51.100.1"); allowed {
		t.Fatalf("ResetLoginFailures must not clear IP-wide limit")
	}
	// Window expiry restores access.
	now = now.Add(loginWindow + time.Second)
	if allowed, _ := rl.CheckLoginIPAllowed("198.51.100.1"); !allowed {
		t.Fatalf("expected IP allowed after window expires")
	}

	// Reauth limit: 5 failures / 3m per (ip, adminID).
	for i := 0; i < reauthMaxFailures; i++ {
		rl.RecordReauthFailure("198.51.100.2", "admin-1")
	}
	if allowed, _ := rl.CheckReauthAllowed("198.51.100.2", "admin-1"); allowed {
		t.Fatalf("expected reauth blocked after 5 failures")
	}
	if allowed, _ := rl.CheckReauthAllowed("198.51.100.2", "admin-2"); !allowed {
		t.Fatalf("reauth limit must be scoped per (ip, adminID)")
	}
	rl.ResetReauthFailures("198.51.100.2", "admin-1")
	if allowed, _ := rl.CheckReauthAllowed("198.51.100.2", "admin-1"); !allowed {
		t.Fatalf("expected ResetReauthFailures to clear reauth lockout")
	}

	// Capacity eviction: never exceeds maxLimiterEntries (10000).
	rl2 := NewRateLimiter()
	rl2.nowFn = func() time.Time { return now }
	base := now
	for i := 0; i < maxLimiterEntries+50; i++ {
		now = base.Add(time.Duration(i) * time.Millisecond)
		rl2.RecordLoginIPFailure(fmt.Sprintf("10.0.%d.%d", i/256, i%256))
	}
	if got := len(rl2.loginIPFails); got > maxLimiterEntries {
		t.Fatalf("expected loginIPFails len <= %d, got %d", maxLimiterEntries, got)
	}
	if _, exists := rl2.loginIPFails["10.0.0.0"]; exists {
		t.Fatalf("expected oldest entry 10.0.0.0 to be evicted")
	}
	if _, exists := rl2.loginIPFails[fmt.Sprintf("10.0.%d.%d", (maxLimiterEntries+49)/256, (maxLimiterEntries+49)%256)]; !exists {
		t.Fatalf("expected newest entry to remain after eviction")
	}
}

func TestLoginIPRateLimitAndDisabledPasswordErrorPreserved(t *testing.T) {
	ctx := context.Background()
	svc, store, _ := newTestAuthService(t)

	admin, err := svc.InitializeAdmin(ctx, "admin", "StrongPass2026")
	if err != nil {
		t.Fatalf("init admin: %v", err)
	}

	// 20 failed attempts across distinct usernames from the same IP must trigger IP-wide 429.
	var lastLockedEvent LoginEvent
	svc.SetLoginEventHook(func(_ context.Context, ev LoginEvent) {
		if ev.Locked {
			lastLockedEvent = ev
		}
	})
	for i := 0; i < 5; i++ {
		_, _ = svc.LoginWithPassword(ctx, "ghost-user", "BadPass123", "192.0.2.5", "ua")
	}
	if lastLockedEvent.Username != "ghost-user" {
		t.Fatalf("expected LoginEvent.Username to preserve raw unmatched username 'ghost-user', got %q", lastLockedEvent.Username)
	}

	// Fill up to 20 total failures across different usernames from same IP.
	for i := 5; i < loginIPMaxFailures; i++ {
		_, _ = svc.LoginWithPassword(ctx, fmt.Sprintf("user-%d", i), "BadPass123", "192.0.2.5", "ua")
	}
	_, err = svc.LoginWithPassword(ctx, "admin", "StrongPass2026", "192.0.2.5", "ua")
	var ae *apierr.Error
	if !errors.As(err, &ae) || ae.Code != apierr.CodeAuthRateLimited {
		t.Fatalf("expected IP-wide 429 AUTH_RATE_LIMITED, got %v", err)
	}

	// Insert passkey, disable password, verify ruling 1 explicit message preserved.
	if _, err := store.DB.ExecContext(ctx, `
		INSERT INTO admin_passkeys(id, admin_id, name, credential_id, credential_json, created_at)
		VALUES('pk-hard', ?, 'Key', 'cred-hard', '{}', '2026-12-27T00:00:00Z')
	`, admin.ID); err != nil {
		t.Fatalf("insert passkey: %v", err)
	}
	if err := svc.SetPasswordEnabled(ctx, admin.ID, false); err != nil {
		t.Fatalf("disable password: %v", err)
	}
	_, err = svc.LoginWithPassword(ctx, "admin", "StrongPass2026", "192.0.2.9", "ua")
	if !errors.As(err, &ae) || ae.Message != "password login is disabled for this account" || ae.Suggestion != "sign in with your registered Passkey" {
		t.Fatalf("expected explicit disabled-password error preserved, got %#v", err)
	}
}

func TestTouchSessionAndMarkStepUpRowsAffectedZero(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newTestAuthService(t)

	admin, err := svc.InitializeAdmin(ctx, "admin", "StrongPass2026")
	if err != nil {
		t.Fatalf("init admin: %v", err)
	}
	_, sess, err := svc.CreateSession(ctx, admin.ID, "127.0.0.1", "ua", false)
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	if err := svc.DestroySession(ctx, sess.ID); err != nil {
		t.Fatalf("destroy session: %v", err)
	}

	if _, err := svc.TouchSession(ctx, sess.ID); err == nil {
		t.Fatalf("expected TouchSession on revoked session to fail")
	} else {
		var ae *apierr.Error
		if !errors.As(err, &ae) || ae.Code != apierr.CodeAuthRequired {
			t.Fatalf("expected AUTH_REQUIRED from TouchSession, got %v", err)
		}
	}

	if err := svc.MarkStepUpVerified(ctx, sess.ID); err == nil {
		t.Fatalf("expected MarkStepUpVerified on revoked session to fail")
	} else {
		var ae *apierr.Error
		if !errors.As(err, &ae) || ae.Code != apierr.CodeAuthRequired {
			t.Fatalf("expected AUTH_REQUIRED from MarkStepUpVerified, got %v", err)
		}
	}
}

func TestNonDestructiveTOTPSetupRebindAndExpiry(t *testing.T) {
	ctx := context.Background()
	svc, _, now := newTestAuthService(t)

	admin, err := svc.InitializeAdmin(ctx, "admin", "StrongPass2026")
	if err != nil {
		t.Fatalf("init admin: %v", err)
	}

	// Confirm without any pending setup must return expiry prompt.
	err = svc.ConfirmTOTPSetup(ctx, admin.ID, "123456")
	var ae *apierr.Error
	if !errors.As(err, &ae) || ae.Code != apierr.CodeAuthTOTPInvalid || !strings.Contains(ae.Message, "expired") {
		t.Fatalf("expected expired setup error, got %v", err)
	}

	// Enable initial TOTP secret.
	setup1, err := svc.BeginTOTPSetup(ctx, admin.ID, admin.Username)
	if err != nil {
		t.Fatalf("begin setup1: %v", err)
	}
	code1, err := totp.GenerateCodeCustom(setup1.Secret, *now, totp.ValidateOpts{
		Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
	})
	if err != nil {
		t.Fatalf("gen code1: %v", err)
	}
	if err := svc.ConfirmTOTPSetup(ctx, admin.ID, code1); err != nil {
		t.Fatalf("confirm setup1: %v", err)
	}

	// Begin a second setup (rebind) in the SAME 30s slot: must NOT disable existing 2FA in DB!
	setup2, err := svc.BeginTOTPSetup(ctx, admin.ID, admin.Username)
	if err != nil {
		t.Fatalf("begin setup2: %v", err)
	}
	afterBegin, err := svc.GetAdminByID(ctx, admin.ID)
	if err != nil {
		t.Fatalf("get admin: %v", err)
	}
	if !afterBegin.TOTPEnabled {
		t.Fatalf("BeginTOTPSetup must NOT disable existing TOTP before confirmation")
	}

	// Confirming the new secret in the SAME 30s slot must succeed (must NOT trigger AUTH_TOTP_REPLAYED against old secret).
	code2, err := totp.GenerateCodeCustom(setup2.Secret, *now, totp.ValidateOpts{
		Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
	})
	if err != nil {
		t.Fatalf("gen code2: %v", err)
	}
	if err := svc.ConfirmTOTPSetup(ctx, admin.ID, code2); err != nil {
		t.Fatalf("rebind ConfirmTOTPSetup in same 30s slot failed: %v", err)
	}

	// Pending secret expiry (15m).
	setup3, err := svc.BeginTOTPSetup(ctx, admin.ID, admin.Username)
	if err != nil {
		t.Fatalf("begin setup3: %v", err)
	}
	*now = now.Add(16 * time.Minute)
	code3, _ := totp.GenerateCodeCustom(setup3.Secret, *now, totp.ValidateOpts{
		Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
	})
	err = svc.ConfirmTOTPSetup(ctx, admin.ID, code3)
	if !errors.As(err, &ae) || ae.Code != apierr.CodeAuthTOTPInvalid || !strings.Contains(ae.Message, "expired") {
		t.Fatalf("expected expired pending secret error, got %v", err)
	}
}

func TestClearChallengesForAdmin(t *testing.T) {
	svc, _, now := newTestAuthService(t)
	exp := now.Add(10 * time.Minute)

	svc.mu.Lock()
	svc.totpChallenges["t1"] = pendingTOTPChallenge{AdminID: "a1", ExpiresAt: exp}
	svc.totpChallenges["t2"] = pendingTOTPChallenge{AdminID: "a2", ExpiresAt: exp}
	svc.webauthnChallenges["w1"] = pendingWebAuthn{AdminID: "a1", Purpose: "step_up", ExpiresAt: exp}
	svc.webauthnChallenges["w2"] = pendingWebAuthn{AdminID: "a2", Purpose: "step_up", ExpiresAt: exp}
	svc.pendingTOTPSecrets["a1"] = pendingTOTPSecret{SecretEnc: "enc1", ExpiresAt: exp}
	svc.pendingTOTPSecrets["a2"] = pendingTOTPSecret{SecretEnc: "enc2", ExpiresAt: exp}
	svc.mu.Unlock()

	svc.clearChallengesForAdmin("a1")

	svc.mu.Lock()
	defer svc.mu.Unlock()
	if _, ok := svc.totpChallenges["t1"]; ok {
		t.Fatalf("expected t1 cleared")
	}
	if _, ok := svc.totpChallenges["t2"]; !ok {
		t.Fatalf("expected t2 preserved")
	}
	if _, ok := svc.webauthnChallenges["w1"]; ok {
		t.Fatalf("expected w1 cleared")
	}
	if _, ok := svc.webauthnChallenges["w2"]; !ok {
		t.Fatalf("expected w2 preserved")
	}
	if _, ok := svc.pendingTOTPSecrets["a1"]; ok {
		t.Fatalf("expected a1 pending TOTP cleared")
	}
	if _, ok := svc.pendingTOTPSecrets["a2"]; !ok {
		t.Fatalf("expected a2 pending TOTP preserved")
	}
}

func TestPasskeyPurposeWhitelistAndStepUp(t *testing.T) {
	ctx := context.Background()
	svc, store, now := newTestAuthService(t)

	admin, err := svc.InitializeAdmin(ctx, "admin", "StrongPass2026")
	if err != nil {
		t.Fatalf("init admin: %v", err)
	}
	_, sess, err := svc.CreateSession(ctx, admin.ID, "127.0.0.1", "ua", false)
	if err != nil {
		t.Fatalf("create session: %v", err)
	}

	// BeginPasskeyStepUp with no registered passkeys must return 400.
	if _, _, err := svc.BeginPasskeyStepUp(ctx, admin.ID, sess.ID, "127.0.0.1"); err == nil {
		t.Fatalf("expected error when admin has no passkeys")
	} else {
		var ae *apierr.Error
		if !errors.As(err, &ae) || ae.HTTPStatus != http.StatusBadRequest {
			t.Fatalf("expected 400 when admin has no passkeys, got %v", err)
		}
	}

	// Cross-flow replay rejections using Purpose whitelist.
	req := httptest.NewRequest(http.MethodPost, "/passkey", strings.NewReader("{}"))
	exp := now.Add(5 * time.Minute)

	svc.storeWebAuthnChallenge("ch-login", pendingWebAuthn{
		Purpose:   "login",
		AdminID:   admin.ID,
		SessionID: sess.ID,
		Session:   webauthn.SessionData{},
		ExpiresAt: exp,
	})
	if _, err := svc.FinishPasskeyRegistration(ctx, admin.ID, "ch-login", req); err == nil {
		t.Fatalf("expected FinishPasskeyRegistration to reject login challenge")
	}

	svc.storeWebAuthnChallenge("ch-reg", pendingWebAuthn{
		Purpose:   "register",
		AdminID:   admin.ID,
		SessionID: sess.ID,
		Session:   webauthn.SessionData{},
		ExpiresAt: exp,
	})
	if _, err := svc.FinishDiscoverablePasskeyLogin(ctx, "127.0.0.1", "ch-reg", req); err == nil {
		t.Fatalf("expected FinishDiscoverablePasskeyLogin to reject register challenge")
	}

	svc.storeWebAuthnChallenge("ch-reg-step", pendingWebAuthn{
		Purpose:   "register",
		AdminID:   admin.ID,
		SessionID: sess.ID,
		Session:   webauthn.SessionData{},
		ExpiresAt: exp,
	})
	if err := svc.FinishPasskeyStepUp(ctx, admin.ID, sess.ID, "127.0.0.1", "ch-reg-step", req); err == nil {
		t.Fatalf("expected FinishPasskeyStepUp to reject register challenge")
	}

	svc.storeWebAuthnChallenge("ch-wrong-sess", pendingWebAuthn{
		Purpose:   "step_up",
		AdminID:   admin.ID,
		SessionID: "other-session",
		Session:   webauthn.SessionData{},
		ExpiresAt: exp,
	})
	if err := svc.FinishPasskeyStepUp(ctx, admin.ID, sess.ID, "127.0.0.1", "ch-wrong-sess", req); err == nil {
		t.Fatalf("expected FinishPasskeyStepUp to reject mismatched sessionID")
	}

	// Verify BeginPasskeyStepUp stores purpose=step_up when a passkey exists.
	if _, err := store.DB.ExecContext(ctx, `
		INSERT INTO admin_passkeys(id, admin_id, name, credential_id, credential_json, created_at)
		VALUES('pk-step', ?, 'TouchID', 'Y3JlZC1zdGVw', '{"ID":"Y3JlZC1zdGVw","PublicKey":"AA=="}', '2026-12-27T00:00:00Z')
	`, admin.ID); err != nil {
		t.Fatalf("insert passkey: %v", err)
	}
	chID, assertion, err := svc.BeginPasskeyStepUp(ctx, admin.ID, sess.ID, "127.0.0.1")
	if err != nil || chID == "" || assertion == nil {
		t.Fatalf("BeginPasskeyStepUp failed: chID=%q assertion=%v err=%v", chID, assertion, err)
	}
	svc.mu.Lock()
	stored := svc.webauthnChallenges[chID]
	svc.mu.Unlock()
	if stored.Purpose != "step_up" || stored.AdminID != admin.ID || stored.SessionID != sess.ID {
		t.Fatalf("unexpected stored step_up challenge: %+v", stored)
	}
}
