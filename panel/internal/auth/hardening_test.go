package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"golang.org/x/crypto/argon2"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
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

func encodeCOSEEC2ES256(pub *ecdsa.PublicKey) []byte {
	x := make([]byte, 32)
	y := make([]byte, 32)
	pub.X.FillBytes(x)
	pub.Y.FillBytes(y)
	// CBOR map(5): {1: 2, 3: -7, -1: 1, -2: bstr(32), -3: bstr(32)}
	out := []byte{
		0xa5,
		0x01, 0x02,
		0x03, 0x26,
		0x20, 0x01,
		0x21, 0x58, 0x20,
	}
	out = append(out, x...)
	out = append(out, 0x22, 0x58, 0x20)
	out = append(out, y...)
	return out
}

func buildSoftAssertionRequest(t *testing.T, priv *ecdsa.PrivateKey, credID []byte, adminID, challengeB64, origin, rpID string, signCount uint32) *http.Request {
	t.Helper()
	clientData, err := json.Marshal(map[string]any{
		"type":      "webauthn.get",
		"challenge": challengeB64,
		"origin":    origin,
	})
	if err != nil {
		t.Fatalf("marshal clientData: %v", err)
	}
	rpHash := sha256.Sum256([]byte(rpID))
	authData := make([]byte, 0, 37)
	authData = append(authData, rpHash[:]...)
	authData = append(authData, 0x01|0x04) // UP | UV
	var cnt [4]byte
	binary.BigEndian.PutUint32(cnt[:], signCount)
	authData = append(authData, cnt[:]...)

	cdHash := sha256.Sum256(clientData)
	signed := make([]byte, 0, len(authData)+len(cdHash))
	signed = append(signed, authData...)
	signed = append(signed, cdHash[:]...)
	digest := sha256.Sum256(signed)
	sig, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatalf("sign assertion: %v", err)
	}

	body, err := json.Marshal(map[string]any{
		"id":    base64.RawURLEncoding.EncodeToString(credID),
		"rawId": base64.RawURLEncoding.EncodeToString(credID),
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientData),
			"authenticatorData": base64.RawURLEncoding.EncodeToString(authData),
			"signature":         base64.RawURLEncoding.EncodeToString(sig),
			"userHandle":        base64.RawURLEncoding.EncodeToString([]byte(adminID)),
		},
	})
	if err != nil {
		t.Fatalf("marshal assertion body: %v", err)
	}
	return httptest.NewRequest(http.MethodPost, "/api/v1/auth/step-up/passkey/finish", strings.NewReader(string(body)))
}

func TestPasskeyStepUpAndLoginEndToEndCloneWarningAndUpdateError(t *testing.T) {
	ctx := context.Background()
	svc, store, _ := newTestAuthService(t)

	admin, err := svc.InitializeAdmin(ctx, "admin", "StrongPass2026")
	if err != nil {
		t.Fatalf("init admin: %v", err)
	}
	_, sess, err := svc.CreateSession(ctx, admin.ID, "127.0.0.1", "ua", false)
	if err != nil {
		t.Fatalf("create session: %v", err)
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen ecdsa key: %v", err)
	}
	credID := []byte("soft-ecdsa-cred-01")
	credIDB64 := base64.RawURLEncoding.EncodeToString(credID)
	cred := webauthn.Credential{
		ID:        credID,
		PublicKey: encodeCOSEEC2ES256(&priv.PublicKey),
		Authenticator: webauthn.Authenticator{
			SignCount: 5,
		},
	}
	credJSON, _ := json.Marshal(cred)
	if _, err := store.DB.ExecContext(ctx, `
		INSERT INTO admin_passkeys(id, admin_id, name, credential_id, credential_json, created_at)
		VALUES('pk-e2e', ?, 'SoftKey', ?, ?, '2026-12-27T00:00:00Z')
	`, admin.ID, credIDB64, string(credJSON)); err != nil {
		t.Fatalf("insert passkey: %v", err)
	}

	// updatePasskeyCredential must error on missing/mismatched adminID.
	if err := svc.updatePasskeyCredential(ctx, "wrong-admin", credIDB64, &cred); err == nil {
		t.Fatalf("expected updatePasskeyCredential error for wrong adminID")
	}
	if err := svc.updatePasskeyCredential(ctx, admin.ID, "missing-cred", &cred); err == nil {
		t.Fatalf("expected updatePasskeyCredential error for missing credential")
	}

	// 1. Valid step-up with signCount=6 succeeds and updates SignCount, last_used_at, step_up_verified_at.
	chID, rawAssert, err := svc.BeginPasskeyStepUp(ctx, admin.ID, sess.ID, "198.51.100.10")
	if err != nil {
		t.Fatalf("BeginPasskeyStepUp: %v", err)
	}
	assertion := rawAssert.(*protocol.CredentialAssertion)
	req := buildSoftAssertionRequest(t, priv, credID, admin.ID, assertion.Response.Challenge.String(), "http://localhost:5173", "localhost", 6)
	if err := svc.FinishPasskeyStepUp(ctx, admin.ID, sess.ID, "198.51.100.10", chID, req); err != nil {
		t.Fatalf("FinishPasskeyStepUp valid assertion failed: %v", err)
	}

	var storedJSON, lastUsed string
	if err := store.DB.QueryRowContext(ctx, `SELECT credential_json, last_used_at FROM admin_passkeys WHERE id = 'pk-e2e'`).Scan(&storedJSON, &lastUsed); err != nil {
		t.Fatalf("read updated passkey: %v", err)
	}
	var updatedCred webauthn.Credential
	if err := json.Unmarshal([]byte(storedJSON), &updatedCred); err != nil {
		t.Fatalf("unmarshal updated cred: %v", err)
	}
	if updatedCred.Authenticator.SignCount != 6 || lastUsed == "" {
		t.Fatalf("expected SignCount=6 and non-empty last_used_at, got %d / %q", updatedCred.Authenticator.SignCount, lastUsed)
	}
	var stepUpAt string
	if err := store.DB.QueryRowContext(ctx, `SELECT step_up_verified_at FROM admin_sessions WHERE id = ?`, sess.ID).Scan(&stepUpAt); err != nil || stepUpAt == "" {
		t.Fatalf("expected step_up_verified_at updated, got %q err=%v", stepUpAt, err)
	}

	// Replaying the same challenge must fail.
	reqReplay := buildSoftAssertionRequest(t, priv, credID, admin.ID, assertion.Response.Challenge.String(), "http://localhost:5173", "localhost", 7)
	if err := svc.FinishPasskeyStepUp(ctx, admin.ID, sess.ID, "198.51.100.10", chID, reqReplay); err == nil {
		t.Fatalf("expected replayed step-up challenge to fail")
	}

	// Wrong adminID must fail.
	chIDWrongAdmin, rawWrongAdmin, err := svc.BeginPasskeyStepUp(ctx, admin.ID, sess.ID, "198.51.100.11")
	if err != nil {
		t.Fatalf("BeginPasskeyStepUp wrong-admin setup: %v", err)
	}
	assertWA := rawWrongAdmin.(*protocol.CredentialAssertion)
	reqWA := buildSoftAssertionRequest(t, priv, credID, admin.ID, assertWA.Response.Challenge.String(), "http://localhost:5173", "localhost", 7)
	if err := svc.FinishPasskeyStepUp(ctx, "other-admin", sess.ID, "198.51.100.11", chIDWrongAdmin, reqWA); err == nil {
		t.Fatalf("expected FinishPasskeyStepUp with wrong adminID to fail")
	}

	// 2. CloneWarning in FinishPasskeyStepUp (signCount=4 <= stored 6) must reject and NOT overwrite SignCount.
	chIDClone, rawClone, err := svc.BeginPasskeyStepUp(ctx, admin.ID, sess.ID, "198.51.100.12")
	if err != nil {
		t.Fatalf("BeginPasskeyStepUp clone setup: %v", err)
	}
	assertClone := rawClone.(*protocol.CredentialAssertion)
	reqClone := buildSoftAssertionRequest(t, priv, credID, admin.ID, assertClone.Response.Challenge.String(), "http://localhost:5173", "localhost", 4)
	err = svc.FinishPasskeyStepUp(ctx, admin.ID, sess.ID, "198.51.100.12", chIDClone, reqClone)
	var ae *apierr.Error
	if !errors.As(err, &ae) || ae.Code != apierr.CodeAuthInvalidCredentials || !strings.Contains(ae.Message, "clone") {
		t.Fatalf("expected clone detected 401 on step-up, got %v", err)
	}
	if err := store.DB.QueryRowContext(ctx, `SELECT credential_json FROM admin_passkeys WHERE id = 'pk-e2e'`).Scan(&storedJSON); err != nil {
		t.Fatalf("read passkey after clone attempt: %v", err)
	}
	_ = json.Unmarshal([]byte(storedJSON), &updatedCred)
	if updatedCred.Authenticator.SignCount != 6 {
		t.Fatalf("clone attempt must not overwrite SignCount=6, got %d", updatedCred.Authenticator.SignCount)
	}

	// 3. CloneWarning in FinishDiscoverablePasskeyLogin must reject and NOT overwrite SignCount.
	chLogin, loginAssert, err := svc.BeginDiscoverablePasskeyLogin(ctx, "198.51.100.13")
	if err != nil {
		t.Fatalf("BeginDiscoverablePasskeyLogin: %v", err)
	}
	reqLoginClone := buildSoftAssertionRequest(t, priv, credID, admin.ID, loginAssert.Response.Challenge.String(), "http://localhost:5173", "localhost", 4)
	_, err = svc.FinishDiscoverablePasskeyLogin(ctx, "198.51.100.13", chLogin, reqLoginClone)
	if !errors.As(err, &ae) || ae.Code != apierr.CodeAuthInvalidCredentials || !strings.Contains(ae.Message, "clone") {
		t.Fatalf("expected clone detected 401 on discoverable login, got %v", err)
	}
	if err := store.DB.QueryRowContext(ctx, `SELECT credential_json FROM admin_passkeys WHERE id = 'pk-e2e'`).Scan(&storedJSON); err != nil {
		t.Fatalf("read passkey after login clone attempt: %v", err)
	}
	_ = json.Unmarshal([]byte(storedJSON), &updatedCred)
	if updatedCred.Authenticator.SignCount != 6 {
		t.Fatalf("login clone attempt must not overwrite SignCount=6, got %d", updatedCred.Authenticator.SignCount)
	}

	// 4. Valid step-up on a revoked session returns 401 AUTH_REQUIRED.
	chRevoked, rawRevoked, err := svc.BeginPasskeyStepUp(ctx, admin.ID, sess.ID, "198.51.100.14")
	if err != nil {
		t.Fatalf("BeginPasskeyStepUp revoked setup: %v", err)
	}
	if err := svc.DestroySession(ctx, sess.ID); err != nil {
		t.Fatalf("destroy session: %v", err)
	}
	assertRevoked := rawRevoked.(*protocol.CredentialAssertion)
	reqRevoked := buildSoftAssertionRequest(t, priv, credID, admin.ID, assertRevoked.Response.Challenge.String(), "http://localhost:5173", "localhost", 7)
	err = svc.FinishPasskeyStepUp(ctx, admin.ID, sess.ID, "198.51.100.14", chRevoked, reqRevoked)
	if !errors.As(err, &ae) || ae.Code != apierr.CodeAuthRequired {
		t.Fatalf("expected AUTH_REQUIRED for step-up on revoked session, got %v", err)
	}
}

func TestReviewFindingsRegressions(t *testing.T) {
	ctx := context.Background()
	svc, store, now := newTestAuthService(t)

	// F-02: InitializeAdmin rejects >128B password.
	tooLong := "Aa1" + strings.Repeat("x", MaxPasswordBytes-2)
	if _, err := svc.InitializeAdmin(ctx, "admin", tooLong); err == nil {
		t.Fatalf("expected InitializeAdmin to reject >128B password")
	}

	admin, err := svc.InitializeAdmin(ctx, "admin", "StrongPass2026")
	if err != nil {
		t.Fatalf("init admin: %v", err)
	}

	// F-03: DisableTOTP clears pendingTOTPSecrets so subsequent ConfirmTOTPSetup fails.
	setup, err := svc.BeginTOTPSetup(ctx, admin.ID, admin.Username)
	if err != nil {
		t.Fatalf("begin totp setup: %v", err)
	}
	if err := svc.DisableTOTP(ctx, admin.ID); err != nil {
		t.Fatalf("disable totp: %v", err)
	}
	code, _ := totp.GenerateCodeCustom(setup.Secret, *now, totp.ValidateOpts{
		Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
	})
	err = svc.ConfirmTOTPSetup(ctx, admin.ID, code)
	var ae *apierr.Error
	if !errors.As(err, &ae) || ae.Code != apierr.CodeAuthTOTPInvalid || !strings.Contains(ae.Message, "expired") {
		t.Fatalf("expected expired setup error after DisableTOTP, got %v", err)
	}

	// F-05: ConfirmTOTPSetup legacy DB fallback (totp_enabled=0, totp_secret_enc!='') with empty memory.
	legacyKey, err := totp.Generate(totp.GenerateOpts{
		Issuer: "Test", AccountName: "admin", Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
	})
	if err != nil {
		t.Fatalf("gen legacy totp: %v", err)
	}
	legacyEnc, err := svc.keys.Encrypt(crypto.PurposeTOTPSecret, []byte(legacyKey.Secret()), totpAAD(admin.ID))
	if err != nil {
		t.Fatalf("encrypt legacy totp: %v", err)
	}
	if _, err := store.DB.ExecContext(ctx, `
		UPDATE admins SET totp_enabled = 0, totp_secret_enc = ?, totp_last_counter = 0 WHERE id = ?
	`, legacyEnc, admin.ID); err != nil {
		t.Fatalf("seed legacy pending totp: %v", err)
	}
	legacyCode, _ := totp.GenerateCodeCustom(legacyKey.Secret(), *now, totp.ValidateOpts{
		Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
	})
	if err := svc.ConfirmTOTPSetup(ctx, admin.ID, legacyCode); err != nil {
		t.Fatalf("legacy DB fallback ConfirmTOTPSetup failed: %v", err)
	}

	// F-04: CompleteTOTPLogin enforces IP-wide rate limit.
	svc.storeTOTPChallenge("ch-ip-1", pendingTOTPChallenge{
		AdminID: admin.ID, Username: admin.Username, IP: "203.0.113.50", ExpiresAt: now.Add(3 * time.Minute),
	})
	for i := 0; i < loginIPMaxFailures-1; i++ {
		svc.limiter.RecordLoginIPFailure("203.0.113.50")
	}
	_, err = svc.CompleteTOTPLogin(ctx, "ch-ip-1", "000000", "203.0.113.50")
	if err == nil {
		t.Fatalf("expected invalid TOTP code to fail")
	}
	// The failure above must push IP count to 20, locking the next CompleteTOTPLogin at entry.
	*now = now.Add(30 * time.Second)
	validNext, _ := totp.GenerateCodeCustom(legacyKey.Secret(), *now, totp.ValidateOpts{
		Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
	})
	_, err = svc.CompleteTOTPLogin(ctx, "ch-ip-1", validNext, "203.0.113.50")
	if !errors.As(err, &ae) || ae.Code != apierr.CodeAuthRateLimited {
		t.Fatalf("expected AUTH_RATE_LIMITED on CompleteTOTPLogin after IP limit reached, got %v", err)
	}

	// F-05: enforceCap prunes expired entries before evicting active entries.
	rl := NewRateLimiter()
	rlNow := time.Date(2026, 12, 27, 15, 0, 0, 0, time.UTC)
	rl.nowFn = func() time.Time { return rlNow }
	// Fill half with expired entries, half with active entries.
	expiredTime := rlNow.Add(-loginWindow - time.Second)
	for i := 0; i < 6000; i++ {
		rl.loginIPFails[fmt.Sprintf("expired-%d", i)] = []time.Time{expiredTime}
	}
	for i := 0; i < 4000; i++ {
		rl.loginIPFails[fmt.Sprintf("active-%d", i)] = []time.Time{rlNow}
	}
	rl.RecordLoginIPFailure("active-new")
	if _, ok := rl.loginIPFails["active-0"]; !ok {
		t.Fatalf("enforceCap must prune expired entries instead of evicting active entry active-0")
	}
	if _, ok := rl.loginIPFails["expired-0"]; ok {
		t.Fatalf("expected expired-0 to be pruned")
	}

	// F-06: verify base64 encoded-length check rejects oversized salt/hash before decoding.
	oversizedSalt := strings.Repeat("A", base64.RawStdEncoding.EncodedLen(64)+1)
	oversizedHash := strings.Repeat("A", base64.RawStdEncoding.EncodedLen(128)+1)
	validSalt := strings.Repeat("A", base64.RawStdEncoding.EncodedLen(16))
	validHashB64 := strings.Repeat("A", base64.RawStdEncoding.EncodedLen(32))
	if ok, err := VerifyPassword(ctx, "StrongPass2026", fmt.Sprintf("$argon2id$v=19$m=32768,t=3,p=1$%s$%s", oversizedSalt, validHashB64)); err == nil || ok {
		t.Fatalf("expected oversized base64 salt rejected")
	}
	if ok, err := VerifyPassword(ctx, "StrongPass2026", fmt.Sprintf("$argon2id$v=19$m=32768,t=3,p=1$%s$%s", validSalt, oversizedHash)); err == nil || ok {
		t.Fatalf("expected oversized base64 hash rejected")
	}

	// F-07: challenge map capacity cap (maxChallengeEntries=4096).
	svc.mu.Lock()
	for i := 0; i < maxChallengeEntries; i++ {
		svc.totpChallenges[fmt.Sprintf("tok-%d", i)] = pendingTOTPChallenge{
			AdminID:   admin.ID,
			ExpiresAt: now.Add(time.Duration(i+1) * time.Second),
		}
	}
	svc.mu.Unlock()
	svc.storeTOTPChallenge("tok-newest", pendingTOTPChallenge{
		AdminID:   admin.ID,
		ExpiresAt: now.Add(24 * time.Hour),
	})
	svc.mu.Lock()
	totpMapLen := len(svc.totpChallenges)
	_, oldestStillThere := svc.totpChallenges["tok-0"]
	svc.mu.Unlock()
	if totpMapLen > maxChallengeEntries || oldestStillThere {
		t.Fatalf("expected totpChallenges capped at %d with tok-0 evicted, got len=%d oldest=%v", maxChallengeEntries, totpMapLen, oldestStillThere)
	}

	// F-07: TouchSession and MarkStepUpVerified enforce expires_at > now AND idle_expires_at > now in SQL.
	_, expSess, err := svc.CreateSession(ctx, admin.ID, "127.0.0.1", "ua", false)
	if err != nil {
		t.Fatalf("create session for expiry check: %v", err)
	}
	pastStr := db.FormatUTC(now.Add(-time.Minute))
	if _, err := store.DB.ExecContext(ctx, `UPDATE admin_sessions SET idle_expires_at = ? WHERE id = ?`, pastStr, expSess.ID); err != nil {
		t.Fatalf("force idle expiry: %v", err)
	}
	if _, err := svc.TouchSession(ctx, expSess.ID); err == nil {
		t.Fatalf("expected TouchSession to reject idle-expired session")
	}
	if err := svc.MarkStepUpVerified(ctx, expSess.ID); err == nil {
		t.Fatalf("expected MarkStepUpVerified to reject idle-expired session")
	}

	// F-05: concurrent VerifyTOTP with the same valid code allows exactly one winner.
	*now = now.Add(60 * time.Second)
	raceCode, _ := totp.GenerateCodeCustom(legacyKey.Secret(), *now, totp.ValidateOpts{
		Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
	})
	errCh := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() { errCh <- svc.VerifyTOTP(ctx, admin.ID, raceCode) }()
	}
	var raceOK, raceReplay int
	for i := 0; i < 2; i++ {
		e := <-errCh
		if e == nil {
			raceOK++
		} else if errors.As(e, &ae) && ae.Code == apierr.CodeAuthTOTPReplayed {
			raceReplay++
		} else {
			t.Fatalf("unexpected concurrent VerifyTOTP error: %v", e)
		}
	}
	if raceOK != 1 || raceReplay != 1 {
		t.Fatalf("expected exactly 1 success and 1 AUTH_TOTP_REPLAYED, got ok=%d replay=%d", raceOK, raceReplay)
	}
}
