package api_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/lite-plus/lite-plus-next/panel/internal/api"
	"github.com/lite-plus/lite-plus-next/panel/internal/audit"
	"github.com/lite-plus/lite-plus-next/panel/internal/auth"
	"github.com/lite-plus/lite-plus-next/panel/internal/config"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/panel/internal/ws"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

func newLifecycleTestServer(t *testing.T, corsOrigins []string) (*api.Server, *auth.Service, *audit.Service, *db.Store, *httptest.Server) {
	t.Helper()
	ctx := context.Background()
	store, err := db.Open(ctx, filepath.Join(t.TempDir(), "lifecycle.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	kr, err := crypto.NewKeyRing(bytes.Repeat([]byte{0x44}, crypto.MasterKeyLen))
	if err != nil {
		t.Fatalf("keyring: %v", err)
	}
	cfg := config.Config{
		RPID:               "localhost",
		RPDisplayName:      "Lite-Plus Next",
		RPOrigins:          []string{"http://localhost:8080"},
		CORSAllowedOrigins: corsOrigins,
		SessionTTL:         24 * time.Hour,
		SessionIdleTTL:     4 * time.Hour,
		StepUpTTL:          10 * time.Minute,
	}
	authSvc := auth.NewService(store.DB, kr, cfg)
	auditSvc := audit.NewService(store.DB)
	hub := ws.NewHub(store.DB, kr, nil)
	srv := api.NewServer(cfg, authSvc, auditSvc, hub)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return srv, authSvc, auditSvc, store, ts
}

func cookieByName(cookies []*http.Cookie, name string) *http.Cookie {
	for _, c := range cookies {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func doAPIReq(t *testing.T, client *http.Client, method, url string, body any, cookie *http.Cookie, bearer string, headers map[string]string) (*http.Response, []byte) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if s, ok := body.(string); ok {
			buf.WriteString(s)
		} else {
			_ = json.NewEncoder(&buf).Encode(body)
		}
	}
	req, err := http.NewRequest(method, url, &buf)
	if err != nil {
		t.Fatalf("new req: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s failed: %v", method, url, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp, raw
}

func TestAccountLifecycleAPIsAndTokenScopeRejection(t *testing.T) {
	ctx := context.Background()
	_, authSvc, auditSvc, store, ts := newLifecycleTestServer(t, nil)
	client := ts.Client()

	// Install admin.
	resp, raw := doAPIReq(t, client, http.MethodPost, ts.URL+"/api/v1/install/setup", map[string]string{
		"username": "admin_init",
		"password": "InitPassword#2026",
	}, nil, "", nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("install setup failed: %d %s", resp.StatusCode, raw)
	}
	curCookie := cookieByName(resp.Cookies(), auth.SessionCookieName)
	var setupRes struct {
		Admin auth.AdminInfo `json:"admin"`
	}
	_ = json.Unmarshal(raw, &setupRes)

	// C1: new_username == current_password -> 400 and denied audit MUST NOT contain raw new_username.
	resp, raw = doAPIReq(t, client, http.MethodPut, ts.URL+"/api/v1/auth/username", map[string]string{
		"new_username":     "InitPassword#2026",
		"current_password": "InitPassword#2026",
	}, curCookie, "", nil)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for username==password, got %d %s", resp.StatusCode, raw)
	}
	logs, _, err := auditSvc.List(ctx, audit.QueryFilter{Action: "auth.username.update", Limit: 10})
	if err != nil || len(logs) == 0 {
		t.Fatalf("expected denied audit log for username update, got len=%d err=%v", len(logs), err)
	}
	if strings.Contains(string(logs[0].Detail), "InitPassword#2026") {
		t.Fatalf("denied username audit must not leak password/new_username: %s", string(logs[0].Detail))
	}

	// C1: valid rename succeeds and ok audit contains old_username & new_username.
	resp, raw = doAPIReq(t, client, http.MethodPut, ts.URL+"/api/v1/auth/username", map[string]string{
		"new_username":     "admin_renamed",
		"current_password": "InitPassword#2026",
	}, curCookie, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("rename failed: %d %s", resp.StatusCode, raw)
	}
	logs, _, _ = auditSvc.List(ctx, audit.QueryFilter{Action: "auth.username.update", Status: audit.StatusOK, Limit: 5})
	if len(logs) == 0 || !strings.Contains(string(logs[0].Detail), "admin_init") || !strings.Contains(string(logs[0].Detail), "admin_renamed") {
		t.Fatalf("expected ok username audit with old/new username, got %+v", logs)
	}

	// Create a second session for C2/C3 testing.
	_, otherSess, err := authSvc.CreateSession(ctx, setupRes.Admin.ID, "198.51.100.77", "other-ua", false)
	if err != nil {
		t.Fatalf("create other session: %v", err)
	}

	// C2: revoke_all=false rotates cookie, clears step_up_verified_at, omits raw token from JSON.
	resp, raw = doAPIReq(t, client, http.MethodPut, ts.URL+"/api/v1/auth/password", map[string]any{
		"current_password": "InitPassword#2026",
		"new_password":     "RotatedPass#2026",
		"revoke_all":       false,
	}, curCookie, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("change password failed: %d %s", resp.StatusCode, raw)
	}
	if strings.Contains(string(raw), "session_token") || strings.Contains(string(raw), "new_session_token") {
		t.Fatalf("response must not expose raw session token: %s", raw)
	}
	var pwRes struct {
		OK             bool  `json:"ok"`
		RevokedCount   int64 `json:"revoked_count"`
		CurrentRevoked bool  `json:"current_revoked"`
		SessionRotated bool  `json:"session_rotated"`
	}
	_ = json.Unmarshal(raw, &pwRes)
	if !pwRes.OK || !pwRes.SessionRotated || pwRes.CurrentRevoked || pwRes.RevokedCount != 1 {
		t.Fatalf("unexpected password change response: %+v", pwRes)
	}
	newCookie := cookieByName(resp.Cookies(), auth.SessionCookieName)
	if newCookie == nil || newCookie.Value == "" || newCookie.Value == curCookie.Value {
		t.Fatalf("expected rotated session cookie")
	}
	curCookie = newCookie

	// Verify step_up_verified_at is nil after rotation.
	resp, raw = doAPIReq(t, client, http.MethodGet, ts.URL+"/api/v1/auth/me", nil, curCookie, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("me failed: %d %s", resp.StatusCode, raw)
	}
	var meRes map[string]any
	_ = json.Unmarshal(raw, &meRes)
	if _, hasStepUp := meRes["step_up_verified_at"]; hasStepUp && meRes["step_up_verified_at"] != nil {
		t.Fatalf("expected step_up_verified_at cleared after password rotation, got %v", meRes["step_up_verified_at"])
	}

	// Ensure other session was revoked.
	var cnt int
	_ = store.DB.QueryRowContext(ctx, `SELECT COUNT(1) FROM admin_sessions WHERE id = ?`, otherSess.ID).Scan(&cnt)
	if cnt != 0 {
		t.Fatalf("expected other session deleted")
	}

	// All 4 token scopes must be denied with 403 AUTH_SESSION_ONLY on all 7 new endpoints.
	scopes := []auth.Scope{auth.ScopeAIRead, auth.ScopeAIOperate, auth.ScopeAIAdmin, auth.ScopeSiteAPI}
	endpoints := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodPut, "/api/v1/auth/username", map[string]string{"new_username": "nope", "current_password": "x"}},
		{http.MethodPut, "/api/v1/auth/password", map[string]any{"current_password": "x", "new_password": "StrongPass#2026"}},
		{http.MethodGet, "/api/v1/auth/sessions", nil},
		{http.MethodPost, "/api/v1/auth/sessions/revoke", map[string]string{"scope": "others"}},
		{http.MethodDelete, "/api/v1/auth/sessions/does-not-exist", nil},
		{http.MethodPost, "/api/v1/auth/step-up/passkey/begin", nil},
		{http.MethodPost, "/api/v1/auth/step-up/passkey/finish?challenge_id=x", map[string]any{}},
	}
	for _, sc := range scopes {
		tok, err := authSvc.CreateAPIToken(ctx, setupRes.Admin.ID, "tok-"+string(sc), sc, nil)
		if err != nil {
			t.Fatalf("create token %s: %v", sc, err)
		}
		for _, ep := range endpoints {
			r, b := doAPIReq(t, client, ep.method, ts.URL+ep.path, ep.body, nil, tok.Token, nil)
			var ae apierr.Error
			_ = json.Unmarshal(b, &ae)
			if r.StatusCode != http.StatusForbidden || ae.Code != apierr.CodeAuthSessionOnly {
				t.Fatalf("scope %s on %s %s expected 403 AUTH_SESSION_ONLY, got %d %s", sc, ep.method, ep.path, r.StatusCode, b)
			}
		}
	}

	// C3: list sessions excludes token_hash, delete missing returns 404, revoke all clears cookie.
	resp, raw = doAPIReq(t, client, http.MethodGet, ts.URL+"/api/v1/auth/sessions", nil, curCookie, "", nil)
	if resp.StatusCode != http.StatusOK || strings.Contains(string(raw), "token_hash") {
		t.Fatalf("list sessions failed or leaked token_hash: %d %s", resp.StatusCode, raw)
	}
	resp, raw = doAPIReq(t, client, http.MethodDelete, ts.URL+"/api/v1/auth/sessions/unknown-id", nil, curCookie, "", nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 deleting unknown session, got %d %s", resp.StatusCode, raw)
	}
	resp, raw = doAPIReq(t, client, http.MethodPost, ts.URL+"/api/v1/auth/sessions/revoke", map[string]string{"scope": "all"}, curCookie, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("revoke all failed: %d %s", resp.StatusCode, raw)
	}
	cleared := cookieByName(resp.Cookies(), auth.SessionCookieName)
	if cleared == nil || cleared.MaxAge >= 0 {
		t.Fatalf("expected session cookie cleared after revoke all, got %+v", cleared)
	}

	// Verify C2 revoke_all=true clears cookie as well.
	loginResp, loginRaw := doAPIReq(t, client, http.MethodPost, ts.URL+"/api/v1/auth/login", map[string]string{
		"username": "admin_renamed",
		"password": "RotatedPass#2026",
	}, nil, "", nil)
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("relogin failed: %d %s", loginResp.StatusCode, loginRaw)
	}
	curCookie = cookieByName(loginResp.Cookies(), auth.SessionCookieName)
	resp, raw = doAPIReq(t, client, http.MethodPut, ts.URL+"/api/v1/auth/password", map[string]any{
		"current_password": "RotatedPass#2026",
		"new_password":     "FinalPass#2026",
		"revoke_all":       true,
	}, curCookie, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("change password revoke_all=true failed: %d %s", resp.StatusCode, raw)
	}
	cleared = cookieByName(resp.Cookies(), auth.SessionCookieName)
	if cleared == nil || cleared.MaxAge >= 0 {
		t.Fatalf("expected session cookie cleared after password change revoke_all=true, got %+v", cleared)
	}
}

func TestPasskeyStepUpHandlers(t *testing.T) {
	ctx := context.Background()
	_, authSvc, auditSvc, store, ts := newLifecycleTestServer(t, nil)
	client := ts.Client()

	resp, raw := doAPIReq(t, client, http.MethodPost, ts.URL+"/api/v1/install/setup", map[string]string{
		"username": "pk_admin",
		"password": "StrongPass#2026",
	}, nil, "", nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("install setup failed: %d %s", resp.StatusCode, raw)
	}
	cookie := cookieByName(resp.Cookies(), auth.SessionCookieName)
	var setupRes struct {
		Admin auth.AdminInfo `json:"admin"`
	}
	_ = json.Unmarshal(raw, &setupRes)

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	credID := []byte("http-stepup-cred-01")
	credIDB64 := base64.RawURLEncoding.EncodeToString(credID)
	x := make([]byte, 32)
	y := make([]byte, 32)
	priv.PublicKey.X.FillBytes(x)
	priv.PublicKey.Y.FillBytes(y)
	cose := append([]byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}, x...)
	cose = append(cose, 0x22, 0x58, 0x20)
	cose = append(cose, y...)
	credJSON, _ := json.Marshal(webauthn.Credential{
		ID:            credID,
		PublicKey:     cose,
		Authenticator: webauthn.Authenticator{SignCount: 1},
	})
	if _, err := store.DB.ExecContext(ctx, `
		INSERT INTO admin_passkeys(id, admin_id, name, credential_id, credential_json, created_at)
		VALUES('pk-http', ?, 'Key', ?, ?, '2026-12-27T00:00:00Z')
	`, setupRes.Admin.ID, credIDB64, string(credJSON)); err != nil {
		t.Fatalf("insert passkey: %v", err)
	}

	// Begin passkey step-up.
	resp, raw = doAPIReq(t, client, http.MethodPost, ts.URL+"/api/v1/auth/step-up/passkey/begin", nil, cookie, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("step-up passkey begin failed: %d %s", resp.StatusCode, raw)
	}
	var beginRes struct {
		ChallengeID string `json:"challenge_id"`
		Options     struct {
			Response struct {
				Challenge string `json:"challenge"`
			} `json:"publicKey"`
		} `json:"options"`
	}
	_ = json.Unmarshal(raw, &beginRes)
	if beginRes.ChallengeID == "" || beginRes.Options.Response.Challenge == "" {
		t.Fatalf("unexpected begin response: %s", raw)
	}

	// Finish missing challenge_id -> 400.
	resp, _ = doAPIReq(t, client, http.MethodPost, ts.URL+"/api/v1/auth/step-up/passkey/finish", map[string]any{}, cookie, "", nil)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 when challenge_id missing, got %d", resp.StatusCode)
	}

	// Build valid WebAuthn assertion.
	clientData, _ := json.Marshal(map[string]any{
		"type":      "webauthn.get",
		"challenge": beginRes.Options.Response.Challenge,
		"origin":    "http://localhost:8080",
	})
	rpHash := sha256.Sum256([]byte("localhost"))
	authData := append(rpHash[:], 0x01|0x04)
	var cnt [4]byte
	binary.BigEndian.PutUint32(cnt[:], 2)
	authData = append(authData, cnt[:]...)
	cdHash := sha256.Sum256(clientData)
	signed := append(append([]byte(nil), authData...), cdHash[:]...)
	digest := sha256.Sum256(signed)
	sig, _ := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	assertionBody := map[string]any{
		"id":    credIDB64,
		"rawId": credIDB64,
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientData),
			"authenticatorData": base64.RawURLEncoding.EncodeToString(authData),
			"signature":         base64.RawURLEncoding.EncodeToString(sig),
			"userHandle":        base64.RawURLEncoding.EncodeToString([]byte(setupRes.Admin.ID)),
		},
	}

	resp, raw = doAPIReq(t, client, http.MethodPost, ts.URL+"/api/v1/auth/step-up/passkey/finish", assertionBody, cookie, "", map[string]string{
		"X-Passkey-Challenge-ID": beginRes.ChallengeID,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("step-up passkey finish failed: %d %s", resp.StatusCode, raw)
	}
	logs, _, _ := auditSvc.List(ctx, audit.QueryFilter{Action: "auth.step_up.passkey", Limit: 5})
	if len(logs) == 0 || logs[0].Status != audit.StatusOK {
		t.Fatalf("expected auth.step_up.passkey ok audit, got %+v", logs)
	}
	_ = authSvc
}

func TestCSRFSameOriginGuard(t *testing.T) {
	srv, _, _, _, _ := newLifecycleTestServer(t, []string{"https://console.example.com"})
	h := srv.Handler()

	// Cross-site Sec-Fetch-Site blocked.
	req := httptest.NewRequest(http.MethodPost, "http://panel.local/api/v1/auth/logout", nil)
	req.Host = "panel.local"
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for Sec-Fetch-Site: cross-site, got %d", rec.Code)
	}

	// Same-site Sec-Fetch-Site blocked.
	req = httptest.NewRequest(http.MethodPost, "http://panel.local/api/v1/auth/logout", nil)
	req.Host = "panel.local"
	req.Header.Set("Sec-Fetch-Site", "same-site")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for Sec-Fetch-Site: same-site, got %d", rec.Code)
	}

	// Mismatched Origin blocked.
	req = httptest.NewRequest(http.MethodPost, "http://panel.local/api/v1/auth/logout", nil)
	req.Host = "panel.local"
	req.Header.Set("Origin", "https://evil.example")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for mismatched Origin, got %d", rec.Code)
	}

	// Default port normalization https://panel.local:443 matches Host: panel.local (passes CSRF -> reaches auth 401).
	req = httptest.NewRequest(http.MethodPost, "https://panel.local/api/v1/auth/logout", nil)
	req.Host = "panel.local"
	req.Header.Set("Origin", "https://PANEL.LOCAL:443")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code == http.StatusForbidden {
		t.Fatalf("expected default-port normalized Origin to pass CSRF, got 403: %s", rec.Body.String())
	}

	// Whitelisted CORS origin passes CSRF even when Sec-Fetch-Site is cross-site (F3).
	req = httptest.NewRequest(http.MethodPost, "https://panel.local/api/v1/auth/logout", nil)
	req.Host = "panel.local"
	req.Header.Set("Origin", "https://console.example.com:443")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code == http.StatusForbidden {
		t.Fatalf("expected whitelisted Origin with Sec-Fetch-Site: cross-site to pass CSRF, got 403: %s", rec.Body.String())
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != "https://console.example.com:443" {
		t.Fatalf("expected normalized CORS header echoed for whitelisted origin, got %q", rec.Header().Get("Access-Control-Allow-Origin"))
	}

	// Non-whitelisted Origin with Sec-Fetch-Site: cross-site is still blocked with 403 (F3).
	req = httptest.NewRequest(http.MethodPost, "https://panel.local/api/v1/auth/logout", nil)
	req.Host = "panel.local"
	req.Header.Set("Origin", "https://evil.example")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-whitelisted Origin with Sec-Fetch-Site: cross-site, got %d", rec.Code)
	}

	// Bearer token bypasses CSRF guard even with cross-site Origin.
	req = httptest.NewRequest(http.MethodPost, "http://panel.local/api/v1/auth/logout", strings.NewReader("foo=bar"))
	req.Host = "panel.local"
	req.Header.Set("Authorization", "Bearer lp_fake_token")
	req.Header.Set("Origin", "https://evil.example")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected bearer token to bypass CSRF and hit auth 401, got %d %s", rec.Code, rec.Body.String())
	}

	// Form-encoded body without Bearer blocked.
	req = httptest.NewRequest(http.MethodPost, "http://panel.local/api/v1/auth/login", strings.NewReader("a=b"))
	req.Host = "panel.local"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for form-encoded cookie CSRF, got %d", rec.Code)
	}

	// Chunked (-1) unknown content length without Content-Type blocked.
	req = httptest.NewRequest(http.MethodPost, "http://panel.local/api/v1/auth/login", io.NopCloser(strings.NewReader("{}")))
	req.Host = "panel.local"
	req.ContentLength = -1
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for chunked body without Content-Type, got %d", rec.Code)
	}

	// Multipart upload route passes CSRF guard (reaches 404/401, NOT 403 AUTH_FORBIDDEN).
	req = httptest.NewRequest(http.MethodPost, "http://panel.local/api/v1/decoy-templates/upload", strings.NewReader("--boundary--"))
	req.Host = "panel.local"
	req.Header.Set("Origin", "http://panel.local")
	req.Header.Set("Content-Type", "multipart/form-data; boundary=boundary")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code == http.StatusForbidden && strings.Contains(rec.Body.String(), "AUTH_FORBIDDEN") {
		t.Fatalf("expected decoy-templates/upload multipart to pass CSRF, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestSEC06TOTPGatesMaxBytesAndLoginRulings(t *testing.T) {
	ctx := context.Background()
	_, _, auditSvc, store, ts := newLifecycleTestServer(t, nil)
	client := ts.Client()

	// MaxBytesReader > 16 KiB rejected on /api/v1/install/setup.
	huge := `{"username":"admin","password":"` + strings.Repeat("A", 17*1024) + `"}`
	resp, _ := doAPIReq(t, client, http.MethodPost, ts.URL+"/api/v1/install/setup", huge, nil, "", nil)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for >16KiB install setup body, got %d", resp.StatusCode)
	}

	// Install admin.
	resp, raw := doAPIReq(t, client, http.MethodPost, ts.URL+"/api/v1/install/setup", map[string]string{
		"username": "sec_admin",
		"password": "StrongPass#2026",
	}, nil, "", nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("install failed: %d %s", resp.StatusCode, raw)
	}
	cookie := cookieByName(resp.Cookies(), auth.SessionCookieName)
	var setupRes struct {
		Admin auth.AdminInfo `json:"admin"`
	}
	_ = json.Unmarshal(raw, &setupRes)

	// MaxBytesReader > 16 KiB rejected on /api/v1/auth/login.
	resp, _ = doAPIReq(t, client, http.MethodPost, ts.URL+"/api/v1/auth/login", huge, nil, "", nil)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for >16KiB login body, got %d", resp.StatusCode)
	}

	// Ruling 2: failed login audit preserves raw username.
	resp, _ = doAPIReq(t, client, http.MethodPost, ts.URL+"/api/v1/auth/login", map[string]string{
		"username": "unknown_raw_user",
		"password": "WrongPass#2026",
	}, nil, "", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on failed login, got %d", resp.StatusCode)
	}
	logs, _, _ := auditSvc.List(ctx, audit.QueryFilter{Action: "auth.login", Status: audit.StatusDenied, Limit: 5})
	if len(logs) == 0 || !strings.Contains(string(logs[0].Detail), "unknown_raw_user") {
		t.Fatalf("expected failed login audit to preserve raw username, got %+v", logs)
	}

	// Enable TOTP.
	resp, raw = doAPIReq(t, client, http.MethodPost, ts.URL+"/api/v1/auth/totp/setup", nil, cookie, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("totp setup failed: %d %s", resp.StatusCode, raw)
	}
	var totpSetup auth.TOTPSetupResult
	_ = json.Unmarshal(raw, &totpSetup)
	code, _ := totp.GenerateCodeCustom(totpSetup.Secret, time.Now().UTC(), totp.ValidateOpts{
		Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
	})
	resp, raw = doAPIReq(t, client, http.MethodPost, ts.URL+"/api/v1/auth/totp/confirm", map[string]string{"code": code}, cookie, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("totp confirm failed: %d %s", resp.StatusCode, raw)
	}

	// Expire step_up_verified_at in DB to simulate stale step-up.
	staleTime := db.FormatUTC(time.Now().UTC().Add(-30 * time.Minute))
	if _, err := store.DB.ExecContext(ctx, `UPDATE admin_sessions SET step_up_verified_at = ? WHERE admin_id = ?`, staleTime, setupRes.Admin.ID); err != nil {
		t.Fatalf("expire step-up: %v", err)
	}

	// MaxBytesReader > 64 KiB rejected on /api/v1/auth/passkey/login/finish (F2).
	resp, raw = doAPIReq(t, client, http.MethodPost, ts.URL+"/api/v1/auth/passkey/login/begin", nil, nil, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("passkey login begin failed: %d %s", resp.StatusCode, raw)
	}
	var pkBegin struct {
		ChallengeID string `json:"challenge_id"`
	}
	_ = json.Unmarshal(raw, &pkBegin)
	hugePK := `{"id":"` + strings.Repeat("a", 65*1024) + `"}`
	resp, raw = doAPIReq(t, client, http.MethodPost, ts.URL+"/api/v1/auth/passkey/login/finish?challenge_id="+pkBegin.ChallengeID, hugePK, nil, "", nil)
	if resp.StatusCode == http.StatusOK || (resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusBadRequest && resp.StatusCode != http.StatusRequestEntityTooLarge) {
		t.Fatalf("expected oversized passkey/login/finish body rejected, got %d %s", resp.StatusCode, raw)
	}

	// SEC-06: password-login and totp/setup must reject with 403 AUTH_STEP_UP_REQUIRED.
	resp, raw = doAPIReq(t, client, http.MethodPut, ts.URL+"/api/v1/auth/password-login", map[string]any{
		"enabled":          false,
		"current_password": "StrongPass#2026",
	}, cookie, "", nil)
	var ae apierr.Error
	_ = json.Unmarshal(raw, &ae)
	if resp.StatusCode != http.StatusForbidden || ae.Code != apierr.CodeAuthStepUpRequired {
		t.Fatalf("expected 403 AUTH_STEP_UP_REQUIRED on password-login, got %d %s", resp.StatusCode, raw)
	}
	// F6: denied password-login toggle must emit denied audit without current_password.
	pwLoginLogs, _, _ := auditSvc.List(ctx, audit.QueryFilter{Action: "auth.password_login.update", Status: audit.StatusDenied, Limit: 5})
	if len(pwLoginLogs) == 0 {
		t.Fatalf("expected denied audit log for password-login toggle")
	}
	if strings.Contains(string(pwLoginLogs[0].Detail), "StrongPass#2026") {
		t.Fatalf("denied password-login audit must not leak current_password: %s", string(pwLoginLogs[0].Detail))
	}

	resp, raw = doAPIReq(t, client, http.MethodPost, ts.URL+"/api/v1/auth/totp/setup", nil, cookie, "", nil)
	_ = json.Unmarshal(raw, &ae)
	if resp.StatusCode != http.StatusForbidden || ae.Code != apierr.CodeAuthStepUpRequired {
		t.Fatalf("expected 403 AUTH_STEP_UP_REQUIRED on totp/setup, got %d %s", resp.StatusCode, raw)
	}

	// Step-up TOTP brute-force rate limit: 5 failures -> 6th returns 429 AUTH_RATE_LIMITED.
	for i := 0; i < 5; i++ {
		r, _ := doAPIReq(t, client, http.MethodPost, ts.URL+"/api/v1/auth/step-up/totp", map[string]string{"code": "000000"}, cookie, "", nil)
		if r.StatusCode != http.StatusUnauthorized {
			t.Fatalf("step-up bad code #%d expected 401, got %d", i+1, r.StatusCode)
		}
	}
	r, raw := doAPIReq(t, client, http.MethodPost, ts.URL+"/api/v1/auth/step-up/totp", map[string]string{"code": "000000"}, cookie, "", nil)
	_ = json.Unmarshal(raw, &ae)
	if r.StatusCode != http.StatusTooManyRequests || ae.Code != apierr.CodeAuthRateLimited {
		t.Fatalf("expected 429 AUTH_RATE_LIMITED on 6th step-up TOTP failure, got %d %s", r.StatusCode, raw)
	}

	// Ruling 1: password_enabled=0 returns explicit disabled message.
	if _, err := store.DB.ExecContext(ctx, `UPDATE admins SET password_enabled = 0 WHERE id = ?`, setupRes.Admin.ID); err != nil {
		t.Fatalf("disable password in db: %v", err)
	}
	resp, raw = doAPIReq(t, client, http.MethodPost, ts.URL+"/api/v1/auth/login", map[string]string{
		"username": "sec_admin",
		"password": "StrongPass#2026",
	}, nil, "", nil)
	_ = json.Unmarshal(raw, &ae)
	if resp.StatusCode != http.StatusUnauthorized || ae.Message != "password login is disabled for this account" {
		t.Fatalf("expected explicit disabled-password error, got %d %s", resp.StatusCode, raw)
	}
}
