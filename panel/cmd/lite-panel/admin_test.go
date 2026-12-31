package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/auth"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

const testStrongPassword = "Strong Pass 123"

type testFixture struct {
	dir           string
	dataDir       string
	dbPath        string
	masterKeyFile string
	masterKey     []byte
	keys          *crypto.KeyRing
	adminID       string
	username      string
}

func setupAdminTestFixture(t *testing.T) *testFixture {
	t.Helper()
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatalf("mkdir dataDir: %v", err)
	}
	dbPath := filepath.Join(dataDir, "panel.db")
	keyFile := filepath.Join(dataDir, "master.key")
	key := make([]byte, crypto.MasterKeyLen)
	for i := range key {
		key[i] = byte(i + 1)
	}
	if err := os.WriteFile(keyFile, []byte(hex.EncodeToString(key)+"\n"), 0o600); err != nil {
		t.Fatalf("write master.key: %v", err)
	}
	keys, err := crypto.NewKeyRing(key)
	if err != nil {
		t.Fatalf("new keyring: %v", err)
	}

	ctx := context.Background()
	store, err := db.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer store.Close()

	pwHash, err := auth.HashPassword(ctx, "InitialPass123")
	if err != nil {
		t.Fatalf("hash initial password: %v", err)
	}
	totpEnc, err := keys.Encrypt(crypto.PurposeTOTPSecret, []byte("JBSWY3DPEHPK3PXP"), []byte("admin:adm-1"))
	if err != nil {
		t.Fatalf("encrypt totp: %v", err)
	}
	nowStr := db.FormatUTC(time.Now().UTC())
	expStr := db.FormatUTC(time.Now().UTC().Add(24 * time.Hour))

	if _, err := store.DB.ExecContext(ctx, `
		INSERT INTO admins(id, username, password_hash, password_enabled, totp_secret_enc, totp_enabled, totp_last_counter, created_at, updated_at)
		VALUES('adm-1', 'admin', ?, 1, ?, 1, 10, ?, ?)
	`, pwHash, totpEnc, nowStr, nowStr); err != nil {
		t.Fatalf("insert admin: %v", err)
	}
	if _, err := store.DB.ExecContext(ctx, `
		INSERT INTO admin_sessions(id, admin_id, token_hash, ip, user_agent, created_at, last_seen_at, idle_expires_at, expires_at)
		VALUES('sess-1', 'adm-1', 'hash-sess-1', '127.0.0.1', 'test', ?, ?, ?, ?)
	`, nowStr, nowStr, expStr, expStr); err != nil {
		t.Fatalf("insert session: %v", err)
	}
	if _, err := store.DB.ExecContext(ctx, `
		INSERT INTO api_tokens(id, admin_id, name, prefix, token_hash, scope, created_at)
		VALUES('tok-1', 'adm-1', 'ci-token', 'lp_ci', 'hash-tok-1', 'ai:read', ?)
	`, nowStr); err != nil {
		t.Fatalf("insert api token: %v", err)
	}
	if _, err := store.DB.ExecContext(ctx, `
		INSERT INTO cf_edge_config(id, ssh_kv_namespace_id, ssh_totp_synced_at, ssh_totp_secret_enc, updated_at)
		VALUES(1, 'ns-123', ?, 'v1:dummy', ?)
	`, nowStr, nowStr); err != nil {
		t.Fatalf("insert cf_edge_config: %v", err)
	}

	return &testFixture{
		dir:           dir,
		dataDir:       dataDir,
		dbPath:        dbPath,
		masterKeyFile: keyFile,
		masterKey:     key,
		keys:          keys,
		adminID:       "adm-1",
		username:      "admin",
	}
}

func (f *testFixture) seedTelegram(t *testing.T, botToken, apiBaseURL string, enabled, eventLogin bool) {
	t.Helper()
	ctx := context.Background()
	store, err := db.OpenExisting(ctx, f.dbPath, false, 5000)
	if err != nil {
		t.Fatalf("open db for telegram seed: %v", err)
	}
	defer store.Close()

	enc, err := f.keys.Encrypt(crypto.PurposeTGToken, []byte(botToken), []byte("notify_telegram_config:1"))
	if err != nil {
		t.Fatalf("encrypt tg token: %v", err)
	}
	enInt, loginInt := 0, 0
	if enabled {
		enInt = 1
	}
	if eventLogin {
		loginInt = 1
	}
	nowStr := db.FormatUTC(time.Now().UTC())
	if _, err := store.DB.ExecContext(ctx, `
		INSERT INTO notify_telegram_config (
			id, enabled, bot_token_enc, chat_id, message_thread_id, api_base_url,
			event_login, event_node_online_offline, event_renewal_expiry, event_return_route,
			enable_inline_actions, silence_mode, updated_at
		) VALUES (1, ?, ?, '123456789', '', ?, ?, 0, 0, 0, 0, 'off', ?)
		ON CONFLICT(id) DO UPDATE SET
			enabled = excluded.enabled,
			bot_token_enc = excluded.bot_token_enc,
			chat_id = excluded.chat_id,
			api_base_url = excluded.api_base_url,
			event_login = excluded.event_login,
			updated_at = excluded.updated_at
	`, enInt, enc, apiBaseURL, loginInt, nowStr); err != nil {
		t.Fatalf("upsert telegram config: %v", err)
	}
}

func (f *testFixture) listBackups(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(f.dataDir)
	if err != nil {
		t.Fatalf("readdir dataDir: %v", err)
	}
	var out []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "panel.db.bak-") {
			out = append(out, filepath.Join(f.dataDir, e.Name()))
		}
	}
	return out
}

func TestResetPasswordRejectsInsecurePasswordInputs(t *testing.T) {
	fx := setupAdminTestFixture(t)
	cases := []struct {
		name string
		args []string
	}{
		{
			name: "flag --password",
			args: []string{"reset-password", "--db", fx.dbPath, "--password", "SecretPass123"},
		},
		{
			name: "flag --password=value",
			args: []string{"reset-password", "--db", fx.dbPath, "--password=SecretPass123"},
		},
		{
			name: "flag --password-env",
			args: []string{"reset-password", "--db", fx.dbPath, "--password-env", "MY_PASS"},
		},
		{
			name: "flag --password-env=value",
			args: []string{"reset-password", "--db", fx.dbPath, "--password-env=MY_PASS"},
		},
		{
			name: "positional argument",
			args: []string{"reset-password", "--db", fx.dbPath, "--password-stdin", "SecretPass123"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := runAdminCLI(tc.args, strings.NewReader("ValidPass123\n"), &stdout, &stderr)
			if code == 0 {
				t.Fatalf("expected non-zero exit code, got 0 (stdout=%q stderr=%q)", stdout.String(), stderr.String())
			}
			if strings.Contains(stdout.String(), "SecretPass123") || strings.Contains(stderr.String(), "SecretPass123") {
				t.Fatalf("password leaked in output")
			}
		})
	}
}

func TestResetPasswordStdinBehaviorAndNoEcho(t *testing.T) {
	fx := setupAdminTestFixture(t)

	// Valid password with CRLF and internal spaces; no echo to stdout/stderr.
	var stdout, stderr bytes.Buffer
	code := runAdminCLI([]string{
		"reset-password",
		"--db", fx.dbPath,
		"--master-key-file", fx.masterKeyFile,
		"--password-stdin",
		"--no-notify",
	}, strings.NewReader(testStrongPassword+"\r\n"), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d (stderr=%s)", code, stderr.String())
	}
	if strings.Contains(stdout.String(), testStrongPassword) || strings.Contains(stderr.String(), testStrongPassword) {
		t.Fatalf("password must not be echoed to stdout or stderr")
	}
	backups := fx.listBackups(t)
	if len(backups) != 1 {
		t.Fatalf("expected 1 backup file, got %d: %v", len(backups), backups)
	}

	ctx := context.Background()
	store, err := db.OpenExisting(ctx, fx.dbPath, true, 5000)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer store.Close()

	var hash string
	if err := store.DB.QueryRowContext(ctx, `SELECT password_hash FROM admins WHERE id = 'adm-1'`).Scan(&hash); err != nil {
		t.Fatalf("query hash: %v", err)
	}
	ok, err := auth.VerifyPassword(ctx, testStrongPassword, hash)
	if err != nil || !ok {
		t.Fatalf("expected new password with internal spaces to verify, ok=%v err=%v", ok, err)
	}

	// Weak, empty, and oversized (>4096 bytes) passwords must be rejected.
	oversized := strings.Repeat("Aa1", 1366) + "\n" // 4098 bytes
	for _, bad := range []string{"", "\r\n", "weak\n", "alllowercase123\n", oversized} {
		stdout.Reset()
		stderr.Reset()
		code = runAdminCLI([]string{
			"reset-password",
			"--db", fx.dbPath,
			"--master-key-file", fx.masterKeyFile,
			"--password-stdin",
			"--no-backup",
			"--no-notify",
		}, strings.NewReader(bad), &stdout, &stderr)
		if code == 0 {
			t.Fatalf("expected non-zero exit for bad password len=%d", len(bad))
		}
	}
}

func TestMissingDBMasterKeyAndSymlinkZeroSideEffects(t *testing.T) {
	t.Run("missing DB creates nothing", func(t *testing.T) {
		dir := t.TempDir()
		missingDB := filepath.Join(dir, "panel.db")
		missingKey := filepath.Join(dir, "master.key")
		var stdout, stderr bytes.Buffer
		code := runAdminCLI([]string{"status", "--db", missingDB, "--master-key-file", missingKey}, strings.NewReader(""), &stdout, &stderr)
		if code == 0 {
			t.Fatalf("expected non-zero exit for missing DB")
		}
		for _, p := range []string{missingDB, missingKey, filepath.Join(dir, "panel.port")} {
			if _, err := os.Lstat(p); !os.IsNotExist(err) {
				t.Fatalf("unexpected side-effect file created: %s", p)
			}
		}
	})

	t.Run("symlink DB rejected with zero side effects", func(t *testing.T) {
		fx := setupAdminTestFixture(t)
		linkPath := filepath.Join(fx.dir, "link.db")
		if err := os.Symlink(fx.dbPath, linkPath); err != nil {
			t.Skipf("symlink creation not permitted in this environment: %v", err)
		}
		var stdout, stderr bytes.Buffer
		code := runAdminCLI([]string{"status", "--db", linkPath, "--master-key-file", fx.masterKeyFile}, strings.NewReader(""), &stdout, &stderr)
		if code == 0 {
			t.Fatalf("expected non-zero exit for symlink DB")
		}
		if _, err := os.Lstat(filepath.Join(fx.dataDir, "panel.port")); !os.IsNotExist(err) {
			t.Fatalf("panel.port must not be created")
		}
	})

	t.Run("missing master key errors without creating file or panel.port", func(t *testing.T) {
		t.Setenv("LITE_MASTER_KEY_HEX", "")
		fx := setupAdminTestFixture(t)
		fx.seedTelegram(t, "123456:ABCDEF-secret-token", "https://127.0.0.1:1", true, true)
		missingKey := filepath.Join(fx.dir, "does-not-exist.key")
		var stdout, stderr bytes.Buffer
		code := runAdminCLI([]string{
			"revoke-sessions",
			"--db", fx.dbPath,
			"--master-key-file", missingKey,
			"--yes",
			"--no-backup",
		}, strings.NewReader(""), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("expected commit to succeed even when TG notification fails due to missing master.key, got %d stderr=%s", code, stderr.String())
		}
		if !strings.Contains(strings.ToLower(stderr.String()), "master key") {
			t.Fatalf("expected master key error message in stderr, got: %s", stderr.String())
		}
		for _, p := range []string{missingKey, filepath.Join(fx.dataDir, "panel.port")} {
			if _, err := os.Lstat(p); !os.IsNotExist(err) {
				t.Fatalf("unexpected side-effect file created: %s", p)
			}
		}
	})
}

func TestStatusReadOnlyJSONAndNoSecrets(t *testing.T) {
	fx := setupAdminTestFixture(t)
	var stdout, stderr bytes.Buffer
	code := runAdminCLI([]string{"status", "--db", fx.dbPath, "--json"}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d stderr=%s", code, stderr.String())
	}
	var parsed map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid JSON output: %v (raw=%s)", err, stdout.String())
	}
	for _, forbidden := range []string{"password_hash", "totp_secret_enc", "token_hash", "bot_token", "master_key"} {
		if _, ok := parsed[forbidden]; ok {
			t.Fatalf("status JSON must not contain secret field %q", forbidden)
		}
	}
	if parsed["username"] != "admin" {
		t.Fatalf("expected username=admin, got %v", parsed["username"])
	}
	if backups := fx.listBackups(t); len(backups) != 0 {
		t.Fatalf("status must not create backups, got %v", backups)
	}
}

func TestSubcommandsEndToEndWithBackupAndNoBackup(t *testing.T) {
	fx := setupAdminTestFixture(t)
	var stdout, stderr bytes.Buffer

	// set-username (with default backup)
	code := runAdminCLI([]string{
		"set-username",
		"--db", fx.dbPath,
		"--username", "operator",
		"--keep-sessions",
		"--no-notify",
	}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("set-username failed: %d stderr=%s", code, stderr.String())
	}
	if len(fx.listBackups(t)) != 1 {
		t.Fatalf("expected 1 backup after set-username")
	}

	// enable-password (non-TTY without --yes must fail)
	stdout.Reset()
	stderr.Reset()
	code = runAdminCLI([]string{"enable-password", "--db", fx.dbPath, "--no-backup", "--no-notify"}, strings.NewReader(""), &stdout, &stderr)
	if code == 0 {
		t.Fatalf("expected non-zero exit without --yes in non-TTY mode")
	}

	// enable-password with --yes --no-backup
	stdout.Reset()
	stderr.Reset()
	code = runAdminCLI([]string{"enable-password", "--db", fx.dbPath, "--yes", "--no-backup", "--no-notify"}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("enable-password failed: %d stderr=%s", code, stderr.String())
	}
	if len(fx.listBackups(t)) != 1 {
		t.Fatalf("expected backup count to remain 1 with --no-backup")
	}

	// disable-totp warns about SSH_SECRET_KV
	stdout.Reset()
	stderr.Reset()
	code = runAdminCLI([]string{"disable-totp", "--db", fx.dbPath, "--yes", "--keep-sessions", "--no-backup", "--no-notify"}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("disable-totp failed: %d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "SSH_SECRET_KV") && !strings.Contains(stdout.String(), "SSH_SECRET_KV") {
		t.Fatalf("expected SSH_SECRET_KV warning on disable-totp, stdout=%q stderr=%q", stdout.String(), stderr.String())
	}

	// revoke-sessions
	stdout.Reset()
	stderr.Reset()
	code = runAdminCLI([]string{"revoke-sessions", "--db", fx.dbPath, "--yes", "--no-backup", "--no-notify"}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("revoke-sessions failed: %d stderr=%s", code, stderr.String())
	}

	ctx := context.Background()
	store, err := db.OpenExisting(ctx, fx.dbPath, true, 5000)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer store.Close()
	st, err := auth.GetRecoveryStatus(ctx, store.DB)
	if err != nil {
		t.Fatalf("GetRecoveryStatus: %v", err)
	}
	if st.Username != "operator" || st.TOTPEnabled || st.ActiveSessionCount != 0 || st.ActiveAPITokenCount != 1 {
		t.Fatalf("unexpected final status: %+v", st)
	}
}

func TestOfflineTelegramNotificationSingleAttemptNoLeakNoDuplicateAlerts(t *testing.T) {
	const secretToken = "9988776655:SUPER_SECRET_BOT_TOKEN_XYZ"

	t.Run("success sends exactly 1 request and writes no duplicate alert_events", func(t *testing.T) {
		fx := setupAdminTestFixture(t)
		var hits atomic.Int32
		var gotPath string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			gotPath = r.URL.Path
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		}))
		defer srv.Close()

		fx.seedTelegram(t, secretToken, srv.URL, true, true)

		var stdout, stderr bytes.Buffer
		code := runAdminCLIWithDeps([]string{
			"revoke-sessions",
			"--db", fx.dbPath,
			"--master-key-file", fx.masterKeyFile,
			"--yes",
			"--no-backup",
		}, strings.NewReader(""), &stdout, &stderr, adminCLIDeps{
			httpClient: &http.Client{Timeout: 5 * time.Second},
		})
		if code != 0 {
			t.Fatalf("expected exit 0, got %d stderr=%s", code, stderr.String())
		}
		if hits.Load() != 1 {
			t.Fatalf("expected exactly 1 telegram request, got %d", hits.Load())
		}
		if gotPath != "/bot"+secretToken+"/sendMessage" {
			t.Fatalf("unexpected telegram path: %s", gotPath)
		}

		ctx := context.Background()
		store, err := db.OpenExisting(ctx, fx.dbPath, true, 5000)
		if err != nil {
			t.Fatalf("open db: %v", err)
		}
		defer store.Close()
		var alertCount int
		if err := store.DB.QueryRowContext(ctx, `SELECT COUNT(1) FROM alert_events`).Scan(&alertCount); err != nil {
			t.Fatalf("count alert_events: %v", err)
		}
		if alertCount != 1 {
			t.Fatalf("expected exactly 1 alert_events row (no duplicate), got %d", alertCount)
		}
	})

	t.Run("failure does not retry, does not rollback DB, and redacts token/URL", func(t *testing.T) {
		fx := setupAdminTestFixture(t)
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("upstream error for https://api.telegram.org/bot" + secretToken + "/sendMessage"))
		}))
		defer srv.Close()

		fx.seedTelegram(t, secretToken, srv.URL, true, true)

		var stdout, stderr bytes.Buffer
		code := runAdminCLIWithDeps([]string{
			"revoke-sessions",
			"--db", fx.dbPath,
			"--master-key-file", fx.masterKeyFile,
			"--yes",
			"--no-backup",
		}, strings.NewReader(""), &stdout, &stderr, adminCLIDeps{
			httpClient: &http.Client{Timeout: 5 * time.Second},
		})
		if code != 0 {
			t.Fatalf("expected exit 0 even on TG failure, got %d stderr=%s", code, stderr.String())
		}
		if hits.Load() != 1 {
			t.Fatalf("expected 1 attempt with 0 retries, got %d", hits.Load())
		}
		combined := stdout.String() + "\n" + stderr.String()
		if strings.Contains(combined, secretToken) || strings.Contains(combined, "/bot"+secretToken) {
			t.Fatalf("output leaked bot token or secret URL: %s", combined)
		}

		ctx := context.Background()
		store, err := db.OpenExisting(ctx, fx.dbPath, true, 5000)
		if err != nil {
			t.Fatalf("open db: %v", err)
		}
		defer store.Close()
		var sessCount int
		if err := store.DB.QueryRowContext(ctx, `SELECT COUNT(1) FROM admin_sessions`).Scan(&sessCount); err != nil {
			t.Fatalf("count sessions: %v", err)
		}
		if sessCount != 0 {
			t.Fatalf("TG failure must not rollback committed session revocation, got %d", sessCount)
		}
	})

	t.Run("timeout enforced at 5s", func(t *testing.T) {
		fx := setupAdminTestFixture(t)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(150 * time.Millisecond)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		}))
		defer srv.Close()

		fx.seedTelegram(t, secretToken, srv.URL, true, true)

		var stdout, stderr bytes.Buffer
		// Verify default client timeout is 5s and a shorter client times out without leaking token.
		if defaultTelegramTimeout != 5*time.Second {
			t.Fatalf("expected defaultTelegramTimeout=5s, got %v", defaultTelegramTimeout)
		}
		code := runAdminCLIWithDeps([]string{
			"revoke-sessions",
			"--db", fx.dbPath,
			"--master-key-file", fx.masterKeyFile,
			"--yes",
			"--no-backup",
		}, strings.NewReader(""), &stdout, &stderr, adminCLIDeps{
			httpClient: &http.Client{Timeout: 40 * time.Millisecond},
		})
		if code != 0 {
			t.Fatalf("expected exit 0 on TG timeout, got %d", code)
		}
		combined := stdout.String() + "\n" + stderr.String()
		if !strings.Contains(strings.ToLower(stderr.String()), "warning") {
			t.Fatalf("expected warning in stderr on TG timeout, got: %s", stderr.String())
		}
		if strings.Contains(combined, secretToken) {
			t.Fatalf("timeout error leaked bot token: %s", combined)
		}
	})
}

func TestInvalidBackupDirAbortsWrite(t *testing.T) {
	fx := setupAdminTestFixture(t)
	missingBackupDir := filepath.Join(fx.dir, "does-not-exist-dir")
	var stdout, stderr bytes.Buffer
	code := runAdminCLI([]string{
		"set-username",
		"--db", fx.dbPath,
		"--username", "should-not-apply",
		"--backup-dir", missingBackupDir,
		"--no-notify",
	}, strings.NewReader(""), &stdout, &stderr)
	if code == 0 {
		t.Fatalf("expected non-zero exit when --backup-dir is invalid")
	}

	ctx := context.Background()
	store, err := db.OpenExisting(ctx, fx.dbPath, true, 5000)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer store.Close()
	st, err := auth.GetRecoveryStatus(ctx, store.DB)
	if err != nil {
		t.Fatalf("GetRecoveryStatus: %v", err)
	}
	if st.Username != "admin" {
		t.Fatalf("write must be aborted when pre-write backup fails; got username=%q", st.Username)
	}
}

func TestStrictHex64ValidationForMasterKeyEnv(t *testing.T) {
	t.Run("rejects 32-byte ASCII env value", func(t *testing.T) {
		fx := setupAdminTestFixture(t)
		fx.seedTelegram(t, "123456:TOKEN", "http://127.0.0.1:1", true, true)
		t.Setenv("LITE_MASTER_KEY_HEX", "12345678901234567890123456789012") // 32 ASCII bytes, NOT 64 hex!

		var stdout, stderr bytes.Buffer
		code := runAdminCLI([]string{
			"revoke-sessions",
			"--db", fx.dbPath,
			"--master-key-file", fx.masterKeyFile,
			"--yes",
			"--no-backup",
		}, strings.NewReader(""), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("expected exit 0 (commit not rolled back), got %d stderr=%s", code, stderr.String())
		}
		if !strings.Contains(stderr.String(), "64") {
			t.Fatalf("expected 64-hex validation error in stderr, got: %s", stderr.String())
		}
	})

	t.Run("accepts valid 64-hex env value and sends notification", func(t *testing.T) {
		fx := setupAdminTestFixture(t)
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		}))
		defer srv.Close()

		fx.seedTelegram(t, "123456:VALID_HEX_TOKEN", srv.URL, true, true)
		t.Setenv("LITE_MASTER_KEY_HEX", hex.EncodeToString(fx.masterKey))
		missingKeyFile := filepath.Join(fx.dir, "unused-master.key")

		var stdout, stderr bytes.Buffer
		code := runAdminCLIWithDeps([]string{
			"revoke-sessions",
			"--db", fx.dbPath,
			"--master-key-file", missingKeyFile,
			"--yes",
			"--no-backup",
		}, strings.NewReader(""), &stdout, &stderr, adminCLIDeps{
			httpClient: &http.Client{Timeout: 5 * time.Second},
		})
		if code != 0 {
			t.Fatalf("expected exit 0, got %d stderr=%s", code, stderr.String())
		}
		if hits.Load() != 1 {
			t.Fatalf("expected 1 telegram notification using LITE_MASTER_KEY_HEX, got %d (stderr=%s)", hits.Load(), stderr.String())
		}
	})
}

func TestOfflineServerChanAndQQBotNotifications(t *testing.T) {
	t.Run("delivers single-attempt offline notifications to ServerChan and QQBot without Telegram", func(t *testing.T) {
		fx := setupAdminTestFixture(t)
		var scHits, qqTokenHits, qqMsgHits atomic.Int32
		var gotSCAuth, gotQQAuth, gotQQPath string

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/v1/send":
				scHits.Add(1)
				gotSCAuth = r.Header.Get("Authorization")
				_, _ = w.Write([]byte(`{"code":0,"message":"success"}`))
			case "/app/getAppAccessToken":
				qqTokenHits.Add(1)
				_, _ = w.Write([]byte(`{"access_token":"cli-qq-tok","expires_in":7200}`))
			case "/v2/groups/GRP_CLI_01/messages":
				qqMsgHits.Add(1)
				gotQQAuth = r.Header.Get("Authorization")
				gotQQPath = r.URL.Path
				_, _ = w.Write([]byte(`{"id":"m1"}`))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		ctx := context.Background()
		store, err := db.OpenExisting(ctx, fx.dbPath, false, 5000)
		if err != nil {
			t.Fatalf("open db: %v", err)
		}
		scKey := "scx-777-OfflineMaxSecretKey"
		scEnc, err := fx.keys.Encrypt(crypto.PurposeServerChanKey, []byte(scKey), []byte(serverChanKeyAAD))
		if err != nil {
			t.Fatalf("encrypt sc key: %v", err)
		}
		qqSec := "OfflineQQSecretValue"
		qqEnc, err := fx.keys.Encrypt(crypto.PurposeQQBotSecret, []byte(qqSec), []byte(qqBotSecretAAD))
		if err != nil {
			t.Fatalf("encrypt qq secret: %v", err)
		}
		nowStr := db.FormatUTC(time.Now().UTC())
		_, err = store.DB.ExecContext(ctx, `
			INSERT INTO notify_serverchan_config (id, enabled, send_key_enc, api_base_url, tags, updated_at)
			VALUES (1, 1, ?, ?, 'security', ?)
		`, scEnc, srv.URL, nowStr)
		if err != nil {
			t.Fatalf("seed serverchan: %v", err)
		}
		_, err = store.DB.ExecContext(ctx, `
			INSERT INTO notify_qqbot_config (id, enabled, app_id, client_secret_enc, target_type, target_id, api_base_url, updated_at)
			VALUES (1, 1, '1020001', ?, 'group', 'GRP_CLI_01', ?, ?)
		`, qqEnc, srv.URL, nowStr)
		if err != nil {
			t.Fatalf("seed qqbot: %v", err)
		}
		_ = store.Close()

		var stdout, stderr bytes.Buffer
		code := runAdminCLIWithDeps([]string{
			"revoke-sessions",
			"--db", fx.dbPath,
			"--master-key-file", fx.masterKeyFile,
			"--yes",
			"--no-backup",
		}, strings.NewReader(""), &stdout, &stderr, adminCLIDeps{
			httpClient: srv.Client(),
		})
		if code != 0 {
			t.Fatalf("expected exit 0, got %d stderr=%s", code, stderr.String())
		}
		if scHits.Load() != 1 || gotSCAuth != "Bearer "+scKey {
			t.Fatalf("expected 1 ServerChan Max hit with Bearer auth, got hits=%d auth=%q", scHits.Load(), gotSCAuth)
		}
		if qqTokenHits.Load() != 1 || qqMsgHits.Load() != 1 || gotQQAuth != "QQBot cli-qq-tok" || gotQQPath != "/v2/groups/GRP_CLI_01/messages" {
			t.Fatalf("unexpected QQBot offline calls: tok=%d msg=%d auth=%q path=%q", qqTokenHits.Load(), qqMsgHits.Load(), gotQQAuth, gotQQPath)
		}
	})

	t.Run("failure does not rollback DB and redacts secrets in stderr", func(t *testing.T) {
		fx := setupAdminTestFixture(t)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusBadRequest)
			if r.URL.Path == "/app/getAppAccessToken" {
				_, _ = w.Write([]byte(`{"code":100016,"message":"bad secret QQLeakCheck888"}`))
				return
			}
			_, _ = w.Write([]byte(`{"code":40001,"message":"bad key SCTLeakCheck999"}`))
		}))
		defer srv.Close()

		ctx := context.Background()
		store, err := db.OpenExisting(ctx, fx.dbPath, false, 5000)
		if err != nil {
			t.Fatalf("open db: %v", err)
		}
		scEnc, _ := fx.keys.Encrypt(crypto.PurposeServerChanKey, []byte("SCTLeakCheck999"), []byte(serverChanKeyAAD))
		qqEnc, _ := fx.keys.Encrypt(crypto.PurposeQQBotSecret, []byte("QQLeakCheck888"), []byte(qqBotSecretAAD))
		nowStr := db.FormatUTC(time.Now().UTC())
		_, _ = store.DB.ExecContext(ctx, `INSERT INTO notify_serverchan_config (id, enabled, send_key_enc, api_base_url, updated_at) VALUES (1, 1, ?, ?, ?)`, scEnc, srv.URL, nowStr)
		_, _ = store.DB.ExecContext(ctx, `INSERT INTO notify_qqbot_config (id, enabled, app_id, client_secret_enc, target_type, target_id, api_base_url, updated_at) VALUES (1, 1, '1020001', ?, 'c2c', 'U1', ?, ?)`, qqEnc, srv.URL, nowStr)
		_ = store.Close()

		var stdout, stderr bytes.Buffer
		code := runAdminCLIWithDeps([]string{
			"revoke-sessions",
			"--db", fx.dbPath,
			"--master-key-file", fx.masterKeyFile,
			"--yes",
			"--no-backup",
		}, strings.NewReader(""), &stdout, &stderr, adminCLIDeps{
			httpClient: srv.Client(),
		})
		if code != 0 {
			t.Fatalf("expected commit to succeed despite notification failure, got %d stderr=%s", code, stderr.String())
		}
		if strings.Contains(stderr.String(), "SCTLeakCheck999") || strings.Contains(stderr.String(), "QQLeakCheck888") {
			t.Fatalf("expected secrets to be redacted from stderr, got: %s", stderr.String())
		}
	})
}
