package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/auth"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

const (
	maxPasswordStdinBytes  = 4096
	defaultBusyTimeoutMs   = 10000
	defaultTelegramTimeout = 5 * time.Second
	defaultTelegramAPIBase = "https://api.telegram.org"
	tgTokenAAD             = "notify_telegram_config:1"
)

var botTokenPathPattern = regexp.MustCompile(`/bot[^/\s"']+`)

type adminCLIDeps struct {
	httpClient *http.Client
	now        func() time.Time
}

type adminOptions struct {
	dataDir       string
	dbPath        string
	masterKeyFile string
	backupDir     string
	noBackup      bool
	noNotify      bool
	yes           bool
	allowRoot     bool
	jsonOutput    bool
	showHelp      bool
}

type offlineTelegramConfig struct {
	enabled         bool
	eventLogin      bool
	botTokenEnc     string
	chatID          string
	messageThreadID string
	apiBaseURL      string
}

func runAdminCLI(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return runAdminCLIWithDeps(args, stdin, stdout, stderr, adminCLIDeps{})
}

func runAdminCLIWithDeps(args []string, stdin io.Reader, stdout, stderr io.Writer, deps adminCLIDeps) int {
	if deps.now == nil {
		deps.now = func() time.Time { return time.Now().UTC() }
	}
	if deps.httpClient == nil {
		deps.httpClient = &http.Client{
			Timeout:       defaultTelegramTimeout,
			CheckRedirect: refuseTelegramRedirect,
		}
	}

	opts := defaultAdminOptions()
	topFS := flag.NewFlagSet("lite-panel admin", flag.ContinueOnError)
	topFS.SetOutput(stderr)
	registerCommonFlags(topFS, &opts)
	if err := topFS.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printAdminUsage(stderr)
			return 0
		}
		return 2
	}

	if opts.showHelp {
		printAdminUsage(stderr)
		return 0
	}

	rest := topFS.Args()
	if len(rest) == 0 {
		printAdminUsage(stderr)
		return 2
	}

	subcmd := rest[0]
	subArgs := rest[1:]
	if subcmd == "help" || subcmd == "-h" || subcmd == "--help" {
		printAdminUsage(stderr)
		return 0
	}

	ctx := context.Background()
	var err error
	switch subcmd {
	case "status":
		err = runAdminStatus(ctx, subArgs, &opts, stdout, stderr)
	case "set-username":
		err = runAdminSetUsername(ctx, subArgs, &opts, stdin, stdout, stderr, deps)
	case "reset-password":
		err = runAdminResetPassword(ctx, subArgs, &opts, stdin, stdout, stderr, deps)
	case "enable-password":
		err = runAdminEnablePassword(ctx, subArgs, &opts, stdin, stdout, stderr, deps)
	case "disable-totp":
		err = runAdminDisableTOTP(ctx, subArgs, &opts, stdin, stdout, stderr, deps)
	case "revoke-sessions":
		err = runAdminRevokeSessions(ctx, subArgs, &opts, stdin, stdout, stderr, deps)
	default:
		fmt.Fprintf(stderr, "error: unknown admin subcommand %q\n\n", subcmd)
		printAdminUsage(stderr)
		return 2
	}

	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintf(stderr, "error: %s\n", err)
		return 1
	}
	return 0
}

func defaultAdminOptions() adminOptions {
	dataDir := strings.TrimSpace(os.Getenv("LITE_DATA_DIR"))
	if dataDir == "" {
		dataDir = "./data"
	}
	return adminOptions{
		dataDir:       dataDir,
		dbPath:        strings.TrimSpace(os.Getenv("LITE_DB_PATH")),
		masterKeyFile: strings.TrimSpace(os.Getenv("LITE_MASTER_KEY_FILE")),
	}
}

func registerCommonFlags(fs *flag.FlagSet, opts *adminOptions) {
	fs.StringVar(&opts.dataDir, "data-dir", opts.dataDir, "data directory (env: LITE_DATA_DIR)")
	fs.StringVar(&opts.dbPath, "db", opts.dbPath, "SQLite database path (env: LITE_DB_PATH)")
	fs.StringVar(&opts.masterKeyFile, "master-key-file", opts.masterKeyFile, "master key file path (env: LITE_MASTER_KEY_FILE)")
	fs.StringVar(&opts.backupDir, "backup-dir", opts.backupDir, "directory for pre-write .bak-* snapshots (default: db directory)")
	fs.BoolVar(&opts.noBackup, "no-backup", opts.noBackup, "skip pre-write VACUUM INTO backup")
	fs.BoolVar(&opts.noNotify, "no-notify", opts.noNotify, "skip offline Telegram notification")
	fs.BoolVar(&opts.yes, "yes", opts.yes, "skip interactive confirmation prompt")
	fs.BoolVar(&opts.allowRoot, "allow-root", opts.allowRoot, "allow root to write a non-root-owned DB (snapshots and restores owner/mode)")
	fs.BoolVar(&opts.jsonOutput, "json", opts.jsonOutput, "output result as JSON")
	fs.BoolVar(&opts.showHelp, "help", opts.showHelp, "show help")
	fs.BoolVar(&opts.showHelp, "h", opts.showHelp, "show help")
}

func finalizeAdminOptions(opts *adminOptions) {
	if strings.TrimSpace(opts.dataDir) == "" {
		opts.dataDir = "./data"
	}
	if strings.TrimSpace(opts.dbPath) == "" {
		opts.dbPath = filepath.Join(opts.dataDir, "panel.db")
	}
	if strings.TrimSpace(opts.masterKeyFile) == "" {
		opts.masterKeyFile = filepath.Join(opts.dataDir, "master.key")
	}
	if strings.TrimSpace(opts.backupDir) == "" {
		opts.backupDir = filepath.Dir(opts.dbPath)
	}
}

func printAdminUsage(w io.Writer) {
	fmt.Fprintln(w, `Usage: lite-panel admin [global-flags] <subcommand> [flags]

Subcommands:
  status            Show administrator login and credential state (read-only)
  set-username      Change the sole administrator username
  reset-password    Reset the sole administrator password (interactive TTY or --password-stdin)
  enable-password   Re-enable password login when an Argon2id hash already exists
  disable-totp      Disable TOTP 2FA on the sole administrator account
  revoke-sessions   Revoke all active administrator web sessions (API tokens untouched)

Global flags:
  --data-dir <dir>         Data directory (env: LITE_DATA_DIR, default: ./data)
  --db <path>              SQLite database path (env: LITE_DB_PATH, default: <data-dir>/panel.db)
  --master-key-file <path> Master key file (env: LITE_MASTER_KEY_FILE, default: <data-dir>/master.key)
  --backup-dir <dir>       Pre-write backup directory (default: db directory)
  --no-backup              Skip pre-write VACUUM INTO backup
  --no-notify              Skip single-attempt offline Telegram notification
  --yes                    Confirm destructive actions without interactive prompt
  --allow-root             Allow root to modify a non-root-owned DB (restores owner/mode)
  --json                   Output structured JSON (no secrets)`)
}

func runAdminStatus(ctx context.Context, args []string, opts *adminOptions, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("admin status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	registerCommonFlags(fs, opts)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if opts.showHelp {
		fs.Usage()
		return flag.ErrHelp
	}
	if len(fs.Args()) > 0 {
		return fmt.Errorf("unexpected positional argument(s): %v", fs.Args())
	}
	finalizeAdminOptions(opts)

	store, err := db.OpenExisting(ctx, opts.dbPath, true, defaultBusyTimeoutMs)
	if err != nil {
		if isReadonlyOrPermError(err) {
			return fmt.Errorf("%w\n%s", err, formatReadonlyHint(opts.dbPath, "status"))
		}
		return err
	}
	defer store.Close()

	st, err := auth.GetRecoveryStatus(ctx, store.DB)
	if err != nil {
		if isReadonlyOrPermError(err) {
			return fmt.Errorf("%w\n%s", err, formatReadonlyHint(opts.dbPath, "status"))
		}
		return err
	}

	if opts.jsonOutput {
		return writeJSON(stdout, st)
	}
	fmt.Fprintf(stdout, "Admin ID:             %s\n", st.AdminID)
	fmt.Fprintf(stdout, "Username:             %s\n", st.Username)
	fmt.Fprintf(stdout, "Password enabled:     %t\n", st.PasswordEnabled)
	fmt.Fprintf(stdout, "TOTP enabled:         %t\n", st.TOTPEnabled)
	fmt.Fprintf(stdout, "Passkeys:             %d\n", st.PasskeyCount)
	fmt.Fprintf(stdout, "Active sessions:      %d\n", st.ActiveSessionCount)
	fmt.Fprintf(stdout, "Active API tokens:    %d\n", st.ActiveAPITokenCount)
	fmt.Fprintf(stdout, "Cloud SSH KV config:  %t\n", st.SSHKVConfigured)
	return nil
}

func runAdminSetUsername(ctx context.Context, args []string, opts *adminOptions, _ io.Reader, stdout, stderr io.Writer, deps adminCLIDeps) error {
	var username string
	var keepSessions bool
	fs := flag.NewFlagSet("admin set-username", flag.ContinueOnError)
	fs.SetOutput(stderr)
	registerCommonFlags(fs, opts)
	fs.StringVar(&username, "username", "", "new administrator username (required)")
	fs.BoolVar(&keepSessions, "keep-sessions", false, "keep existing web sessions active")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if opts.showHelp {
		fs.Usage()
		return flag.ErrHelp
	}
	if len(fs.Args()) > 0 {
		return fmt.Errorf("unexpected positional argument(s): %v", fs.Args())
	}
	if _, err := auth.ValidateUsername(username); err != nil {
		return err
	}
	finalizeAdminOptions(opts)

	var res *auth.RecoveryUsernameResult
	tgCfg, err := withWritableRecoveryDB(ctx, opts, "set-username", stderr, deps, func(store *db.Store) error {
		var opErr error
		res, opErr = auth.RecoverySetUsername(ctx, store.DB, deps.now, username, !keepSessions)
		return opErr
	})
	if err != nil {
		return err
	}

	if opts.jsonOutput {
		if err := writeJSON(stdout, res); err != nil {
			return err
		}
	} else {
		fmt.Fprintf(stdout, "Username updated: %q -> %q (revoked sessions: %d)\n", res.OldUsername, res.NewUsername, res.RevokedSessions)
	}

	maybeSendOfflineTelegram(ctx, opts, tgCfg, "CLI recovery: administrator username updated",
		fmt.Sprintf("Administrator username changed from %q to %q (revoked_sessions=%d).", res.OldUsername, res.NewUsername, res.RevokedSessions),
		stderr, deps)
	return nil
}

func runAdminResetPassword(ctx context.Context, args []string, opts *adminOptions, stdin io.Reader, stdout, stderr io.Writer, deps adminCLIDeps) error {
	if err := rejectInsecurePasswordArgs(args); err != nil {
		return err
	}

	var passwordStdin bool
	enablePassword := true
	revokeSessions := true
	fs := flag.NewFlagSet("admin reset-password", flag.ContinueOnError)
	fs.SetOutput(stderr)
	registerCommonFlags(fs, opts)
	fs.BoolVar(&passwordStdin, "password-stdin", false, "read new password from non-TTY stdin (single line, max 4096 bytes)")
	fs.BoolVar(&enablePassword, "enable-password", true, "enable password login when resetting password")
	fs.BoolVar(&revokeSessions, "revoke-sessions", true, "revoke all active administrator web sessions")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if opts.showHelp {
		fs.Usage()
		return flag.ErrHelp
	}
	if len(fs.Args()) > 0 {
		return errors.New("refusing positional argument on reset-password; never pass passwords on the command line (use interactive prompt or --password-stdin)")
	}
	finalizeAdminOptions(opts)

	var pwBuf []byte
	var err error
	if passwordStdin {
		if isReaderTerminal(stdin) {
			return errors.New("refusing --password-stdin when stdin is an interactive terminal (prevents plaintext echo); omit --password-stdin or pipe input")
		}
		pwBuf, err = readBoundedLine(stdin, maxPasswordStdinBytes)
		if err != nil {
			return fmt.Errorf("read password from stdin: %w", err)
		}
	} else {
		pwBuf, err = readPasswordInteractive(stdin, stderr)
		if err != nil {
			return err
		}
	}
	defer clear(pwBuf)

	if len(pwBuf) == 0 {
		return errors.New("password must not be empty")
	}
	pw := string(pwBuf)
	if err := auth.ValidateNewPassword(pw); err != nil {
		return err
	}

	var res *auth.RecoveryResult
	tgCfg, err := withWritableRecoveryDB(ctx, opts, "reset-password", stderr, deps, func(store *db.Store) error {
		var opErr error
		res, opErr = auth.RecoveryResetPassword(ctx, store.DB, deps.now, pw, enablePassword, revokeSessions)
		return opErr
	})
	if err != nil {
		return err
	}

	if opts.jsonOutput {
		if err := writeJSON(stdout, res); err != nil {
			return err
		}
	} else {
		fmt.Fprintf(stdout, "Password reset for %q (password_enabled=%t, revoked_sessions=%d)\n", res.Username, res.PasswordEnabled, res.RevokedSessions)
		fmt.Fprintln(stderr, "Reminder: restart lite-panel (systemctl restart lite-panel / docker restart lite-plus-next-panel) to clear in-memory rate limits and pending 2FA challenges.")
	}

	maybeSendOfflineTelegram(ctx, opts, tgCfg, "CLI recovery: administrator password reset",
		fmt.Sprintf("Password reset for admin %q (password_enabled=%t, revoked_sessions=%d).", res.Username, res.PasswordEnabled, res.RevokedSessions),
		stderr, deps)
	return nil
}

func runAdminEnablePassword(ctx context.Context, args []string, opts *adminOptions, stdin io.Reader, stdout, stderr io.Writer, deps adminCLIDeps) error {
	fs := flag.NewFlagSet("admin enable-password", flag.ContinueOnError)
	fs.SetOutput(stderr)
	registerCommonFlags(fs, opts)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if opts.showHelp {
		fs.Usage()
		return flag.ErrHelp
	}
	if len(fs.Args()) > 0 {
		return fmt.Errorf("unexpected positional argument(s): %v", fs.Args())
	}
	finalizeAdminOptions(opts)

	if !opts.yes {
		ok, err := confirmAction("Re-enable password login for the sole administrator?", stdin, stderr)
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("aborted by user")
		}
	}

	var res *auth.RecoveryResult
	tgCfg, err := withWritableRecoveryDB(ctx, opts, "enable-password", stderr, deps, func(store *db.Store) error {
		var opErr error
		res, opErr = auth.RecoveryEnablePassword(ctx, store.DB, deps.now)
		return opErr
	})
	if err != nil {
		return err
	}

	if opts.jsonOutput {
		if err := writeJSON(stdout, res); err != nil {
			return err
		}
	} else {
		fmt.Fprintf(stdout, "Password login enabled for %q\n", res.Username)
	}

	maybeSendOfflineTelegram(ctx, opts, tgCfg, "CLI recovery: password login enabled",
		fmt.Sprintf("Password login enabled for admin %q.", res.Username),
		stderr, deps)
	return nil
}

func runAdminDisableTOTP(ctx context.Context, args []string, opts *adminOptions, stdin io.Reader, stdout, stderr io.Writer, deps adminCLIDeps) error {
	var keepSessions bool
	fs := flag.NewFlagSet("admin disable-totp", flag.ContinueOnError)
	fs.SetOutput(stderr)
	registerCommonFlags(fs, opts)
	fs.BoolVar(&keepSessions, "keep-sessions", false, "keep existing web sessions active")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if opts.showHelp {
		fs.Usage()
		return flag.ErrHelp
	}
	if len(fs.Args()) > 0 {
		return fmt.Errorf("unexpected positional argument(s): %v", fs.Args())
	}
	finalizeAdminOptions(opts)

	if !opts.yes {
		ok, err := confirmAction("Disable TOTP 2FA for the sole administrator?", stdin, stderr)
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("aborted by user")
		}
	}

	var res *auth.RecoveryDisableTOTPResult
	tgCfg, err := withWritableRecoveryDB(ctx, opts, "disable-totp", stderr, deps, func(store *db.Store) error {
		var opErr error
		res, opErr = auth.RecoveryDisableTOTP(ctx, store.DB, deps.now, !keepSessions)
		return opErr
	})
	if err != nil {
		return err
	}

	if res.SSHKVSyncPending {
		fmt.Fprintln(stderr, "WARNING: Cloudflare SSH_SECRET_KV still retains the old TOTP secret! After logging into the panel, clear or re-sync SSH_SECRET_KV.")
	}
	if opts.jsonOutput {
		if err := writeJSON(stdout, res); err != nil {
			return err
		}
	} else {
		fmt.Fprintf(stdout, "TOTP disabled for %q (revoked_sessions=%d, ssh_kv_sync_pending=%t)\n", res.Username, res.RevokedSessions, res.SSHKVSyncPending)
	}

	body := fmt.Sprintf("TOTP disabled for admin %q (revoked_sessions=%d, ssh_kv_sync_pending=%t).", res.Username, res.RevokedSessions, res.SSHKVSyncPending)
	if res.SSHKVSyncPending {
		body += " Cloudflare SSH_SECRET_KV still retains the old secret; clear or re-sync it from the panel."
	}
	maybeSendOfflineTelegram(ctx, opts, tgCfg, "CLI recovery: administrator TOTP disabled", body, stderr, deps)
	return nil
}

func runAdminRevokeSessions(ctx context.Context, args []string, opts *adminOptions, stdin io.Reader, stdout, stderr io.Writer, deps adminCLIDeps) error {
	fs := flag.NewFlagSet("admin revoke-sessions", flag.ContinueOnError)
	fs.SetOutput(stderr)
	registerCommonFlags(fs, opts)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if opts.showHelp {
		fs.Usage()
		return flag.ErrHelp
	}
	if len(fs.Args()) > 0 {
		return fmt.Errorf("unexpected positional argument(s): %v", fs.Args())
	}
	finalizeAdminOptions(opts)

	if !opts.yes {
		ok, err := confirmAction("Revoke all active administrator web sessions (API tokens untouched)?", stdin, stderr)
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("aborted by user")
		}
	}

	var res *auth.RecoveryResult
	tgCfg, err := withWritableRecoveryDB(ctx, opts, "revoke-sessions", stderr, deps, func(store *db.Store) error {
		var opErr error
		res, opErr = auth.RecoveryRevokeSessions(ctx, store.DB, deps.now)
		return opErr
	})
	if err != nil {
		return err
	}

	if opts.jsonOutput {
		if err := writeJSON(stdout, res); err != nil {
			return err
		}
	} else {
		fmt.Fprintf(stdout, "Revoked %d active session(s) for %q (API tokens untouched)\n", res.RevokedSessions, res.Username)
		fmt.Fprintln(stderr, "Reminder: restart lite-panel (systemctl restart lite-panel / docker restart lite-plus-next-panel) to clear in-memory rate limits and pending 2FA challenges.")
	}

	maybeSendOfflineTelegram(ctx, opts, tgCfg, "CLI recovery: administrator sessions revoked",
		fmt.Sprintf("Revoked %d active session(s) for admin %q (API tokens untouched).", res.RevokedSessions, res.Username),
		stderr, deps)
	return nil
}

func withWritableRecoveryDB(ctx context.Context, opts *adminOptions, subcmd string, stderr io.Writer, deps adminCLIDeps, fn func(*db.Store) error) (*offlineTelegramConfig, error) {
	guard, err := checkAndSnapshotOwnership(opts.dbPath, opts.allowRoot, subcmd, stderr)
	if err != nil {
		return nil, err
	}

	store, err := db.OpenExisting(ctx, opts.dbPath, false, defaultBusyTimeoutMs)
	if err != nil {
		if isReadonlyOrPermError(err) {
			return nil, fmt.Errorf("%w\n%s", err, formatReadonlyHint(opts.dbPath, subcmd))
		}
		return nil, err
	}

	var backupPath string
	defer func() {
		_ = store.Close()
		if restoreErr := guard.restore(backupPath); restoreErr != nil {
			fmt.Fprintf(stderr, "warning: failed to restore database file ownership/mode: %v\n", restoreErr)
		}
	}()

	if !opts.noBackup {
		backupName := fmt.Sprintf("panel.db.bak-%s-%s", deps.now().UTC().Format("20060102T150405Z"), randomHex4())
		createdPath, err := store.BackupVACUUMInto(ctx, opts.backupDir, backupName)
		if err != nil {
			return nil, fmt.Errorf("pre-write backup failed (aborted; if disk is full you may re-run with --no-backup): %w", err)
		}
		backupPath = createdPath
		fmt.Fprintf(stderr, "Created backup: %s\n", backupPath)
		fmt.Fprintf(stderr, "Reminder: verify panel login works, then remove %s\n", backupPath)
	}

	if err := fn(store); err != nil {
		if isReadonlyOrPermError(err) {
			return nil, fmt.Errorf("%w\n%s", err, formatReadonlyHint(opts.dbPath, subcmd))
		}
		return nil, err
	}

	if opts.noNotify {
		return nil, nil
	}
	tgCfg, err := loadOfflineTelegramConfig(ctx, store.DB)
	if err != nil {
		fmt.Fprintf(stderr, "warning: telegram notification skipped: %v\n", err)
		return nil, nil
	}
	return tgCfg, nil
}

func loadOfflineTelegramConfig(ctx context.Context, conn *sql.DB) (*offlineTelegramConfig, error) {
	var cfg offlineTelegramConfig
	var enabled, evLogin int
	err := conn.QueryRowContext(ctx, `
		SELECT enabled, event_login, bot_token_enc, chat_id, message_thread_id, api_base_url
		FROM notify_telegram_config
		WHERE id = 1
	`).Scan(&enabled, &evLogin, &cfg.botTokenEnc, &cfg.chatID, &cfg.messageThreadID, &cfg.apiBaseURL)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	cfg.enabled = enabled == 1
	cfg.eventLogin = evLogin == 1
	if !cfg.enabled || !cfg.eventLogin || cfg.botTokenEnc == "" || strings.TrimSpace(cfg.chatID) == "" {
		return nil, nil
	}
	if strings.TrimSpace(cfg.apiBaseURL) == "" {
		cfg.apiBaseURL = defaultTelegramAPIBase
	}
	return &cfg, nil
}

func maybeSendOfflineTelegram(ctx context.Context, opts *adminOptions, cfg *offlineTelegramConfig, title, body string, stderr io.Writer, deps adminCLIDeps) {
	if opts.noNotify || cfg == nil {
		return
	}
	if err := sendOfflineTelegramOnce(ctx, opts.masterKeyFile, cfg, title, body, deps); err != nil {
		fmt.Fprintf(stderr, "warning: offline telegram notification failed (recovery change remains committed): %v\n", err)
	}
}

func sendOfflineTelegramOnce(ctx context.Context, masterKeyFile string, cfg *offlineTelegramConfig, title, body string, deps adminCLIDeps) error {
	envHex := strings.TrimSpace(os.Getenv("LITE_MASTER_KEY_HEX"))
	if envHex != "" && !isStrictHex64(envHex) {
		return errors.New("LITE_MASTER_KEY_HEX must be strictly 64 hexadecimal characters")
	}

	rawKey, err := crypto.LoadExistingMasterKey(masterKeyFile, envHex)
	if err != nil {
		return fmt.Errorf("load master key: %w", err)
	}
	defer clear(rawKey)

	kr, err := crypto.NewKeyRing(rawKey)
	if err != nil {
		return fmt.Errorf("init keyring: %w", err)
	}

	tokenBytes, err := kr.Decrypt(crypto.PurposeTGToken, cfg.botTokenEnc, []byte(tgTokenAAD))
	if err != nil {
		return fmt.Errorf("decrypt telegram bot token: %w", err)
	}
	defer clear(tokenBytes)

	botToken := normalizeBotToken(string(tokenBytes))
	if botToken == "" {
		return errors.New("decrypted telegram bot token is empty")
	}

	payload := map[string]any{
		"chat_id":                  strings.TrimSpace(cfg.chatID),
		"text":                     title + "\n" + body,
		"disable_web_page_preview": true,
	}
	if tidStr := strings.TrimSpace(cfg.messageThreadID); tidStr != "" {
		if tid, parseErr := strconv.ParseInt(tidStr, 10, 64); parseErr == nil {
			payload["message_thread_id"] = tid
		}
	}

	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return errors.New("marshal telegram notification payload")
	}

	timeout := defaultTelegramTimeout
	if deps.httpClient != nil && deps.httpClient.Timeout > 0 && deps.httpClient.Timeout < timeout {
		timeout = deps.httpClient.Timeout
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	endpoint := fmt.Sprintf("%s/bot%s/sendMessage", strings.TrimRight(cfg.apiBaseURL, "/"), botToken)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return fmt.Errorf("build telegram request: %s", sanitizeTelegramText(err.Error(), botToken))
	}
	req.Header.Set("Content-Type", "application/json")

	baseClient := deps.httpClient
	if baseClient == nil {
		baseClient = &http.Client{Timeout: defaultTelegramTimeout}
	}
	client := *baseClient
	client.CheckRedirect = refuseTelegramRedirect
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("telegram request failed: %s", sanitizeTelegramText(err.Error(), botToken))
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := sanitizeTelegramText(strings.TrimSpace(string(respBody)), botToken)
		if len(msg) > 256 {
			msg = msg[:256]
		}
		if msg != "" {
			return fmt.Errorf("telegram api returned status %d: %s", resp.StatusCode, msg)
		}
		return fmt.Errorf("telegram api returned status %d", resp.StatusCode)
	}
	var tgResp struct {
		OK          bool   `json:"ok"`
		Description string `json:"description"`
	}
	if jsonErr := json.Unmarshal(respBody, &tgResp); jsonErr == nil && !tgResp.OK {
		return fmt.Errorf("telegram api rejected message: %s", sanitizeTelegramText(tgResp.Description, botToken))
	}
	return nil
}

func refuseTelegramRedirect(_ *http.Request, _ []*http.Request) error {
	return http.ErrUseLastResponse
}

func randomHex4() string {
	var b [2]byte
	if _, err := rand.Read(b[:]); err == nil {
		return hex.EncodeToString(b[:])
	}
	return fmt.Sprintf("%04x", time.Now().UTC().UnixNano()&0xffff)
}

func sanitizeTelegramText(s, botToken string) string {
	if botToken != "" {
		s = strings.ReplaceAll(s, botToken, "[REDACTED]")
		if q := url.QueryEscape(botToken); q != botToken {
			s = strings.ReplaceAll(s, q, "[REDACTED]")
		}
		if p := url.PathEscape(botToken); p != botToken {
			s = strings.ReplaceAll(s, p, "[REDACTED]")
		}
	}
	return botTokenPathPattern.ReplaceAllString(s, "/bot[REDACTED]")
}

func normalizeBotToken(raw string) string {
	tok := strings.TrimSpace(raw)
	if len(tok) > 3 && strings.EqualFold(tok[:3], "bot") && tok[3] >= '0' && tok[3] <= '9' && strings.Contains(tok[3:], ":") {
		tok = tok[3:]
	}
	return tok
}

func isStrictHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func rejectInsecurePasswordArgs(args []string) error {
	for _, a := range args {
		if a == "--" {
			break
		}
		if a == "--password" || a == "-password" ||
			strings.HasPrefix(a, "--password=") || strings.HasPrefix(a, "-password=") ||
			a == "--password-env" || a == "-password-env" ||
			strings.HasPrefix(a, "--password-env=") || strings.HasPrefix(a, "-password-env=") {
			return errors.New("refusing insecure password flag (--password / --password-env); use interactive prompt or --password-stdin")
		}
	}
	return nil
}

func isReaderTerminal(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok {
		return false
	}
	return isTerminal(f)
}

func confirmAction(prompt string, stdin io.Reader, stderr io.Writer) (bool, error) {
	if !isReaderTerminal(stdin) {
		return false, errors.New("refusing destructive action in non-interactive mode without --yes")
	}
	fmt.Fprintf(stderr, "%s [y/N]: ", prompt)
	line, err := readBoundedLine(stdin, 128)
	if err != nil {
		return false, fmt.Errorf("read confirmation: %w", err)
	}
	defer clear(line)
	ans := strings.ToLower(strings.TrimSpace(string(line)))
	return ans == "y" || ans == "yes", nil
}

func readBoundedLine(r io.Reader, maxBytes int) ([]byte, error) {
	if maxBytes < 0 {
		maxBytes = 0
	}
	buf := make([]byte, maxBytes)
	defer clear(buf)
	n := 0
	var b [1]byte
	for {
		readN, err := r.Read(b[:])
		if readN > 0 {
			if b[0] == '\n' {
				break
			}
			if n >= maxBytes {
				return nil, fmt.Errorf("input exceeds maximum length of %d bytes", maxBytes)
			}
			buf[n] = b[0]
			n++
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, err
		}
	}
	if n > 0 && buf[n-1] == '\r' {
		n--
	}
	out := make([]byte, n)
	copy(out, buf[:n])
	return out, nil
}

func isReadonlyOrPermError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrPermission) {
		return true
	}
	msg := strings.ToUpper(err.Error())
	return strings.Contains(msg, "SQLITE_READONLY") ||
		strings.Contains(msg, "SQLITE_CANTOPEN") ||
		strings.Contains(msg, "READONLY DATABASE") ||
		strings.Contains(msg, "PERMISSION DENIED")
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
