package upgrade

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	agentrt "github.com/lite-plus/lite-plus-next/agent/internal/runtime"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func setupTestLayout(t *testing.T, initialContent []byte) *agentrt.Layout {
	t.Helper()
	layout := agentrt.NewLayout(t.TempDir())
	if err := layout.EnsureDirs(); err != nil {
		t.Fatalf("EnsureDirs: %v", err)
	}
	if err := os.WriteFile(layout.AgentBinaryPath(), initialContent, 0o755); err != nil {
		t.Fatalf("write initial binary: %v", err)
	}
	return layout
}

func TestStageTokenOriginIsolationAndRedirectStripping(t *testing.T) {
	oldBytes := []byte("old-binary-v3.0.0")
	newBytes := []byte("new-binary-v3.2.0")
	layout := setupTestLayout(t, oldBytes)

	var seenAuthByHost sync.Map
	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			seenAuthByHost.Store(r.URL.Host, r.Header.Get("Authorization"))
			if r.URL.Host == "panel.example.com:27902" && r.URL.Path == "/redirect" {
				return &http.Response{
					StatusCode: http.StatusFound,
					Header:     http.Header{"Location": []string{"https://cdn.example.net/bin"}},
					Body:       io.NopCloser(bytes.NewReader(nil)),
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewReader(newBytes)),
				Header:     make(http.Header),
			}, nil
		}),
	}

	mgr := NewManager(Config{
		Layout:           layout,
		CurrentVersion:   "3.0.0",
		AgentToken:       "super-secret-agent-token",
		PanelEndpointURL: "https://panel.example.com:27902",
		HTTPClient:       client,
		ExecutablePathFn: func() (string, error) { return layout.AgentBinaryPath(), nil },
		VerifyBinaryFn:   func(ctx context.Context, binPath, expectedVersion string) error { return nil },
	})

	// 1. Lookalike URL containing panelHost in path/subdomain MUST NOT receive Bearer token.
	_, err := mgr.Stage(context.Background(), wsproto.AgentUpgradeStagePayload{
		TargetVersion: "3.2.0",
		DownloadURL:   "https://evil.example.org/panel.example.com:27902/lite-agent",
		SHA256:        sha256Hex(newBytes),
	})
	if err != nil {
		t.Fatalf("Stage external failed: %v", err)
	}
	if got, _ := seenAuthByHost.Load("evil.example.org"); got != "" {
		t.Fatalf("Bearer token leaked to non-panel host evil.example.org: %q", got)
	}

	// 2. Cross-origin redirect from trusted Panel host MUST strip Authorization header.
	mgr.Cancel("reset")
	_, err = mgr.Stage(context.Background(), wsproto.AgentUpgradeStagePayload{
		TargetVersion: "3.2.0",
		DownloadURL:   "https://panel.example.com:27902/redirect",
		SHA256:        sha256Hex(newBytes),
	})
	if err != nil {
		t.Fatalf("Stage redirected failed: %v", err)
	}
	if got, _ := seenAuthByHost.Load("panel.example.com:27902"); got != "Bearer super-secret-agent-token" {
		t.Fatalf("expected Bearer token on trusted panel host, got %q", got)
	}
	if got, _ := seenAuthByHost.Load("cdn.example.net"); got != "" {
		t.Fatalf("Bearer token leaked across redirect to cdn.example.net: %q", got)
	}
}

func TestStageAntiDowngradeAndEd25519Signature(t *testing.T) {
	layout := setupTestLayout(t, []byte("v3.2.0"))
	newBytes := []byte("v3.3.0-payload")
	wantSHA := sha256Hex(newBytes)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewReader(newBytes)),
				Header:     make(http.Header),
			}, nil
		}),
	}

	mgr := NewManager(Config{
		Layout:              layout,
		CurrentVersion:      "3.2.0",
		HTTPClient:          client,
		ReleasePublicKeyHex: hex.EncodeToString(pub),
		ExecutablePathFn:    func() (string, error) { return layout.AgentBinaryPath(), nil },
		VerifyBinaryFn:      func(ctx context.Context, binPath, expectedVersion string) error { return nil },
	})

	// 1. Downgrade blocked unless AllowDowngrade=true.
	ack, err := mgr.Stage(context.Background(), wsproto.AgentUpgradeStagePayload{
		TargetVersion: "3.1.0",
		DownloadURL:   "https://example.invalid/bin",
		SHA256:        wantSHA,
	})
	if err == nil || ack.OK || ack.ErrorCode != "DOWNGRADE_BLOCKED" {
		t.Fatalf("expected DOWNGRADE_BLOCKED, got ack=%+v err=%v", ack, err)
	}

	// 2. Missing signature rejected when ReleasePublicKeyHex is set.
	ack, err = mgr.Stage(context.Background(), wsproto.AgentUpgradeStagePayload{
		TargetVersion: "3.3.0",
		DownloadURL:   "https://example.invalid/bin",
		SHA256:        wantSHA,
	})
	if err == nil || ack.OK || ack.ErrorCode != "INVALID_SIGNATURE" {
		t.Fatalf("expected INVALID_SIGNATURE, got ack=%+v err=%v", ack, err)
	}

	// 3. Valid Ed25519 signature + expected size succeeds.
	sig := ed25519.Sign(priv, []byte(wantSHA+" 3.3.0"))
	ack, err = mgr.Stage(context.Background(), wsproto.AgentUpgradeStagePayload{
		TargetVersion: "3.3.0",
		DownloadURL:   "https://example.invalid/bin",
		SHA256:        wantSHA,
		ExpectedSize:  int64(len(newBytes)),
		Signature:     hex.EncodeToString(sig),
	})
	if err != nil || !ack.OK || ack.State != StateStaged {
		t.Fatalf("expected signed stage to succeed, got ack=%+v err=%v", ack, err)
	}

	// 4. Invalid LITE_AGENT_RELEASE_PUBKEY MUST fail closed (never silently skip verification).
	badKeyMgr := NewManager(Config{
		Layout:              layout,
		CurrentVersion:      "3.2.0",
		HTTPClient:          client,
		ReleasePublicKeyHex: "not-valid-hex",
		ExecutablePathFn:    func() (string, error) { return layout.AgentBinaryPath(), nil },
		VerifyBinaryFn:      func(ctx context.Context, binPath, expectedVersion string) error { return nil },
	})
	badAck, badErr := badKeyMgr.Stage(context.Background(), wsproto.AgentUpgradeStagePayload{
		TargetVersion: "3.3.0",
		DownloadURL:   "https://example.invalid/bin",
		SHA256:        wantSHA,
	})
	if badErr == nil || badAck.OK || badAck.ErrorCode != "INVALID_PUBKEY_CONFIG" {
		t.Fatalf("expected fail-closed INVALID_PUBKEY_CONFIG on malformed pubkey, got ack=%+v err=%v", badAck, badErr)
	}
}

func TestStageAndApplyImmediateBacksUpAndReplacesAtomically(t *testing.T) {
	oldBytes := []byte("old-binary-v3.0.0")
	newBytes := []byte("new-binary-v3.2.0")
	layout := setupTestLayout(t, oldBytes)

	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewReader(newBytes)),
				Header:     make(http.Header),
			}, nil
		}),
	}

	exitCh := make(chan int, 1)
	mgr := NewManager(Config{
		Layout:           layout,
		CurrentVersion:   "3.0.0",
		HTTPClient:       client,
		ExecutablePathFn: func() (string, error) { return layout.AgentBinaryPath(), nil },
		VerifyBinaryFn:   func(ctx context.Context, binPath, expectedVersion string) error { return nil },
		ExitFn:           func(code int) { exitCh <- code },
	})

	ack, err := mgr.Stage(context.Background(), wsproto.AgentUpgradeStagePayload{
		TargetVersion: "3.2.0",
		DownloadURL:   "https://example.invalid/lite-agent",
		SHA256:        sha256Hex(newBytes),
	})
	if err != nil || !ack.OK || ack.State != StateStaged {
		t.Fatalf("Stage failed: ack=%+v err=%v", ack, err)
	}

	applyAck, err := mgr.Apply(context.Background(), wsproto.AgentUpgradeApplyPayload{
		TargetVersion: "3.2.0",
		Mode:          "immediate",
	})
	if err != nil || !applyAck.OK {
		t.Fatalf("Apply failed: ack=%+v err=%v", applyAck, err)
	}

	select {
	case code := <-exitCh:
		if code != 0 {
			t.Fatalf("expected clean exit code 0, got %d", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for immediate apply exit")
	}

	gotLive, err := os.ReadFile(layout.AgentBinaryPath())
	if err != nil || !bytes.Equal(gotLive, newBytes) {
		t.Fatalf("expected live binary to contain new bytes, err=%v got=%q", err, string(gotLive))
	}
	gotBak, err := os.ReadFile(layout.AgentBackupBinaryPath())
	if err != nil || !bytes.Equal(gotBak, oldBytes) {
		t.Fatalf("expected backup binary to contain old bytes, err=%v got=%q", err, string(gotBak))
	}
	sf, err := ReadStateFile(layout.UpgradeStatePath())
	if err != nil || sf == nil || sf.Status != StateVerifying || sf.ToVersion != "3.2.0" || sf.SchemaVersion != StateSchemaVersion {
		t.Fatalf("expected verifying state file with schema_version=1, got %+v err=%v", sf, err)
	}
}

func TestManualRollbackRestoresBackup(t *testing.T) {
	layout := setupTestLayout(t, []byte("new-v3.2.0"))
	if err := os.WriteFile(layout.AgentBackupBinaryPath(), []byte("old-v3.0.0"), 0o755); err != nil {
		t.Fatalf("write backup: %v", err)
	}

	exitCh := make(chan int, 1)
	mgr := NewManager(Config{
		Layout:           layout,
		CurrentVersion:   "3.2.0",
		ExecutablePathFn: func() (string, error) { return layout.AgentBinaryPath(), nil },
		VerifyBinaryFn:   func(ctx context.Context, binPath, expectedVersion string) error { return nil },
		ExitFn:           func(code int) { exitCh <- code },
	})
	if !mgr.Status().HasBackup {
		t.Fatal("expected HasBackup=true")
	}

	ack, err := mgr.Rollback(context.Background(), wsproto.AgentUpgradeRollbackPayload{Reason: "admin rollback"})
	if err != nil || !ack.OK {
		t.Fatalf("Rollback failed: ack=%+v err=%v", ack, err)
	}
	select {
	case code := <-exitCh:
		if code != 0 {
			t.Fatalf("expected exit 0 on manual rollback, got %d", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for manual rollback exit")
	}
	gotLive, _ := os.ReadFile(layout.AgentBinaryPath())
	if !bytes.Equal(gotLive, []byte("old-v3.0.0")) {
		t.Fatalf("expected live binary restored to old-v3.0.0, got %q", string(gotLive))
	}
}

func TestApplyIdleWaitsUntilZeroConnsAndIdleDuration(t *testing.T) {
	oldBytes := []byte("old-binary-v3.0.0")
	newBytes := []byte("new-binary-v3.2.0")
	layout := setupTestLayout(t, oldBytes)

	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewReader(newBytes)),
				Header:     make(http.Header),
			}, nil
		}),
	}

	var activeConns atomic.Int32
	var idleSec atomic.Int32
	activeConns.Store(2)
	idleSec.Store(0)

	exitCh := make(chan int, 1)
	mgr := NewManager(Config{
		Layout:           layout,
		CurrentVersion:   "3.0.0",
		HTTPClient:       client,
		WatchInterval:    20 * time.Millisecond,
		ActiveConnsFn:    func() int { return int(activeConns.Load()) },
		IdleSecondsFn:    func() int { return int(idleSec.Load()) },
		ExecutablePathFn: func() (string, error) { return layout.AgentBinaryPath(), nil },
		VerifyBinaryFn:   func(ctx context.Context, binPath, expectedVersion string) error { return nil },
		ExitFn:           func(code int) { exitCh <- code },
	})

	if _, err := mgr.Stage(context.Background(), wsproto.AgentUpgradeStagePayload{
		TargetVersion: "3.2.0",
		DownloadURL:   "https://example.invalid/lite-agent",
		SHA256:        sha256Hex(newBytes),
	}); err != nil {
		t.Fatalf("Stage: %v", err)
	}

	ack, err := mgr.Apply(context.Background(), wsproto.AgentUpgradeApplyPayload{
		TargetVersion: "3.2.0",
		Mode:          "idle",
		IdleSeconds:   60,
	})
	if err != nil || !ack.OK || ack.State != StateWaitingIdle {
		t.Fatalf("Apply idle: ack=%+v err=%v", ack, err)
	}

	select {
	case code := <-exitCh:
		t.Fatalf("must not switch while activeConns=2, exited with %d", code)
	case <-time.After(80 * time.Millisecond):
	}

	activeConns.Store(0)
	idleSec.Store(20)
	select {
	case code := <-exitCh:
		t.Fatalf("must not switch while idleSec=20 < 60, exited with %d", code)
	case <-time.After(80 * time.Millisecond):
	}

	idleSec.Store(65)
	select {
	case code := <-exitCh:
		if code != 0 {
			t.Fatalf("expected exit 0, got %d", code)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("timed out waiting for idle-triggered switch")
	}
}

func TestLayer2BootWatchdogRollsBackAndRetainsStateOnSendError(t *testing.T) {
	oldBytes := []byte("known-good-v3.0.0")
	badNewBytes := []byte("broken-v3.2.0")
	layout := setupTestLayout(t, badNewBytes)
	if err := os.WriteFile(layout.AgentBackupBinaryPath(), oldBytes, 0o755); err != nil {
		t.Fatalf("write backup: %v", err)
	}
	if err := WriteStateFile(layout.UpgradeStatePath(), StateFile{
		Status:      StateVerifying,
		FromVersion: "3.0.0",
		ToVersion:   "3.2.0",
		Attempts:    1,
		MaxAttempts: 2,
	}); err != nil {
		t.Fatalf("WriteStateFile: %v", err)
	}

	exitCh := make(chan int, 1)
	mgrNew := NewManager(Config{
		Layout:           layout,
		CurrentVersion:   "3.2.0",
		VerifyTimeout:    60 * time.Millisecond,
		ExecutablePathFn: func() (string, error) { return layout.AgentBinaryPath(), nil },
		ExitFn:           func(code int) { exitCh <- code },
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	mgrNew.StartBootVerifier(ctx)

	select {
	case code := <-exitCh:
		if code != 1 {
			t.Fatalf("expected rollback exit code 1, got %d", code)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("timed out waiting for Layer-2 watchdog rollback")
	}

	gotLive, _ := os.ReadFile(layout.AgentBinaryPath())
	if !bytes.Equal(gotLive, oldBytes) {
		t.Fatalf("expected live binary restored to old version, got %q", string(gotLive))
	}

	// Simulate send failure on first reconnect -> state.json MUST NOT be deleted yet!
	var failFirst atomic.Bool
	failFirst.Store(true)
	var mu sync.Mutex
	var events []ResultEvent
	mgrOld := NewManager(Config{
		Layout:           layout,
		CurrentVersion:   "3.0.0",
		ExecutablePathFn: func() (string, error) { return layout.AgentBinaryPath(), nil },
		OnResult: func(ev ResultEvent) error {
			if failFirst.Swap(false) {
				return errors.New("wss queue full")
			}
			mu.Lock()
			events = append(events, ev)
			mu.Unlock()
			return nil
		},
	})
	mgrOld.NotifyPanelConnected()
	if _, err := os.Stat(layout.UpgradeStatePath()); err != nil {
		t.Fatalf("state.json must be retained when OnResult returns error, got err=%v", err)
	}

	// Second reconnect succeeds -> event delivered & state.json removed.
	mgrOld.NotifyPanelConnected()
	mu.Lock()
	defer mu.Unlock()
	if len(events) != 1 || events[0].Outcome != "rolled_back" || events[0].ToVersion != "3.2.0" {
		t.Fatalf("expected 1 rolled_back ResultEvent, got %+v", events)
	}
	if _, err := os.Stat(layout.UpgradeStatePath()); !os.IsNotExist(err) {
		t.Fatalf("expected upgrade state file removed after confirmed rollback report")
	}
}

func TestNotifyPanelConnectedConfirmsUpgradeAndChecksVersion(t *testing.T) {
	layout := setupTestLayout(t, []byte("good-v3.2.0"))
	if err := WriteStateFile(layout.UpgradeStatePath(), StateFile{
		Status:      StateVerifying,
		FromVersion: "3.0.0",
		ToVersion:   "3.2.0",
	}); err != nil {
		t.Fatalf("WriteStateFile: %v", err)
	}

	var exited atomic.Bool
	var gotEv ResultEvent
	mgr := NewManager(Config{
		Layout:           layout,
		CurrentVersion:   "3.2.0",
		VerifyTimeout:    120 * time.Millisecond,
		ExecutablePathFn: func() (string, error) { return layout.AgentBinaryPath(), nil },
		ExitFn:           func(code int) { exited.Store(true) },
		OnResult: func(ev ResultEvent) error {
			gotEv = ev
			return nil
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	mgr.StartBootVerifier(ctx)
	mgr.NotifyPanelConnected()

	time.Sleep(160 * time.Millisecond)
	if exited.Load() {
		t.Fatal("watchdog should have been cancelled after NotifyPanelConnected")
	}
	if gotEv.Outcome != "succeeded" || gotEv.FromVersion != "3.0.0" || gotEv.ToVersion != "3.2.0" {
		t.Fatalf("expected succeeded event, got %+v", gotEv)
	}
	if st := mgr.Status(); st.State != StateIdle {
		t.Fatalf("expected state idle after confirmation, got %q", st.State)
	}
}

func TestCorruptedStateFileAndCanSelfUpgradeFalseOutsideBinDir(t *testing.T) {
	layout := setupTestLayout(t, []byte("v3.0.0"))
	if err := os.WriteFile(layout.UpgradeStatePath(), []byte("{corrupted-json"), 0o600); err != nil {
		t.Fatalf("write corrupted state: %v", err)
	}
	corruptMgr := NewManager(Config{
		Layout:           layout,
		CurrentVersion:   "3.0.0",
		ExecutablePathFn: func() (string, error) { return layout.AgentBinaryPath(), nil },
	})
	if st := corruptMgr.Status(); st.State != StateFailed {
		t.Fatalf("expected StateFailed on corrupted state.json, got %q", st.State)
	}

	legacyMgr := NewManager(Config{
		Layout:           layout,
		CurrentVersion:   "3.0.0",
		ExecutablePathFn: func() (string, error) { return filepath.Join("/usr/local/bin", "lite-agent"), nil },
	})
	if legacyMgr.CanSelfUpgrade() {
		t.Fatal("expected CanSelfUpgrade=false when running from /usr/local/bin")
	}
}

func TestIsWithinMaintenanceWindowFailClosed(t *testing.T) {
	loc := time.FixedZone("CST", 8*3600)
	tInside := time.Date(2026, 5, 1, 3, 30, 0, 0, loc)
	tOutside := time.Date(2026, 5, 1, 14, 0, 0, 0, loc)
	if !IsWithinMaintenanceWindow(tInside, "03:00", "05:00", "Asia/Shanghai") {
		t.Fatal("expected 03:30 inside 03:00..05:00")
	}
	if IsWithinMaintenanceWindow(tOutside, "03:00", "05:00", "Asia/Shanghai") {
		t.Fatal("expected 14:00 outside 03:00..05:00")
	}

	// Overnight wraparound
	tLate := time.Date(2026, 5, 1, 23, 45, 0, 0, loc)
	tEarly := time.Date(2026, 5, 2, 1, 15, 0, 0, loc)
	if !IsWithinMaintenanceWindow(tLate, "23:00", "05:00", "Asia/Shanghai") {
		t.Fatal("expected 23:45 inside 23:00..05:00")
	}
	if !IsWithinMaintenanceWindow(tEarly, "23:00", "05:00", "Asia/Shanghai") {
		t.Fatal("expected 01:15 inside 23:00..05:00")
	}

	// Fail-closed checks: invalid times, start==end, unknown timezone MUST return false!
	if IsWithinMaintenanceWindow(tInside, "invalid", "05:00", "Asia/Shanghai") {
		t.Fatal("expected invalid window to fail closed (false)")
	}
	if IsWithinMaintenanceWindow(tInside, "03:00", "03:00", "Asia/Shanghai") {
		t.Fatal("expected equal start==end window to fail closed (false)")
	}
	if IsWithinMaintenanceWindow(tInside, "03:00", "05:00", "Mars/Olympus") {
		t.Fatal("expected unknown timezone to fail closed (false)")
	}
}
