package ops

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/auth"
	"github.com/lite-plus/lite-plus-next/panel/internal/notify"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

type stubUpgradeRoundTripper func(*http.Request) (*http.Response, error)

func (f stubUpgradeRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

type captureUpgradeNotifier struct {
	mu     sync.Mutex
	events []notify.Event
}

func (c *captureUpgradeNotifier) ChannelName() string { return "capture" }

func (c *captureUpgradeNotifier) Send(_ context.Context, ev notify.Event) error {
	c.mu.Lock()
	c.events = append(c.events, ev)
	c.mu.Unlock()
	return nil
}

func (c *captureUpgradeNotifier) snapshot() []notify.Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]notify.Event(nil), c.events...)
}

func TestServerUpgradeDefaultsAndPolicyValidation(t *testing.T) {
	env := setupOpsTest(t)
	ctx := context.Background()

	created, err := env.svc.CreateServer(ctx, CreateServerRequest{Name: "jp-node-1"})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	if created.Server.UpgradeMode != UpgradeModeManual {
		t.Fatalf("expected default upgrade_mode=manual, got %q", created.Server.UpgradeMode)
	}
	if !created.Server.UpgradeAutoStage {
		t.Fatal("expected default upgrade_auto_stage=true")
	}
	if created.Server.UpgradeIdleSeconds != DefaultUpgradeIdleSeconds {
		t.Fatalf("expected default upgrade_idle_seconds=%d, got %d", DefaultUpgradeIdleSeconds, created.Server.UpgradeIdleSeconds)
	}

	mode := UpgradeModeWindowIdle
	idleSec := 300
	winStart := "02:30"
	winEnd := "04:30"
	tz := "Asia/Tokyo"
	autoStage := false
	updated, err := env.svc.UpdateServer(ctx, created.Server.UUID, UpdateServerRequest{
		UpgradeMode:        &mode,
		UpgradeAutoStage:   &autoStage,
		UpgradeIdleSeconds: &idleSec,
		UpgradeWindowStart: &winStart,
		UpgradeWindowEnd:   &winEnd,
		UpgradeTimezone:    &tz,
	})
	if err != nil {
		t.Fatalf("UpdateServer: %v", err)
	}
	if updated.UpgradeMode != UpgradeModeWindowIdle || updated.UpgradeAutoStage || updated.UpgradeIdleSeconds != 300 || updated.UpgradeTimezone != "Asia/Tokyo" {
		t.Fatalf("unexpected updated upgrade policy: %+v", updated)
	}

	// Invalid mode & invalid timezone MUST be rejected.
	badMode := "turbo"
	if _, err := env.svc.UpdateServer(ctx, created.Server.UUID, UpdateServerRequest{UpgradeMode: &badMode}); err == nil {
		t.Fatal("expected invalid upgrade_mode to fail validation")
	}
	badTZ := "Invalid/Timezone"
	if _, err := env.svc.UpdateServer(ctx, created.Server.UUID, UpdateServerRequest{UpgradeTimezone: &badTZ}); err == nil {
		t.Fatal("expected invalid upgrade_timezone to fail validation")
	}
}

func TestUpdateServerUpgradePolicyRequiresSessionOnly(t *testing.T) {
	env := setupOpsTest(t)
	ctx := context.Background()

	created, err := env.svc.CreateServer(ctx, CreateServerRequest{Name: "auth-node-1"})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("PUT /api/v1/servers/{uuid}", env.svc.handleUpdateServer)

	body := `{"upgrade_mode":"immediate"}`

	// 1. API token principal (ai:operate, not session) MUST be rejected with 403 AUTH_SESSION_ONLY.
	reqToken := httptest.NewRequest(http.MethodPut, "/api/v1/servers/"+created.Server.UUID, strings.NewReader(body))
	reqToken = reqToken.WithContext(auth.ContextWithPrincipal(reqToken.Context(), &auth.Principal{
		ActorType:  "ai",
		AuthMethod: "token",
		Scope:      auth.ScopeAIOperate,
	}))
	recToken := httptest.NewRecorder()
	mux.ServeHTTP(recToken, reqToken)
	if recToken.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-session upgrade_mode update, got %d (%s)", recToken.Code, recToken.Body.String())
	}

	// 2. Interactive admin session MUST succeed.
	reqSess := httptest.NewRequest(http.MethodPut, "/api/v1/servers/"+created.Server.UUID, strings.NewReader(body))
	reqSess = reqSess.WithContext(auth.ContextWithPrincipal(reqSess.Context(), &auth.Principal{
		ActorType:  "admin",
		AuthMethod: "session",
		AdminID:    "adm-1",
	}))
	recSess := httptest.NewRecorder()
	mux.ServeHTTP(recSess, reqSess)
	if recSess.Code != http.StatusOK {
		t.Fatalf("expected 200 for session upgrade_mode update, got %d (%s)", recSess.Code, recSess.Body.String())
	}
}

func TestAgentUpgradeResultCircuitBreakerSurvivesIdleHeartbeatAndReset(t *testing.T) {
	env := setupOpsTest(t)
	capNotif := &captureUpgradeNotifier{}
	env.svc.notifier = capNotif
	ctx := context.Background()

	created, err := env.svc.CreateServer(ctx, CreateServerRequest{Name: "sg-edge-1"})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}

	// 1. Report rollback -> sets rolled_back + upgrade_rolled_back_version, records history, sends 1 critical alert.
	rbFrame, _ := wsproto.NewFrame(wsproto.TypeEventNotify, "", 1, wsproto.EventNotifyPayload{
		Kind:    wsproto.EventAgentUpgradeResult,
		Message: "30s watchdog timeout",
		Meta: map[string]any{
			"outcome":      "rolled_back",
			"from_version": "3.0.0",
			"to_version":   "3.2.0",
			"detail":       "new binary failed to connect within 45s",
		},
	})
	if _, err := env.svc.HandleEventNotify(ctx, created.Server.UUID, rbFrame); err != nil {
		t.Fatalf("HandleEventNotify rolled_back: %v", err)
	}

	// 2. Subsequent idle heartbeat MUST NOT erase rolled_back status or circuit breaker!
	zero := 0
	idleMetrics, _ := wsproto.NewFrame(wsproto.TypeMetricsSystem, "", 2, wsproto.SystemMetricsPayload{
		AgentVersion:     "3.0.0",
		UpgradeState:     "idle",
		ActiveProxyConns: &zero,
		IdleSeconds:      &zero,
		HasUpgradeBackup: true,
	})
	if _, err := env.svc.HandleMetricsSystem(ctx, created.Server.UUID, idleMetrics); err != nil {
		t.Fatalf("HandleMetricsSystem: %v", err)
	}
	srv, err := env.svc.GetServer(ctx, created.Server.UUID)
	if err != nil {
		t.Fatalf("GetServer: %v", err)
	}
	if srv.UpgradeStatus != "rolled_back" || srv.UpgradeRolledBackVersion != "3.2.0" {
		t.Fatalf("expected rolled_back & circuit breaker preserved after idle heartbeat, got status=%q rbVer=%q", srv.UpgradeStatus, srv.UpgradeRolledBackVersion)
	}
	if !srv.HasUpgradeBackup {
		t.Fatal("expected HasUpgradeBackup=true propagated from heartbeat")
	}

	// 3. No manual duplicate alert_events row (captureUpgradeNotifier received exactly 1 event).
	var manualAlertRows int
	_ = env.store.DB.QueryRowContext(ctx, `SELECT COUNT(1) FROM alert_events WHERE node_uuid = ?`, created.Server.UUID).Scan(&manualAlertRows)
	if manualAlertRows != 0 {
		t.Fatalf("expected 0 direct manual alert_events inserts (notifier.Send owns alert_events), got %d", manualAlertRows)
	}
	evs := capNotif.snapshot()
	if len(evs) != 1 || evs[0].Severity != notify.SeverityCritical {
		t.Fatalf("expected 1 critical Telegram alert, got %+v", evs)
	}

	// 4. Duplicate rollback event within 60s dedup window must not spam Telegram.
	_, _ = env.svc.HandleEventNotify(ctx, created.Server.UUID, rbFrame)
	if len(capNotif.snapshot()) != 1 {
		t.Fatalf("expected deduped rollback alert count=1, got %d", len(capNotif.snapshot()))
	}

	// 4b. An older version (3.0.0 < 3.2.0) reporting succeeded MUST NOT clear the 3.2.0 circuit breaker!
	oldOkFrame, _ := wsproto.NewFrame(wsproto.TypeEventNotify, "", 3, wsproto.EventNotifyPayload{
		Kind:    wsproto.EventAgentUpgradeResult,
		Message: "old version ok",
		Meta: map[string]any{
			"outcome":      "succeeded",
			"from_version": "2.9.0",
			"to_version":   "3.0.0",
		},
	})
	_, _ = env.svc.HandleEventNotify(ctx, created.Server.UUID, oldOkFrame)
	srv, _ = env.svc.GetServer(ctx, created.Server.UUID)
	if srv.UpgradeRolledBackVersion != "3.2.0" {
		t.Fatalf("expected 3.2.0 circuit breaker preserved after older 3.0.0 succeeded, got %q", srv.UpgradeRolledBackVersion)
	}

	// 4c. Unacknowledged failed state MUST survive subsequent idle heartbeat & use non-rollback wording.
	failFrame, _ := wsproto.NewFrame(wsproto.TypeEventNotify, "", 4, wsproto.EventNotifyPayload{
		Kind:    wsproto.EventAgentUpgradeResult,
		Message: "backup missing",
		Meta: map[string]any{
			"outcome":      "failed",
			"from_version": "3.0.0",
			"to_version":   "3.2.0",
		},
	})
	_, _ = env.svc.HandleEventNotify(ctx, created.Server.UUID, failFrame)
	_, _ = env.svc.HandleMetricsSystem(ctx, created.Server.UUID, idleMetrics)
	srv, _ = env.svc.GetServer(ctx, created.Server.UUID)
	if srv.UpgradeStatus != "failed" {
		t.Fatalf("expected failed status preserved after idle heartbeat, got %q", srv.UpgradeStatus)
	}
	evsAll := capNotif.snapshot()
	lastEv := evsAll[len(evsAll)-1]
	if strings.Contains(lastEv.Body, "已回滚至") {
		t.Fatalf("failed alert body must not claim rolled back: %q", lastEv.Body)
	}

	// 5. Explicit reset action clears failed + circuit breaker and appends history record.
	resetRes, err := env.svc.TriggerServerUpgrade(ctx, created.Server.UUID, TriggerUpgradeRequest{
		Action: "reset",
		Reason: "checked logs",
	}, "")
	if err != nil || !resetRes.Ack.OK {
		t.Fatalf("reset failed: res=%+v err=%v", resetRes, err)
	}
	srv, _ = env.svc.GetServer(ctx, created.Server.UUID)
	if srv.UpgradeStatus != "idle" || srv.UpgradeRolledBackVersion != "" {
		t.Fatalf("expected reset to clear rolled_back & circuit breaker, got status=%q rbVer=%q", srv.UpgradeStatus, srv.UpgradeRolledBackVersion)
	}
	hist, err := env.svc.ListServerUpgradeHistory(ctx, created.Server.UUID, 10)
	if err != nil || len(hist) < 2 {
		t.Fatalf("expected at least 2 upgrade history records (result + reset), got %+v err=%v", hist, err)
	}
}

func TestBatchUpgradeRejectsBlankUUIDsAndAntiDowngrade(t *testing.T) {
	env := setupOpsTest(t)
	ctx := context.Background()

	created, err := env.svc.CreateServer(ctx, CreateServerRequest{Name: "batch-node-1"})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	// Seed current agent version 3.2.0
	_, _ = env.store.DB.ExecContext(ctx, `UPDATE servers SET agent_version = '3.2.0', capabilities_json = '{"self_upgrade":true}' WHERE uuid = ?`, created.Server.UUID)

	// 1. Blank explicit uuids list MUST return 400 (never fall through to all servers!).
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/servers/upgrade-batch", env.svc.handleBatchUpgradeServers)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/servers/upgrade-batch", strings.NewReader(`{"uuids":["   ",""],"action":"apply"}`))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for blank uuids list, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 2. Downgrade from 3.2.0 -> 3.0.0 MUST be rejected unless allow_downgrade=true.
	_, derr := env.svc.TriggerServerUpgrade(ctx, created.Server.UUID, TriggerUpgradeRequest{
		Action:        "stage",
		TargetVersion: "3.0.0",
	}, "")
	if derr == nil || !strings.Contains(derr.Error(), "降级") {
		t.Fatalf("expected downgrade rejection error, got %v", derr)
	}
}

func TestAgentReleaseProxyDownloadCachesAuthAndTTL(t *testing.T) {
	env := setupOpsTest(t)
	env.svc.dataDir = t.TempDir()
	env.svc.upgradeCustomClient = true
	ctx := context.Background()

	created, err := env.svc.CreateServer(ctx, CreateServerRequest{Name: "us-relay-1"})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}

	binPayload := []byte("fake-lite-agent-linux-amd64-v3.2.0")
	sum := sha256.Sum256(binPayload)
	wantSHA := hex.EncodeToString(sum[:])
	checksumsBody := wantSHA + "  lite-agent-linux-amd64\nzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz  bad-non-hex\n"

	upstreamHits := 0
	env.svc.upgradeHTTPClient = &http.Client{
		Transport: stubUpgradeRoundTripper(func(r *http.Request) (*http.Response, error) {
			upstreamHits++
			if strings.HasSuffix(r.URL.Path, "/checksums.txt") {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(checksumsBody)),
					Header:     make(http.Header),
				}, nil
			}
			if strings.HasSuffix(r.URL.Path, "/lite-agent-linux-amd64") {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(bytes.NewReader(binPayload)),
					Header:     make(http.Header),
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusNotFound,
				Body:       io.NopCloser(strings.NewReader("not found")),
				Header:     make(http.Header),
			}, nil
		}),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/agent/releases/{version}/{asset}", env.svc.handleAgentReleaseProxyDownload)
	mux.HandleFunc("POST /api/v1/servers/upgrade-cache/clear", env.svc.handleClearUpgradeCache)

	// 1. Unauthenticated request returns 401.
	reqUnauth := httptest.NewRequest(http.MethodGet, "/api/agent/releases/v3.2.0/lite-agent-linux-amd64", nil)
	recUnauth := httptest.NewRecorder()
	mux.ServeHTTP(recUnauth, reqUnauth)
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without bearer token, got %d", recUnauth.Code)
	}

	// 2. Path traversal in version returns 400.
	reqTrav := httptest.NewRequest(http.MethodGet, "/api/agent/releases/v3..2/lite-agent-linux-amd64", nil)
	reqTrav.Header.Set("Authorization", "Bearer "+created.AgentToken)
	recTrav := httptest.NewRecorder()
	mux.ServeHTTP(recTrav, reqTrav)
	if recTrav.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for '..' version tag, got %d", recTrav.Code)
	}

	// 3. Authenticated request fetches & caches binary once.
	req1 := httptest.NewRequest(http.MethodGet, "/api/agent/releases/v3.2.0/lite-agent-linux-amd64", nil)
	req1.Header.Set("Authorization", "Bearer "+created.AgentToken)
	rec1 := httptest.NewRecorder()
	mux.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK || !bytes.Equal(rec1.Body.Bytes(), binPayload) {
		t.Fatalf("expected 200 with payload, got code=%d body=%q", rec1.Code, rec1.Body.String())
	}

	// 4. Second request serves from cache with 0 new upstream hits.
	hitsBefore := upstreamHits
	req2 := httptest.NewRequest(http.MethodGet, "/api/agent/releases/v3.2.0/lite-agent-linux-amd64", nil)
	req2.Header.Set("Authorization", "Bearer "+created.AgentToken)
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK || upstreamHits != hitsBefore {
		t.Fatalf("expected cached hit with 0 upstream calls, got code=%d newHits=%d", rec2.Code, upstreamHits-hitsBefore)
	}

	// 5. Clear cache forces fresh upstream fetch on next request.
	recClear := httptest.NewRecorder()
	mux.ServeHTTP(recClear, httptest.NewRequest(http.MethodPost, "/api/v1/servers/upgrade-cache/clear", nil))
	if recClear.Code != http.StatusOK {
		t.Fatalf("expected 200 clearing cache, got %d", recClear.Code)
	}
	var clearResp map[string]bool
	_ = json.Unmarshal(recClear.Body.Bytes(), &clearResp)
	if !clearResp["ok"] {
		t.Fatalf("expected ok=true on cache clear")
	}

	// Verify strict hex parser rejects non-hex entries.
	parsed, _ := parseChecksumsAndSigs(checksumsBody)
	if _, badExists := parsed["bad-non-hex"]; badExists {
		t.Fatal("non-hex checksum entry must be rejected")
	}

	// Verify install commands include upgrade migration command without breaking 4-platform Commands map.
	cmds, err := env.svc.GenerateInstallCommands(ctx, created.Server.UUID, "")
	if err != nil || len(cmds.Commands) != 4 || !strings.Contains(cmds.UpgradeCommand, "--upgrade") {
		t.Fatalf("expected 4 platform commands + upgrade_command, got %+v err=%v", cmds, err)
	}

	// Verify backoff progresses cleanly.
	now := time.Now().UTC()
	env.svc.recordUpgradeBackoff(created.Server.UUID, now)
	if !env.svc.isInUpgradeBackoff(created.Server.UUID, now.Add(time.Minute)) {
		t.Fatal("expected node to be in 5m backoff after failure")
	}

	// Verify UTF-8 rune truncation & sensitive metadata key redaction.
	zh := "中文升级错误原因测试字符串"
	if got := truncateString(zh, 4); got != "中文升级..." {
		t.Fatalf("expected rune-safe Chinese truncation '中文升级...', got %q", got)
	}
	redacted := sanitizeEventMeta(map[string]any{"agent_token": "secret123", "detail": "ok"})
	if redacted["agent_token"] != "[REDACTED]" || redacted["detail"] != "ok" {
		t.Fatalf("expected sensitive key redacted, got %+v", redacted)
	}

	// Verify github_proxy cache keys are isolated from direct cache key.
	if checksumCacheKey("v3.2.0", "") == checksumCacheKey("v3.2.0", "https://proxy.example.com") {
		t.Fatal("expected proxy checksum cache key isolated from direct key")
	}

	// Verify reference-counted asset lock cleans up after unlock.
	unlock := env.svc.lockAsset("v3.2.0/lite-agent-linux-amd64")
	unlock()
	env.svc.upgradeMu.Lock()
	remainingLocks := len(env.svc.assetDownloadLocks)
	env.svc.upgradeMu.Unlock()
	if remainingLocks != 0 {
		t.Fatalf("expected assetDownloadLocks cleaned up after unlock, got %d", remainingLocks)
	}
}
