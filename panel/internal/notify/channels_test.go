package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/lite-plus/lite-plus-next/panel/internal/api"
	"github.com/lite-plus/lite-plus-next/panel/internal/audit"
	"github.com/lite-plus/lite-plus-next/panel/internal/auth"
	"github.com/lite-plus/lite-plus-next/panel/internal/config"
	"github.com/lite-plus/lite-plus-next/panel/internal/ws"
)

func strPtr(s string) *string { return &s }
func boolPtr(v bool) *bool    { return &v }

func TestServerChanEndpointRouting(t *testing.T) {
	cases := []struct {
		key      string
		custom   string
		wantURL  string
		wantEd   string
		wantBear bool
	}{
		{
			key:      "SCT123456Tabcdef",
			wantURL:  "https://sctapi.ftqq.com/SCT123456Tabcdef.send",
			wantEd:   ServerChanEditionTurbo,
			wantBear: false,
		},
		{
			key:      "sctp10331tAbCdEfGh",
			wantURL:  "https://10331.push.ft07.com/send/sctp10331tAbCdEfGh.send",
			wantEd:   ServerChanEditionSC3,
			wantBear: false,
		},
		{
			key:      "scx-2048-AbCdEf1234567890",
			wantURL:  "https://2048.max.ft07.com/v1/send",
			wantEd:   ServerChanEditionMax,
			wantBear: true,
		},
		{
			key:      "scx-2048-AbCdEf1234567890",
			custom:   "https://proxy.example.com/",
			wantURL:  "https://proxy.example.com/v1/send",
			wantEd:   ServerChanEditionMax,
			wantBear: true,
		},
		{
			key:      "sctp99tXYZ",
			custom:   "https://proxy.example.com",
			wantURL:  "https://proxy.example.com/send/sctp99tXYZ.send",
			wantEd:   ServerChanEditionSC3,
			wantBear: false,
		},
		{
			key:      "SCT999",
			custom:   "https://proxy.example.com",
			wantURL:  "https://proxy.example.com/SCT999.send",
			wantEd:   ServerChanEditionTurbo,
			wantBear: false,
		},
	}

	for _, tc := range cases {
		gotURL, gotEd, gotBear := resolveServerChanEndpoint(tc.key, tc.custom)
		if gotURL != tc.wantURL || gotEd != tc.wantEd || gotBear != tc.wantBear {
			t.Fatalf("resolveServerChanEndpoint(%q, %q) = (%q, %q, %v), want (%q, %q, %v)",
				tc.key, tc.custom, gotURL, gotEd, gotBear, tc.wantURL, tc.wantEd, tc.wantBear)
		}
	}
}

func TestServerChanSendRetryAndEditions(t *testing.T) {
	store, kr, now := setupNotifyTest(t)
	ctx := context.Background()

	var attempts atomic.Int32
	var mu sync.Mutex
	var lastPath, lastAuth string
	var lastBody map[string]any

	scMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		var decoded map[string]any
		_ = json.NewDecoder(r.Body).Decode(&decoded)
		mu.Lock()
		lastPath = r.URL.Path
		lastAuth = r.Header.Get("Authorization")
		lastBody = decoded
		mu.Unlock()
		if n == 1 {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("upstream error"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":0,"message":"success","data":{"pushid":"1"}}`))
	}))
	defer scMock.Close()

	var sleepCalls atomic.Int32
	svc := NewService(store.DB, kr,
		WithHTTPClient(scMock.Client()),
		WithClock(func() time.Time { return *now }),
		WithSleep(func(time.Duration) { sleepCalls.Add(1) }),
	)

	// 1. ServerChan Max (scx-<uid>-...) uses /v1/send + Bearer Authorization header.
	maxKey := "scx-10331-SuperSecretKey987654"
	cfg, err := svc.UpdateServerChanConfig(ctx, UpdateServerChanConfigRequest{
		Enabled:    true,
		SendKey:    &maxKey,
		APIBaseURL: scMock.URL,
		Tags:       "运维|告警",
	})
	if err != nil {
		t.Fatalf("update serverchan max config: %v", err)
	}
	if !cfg.HasSendKey || cfg.DetectedEdition != ServerChanEditionMax || strings.Contains(cfg.SendKeyMasked, "SuperSecret") {
		t.Fatalf("unexpected redacted serverchan config: %+v", cfg)
	}

	// Verify encrypted at rest.
	var storedEnc string
	if err := store.DB.QueryRow(`SELECT send_key_enc FROM notify_serverchan_config WHERE id = 1`).Scan(&storedEnc); err != nil {
		t.Fatalf("read stored send_key_enc: %v", err)
	}
	if !strings.HasPrefix(storedEnc, "v1:") || strings.Contains(storedEnc, maxKey) {
		t.Fatalf("expected AES-GCM encrypted send_key, got %q", storedEnc)
	}

	// Send while Telegram is disabled: ServerChan must still receive the event with retry.
	err = svc.Send(ctx, Event{
		Type:     EventNodeOnlineOffline,
		Severity: SeverityCritical,
		NodeName: "HK-01",
		Title:    "服务器离线告警",
		Body:     "超过 180s 宽限期未重连",
	})
	if err != nil {
		t.Fatalf("send serverchan max: %v", err)
	}
	if attempts.Load() != 2 || sleepCalls.Load() != 1 {
		t.Fatalf("expected 2 attempts & 1 sleep, got attempts=%d sleeps=%d", attempts.Load(), sleepCalls.Load())
	}
	mu.Lock()
	gotPath, gotAuth, gotBody := lastPath, lastAuth, lastBody
	mu.Unlock()
	if gotPath != "/v1/send" || gotAuth != "Bearer "+maxKey {
		t.Fatalf("unexpected max request: path=%q auth=%q", gotPath, gotAuth)
	}
	if gotBody["tags"] != "运维|告警" || !strings.Contains(gotBody["desp"].(string), "**节点**: HK-01") {
		t.Fatalf("unexpected max payload: %+v", gotBody)
	}

	// 2. Test Turbo override (SCT...) via SendServerChanTest without saving; Turbo must not send tags.
	err = svc.SendServerChanTest(ctx, TestServerChanRequest{
		SendKey:    "SCT123456Tabcdef",
		APIBaseURL: strPtr(scMock.URL),
		Channel:    strPtr("9|66"),
		OpenID:     strPtr("openid-1"),
		Tags:       strPtr("should-omit-on-turbo"),
		NoIP:       boolPtr(true),
	})
	if err != nil {
		t.Fatalf("test serverchan turbo: %v", err)
	}
	mu.Lock()
	gotPath, gotAuth, gotBody = lastPath, lastAuth, lastBody
	mu.Unlock()
	if gotPath != "/SCT123456Tabcdef.send" || gotAuth != "" {
		t.Fatalf("unexpected turbo request: path=%q auth=%q", gotPath, gotAuth)
	}
	if gotBody["channel"] != "9|66" || gotBody["openid"] != "openid-1" || gotBody["noip"] != float64(1) {
		t.Fatalf("unexpected turbo options in payload: %+v", gotBody)
	}
	if _, hasTags := gotBody["tags"]; hasTags {
		t.Fatalf("turbo payload should not include SC3/Max tags, got %+v", gotBody)
	}

	// 3. Test SC3 override (sctp<uid>t...) and explicit empty tags clearing saved DB tags.
	err = svc.SendServerChanTest(ctx, TestServerChanRequest{
		SendKey:    "sctp42tTokenXYZ",
		APIBaseURL: strPtr(scMock.URL),
		Tags:       strPtr(""),
	})
	if err != nil {
		t.Fatalf("test serverchan sc3: %v", err)
	}
	mu.Lock()
	gotPath, gotAuth, gotBody = lastPath, lastAuth, lastBody
	mu.Unlock()
	if gotPath != "/send/sctp42tTokenXYZ.send" || gotAuth != "" {
		t.Fatalf("unexpected sc3 request: path=%q auth=%q", gotPath, gotAuth)
	}
	if _, hasTags := gotBody["tags"]; hasTags {
		t.Fatalf("expected explicit empty tags override to clear saved tags, got %+v", gotBody)
	}

	// 4. Non-zero JSON code on HTTP 200 must fail and redact SendKey.
	rejectMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":40001,"message":"invalid sendkey SCTsecret999"}`))
	}))
	defer rejectMock.Close()

	svcReject := NewService(store.DB, kr, WithHTTPClient(rejectMock.Client()), WithClock(func() time.Time { return *now }), WithSleep(func(time.Duration) {}))
	err = svcReject.SendServerChanTest(ctx, TestServerChanRequest{
		SendKey:    "SCTsecret999",
		APIBaseURL: strPtr(rejectMock.URL),
	})
	if err == nil || !strings.Contains(err.Error(), "code=40001") {
		t.Fatalf("expected non-zero code error, got %v", err)
	}
	if strings.Contains(err.Error(), "SCTsecret999") {
		t.Fatalf("expected send_key to be redacted from error, got %v", err)
	}
}

func TestQQBotTokenCachingRefreshAndTargets(t *testing.T) {
	store, kr, now := setupNotifyTest(t)
	ctx := context.Background()

	// Verify legacy sgroup token URL fallback vs unified api.bot.qq.com.
	if got := resolveQQBotTokenURL("https://api.bot.qq.com", ""); got != "https://api.bot.qq.com/app/getAppAccessToken" {
		t.Fatalf("unexpected unified token url: %q", got)
	}
	if got := resolveQQBotTokenURL("https://api.sgroup.qq.com", ""); got != "https://bots.qq.com/app/getAppAccessToken" {
		t.Fatalf("unexpected legacy sgroup token url: %q", got)
	}
	if got := resolveQQBotTokenURL("https://sandbox.api.sgroup.qq.com", ""); got != "https://bots.qq.com/app/getAppAccessToken" {
		t.Fatalf("unexpected sandbox sgroup token url: %q", got)
	}

	var tokenCalls atomic.Int32
	var sendCalls atomic.Int32
	var forceFirst401 atomic.Bool
	var mu sync.Mutex
	var lastSendPath, lastSendAuth string
	var lastSendBody map[string]any

	qqMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/app/getAppAccessToken" {
			n := tokenCalls.Add(1)
			var req struct {
				AppID        string `json:"appId"`
				ClientSecret string `json:"clientSecret"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req.AppID != "102000001" || req.ClientSecret != "qq-secret-value" {
				_, _ = w.Write([]byte(`{"code":100016,"message":"invalid appid or secret"}`))
				return
			}
			if n == 1 {
				_, _ = w.Write([]byte(`{"access_token":"tok-1","expires_in":"7200"}`))
			} else {
				_, _ = w.Write([]byte(`{"access_token":"tok-2","expires_in":7200}`))
			}
			return
		}

		sendCalls.Add(1)
		var decoded map[string]any
		_ = json.NewDecoder(r.Body).Decode(&decoded)
		mu.Lock()
		lastSendPath = r.URL.Path
		lastSendAuth = r.Header.Get("Authorization")
		lastSendBody = decoded
		mu.Unlock()

		if forceFirst401.CompareAndSwap(true, false) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"code":11244,"message":"token expired"}`))
			return
		}
		_, _ = w.Write([]byte(`{"id":"msg-1","timestamp":"2026-12-30T00:00:00Z"}`))
	}))
	defer qqMock.Close()

	var clockMu sync.Mutex
	curNow := *now
	svc := NewService(store.DB, kr,
		WithHTTPClient(qqMock.Client()),
		WithClock(func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return curNow
		}),
		WithSleep(func(time.Duration) {}),
	)

	sec := "qq-secret-value"
	cfg, err := svc.UpdateQQBotConfig(ctx, UpdateQQBotConfigRequest{
		Enabled:      true,
		AppID:        "102000001",
		ClientSecret: &sec,
		TargetType:   QQBotTargetC2C,
		TargetID:     "USER_OPENID_ABC",
		APIBaseURL:   qqMock.URL,
	})
	if err != nil {
		t.Fatalf("update qqbot config: %v", err)
	}
	if !cfg.HasClientSecret || strings.Contains(cfg.ClientSecretMasked, "secret-value") {
		t.Fatalf("expected masked client_secret, got %+v", cfg)
	}

	// Verify encrypted at rest.
	var storedEnc string
	if err := store.DB.QueryRow(`SELECT client_secret_enc FROM notify_qqbot_config WHERE id = 1`).Scan(&storedEnc); err != nil {
		t.Fatalf("read stored client_secret_enc: %v", err)
	}
	if !strings.HasPrefix(storedEnc, "v1:") || strings.Contains(storedEnc, sec) {
		t.Fatalf("expected AES-GCM encrypted secret, got %q", storedEnc)
	}

	// 1. First C2C send fetches tok-1 and posts to /v2/users/{openid}/messages with msg_type=0.
	if err := svc.Send(ctx, Event{Type: EventLogin, Severity: SeverityInfo, Title: "登录成功", Body: "IP: 1.2.3.4"}); err != nil {
		t.Fatalf("qqbot c2c send 1: %v", err)
	}
	mu.Lock()
	gotPath, gotAuth, gotBody := lastSendPath, lastSendAuth, lastSendBody
	mu.Unlock()
	if tokenCalls.Load() != 1 || gotPath != "/v2/users/USER_OPENID_ABC/messages" || gotAuth != "QQBot tok-1" {
		t.Fatalf("unexpected c2c send 1: tokenCalls=%d path=%q auth=%q", tokenCalls.Load(), gotPath, gotAuth)
	}
	if gotBody["msg_type"] != float64(0) {
		t.Fatalf("expected msg_type=0 for c2c, got %+v", gotBody)
	}

	// 2. Second send within TTL reuses cached tok-1 (no extra getAppAccessToken call).
	clockMu.Lock()
	curNow = curNow.Add(30 * time.Minute)
	clockMu.Unlock()
	if err := svc.Send(ctx, Event{Type: EventLogin, Severity: SeverityInfo, Title: "登录成功2", Body: "IP: 1.2.3.4"}); err != nil {
		t.Fatalf("qqbot c2c send 2: %v", err)
	}
	if tokenCalls.Load() != 1 {
		t.Fatalf("expected cached token reuse, got tokenCalls=%d", tokenCalls.Load())
	}

	// 3. Simulate 401 token invalidation -> automatically refreshes to tok-2 and succeeds!
	forceFirst401.Store(true)
	if err := svc.Send(ctx, Event{Type: EventLogin, Severity: SeverityInfo, Title: "登录成功3", Body: "IP: 1.2.3.4"}); err != nil {
		t.Fatalf("qqbot c2c send after 401 refresh: %v", err)
	}
	mu.Lock()
	gotAuth = lastSendAuth
	mu.Unlock()
	if tokenCalls.Load() != 2 || gotAuth != "QQBot tok-2" {
		t.Fatalf("expected refresh to tok-2 after 401, tokenCalls=%d auth=%q", tokenCalls.Load(), gotAuth)
	}

	// 4. Test Group & Guild Channel target types via SendQQBotTest overrides; SendQQBotTest must NOT pollute cache.
	svc.clearQQTokenCache()
	if err := svc.SendQQBotTest(ctx, TestQQBotRequest{
		TargetType: QQBotTargetGroup,
		TargetID:   "GROUP_OPENID_999",
	}); err != nil {
		t.Fatalf("qqbot group test: %v", err)
	}
	mu.Lock()
	gotPath, gotBody = lastSendPath, lastSendBody
	mu.Unlock()
	if gotPath != "/v2/groups/GROUP_OPENID_999/messages" || gotBody["msg_type"] != float64(0) {
		t.Fatalf("unexpected group send: path=%q body=%+v", gotPath, gotBody)
	}
	svc.qqTokenCacheMu.Lock()
	cacheLenAfterTest := len(svc.qqTokenCache)
	svc.qqTokenCacheMu.Unlock()
	if cacheLenAfterTest != 0 {
		t.Fatalf("SendQQBotTest must not pollute global qqTokenCache, got len=%d", cacheLenAfterTest)
	}

	if err := svc.SendQQBotTest(ctx, TestQQBotRequest{
		TargetType: QQBotTargetChannel,
		TargetID:   "1234567890",
	}); err != nil {
		t.Fatalf("qqbot channel test: %v", err)
	}
	mu.Lock()
	gotPath, gotBody = lastSendPath, lastSendBody
	mu.Unlock()
	if gotPath != "/channels/1234567890/messages" {
		t.Fatalf("unexpected channel path: %q", gotPath)
	}
	if _, hasMsgType := gotBody["msg_type"]; hasMsgType {
		t.Fatalf("guild channel payload should not include v2 msg_type, got %+v", gotBody)
	}
}

func TestMultiChannelFanOutIsolationAndSilence(t *testing.T) {
	store, kr, now := setupNotifyTest(t)
	ctx := context.Background()

	var tgCount, scCount, qqCount atomic.Int32
	var failTG atomic.Bool

	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(r.URL.Path, "/sendMessage"):
			tgCount.Add(1)
			if failTG.Load() {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"ok":false,"description":"chat not found"}`))
				return
			}
			_, _ = w.Write([]byte(`{"ok":true}`))
		case strings.HasSuffix(r.URL.Path, ".send") || r.URL.Path == "/v1/send":
			scCount.Add(1)
			_, _ = w.Write([]byte(`{"code":0,"message":"success"}`))
		case r.URL.Path == "/app/getAppAccessToken":
			_, _ = w.Write([]byte(`{"access_token":"qq-tok","expires_in":7200}`))
		case strings.Contains(r.URL.Path, "/messages"):
			qqCount.Add(1)
			_, _ = w.Write([]byte(`{"id":"m1"}`))
		}
	}))
	defer mockSrv.Close()

	svc := NewService(store.DB, kr,
		WithHTTPClient(mockSrv.Client()),
		WithClock(func() time.Time { return *now }),
		WithSleep(func(time.Duration) {}),
	)

	tgTok := "12345:TGTOKEN"
	if _, err := svc.UpdateConfig(ctx, UpdateTelegramConfigRequest{
		Enabled:                true,
		BotToken:               &tgTok,
		ChatID:                 "10001",
		APIBaseURL:             mockSrv.URL,
		EventLogin:             true,
		EventNodeOnlineOffline: true,
		EventRenewalExpiry:     true,
		EventReturnRoute:       true,
		SilenceMode:            SilenceOff,
	}); err != nil {
		t.Fatalf("enable tg: %v", err)
	}
	scKey := "SCT12345Tkey"
	if _, err := svc.UpdateServerChanConfig(ctx, UpdateServerChanConfigRequest{
		Enabled:    true,
		SendKey:    &scKey,
		APIBaseURL: mockSrv.URL,
	}); err != nil {
		t.Fatalf("enable sc: %v", err)
	}
	qqSec := "qq-secret"
	if _, err := svc.UpdateQQBotConfig(ctx, UpdateQQBotConfigRequest{
		Enabled:      true,
		AppID:        "1020001",
		ClientSecret: &qqSec,
		TargetType:   QQBotTargetC2C,
		TargetID:     "OPENID_1",
		APIBaseURL:   mockSrv.URL,
	}); err != nil {
		t.Fatalf("enable qq: %v", err)
	}

	// 1. All 3 channels receive event; alert_events has exactly 1 row.
	if err := svc.Send(ctx, Event{Type: EventNodeOnlineOffline, Severity: SeverityCritical, NodeName: "US-01", Title: "离线"}); err != nil {
		t.Fatalf("fanout send: %v", err)
	}
	if tgCount.Load() != 1 || scCount.Load() != 1 || qqCount.Load() != 1 {
		t.Fatalf("expected all 3 channels to receive 1 message, got tg=%d sc=%d qq=%d", tgCount.Load(), scCount.Load(), qqCount.Load())
	}
	var alertRows int
	_ = store.DB.QueryRow(`SELECT COUNT(1) FROM alert_events`).Scan(&alertRows)
	if alertRows != 1 {
		t.Fatalf("expected exactly 1 alert_events row per event, got %d", alertRows)
	}

	// 2. If Telegram fails, ServerChan and QQBot still receive the alert.
	failTG.Store(true)
	err := svc.Send(ctx, Event{Type: EventReturnRoute, Severity: SeverityWarning, NodeName: "US-01", Title: "切线"})
	if err == nil {
		t.Fatalf("expected error from failing telegram channel")
	}
	if scCount.Load() != 2 || qqCount.Load() != 2 {
		t.Fatalf("expected ServerChan and QQBot to still deliver when Telegram fails, got sc=%d qq=%d", scCount.Load(), qqCount.Load())
	}
	failTG.Store(false)

	// 3. Global silence suppresses all 3 channels for non-recovery alerts, but passes recovery & login to all 3.
	if _, err := svc.UpdateConfig(ctx, UpdateTelegramConfigRequest{
		Enabled:                true,
		ChatID:                 "10001",
		APIBaseURL:             mockSrv.URL,
		EventLogin:             true,
		EventNodeOnlineOffline: true,
		EventRenewalExpiry:     true,
		EventReturnRoute:       true,
		SilenceMode:            Silence24h,
	}); err != nil {
		t.Fatalf("set 24h silence: %v", err)
	}
	scBefore, qqBefore := scCount.Load(), qqCount.Load()
	_ = svc.Send(ctx, Event{Type: EventNodeOnlineOffline, Severity: SeverityCritical, Title: "离线"})
	if scCount.Load() != scBefore || qqCount.Load() != qqBefore {
		t.Fatalf("expected global silence to suppress ServerChan & QQBot")
	}
	_ = svc.Send(ctx, Event{Type: EventNodeOnlineOffline, IsRecovery: true, Severity: SeverityRecovery, Title: "恢复"})
	if scCount.Load() != scBefore+1 || qqCount.Load() != qqBefore+1 {
		t.Fatalf("expected recovery to bypass silence for ServerChan & QQBot")
	}
}

func TestParallelSlowChannelIsolationAndQQBotSingleflight(t *testing.T) {
	store, kr, now := setupNotifyTest(t)
	ctx := context.Background()

	var tokenCalls atomic.Int32
	var scDoneAt, tgDoneAt atomic.Int64

	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(r.URL.Path, "/sendMessage"):
			time.Sleep(180 * time.Millisecond)
			tgDoneAt.Store(time.Now().UnixNano())
			_, _ = w.Write([]byte(`{"ok":true}`))
		case strings.HasSuffix(r.URL.Path, ".send"):
			scDoneAt.Store(time.Now().UnixNano())
			_, _ = w.Write([]byte(`{"code":0,"message":"success"}`))
		case r.URL.Path == "/app/getAppAccessToken":
			time.Sleep(60 * time.Millisecond)
			tokenCalls.Add(1)
			_, _ = w.Write([]byte(`{"access_token":"sf-tok","expires_in":7200}`))
		case strings.Contains(r.URL.Path, "/messages"):
			_, _ = w.Write([]byte(`{"id":"m1"}`))
		}
	}))
	defer mockSrv.Close()

	svc := NewService(store.DB, kr,
		WithHTTPClient(mockSrv.Client()),
		WithClock(func() time.Time { return *now }),
		WithSleep(func(time.Duration) {}),
	)

	tgTok := "12345:SLOWTG"
	_, _ = svc.UpdateConfig(ctx, UpdateTelegramConfigRequest{
		Enabled:                true,
		BotToken:               &tgTok,
		ChatID:                 "10001",
		APIBaseURL:             mockSrv.URL,
		EventLogin:             true,
		EventNodeOnlineOffline: true,
		EventRenewalExpiry:     true,
		EventReturnRoute:       true,
		SilenceMode:            SilenceOff,
	})
	scKey := "SCT12345Tfast"
	_, _ = svc.UpdateServerChanConfig(ctx, UpdateServerChanConfigRequest{
		Enabled:    true,
		SendKey:    &scKey,
		APIBaseURL: mockSrv.URL,
	})

	// Parallel fan-out: ServerChan completes well before the 180ms slow Telegram call finishes.
	if err := svc.Send(ctx, Event{Type: EventLogin, Severity: SeverityInfo, Title: "Parallel"}); err != nil {
		t.Fatalf("parallel send: %v", err)
	}
	if scDoneAt.Load() >= tgDoneAt.Load() {
		t.Fatalf("expected ServerChan to finish before slow Telegram in parallel fan-out")
	}

	// Singleflight deduplication under concurrent QQBot sends.
	qqSec := "sf-secret"
	_, _ = svc.UpdateQQBotConfig(ctx, UpdateQQBotConfigRequest{
		Enabled:      true,
		AppID:        "1020001",
		ClientSecret: &qqSec,
		TargetType:   QQBotTargetC2C,
		TargetID:     "OPENID_SF",
		APIBaseURL:   mockSrv.URL,
	})
	// Disable slow TG for singleflight burst.
	_, _ = svc.UpdateConfig(ctx, UpdateTelegramConfigRequest{
		Enabled:                false,
		ChatID:                 "10001",
		APIBaseURL:             mockSrv.URL,
		EventLogin:             true,
		EventNodeOnlineOffline: true,
		EventRenewalExpiry:     true,
		EventReturnRoute:       true,
		SilenceMode:            SilenceOff,
	})

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := svc.Send(ctx, Event{Type: EventLogin, Severity: SeverityInfo, Title: "Burst"}); err != nil {
				t.Errorf("concurrent qqbot send failed: %v", err)
			}
		}()
	}
	wg.Wait()
	if tokenCalls.Load() != 1 {
		t.Fatalf("expected singleflight to coalesce 8 concurrent token requests into 1, got %d", tokenCalls.Load())
	}
}

func TestCredentialClearDecryptErrorAndSecurityGuards(t *testing.T) {
	store, kr, now := setupNotifyTest(t)
	ctx := context.Background()

	svc := NewService(store.DB, kr,
		WithHTTPClient(&http.Client{Timeout: time.Second}),
		WithClock(func() time.Time { return *now }),
		WithSleep(func(time.Duration) {}),
	)

	// 1. Save then clear Telegram BotToken, ServerChan SendKey & QQBot ClientSecret via empty string "".
	tgTok := "123456:ClearableTGToken123"
	if _, err := svc.UpdateConfig(ctx, UpdateTelegramConfigRequest{
		Enabled:                true,
		BotToken:               &tgTok,
		ChatID:                 "10001",
		APIBaseURL:             "https://proxy.example.com",
		EventLogin:             true,
		EventNodeOnlineOffline: true,
		EventRenewalExpiry:     true,
		EventReturnRoute:       true,
		SilenceMode:            SilenceOff,
	}); err != nil {
		t.Fatalf("save tg: %v", err)
	}
	clearedTG, err := svc.UpdateConfig(ctx, UpdateTelegramConfigRequest{
		Enabled:                false,
		BotToken:               strPtr(""),
		ChatID:                 "10001",
		APIBaseURL:             "https://proxy.example.com",
		EventLogin:             true,
		EventNodeOnlineOffline: true,
		EventRenewalExpiry:     true,
		EventReturnRoute:       true,
		SilenceMode:            SilenceOff,
	})
	if err != nil {
		t.Fatalf("clear tg token: %v", err)
	}
	if clearedTG.HasBotToken || clearedTG.BotTokenMasked != "" {
		t.Fatalf("expected cleared bot_token, got %+v", clearedTG)
	}

	scKey := "scx-101-ClearableSecret123"
	if _, err := svc.UpdateServerChanConfig(ctx, UpdateServerChanConfigRequest{
		Enabled:    true,
		SendKey:    &scKey,
		APIBaseURL: "https://proxy.example.com",
	}); err != nil {
		t.Fatalf("save sc: %v", err)
	}
	clearedSC, err := svc.UpdateServerChanConfig(ctx, UpdateServerChanConfigRequest{
		Enabled:    false,
		SendKey:    strPtr(""),
		APIBaseURL: "https://proxy.example.com",
	})
	if err != nil {
		t.Fatalf("clear sc key: %v", err)
	}
	if clearedSC.HasSendKey || clearedSC.SendKeyMasked != "" {
		t.Fatalf("expected cleared send_key, got %+v", clearedSC)
	}

	qqSec := "ClearableQQSecret123"
	if _, err := svc.UpdateQQBotConfig(ctx, UpdateQQBotConfigRequest{
		Enabled:      true,
		AppID:        "1020001",
		ClientSecret: &qqSec,
		TargetType:   QQBotTargetC2C,
		TargetID:     "OPENID_1",
		APIBaseURL:   "https://proxy.example.com",
	}); err != nil {
		t.Fatalf("save qq: %v", err)
	}
	clearedQQ, err := svc.UpdateQQBotConfig(ctx, UpdateQQBotConfigRequest{
		Enabled:      false,
		AppID:        "1020001",
		ClientSecret: strPtr(""),
		TargetType:   QQBotTargetC2C,
		TargetID:     "OPENID_1",
		APIBaseURL:   "https://proxy.example.com",
	})
	if err != nil {
		t.Fatalf("clear qq secret: %v", err)
	}
	if clearedQQ.HasClientSecret || clearedQQ.ClientSecretMasked != "" {
		t.Fatalf("expected cleared client_secret, got %+v", clearedQQ)
	}

	// 1b. Offline clear succeeds even when previously saved custom proxy URL cannot be resolved by DNS.
	svcOfflineClear := NewService(store.DB, kr,
		WithResolver(netguardFailResolver{}),
		WithClock(func() time.Time { return *now }),
	)
	if _, err := svcOfflineClear.UpdateServerChanConfig(ctx, UpdateServerChanConfigRequest{
		Enabled:    false,
		SendKey:    strPtr(""),
		APIBaseURL: "https://proxy.example.com",
	}); err != nil {
		t.Fatalf("expected offline clear with unchanged custom proxy URL to succeed, got %v", err)
	}

	// 1c. alert_events retention prunes events older than 90 days.
	oldTS := now.Add(-95 * 24 * time.Hour).UTC().Format(time.RFC3339)
	if _, err := store.DB.Exec(`
		INSERT INTO alert_events(kind, severity, title, body, created_at)
		VALUES('login', 'info', 'old-event', 'stale', ?)
	`, oldTS); err != nil {
		t.Fatalf("seed stale alert_event: %v", err)
	}
	if err := svc.Send(ctx, Event{Type: EventLogin, Severity: SeverityInfo, Title: "fresh-event", OccurredAt: *now}); err != nil {
		t.Fatalf("send fresh event: %v", err)
	}
	var oldCount int
	_ = store.DB.QueryRow(`SELECT COUNT(1) FROM alert_events WHERE title = 'old-event'`).Scan(&oldCount)
	if oldCount != 0 {
		t.Fatalf("expected alert_events older than 90d to be pruned, got %d remaining", oldCount)
	}

	// 2. Corrupt ciphertext -> GET reports CredentialError=true instead of silently hiding failure.
	_, _ = store.DB.Exec(`UPDATE notify_serverchan_config SET send_key_enc = 'v1:corrupted-ciphertext' WHERE id = 1`)
	_, _ = store.DB.Exec(`UPDATE notify_qqbot_config SET client_secret_enc = 'v1:corrupted-ciphertext' WHERE id = 1`)
	badSC, err := svc.GetServerChanConfig(ctx)
	if err != nil || !badSC.HasSendKey || !badSC.CredentialError {
		t.Fatalf("expected ServerChan CredentialError=true on corrupt ciphertext, got %+v err=%v", badSC, err)
	}
	badQQ, err := svc.GetQQBotConfig(ctx)
	if err != nil || !badQQ.HasClientSecret || !badQQ.CredentialError {
		t.Fatalf("expected QQBot CredentialError=true on corrupt ciphertext, got %+v err=%v", badQQ, err)
	}

	// 3. Reject api_base_url with query or fragment.
	if _, err := svc.UpdateServerChanConfig(ctx, UpdateServerChanConfigRequest{
		Enabled:    false,
		APIBaseURL: "https://proxy.example.com?foo=bar",
	}); err == nil {
		t.Fatalf("expected query in api_base_url to be rejected")
	}
	if _, err := svc.UpdateQQBotConfig(ctx, UpdateQQBotConfigRequest{
		Enabled:    false,
		APIBaseURL: "https://proxy.example.com#frag",
	}); err == nil {
		t.Fatalf("expected fragment in api_base_url to be rejected")
	}

	// 4. Offline disable succeeds when using default official URLs even if DNS resolver fails.
	failDNS := netguardFailResolver{}
	svcOffline := NewService(store.DB, kr,
		WithResolver(failDNS),
		WithClock(func() time.Time { return *now }),
	)
	if _, err := svcOffline.UpdateQQBotConfig(ctx, UpdateQQBotConfigRequest{
		Enabled:    false,
		TargetType: QQBotTargetC2C,
		APIBaseURL: DefaultQQBotAPIBase,
	}); err != nil {
		t.Fatalf("expected offline disable of QQBot with default URL to succeed, got %v", err)
	}
	if _, err := svcOffline.UpdateConfig(ctx, UpdateTelegramConfigRequest{
		Enabled:                false,
		APIBaseURL:             DefaultTelegramAPIBase,
		EventLogin:             true,
		EventNodeOnlineOffline: true,
		EventRenewalExpiry:     true,
		EventReturnRoute:       true,
		SilenceMode:            SilenceOff,
	}); err != nil {
		t.Fatalf("expected offline disable of Telegram with default URL to succeed, got %v", err)
	}

	// 5. Telegram sendOnce network error redacts botToken completely; UTF-8 truncation remains valid UTF-8.
	deadClient := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return nil, errors.New("dial tcp: failed reaching " + req.URL.String())
		}),
	}
	svcDead := NewService(store.DB, kr, WithHTTPClient(deadClient), WithSleep(func(time.Duration) {}))
	_, tgErr := svcDead.sendOnce(ctx, "https://api.telegram.org", "987654321:SUPER_SECRET_TG_TOK", "123", "", "hi", nil)
	if tgErr == nil || strings.Contains(tgErr.Error(), "SUPER_SECRET_TG_TOK") {
		t.Fatalf("expected Telegram network error to redact botToken, got %v", tgErr)
	}
	longCN := strings.Repeat("中文告警信息", 200)
	truncated := truncateSecretText(longCN)
	if !utf8.ValidString(truncated) {
		t.Fatalf("expected valid UTF-8 after truncation")
	}
}

type netguardFailResolver struct{}

func (netguardFailResolver) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	return nil, errors.New("offline dns unavailable")
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestServerChanAndQQBotHTTPRoutesAndScopes(t *testing.T) {
	store, kr, now := setupNotifyTest(t)
	ctx := context.Background()

	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/app/getAppAccessToken" {
			_, _ = w.Write([]byte(`{"access_token":"tok","expires_in":7200}`))
			return
		}
		_, _ = w.Write([]byte(`{"code":0,"message":"success","id":"1"}`))
	}))
	defer mockSrv.Close()

	cfg := config.Config{
		RPID:           "localhost",
		RPDisplayName:  "Lite-Plus Next",
		RPOrigins:      []string{"http://localhost:5173"},
		SessionTTL:     24 * time.Hour,
		SessionIdleTTL: 4 * time.Hour,
		StepUpTTL:      10 * time.Minute,
	}
	auditSvc := audit.NewService(store.DB)
	authSvc := auth.NewService(store.DB, kr, cfg)
	hub := ws.NewHub(store.DB, kr, nil)
	notifySvc := NewService(store.DB, kr,
		WithHTTPClient(mockSrv.Client()),
		WithClock(func() time.Time { return *now }),
		WithSleep(func(time.Duration) {}),
	)

	srv := api.NewServer(cfg, authSvc, auditSvc, hub, notifySvc.RegisterRoutes)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	setupBody, _ := json.Marshal(map[string]string{"username": "admin", "password": "StrongPass2026"})
	resp, err := ts.Client().Post(ts.URL+"/api/v1/install/setup", "application/json", bytes.NewReader(setupBody))
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("install setup: status=%d err=%v", resp.StatusCode, err)
	}
	cookie := resp.Cookies()[0]
	_ = resp.Body.Close()

	var adminID string
	_ = store.DB.QueryRow(`SELECT id FROM admins LIMIT 1`).Scan(&adminID)
	readTok, err := authSvc.CreateAPIToken(ctx, adminID, "reader", auth.ScopeAIRead, nil)
	if err != nil {
		t.Fatalf("create token: %v", err)
	}

	// ServerChan PUT + POST /test via session.
	scKey := "scx-100-TestKeyABCDEF"
	scPut, _ := json.Marshal(UpdateServerChanConfigRequest{
		Enabled:    true,
		SendKey:    &scKey,
		APIBaseURL: mockSrv.URL,
		Tags:       "ops",
	})
	req, _ := http.NewRequest(http.MethodPut, ts.URL+"/api/v1/notify/serverchan", bytes.NewReader(scPut))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(cookie)
	resp, err = ts.Client().Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT serverchan: status=%d err=%v", resp.StatusCode, err)
	}
	_ = resp.Body.Close()

	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/api/v1/notify/serverchan/test", nil)
	req.AddCookie(cookie)
	resp, err = ts.Client().Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("POST serverchan test: status=%d err=%v", resp.StatusCode, err)
	}
	_ = resp.Body.Close()

	// QQBot PUT + POST /test via session.
	qqSec := "secret-123"
	qqPut, _ := json.Marshal(UpdateQQBotConfigRequest{
		Enabled:      true,
		AppID:        "1020001",
		ClientSecret: &qqSec,
		TargetType:   QQBotTargetGroup,
		TargetID:     "GRP_OPENID",
		APIBaseURL:   mockSrv.URL,
	})
	req, _ = http.NewRequest(http.MethodPut, ts.URL+"/api/v1/notify/qqbot", bytes.NewReader(qqPut))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(cookie)
	resp, err = ts.Client().Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT qqbot: status=%d err=%v", resp.StatusCode, err)
	}
	_ = resp.Body.Close()

	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/api/v1/notify/qqbot/test", nil)
	req.AddCookie(cookie)
	resp, err = ts.Client().Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("POST qqbot test: status=%d err=%v", resp.StatusCode, err)
	}
	_ = resp.Body.Close()

	// ai:read token can GET both, but receives 403 on PUT.
	for _, path := range []string{"/api/v1/notify/serverchan", "/api/v1/notify/qqbot"} {
		req, _ = http.NewRequest(http.MethodGet, ts.URL+path, nil)
		req.Header.Set("Authorization", "Bearer "+readTok.Token)
		resp, err = ts.Client().Do(req)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s via ai:read: status=%d err=%v", path, resp.StatusCode, err)
		}
		_ = resp.Body.Close()

		req, _ = http.NewRequest(http.MethodPut, ts.URL+path, bytes.NewReader([]byte(`{}`)))
		req.Header.Set("Authorization", "Bearer "+readTok.Token)
		resp, err = ts.Client().Do(req)
		if err != nil || resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for ai:read PUT %s, got %d", path, resp.StatusCode)
		}
		_ = resp.Body.Close()
	}

	// Preview also returns ServerChan title & Markdown desp.
	prevBody, _ := json.Marshal(PreviewRequest{EventType: EventNodeOnlineOffline})
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/api/v1/notify/telegram/preview", bytes.NewReader(prevBody))
	req.Header.Set("Authorization", "Bearer "+readTok.Token)
	resp, err = ts.Client().Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("POST preview: status=%d err=%v", resp.StatusCode, err)
	}
	var prev PreviewResponse
	_ = json.NewDecoder(resp.Body).Decode(&prev)
	_ = resp.Body.Close()
	if prev.ServerChanTitle == "" || !strings.Contains(prev.ServerChanDesp, "**节点**:") {
		t.Fatalf("expected serverchan preview fields, got %+v", prev)
	}
}
