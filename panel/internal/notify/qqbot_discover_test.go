package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/lite-plus/lite-plus-next/panel/internal/api"
	"github.com/lite-plus/lite-plus-next/panel/internal/audit"
	"github.com/lite-plus/lite-plus-next/panel/internal/auth"
	"github.com/lite-plus/lite-plus-next/panel/internal/config"
	"github.com/lite-plus/lite-plus-next/panel/internal/ws"
)

type staticTestResolver struct {
	ips []net.IPAddr
}

func (r staticTestResolver) LookupIPAddr(_ context.Context, _ string) ([]net.IPAddr, error) {
	return r.ips, nil
}

func waitForDiscoverCondition(t *testing.T, svc *Service, cond func(QQBotDiscoverStatus) bool, desc string) QQBotDiscoverStatus {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		st := svc.GetQQBotDiscoverStatus()
		if cond(st) {
			return st
		}
		time.Sleep(20 * time.Millisecond)
	}
	st := svc.GetQQBotDiscoverStatus()
	t.Fatalf("timed out waiting for %s; last status=%+v", desc, st)
	return st
}

func TestQQBotDiscoverEventsAndPassiveReply(t *testing.T) {
	store, kr, now := setupNotifyTest(t)
	ctx := context.Background()

	var (
		mu          sync.Mutex
		replies     []map[string]any
		replyPaths  []string
		wsConnected atomic.Int32
		serverRef   *httptest.Server
	)

	mux := http.NewServeMux()
	mux.HandleFunc("/app/getAppAccessToken", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"qq-disc-tok-secret","expires_in":7200}`))
	})
	mux.HandleFunc("/gateway", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "QQBot qq-disc-tok-secret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		wsURL := "ws" + strings.TrimPrefix(serverRef.URL, "http") + "/ws"
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"url": wsURL})
	})
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()
		wsConnected.Add(1)

		// 1. Send Hello (op=10)
		_ = conn.Write(r.Context(), websocket.MessageText, []byte(`{"op":10,"d":{"heartbeat_interval":5000}}`))

		// 2. Expect Identify (op=2)
		_, raw, err := conn.Read(r.Context())
		if err != nil {
			return
		}
		var ident struct {
			Op int `json:"op"`
			D  struct {
				Token   string `json:"token"`
				Intents int    `json:"intents"`
			} `json:"d"`
		}
		if err := json.Unmarshal(raw, &ident); err != nil || ident.Op != qqWSOpIdentify {
			return
		}

		// 3. Send READY
		_ = conn.Write(r.Context(), websocket.MessageText, []byte(`{"op":0,"s":1,"t":"READY","d":{"user":{"username":"LitePlusBot"}}}`))

		// 4. Send C2C, duplicate C2C, GROUP_AT, CHANNEL, FRIEND_ADD, GROUP_ADD_ROBOT, and ignored DIRECT_MESSAGE_CREATE
		events := []string{
			`{"op":0,"s":2,"t":"C2C_MESSAGE_CREATE","d":{"id":"msg-c2c-1","content":"hello","author":{"user_openid":"USER_OPENID_AAAA"}}}`,
			`{"op":0,"s":3,"t":"C2C_MESSAGE_CREATE","d":{"id":"msg-c2c-2","content":"second","author":{"user_openid":"USER_OPENID_AAAA"}}}`,
			`{"op":0,"s":4,"t":"GROUP_AT_MESSAGE_CREATE","d":{"id":"msg-grp-1","content":"<@!999> hi group","group_openid":"GROUP_OPENID_BBBB","author":{"member_openid":"MEM_1"}}}`,
			`{"op":0,"s":5,"t":"AT_MESSAGE_CREATE","d":{"id":"msg-ch-1","channel_id":"123456789","guild_id":"987654321","content":"<@!999> ping channel","author":{"username":"Alice"}}}`,
			`{"op":0,"s":6,"t":"FRIEND_ADD","d":{"openid":"USER_OPENID_FRIEND"}}`,
			`{"op":0,"s":7,"t":"GROUP_ADD_ROBOT","d":{"group_openid":"GROUP_OPENID_ADDED"}}`,
			`{"op":0,"s":8,"t":"DIRECT_MESSAGE_CREATE","d":{"id":"msg-dm-1","channel_id":"SHOULD_NOT_APPEAR","guild_id":"G1"}}`,
		}
		for _, ev := range events {
			_ = conn.Write(r.Context(), websocket.MessageText, []byte(ev))
		}

		// Keep socket open until client disconnects.
		<-r.Context().Done()
	})
	mux.HandleFunc("/v2/users/", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		replyPaths = append(replyPaths, r.URL.Path)
		replies = append(replies, body)
		mu.Unlock()
		_, _ = w.Write([]byte(`{"id":"r1"}`))
	})
	mux.HandleFunc("/v2/groups/", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		replyPaths = append(replyPaths, r.URL.Path)
		replies = append(replies, body)
		mu.Unlock()
		_, _ = w.Write([]byte(`{"id":"r2"}`))
	})
	mux.HandleFunc("/channels/", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		replyPaths = append(replyPaths, r.URL.Path)
		replies = append(replies, body)
		mu.Unlock()
		_, _ = w.Write([]byte(`{"id":"r3"}`))
	})

	serverRef = httptest.NewServer(mux)
	defer serverRef.Close()

	svc := NewService(store.DB, kr,
		WithHTTPClient(serverRef.Client()),
		WithClock(func() time.Time { return *now }),
	)

	apiBase := serverRef.URL
	startSt, err := svc.StartQQBotDiscover(ctx, QQBotDiscoverRequest{
		AppID:        "1020001",
		ClientSecret: "super-secret-value",
		TargetType:   QQBotTargetC2C,
		APIBaseURL:   &apiBase,
	})
	if err != nil {
		t.Fatalf("StartQQBotDiscover: %v", err)
	}
	if startSt.State != QQBotDiscoverConnecting {
		t.Fatalf("expected initial state connecting, got %q", startSt.State)
	}

	// Expect 5 unique targets (C2C deduplicated, DIRECT_MESSAGE_CREATE ignored) and 3 passive replies.
	st := waitForDiscoverCondition(t, svc, func(s QQBotDiscoverStatus) bool {
		if len(s.Targets) != 5 {
			return false
		}
		replied := 0
		for _, item := range s.Targets {
			if item.Replied {
				replied++
			}
		}
		return replied == 3
	}, "5 discovered targets and 3 passive replies")

	if st.BotName != "LitePlusBot" {
		t.Fatalf("expected BotName=LitePlusBot, got %q", st.BotName)
	}
	if st.State != QQBotDiscoverListening {
		t.Fatalf("expected state=listening, got %q", st.State)
	}
	// Newest first: GROUP_OPENID_ADDED should be at index 0.
	if st.Targets[0].TargetType != QQBotTargetGroup || st.Targets[0].TargetID != "GROUP_OPENID_ADDED" {
		t.Fatalf("expected newest target GROUP_OPENID_ADDED first, got %+v", st.Targets[0])
	}
	// Verify mention stripping & channel sender metadata.
	var foundGroup, foundChannel, foundC2C bool
	for _, item := range st.Targets {
		if item.TargetID == "SHOULD_NOT_APPEAR" {
			t.Fatalf("DIRECT_MESSAGE_CREATE should not be mapped to channel target")
		}
		if item.TargetID == "GROUP_OPENID_BBBB" {
			foundGroup = true
			if item.MessagePreview != "hi group" || !item.Replied {
				t.Fatalf("unexpected group item: %+v", item)
			}
		}
		if item.TargetID == "123456789" {
			foundChannel = true
			if item.SenderName != "Alice" || item.GuildID != "987654321" || item.MessagePreview != "ping channel" || !item.Replied {
				t.Fatalf("unexpected channel item: %+v", item)
			}
		}
		if item.TargetID == "USER_OPENID_AAAA" {
			foundC2C = true
			if item.MessagePreview != "second" || !item.Replied {
				t.Fatalf("expected deduplicated C2C target to hold latest preview 'second' and replied=true, got %+v", item)
			}
		}
	}
	if !foundGroup || !foundChannel || !foundC2C {
		t.Fatalf("missing expected targets: group=%v channel=%v c2c=%v all=%+v", foundGroup, foundChannel, foundC2C, st.Targets)
	}

	mu.Lock()
	gotReplies := len(replies)
	gotPaths := append([]string(nil), replyPaths...)
	gotBodies := append([]map[string]any(nil), replies...)
	mu.Unlock()
	if gotReplies != 3 {
		t.Fatalf("expected exactly 3 passive replies (deduplicated C2C, no reply for lifecycle events), got %d (%v)", gotReplies, gotPaths)
	}
	for _, body := range gotBodies {
		if body["msg_id"] == "" || body["msg_id"] == nil {
			t.Fatalf("passive reply missing msg_id: %+v", body)
		}
	}

	stopped := svc.StopQQBotDiscover()
	if stopped.State != QQBotDiscoverCompleted {
		t.Fatalf("expected stopped state completed when targets exist, got %q", stopped.State)
	}
	if len(stopped.Targets) != 5 {
		t.Fatalf("expected stopped state to preserve 5 targets, got %d", len(stopped.Targets))
	}
}

func TestQQBotDiscoverIntentFallback4014(t *testing.T) {
	store, kr, now := setupNotifyTest(t)
	ctx := context.Background()

	var (
		mu             sync.Mutex
		attemptIntents []int
		serverRef      *httptest.Server
	)

	mux := http.NewServeMux()
	mux.HandleFunc("/app/getAppAccessToken", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"access_token":"tok-4014","expires_in":7200}`))
	})
	mux.HandleFunc("/gateway", func(w http.ResponseWriter, _ *http.Request) {
		wsURL := "ws" + strings.TrimPrefix(serverRef.URL, "http") + "/ws"
		_ = json.NewEncoder(w).Encode(map[string]string{"url": wsURL})
	})
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()
		_ = conn.Write(r.Context(), websocket.MessageText, []byte(`{"op":10,"d":{"heartbeat_interval":5000}}`))
		_, raw, err := conn.Read(r.Context())
		if err != nil {
			return
		}
		var ident struct {
			D struct {
				Intents int `json:"intents"`
			} `json:"d"`
		}
		_ = json.Unmarshal(raw, &ident)
		mu.Lock()
		attemptIntents = append(attemptIntents, ident.D.Intents)
		mu.Unlock()

		// Reject combined intents with 4014; accept channel-only (qqIntentPublicGuild).
		if ident.D.Intents != qqIntentPublicGuild {
			_ = conn.Close(qqWSCloseDisallowedIntent, "disallowed intent")
			return
		}
		_ = conn.Write(r.Context(), websocket.MessageText, []byte(`{"op":0,"s":1,"t":"READY","d":{"user":{"username":"GuildOnlyBot"}}}`))
		_ = conn.Write(r.Context(), websocket.MessageText, []byte(`{"op":0,"s":2,"t":"AT_MESSAGE_CREATE","d":{"id":"m1","channel_id":"555666","content":"hi"}}`))
		<-r.Context().Done()
	})
	serverRef = httptest.NewServer(mux)
	defer serverRef.Close()

	svc := NewService(store.DB, kr,
		WithHTTPClient(serverRef.Client()),
		WithClock(func() time.Time { return *now }),
	)
	apiBase := serverRef.URL
	replyOff := false
	if _, err := svc.StartQQBotDiscover(ctx, QQBotDiscoverRequest{
		AppID:        "1020002",
		ClientSecret: "sec-4014",
		TargetType:   QQBotTargetChannel,
		APIBaseURL:   &apiBase,
		ReplyInQQ:    &replyOff,
	}); err != nil {
		t.Fatalf("StartQQBotDiscover: %v", err)
	}

	st := waitForDiscoverCondition(t, svc, func(s QQBotDiscoverStatus) bool {
		return len(s.Targets) == 1 && s.ActiveIntents == qqIntentPublicGuild
	}, "fallback to qqIntentPublicGuild")
	if st.Targets[0].TargetID != "555666" || st.Targets[0].Replied {
		t.Fatalf("unexpected target item: %+v", st.Targets[0])
	}
	svc.StopQQBotDiscover()

	mu.Lock()
	defer mu.Unlock()
	if len(attemptIntents) != 2 || attemptIntents[0] != (qqIntentGroupAndC2C|qqIntentPublicGuild) || attemptIntents[1] != qqIntentPublicGuild {
		t.Fatalf("unexpected intent fallback sequence: %v", attemptIntents)
	}
}

func TestQQBotDiscoverTTLExpiryAndSavedCreds(t *testing.T) {
	store, kr, now := setupNotifyTest(t)
	ctx := context.Background()

	var serverRef *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/app/getAppAccessToken", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["appId"] != "SAVED_APP" || body["clientSecret"] != "SAVED_SECRET" {
			http.Error(w, "bad creds", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"access_token":"tok-saved","expires_in":7200}`))
	})
	mux.HandleFunc("/gateway", func(w http.ResponseWriter, _ *http.Request) {
		wsURL := "ws" + strings.TrimPrefix(serverRef.URL, "http") + "/ws"
		_ = json.NewEncoder(w).Encode(map[string]string{"url": wsURL})
	})
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()
		_ = conn.Write(r.Context(), websocket.MessageText, []byte(`{"op":10,"d":{"heartbeat_interval":5000}}`))
		_, _, _ = conn.Read(r.Context())
		_ = conn.Write(r.Context(), websocket.MessageText, []byte(`{"op":0,"s":1,"t":"READY","d":{"user":{"username":"SavedBot"}}}`))
		_ = conn.Write(r.Context(), websocket.MessageText, []byte(`{"op":0,"s":2,"t":"C2C_MESSAGE_CREATE","d":{"id":"m1","content":"yo","author":{"user_openid":"SAVED_OPENID_1"}}}`))
		<-r.Context().Done()
	})
	serverRef = httptest.NewServer(mux)
	defer serverRef.Close()

	svc := NewService(store.DB, kr,
		WithHTTPClient(serverRef.Client()),
		WithClock(func() time.Time { return *now }),
	)
	svc.qqDiscoverTTL = 250 * time.Millisecond

	savedSec := "SAVED_SECRET"
	if _, err := svc.UpdateQQBotConfig(ctx, UpdateQQBotConfigRequest{
		Enabled:      false,
		AppID:        "SAVED_APP",
		ClientSecret: &savedSec,
		TargetType:   QQBotTargetC2C,
		TargetID:     "",
		APIBaseURL:   serverRef.URL,
	}); err != nil {
		t.Fatalf("save qqbot config without target_id: %v", err)
	}

	replyOff := false
	if _, err := svc.StartQQBotDiscover(ctx, QQBotDiscoverRequest{ReplyInQQ: &replyOff}); err != nil {
		t.Fatalf("StartQQBotDiscover with saved creds: %v", err)
	}

	st := waitForDiscoverCondition(t, svc, func(s QQBotDiscoverStatus) bool {
		return s.State == QQBotDiscoverCompleted
	}, "discovery TTL expiry completion")
	if len(st.Targets) != 1 || st.Targets[0].TargetID != "SAVED_OPENID_1" {
		t.Fatalf("expected target preserved after TTL expiry, got %+v", st)
	}
}

func TestQQBotDiscoverSSRFRejectionAndSecretRedaction(t *testing.T) {
	store, kr, now := setupNotifyTest(t)
	ctx := context.Background()

	svc := NewService(store.DB, kr,
		WithClock(func() time.Time { return *now }),
		WithResolver(staticTestResolver{ips: []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}}),
	)

	if err := svc.validateQQGatewayURL(ctx, "ws://api.bot.qq.com/websocket/"); err == nil {
		t.Fatalf("expected ws:// gateway URL to be rejected")
	}
	if err := svc.validateQQGatewayURL(ctx, "wss://api.bot.qq.com/websocket/"); err == nil {
		t.Fatalf("expected private IP gateway URL to be rejected")
	}

	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"message":"bad secret SUPER_SECRET_XYZ"}`))
	}))
	defer errSrv.Close()

	svcMock := NewService(store.DB, kr,
		WithHTTPClient(errSrv.Client()),
		WithClock(func() time.Time { return *now }),
	)
	apiBase := errSrv.URL
	_, err := svcMock.StartQQBotDiscover(ctx, QQBotDiscoverRequest{
		AppID:        "1020003",
		ClientSecret: "SUPER_SECRET_XYZ",
		APIBaseURL:   &apiBase,
	})
	if err == nil {
		t.Fatalf("expected error on 401 token response")
	}
	if strings.Contains(err.Error(), "SUPER_SECRET_XYZ") {
		t.Fatalf("secret leaked in error message: %v", err)
	}
}

func TestQQBotDiscoverRoutesSessionAuth(t *testing.T) {
	store, kr, now := setupNotifyTest(t)
	ctx := context.Background()

	var serverRef *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/app/getAppAccessToken", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"access_token":"tok-http","expires_in":7200}`))
	})
	mux.HandleFunc("/gateway", func(w http.ResponseWriter, _ *http.Request) {
		wsURL := "ws" + strings.TrimPrefix(serverRef.URL, "http") + "/ws"
		_ = json.NewEncoder(w).Encode(map[string]string{"url": wsURL})
	})
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()
		_ = conn.Write(r.Context(), websocket.MessageText, []byte(`{"op":10,"d":{"heartbeat_interval":5000}}`))
		_, _, _ = conn.Read(r.Context())
		_ = conn.Write(r.Context(), websocket.MessageText, []byte(`{"op":0,"s":1,"t":"READY","d":{"user":{"username":"HTTPBot"}}}`))
		<-r.Context().Done()
	})
	serverRef = httptest.NewServer(mux)
	defer serverRef.Close()

	cfg := config.Config{
		RPID:           "localhost",
		RPDisplayName:  "Lite-Plus Next",
		RPOrigins:      []string{"http://localhost:5173"},
		SessionTTL:     24 * time.Hour,
		SessionIdleTTL: 4 * time.Hour,
		StepUpTTL:      10 * time.Minute,
	}
	authSvc := auth.NewService(store.DB, kr, cfg)
	auditSvc := audit.NewService(store.DB)
	notifySvc := NewService(store.DB, kr,
		WithHTTPClient(serverRef.Client()),
		WithClock(func() time.Time { return *now }),
	)
	hub := ws.NewHub(store.DB, kr, nil)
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
		t.Fatalf("create api token: %v", err)
	}

	// API token must NOT be allowed to read, clear, start, or stop discovery (sessionOnly).
	for _, tc := range []struct {
		method string
		path   string
		body   []byte
	}{
		{http.MethodGet, "/api/v1/notify/qqbot/discover", nil},
		{http.MethodDelete, "/api/v1/notify/qqbot/discover", nil},
		{http.MethodPost, "/api/v1/notify/qqbot/discover/start", []byte(`{}`)},
		{http.MethodPost, "/api/v1/notify/qqbot/discover/stop", nil},
	} {
		var rBody *bytes.Reader
		if tc.body != nil {
			rBody = bytes.NewReader(tc.body)
		} else {
			rBody = bytes.NewReader(nil)
		}
		req, _ := http.NewRequest(tc.method, ts.URL+tc.path, rBody)
		req.Header.Set("Authorization", "Bearer "+readTok.Token)
		if tc.body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatalf("request %s %s: %v", tc.method, tc.path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for API token on %s %s, got %d", tc.method, tc.path, resp.StatusCode)
		}
	}

	// Session cookie CAN start, poll, and stop discovery.
	body, _ := json.Marshal(map[string]any{
		"app_id":        "1020099",
		"client_secret": "sec-http",
		"api_base_url":  serverRef.URL,
		"reply_in_qq":   false,
	})
	startReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/notify/qqbot/discover/start", bytes.NewReader(body))
	startReq.Header.Set("Content-Type", "application/json")
	startReq.AddCookie(cookie)
	startResp, err := ts.Client().Do(startReq)
	if err != nil {
		t.Fatalf("start discover: %v", err)
	}
	_ = startResp.Body.Close()
	if startResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on start discover, got %d", startResp.StatusCode)
	}

	getReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/notify/qqbot/discover", nil)
	getReq.AddCookie(cookie)
	getResp, err := ts.Client().Do(getReq)
	if err != nil {
		t.Fatalf("get discover: %v", err)
	}
	var st QQBotDiscoverStatus
	_ = json.NewDecoder(getResp.Body).Decode(&st)
	_ = getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK || st.SessionID == "" {
		t.Fatalf("expected 200 with session_id on GET discover, got status=%d body=%+v", getResp.StatusCode, st)
	}

	stopReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/notify/qqbot/discover/stop", nil)
	stopReq.AddCookie(cookie)
	stopResp, err := ts.Client().Do(stopReq)
	if err != nil {
		t.Fatalf("stop discover: %v", err)
	}
	var stopBody bytes.Buffer
	_, _ = stopBody.ReadFrom(stopResp.Body)
	_ = stopResp.Body.Close()
	if stopResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on stop discover, got %d body=%s", stopResp.StatusCode, stopBody.String())
	}

	delReq, _ := http.NewRequest(http.MethodDelete, ts.URL+"/api/v1/notify/qqbot/discover", nil)
	delReq.AddCookie(cookie)
	delResp, err := ts.Client().Do(delReq)
	if err != nil {
		t.Fatalf("delete discover: %v", err)
	}
	var delSt QQBotDiscoverStatus
	_ = json.NewDecoder(delResp.Body).Decode(&delSt)
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusOK || delSt.State != QQBotDiscoverIdle || len(delSt.Targets) != 0 {
		t.Fatalf("expected 200 idle cleared status on DELETE discover, got status=%d body=%+v", delResp.StatusCode, delSt)
	}
}

func TestQQBotDiscoverValidationAndEdgeCases(t *testing.T) {
	// 1. parseQQDiscoverEvent rejects traversal, slash, control chars, oversized IDs, and malformed JSON.
	badPayloads := []struct {
		ev  string
		raw string
	}{
		{"C2C_MESSAGE_CREATE", `{"id":"m1","author":{"user_openid":"."}}`},
		{"C2C_MESSAGE_CREATE", `{"id":"m1","author":{"user_openid":".."}}`},
		{"GROUP_AT_MESSAGE_CREATE", `{"id":"m1","group_openid":"foo/bar"}`},
		{"AT_MESSAGE_CREATE", `{"id":"m1","channel_id":"bad\nid"}`},
		{"C2C_MESSAGE_CREATE", `{"id":"m1","author":{"user_openid":"` + strings.Repeat("a", 300) + `"}}`},
		{"C2C_MESSAGE_CREATE", `{not-json`},
	}
	for _, tc := range badPayloads {
		if ev, ok := parseQQDiscoverEvent(tc.ev, []byte(tc.raw)); ok {
			t.Fatalf("expected %s %s to be rejected, got %+v", tc.ev, tc.raw, ev)
		}
	}

	// 2. cleanDiscoverPreview strips official mention tags without eating literal "<@ ... >".
	if got := cleanDiscoverPreview("<@!123456> hello <@foo> a > b"); got != "hello <@foo> a > b" {
		t.Fatalf("unexpected cleanDiscoverPreview: %q", got)
	}

	// 3. validateQQGatewayURL rejects userinfo, opaque, zone-scoped host, and CheckRedirect rejects http/userinfo.
	store, kr, now := setupNotifyTest(t)
	ctx := context.Background()
	svc := NewService(store.DB, kr,
		WithClock(func() time.Time { return *now }),
		WithResolver(staticTestResolver{ips: []net.IPAddr{{IP: net.ParseIP("1.1.1.1")}}}),
	)
	for _, badURL := range []string{
		"wss://user:pass@api.bot.qq.com/websocket/",
		"wss:opaque",
		"wss://[fe80::1%25eth0]/websocket/",
	} {
		if err := svc.validateQQGatewayURL(ctx, badURL); err == nil {
			t.Fatalf("expected gateway URL %q to be rejected", badURL)
		}
	}
	wsClient, closeIdle := svc.newQQGatewayHTTPClient()
	defer closeIdle()
	for _, badRedir := range []string{
		"http://api.bot.qq.com/ws",
		"https://user:pass@api.bot.qq.com/ws",
	} {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, badRedir, nil)
		if err := wsClient.CheckRedirect(req, nil); err == nil {
			t.Fatalf("expected redirect URL %q to be rejected", badRedir)
		}
	}
}

func TestQQBotDiscover4013ErrorAnd4014CleanClose(t *testing.T) {
	store, kr, now := setupNotifyTest(t)
	ctx := context.Background()

	// Case A: all intents rejected with 4013 -> accurate 4013 message (not 4014).
	var srvA *httptest.Server
	muxA := http.NewServeMux()
	muxA.HandleFunc("/app/getAppAccessToken", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"access_token":"tok-4013","expires_in":7200}`))
	})
	muxA.HandleFunc("/gateway", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"url": "ws" + strings.TrimPrefix(srvA.URL, "http") + "/ws"})
	})
	muxA.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()
		_ = conn.Write(r.Context(), websocket.MessageText, []byte(`{"op":10,"d":{"heartbeat_interval":5000}}`))
		_, _, _ = conn.Read(r.Context())
		_ = conn.Close(qqWSCloseInvalidIntent, "invalid intent")
	})
	srvA = httptest.NewServer(muxA)
	defer srvA.Close()

	svcA := NewService(store.DB, kr, WithHTTPClient(srvA.Client()), WithClock(func() time.Time { return *now }))
	baseA := srvA.URL
	if _, err := svcA.StartQQBotDiscover(ctx, QQBotDiscoverRequest{AppID: "1", ClientSecret: "secret-4013", APIBaseURL: &baseA}); err != nil {
		t.Fatalf("start 4013: %v", err)
	}
	stA := waitForDiscoverCondition(t, svcA, func(s QQBotDiscoverStatus) bool { return s.State == QQBotDiscoverError }, "4013 error state")
	if !strings.Contains(stA.Error, "4013") || strings.Contains(stA.Error, "4014") {
		t.Fatalf("expected 4013 error message without 4014 misclassification, got %q", stA.Error)
	}

	// Case B: first intent gets 4014, fallback intent succeeds and closes normally -> state completed (no stale 4014 error).
	var srvB *httptest.Server
	var attempt atomic.Int32
	muxB := http.NewServeMux()
	muxB.HandleFunc("/app/getAppAccessToken", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"access_token":"tok-4014-clean","expires_in":7200}`))
	})
	muxB.HandleFunc("/gateway", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"url": "ws" + strings.TrimPrefix(srvB.URL, "http") + "/ws"})
	})
	muxB.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()
		_ = conn.Write(r.Context(), websocket.MessageText, []byte(`{"op":10,"d":{"heartbeat_interval":5000}}`))
		_, _, _ = conn.Read(r.Context())
		if attempt.Add(1) == 1 {
			_ = conn.Close(qqWSCloseDisallowedIntent, "disallowed")
			return
		}
		_ = conn.Write(r.Context(), websocket.MessageText, []byte(`{"op":0,"s":1,"t":"READY","d":{"user":{"username":"CleanBot"}}}`))
		_ = conn.Close(websocket.StatusNormalClosure, "done")
	})
	srvB = httptest.NewServer(muxB)
	defer srvB.Close()

	svcB := NewService(store.DB, kr, WithHTTPClient(srvB.Client()), WithClock(func() time.Time { return *now }))
	baseB := srvB.URL
	if _, err := svcB.StartQQBotDiscover(ctx, QQBotDiscoverRequest{AppID: "1", ClientSecret: "secret-4014-clean", APIBaseURL: &baseB}); err != nil {
		t.Fatalf("start 4014 clean: %v", err)
	}
	stB := waitForDiscoverCondition(t, svcB, func(s QQBotDiscoverStatus) bool { return s.State == QQBotDiscoverCompleted || s.State == QQBotDiscoverError }, "4014 fallback finish")
	if stB.State != QQBotDiscoverCompleted || stB.Error != "" {
		t.Fatalf("expected clean completed state without stale 4014 error, got %+v", stB)
	}
}

func TestQQBotDiscoverReplyRollbackAndEviction(t *testing.T) {
	store, kr, now := setupNotifyTest(t)
	ctx := context.Background()

	var (
		replyAttempts atomic.Int32
		serverRef     *httptest.Server
	)
	mux := http.NewServeMux()
	mux.HandleFunc("/app/getAppAccessToken", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"access_token":"tok-rb","expires_in":7200}`))
	})
	mux.HandleFunc("/gateway", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"url": "ws" + strings.TrimPrefix(serverRef.URL, "http") + "/ws"})
	})
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()
		_ = conn.Write(r.Context(), websocket.MessageText, []byte(`{"op":10,"d":{"heartbeat_interval":5000}}`))
		_, _, _ = conn.Read(r.Context())
		_ = conn.Write(r.Context(), websocket.MessageText, []byte(`{"op":0,"s":1,"t":"READY","d":{"user":{"username":"RB"}}}`))
		// First message triggers reply failure -> rollback; second message retries and succeeds.
		_ = conn.Write(r.Context(), websocket.MessageText, []byte(`{"op":0,"s":2,"t":"C2C_MESSAGE_CREATE","d":{"id":"m1","content":"first","author":{"user_openid":"RETRY_USER"}}}`))
		time.Sleep(150 * time.Millisecond)
		_ = conn.Write(r.Context(), websocket.MessageText, []byte(`{"op":0,"s":3,"t":"C2C_MESSAGE_CREATE","d":{"id":"m2","content":"second","author":{"user_openid":"RETRY_USER"}}}`))
		<-r.Context().Done()
	})
	mux.HandleFunc("/v2/users/", func(w http.ResponseWriter, _ *http.Request) {
		if replyAttempts.Add(1) == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"message":"temp error"}`))
			return
		}
		_, _ = w.Write([]byte(`{"id":"ok"}`))
	})
	serverRef = httptest.NewServer(mux)
	defer serverRef.Close()

	svc := NewService(store.DB, kr, WithHTTPClient(serverRef.Client()), WithClock(func() time.Time { return *now }))
	base := serverRef.URL
	if _, err := svc.StartQQBotDiscover(ctx, QQBotDiscoverRequest{AppID: "1", ClientSecret: "secret-rollback", APIBaseURL: &base}); err != nil {
		t.Fatalf("start rollback: %v", err)
	}
	waitForDiscoverCondition(t, svc, func(s QQBotDiscoverStatus) bool {
		return len(s.Targets) == 1 && s.Targets[0].Replied
	}, "reply retry succeeds after rollback")
	if replyAttempts.Load() != 2 {
		t.Fatalf("expected 2 reply attempts (1 fail + 1 retry), got %d", replyAttempts.Load())
	}
	svc.StopQQBotDiscover()

	// Verify eviction keeps repliedSet bounded and consistent with Targets.
	sess := &qqBotDiscoverSession{
		id:         "evict-test",
		status:     QQBotDiscoverStatus{State: QQBotDiscoverListening, Targets: []QQBotDiscoveredTarget{}},
		repliedSet: make(map[string]struct{}),
	}
	svc.qqDiscoverMu.Lock()
	svc.qqDiscover = sess
	svc.qqDiscoverMu.Unlock()
	for i := 0; i < qqBotDiscoverMaxTargets+5; i++ {
		svc.recordQQBotDiscoveredTarget(sess, qqParsedEvent{
			targetType: QQBotTargetC2C,
			targetID:   "U_" + strings.Repeat("0", 2) + string(rune('A'+i)),
			eventType:  "C2C_MESSAGE_CREATE",
			msgID:      "m",
			canReply:   true,
		}, true)
	}
	if len(sess.status.Targets) != qqBotDiscoverMaxTargets {
		t.Fatalf("expected Targets capped at %d, got %d", qqBotDiscoverMaxTargets, len(sess.status.Targets))
	}
	// Targets 0..19 entered repliedSet (replyCount hit cap 20); targets 20..24 evicted 0..4 and did not enter repliedSet.
	if len(sess.repliedSet) != qqBotDiscoverMaxTargets-5 {
		t.Fatalf("expected 15 entries in repliedSet after evicting 5 and respecting reply cap, got %d", len(sess.repliedSet))
	}
	if _, leaked := sess.repliedSet["c2c:U_00A"]; leaked {
		t.Fatalf("expected evicted target U_00A to be removed from repliedSet")
	}
}

func TestQQBotDiscoverCredentialChangeRetentionAndTokenGen(t *testing.T) {
	store, kr, now := setupNotifyTest(t)
	ctx := context.Background()

	// 1. In-flight token fetch started before clearQQTokenCache() must NOT repopulate cache.
	gate := make(chan struct{})
	entered := make(chan struct{})
	tokSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(entered)
		<-gate
		_, _ = w.Write([]byte(`{"access_token":"stale-inflight-tok","expires_in":7200}`))
	}))
	defer tokSrv.Close()

	svc := NewService(store.DB, kr, WithHTTPClient(tokSrv.Client()), WithClock(func() time.Time { return *now }))
	doneCh := make(chan error, 1)
	go func() {
		_, err := svc.getQQBotAccessToken(ctx, tokSrv.URL, "", "app1", "sec1", false, false)
		doneCh <- err
	}()
	<-entered
	svc.clearQQTokenCache()
	close(gate)
	if err := <-doneCh; err != nil {
		t.Fatalf("in-flight token fetch: %v", err)
	}
	svc.qqTokenCacheMu.Lock()
	cacheLen := len(svc.qqTokenCache)
	svc.qqTokenCacheMu.Unlock()
	if cacheLen != 0 {
		t.Fatalf("expected cleared token cache to stay empty after stale in-flight fetch, got %d entries", cacheLen)
	}

	// 2. Updating/clearing client_secret clears active discovery session & retained targets.
	var wsSrv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/app/getAppAccessToken", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"access_token":"tok-cred","expires_in":7200}`))
	})
	mux.HandleFunc("/gateway", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"url": "ws" + strings.TrimPrefix(wsSrv.URL, "http") + "/ws"})
	})
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()
		_ = conn.Write(r.Context(), websocket.MessageText, []byte(`{"op":10,"d":{"heartbeat_interval":5000}}`))
		_, _, _ = conn.Read(r.Context())
		_ = conn.Write(r.Context(), websocket.MessageText, []byte(`{"op":0,"s":1,"t":"READY","d":{"user":{"username":"CredBot"}}}`))
		_ = conn.Write(r.Context(), websocket.MessageText, []byte(`{"op":0,"s":2,"t":"C2C_MESSAGE_CREATE","d":{"id":"m1","content":"hi","author":{"user_openid":"CLEAR_ME"}}}`))
		<-r.Context().Done()
	})
	wsSrv = httptest.NewServer(mux)
	defer wsSrv.Close()

	svc2 := NewService(store.DB, kr, WithHTTPClient(wsSrv.Client()), WithClock(func() time.Time { return *now }))
	base := wsSrv.URL
	sec := "initial-secret"
	if _, err := svc2.UpdateQQBotConfig(ctx, UpdateQQBotConfigRequest{
		Enabled:      false,
		AppID:        "1020",
		ClientSecret: &sec,
		TargetType:   QQBotTargetC2C,
		APIBaseURL:   base,
	}); err != nil {
		t.Fatalf("save initial config: %v", err)
	}
	replyOff := false
	if _, err := svc2.StartQQBotDiscover(ctx, QQBotDiscoverRequest{ReplyInQQ: &replyOff}); err != nil {
		t.Fatalf("start discover: %v", err)
	}
	waitForDiscoverCondition(t, svc2, func(s QQBotDiscoverStatus) bool { return len(s.Targets) == 1 }, "target captured before secret clear")

	empty := ""
	if _, err := svc2.UpdateQQBotConfig(ctx, UpdateQQBotConfigRequest{
		Enabled:      false,
		AppID:        "1020",
		ClientSecret: &empty,
		TargetType:   QQBotTargetC2C,
		APIBaseURL:   base,
	}); err != nil {
		t.Fatalf("clear secret: %v", err)
	}
	if st := svc2.GetQQBotDiscoverStatus(); st.State != QQBotDiscoverIdle || len(st.Targets) != 0 {
		t.Fatalf("expected discovery session cleared after secret clear, got %+v", st)
	}

	// 3. Retained completed targets auto-expire after qqBotDiscoverRetentionTTL.
	if _, err := svc2.StartQQBotDiscover(ctx, QQBotDiscoverRequest{AppID: "1020", ClientSecret: "temp-sec", APIBaseURL: &base, ReplyInQQ: &replyOff}); err != nil {
		t.Fatalf("start discover for retention: %v", err)
	}
	waitForDiscoverCondition(t, svc2, func(s QQBotDiscoverStatus) bool { return len(s.Targets) == 1 }, "target captured for retention")
	svc2.StopQQBotDiscover()
	if len(svc2.GetQQBotDiscoverStatus().Targets) != 1 {
		t.Fatalf("expected target retained immediately after stop")
	}
	*now = now.Add(qqBotDiscoverDefaultTTL + qqBotDiscoverRetentionTTL + time.Second)
	if st := svc2.GetQQBotDiscoverStatus(); st.State != QQBotDiscoverIdle || len(st.Targets) != 0 {
		t.Fatalf("expected retained targets auto-cleared past retention TTL, got %+v", st)
	}
}
