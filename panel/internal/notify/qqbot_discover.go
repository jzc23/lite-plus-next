package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/coder/websocket"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
	"github.com/lite-plus/lite-plus-next/shared/netguard"
)

const (
	qqBotDiscoverDefaultTTL   = 120 * time.Second
	qqBotDiscoverRetentionTTL = 10 * time.Minute
	qqBotDiscoverMaxTargets   = 20
	qqBotDiscoverMaxReplies   = 20
	qqBotDiscoverReplyConcLimit = 4
	qqBotDiscoverStopWait     = 3 * time.Second

	// Official QQ Bot WebSocket Gateway opcodes.
	qqWSOpDispatch        = 0
	qqWSOpHeartbeat       = 1
	qqWSOpIdentify        = 2
	qqWSOpReconnect       = 7
	qqWSOpInvalidSession  = 9
	qqWSOpHello           = 10
	qqWSOpHeartbeatACK    = 11

	// Official QQ Bot Gateway intent bitmasks.
	qqIntentGroupAndC2C = 1 << 25 // C2C_MESSAGE_CREATE, FRIEND_ADD, GROUP_AT_MESSAGE_CREATE, GROUP_ADD_ROBOT
	qqIntentPublicGuild = 1 << 30 // AT_MESSAGE_CREATE

	qqWSCloseInvalidIntent    websocket.StatusCode = 4013
	qqWSCloseDisallowedIntent websocket.StatusCode = 4014
	qqWSCloseAuthFailed       websocket.StatusCode = 4004
)

var reQQMentionTag = regexp.MustCompile(`<@!?\d+>`)
// Discovery session states.
const (
	QQBotDiscoverIdle       = "idle"
	QQBotDiscoverConnecting = "connecting"
	QQBotDiscoverListening  = "listening"
	QQBotDiscoverCompleted  = "completed"
	QQBotDiscoverError      = "error"
)

// QQBotDiscoverRequest starts a temporary WebSocket Gateway session to capture incoming
// QQ user/group/channel IDs without requiring target_id to be known beforehand.
type QQBotDiscoverRequest struct {
	AppID        string  `json:"app_id,omitempty"`
	ClientSecret string  `json:"client_secret,omitempty"`
	TargetType   string  `json:"target_type,omitempty"` // optional hint: "c2c" | "group" | "channel"
	APIBaseURL   *string `json:"api_base_url,omitempty"`
	TokenURL     *string `json:"token_url,omitempty"`
	ReplyInQQ    *bool   `json:"reply_in_qq,omitempty"` // default true: send best-effort passive reply with detected ID
}

// QQBotDiscoveredTarget represents a single chat target captured from a QQ Bot Gateway event.
type QQBotDiscoveredTarget struct {
	TargetType     string `json:"target_type"` // "c2c" | "group" | "channel"
	TargetID       string `json:"target_id"`
	EventType      string `json:"event_type"`
	SenderName     string `json:"sender_name,omitempty"`
	GuildID        string `json:"guild_id,omitempty"`
	MessagePreview string `json:"message_preview,omitempty"`
	Replied        bool   `json:"replied"`
	SeenAt         string `json:"seen_at"`
}

// QQBotDiscoverStatus is the ephemeral snapshot returned by discovery status endpoints.
type QQBotDiscoverStatus struct {
	State         string                  `json:"state"`
	SessionID     string                  `json:"session_id,omitempty"`
	BotName       string                  `json:"bot_name,omitempty"`
	TargetHint    string                  `json:"target_hint,omitempty"`
	ActiveIntents int                     `json:"active_intents,omitempty"`
	Error         string                  `json:"error,omitempty"`
	StartedAt     string                  `json:"started_at,omitempty"`
	ExpiresAt     string                  `json:"expires_at,omitempty"`
	Targets       []QQBotDiscoveredTarget `json:"targets"`
}

type qqBotDiscoverSession struct {
	id         string
	cancel     context.CancelFunc
	done       chan struct{}
	status     QQBotDiscoverStatus
	repliedSet map[string]struct{}
	replyCount int
}

type qqDiscoverCredentials struct {
	appID        string
	clientSecret string
	apiBaseURL   string
	tokenURL     string
	targetHint   string
	replyInQQ    bool
}

type qqGatewayEnvelope struct {
	Op int             `json:"op"`
	S  *int64          `json:"s,omitempty"`
	T  string          `json:"t,omitempty"`
	D  json.RawMessage `json:"d,omitempty"`
}

type qqParsedEvent struct {
	targetType     string
	targetID       string
	eventType      string
	msgID          string
	senderName     string
	guildID        string
	messagePreview string
	canReply       bool
}

// GetQQBotDiscoverStatus returns the current ephemeral discovery session state.
// Retained targets are automatically cleared after qqBotDiscoverRetentionTTL past expiry.
func (s *Service) GetQQBotDiscoverStatus() QQBotDiscoverStatus {
	s.qqDiscoverMu.Lock()
	defer s.qqDiscoverMu.Unlock()
	if s.qqDiscover == nil {
		return QQBotDiscoverStatus{
			State:   QQBotDiscoverIdle,
			Targets: []QQBotDiscoveredTarget{},
		}
	}
	sess := s.qqDiscover
	if sess.status.State != QQBotDiscoverConnecting && sess.status.State != QQBotDiscoverListening && sess.status.ExpiresAt != "" {
		if exp, err := db.ParseUTC(sess.status.ExpiresAt); err == nil && s.now().UTC().After(exp.Add(qqBotDiscoverRetentionTTL)) {
			s.qqDiscover = nil
			return QQBotDiscoverStatus{
				State:   QQBotDiscoverIdle,
				Targets: []QQBotDiscoveredTarget{},
			}
		}
	}
	return cloneQQBotDiscoverStatus(sess.status)
}

// ClearQQBotDiscover stops any active discovery session and clears all retained targets from memory.
func (s *Service) ClearQQBotDiscover() QQBotDiscoverStatus {
	s.qqDiscoverMu.Lock()
	sess := s.qqDiscover
	s.qqDiscover = nil
	if sess != nil && sess.cancel != nil {
		sess.cancel()
	}
	s.qqDiscoverMu.Unlock()
	return QQBotDiscoverStatus{
		State:   QQBotDiscoverIdle,
		Targets: []QQBotDiscoveredTarget{},
	}
}

// StopQQBotDiscover cancels the active discovery session (if any) and waits briefly for cleanup.
func (s *Service) StopQQBotDiscover() QQBotDiscoverStatus {
	s.qqDiscoverMu.Lock()
	sess := s.qqDiscover
	if sess != nil && (sess.status.State == QQBotDiscoverConnecting || sess.status.State == QQBotDiscoverListening) {
		sess.cancel()
		if len(sess.status.Targets) > 0 {
			sess.status.State = QQBotDiscoverCompleted
		} else {
			sess.status.State = QQBotDiscoverIdle
		}
		sess.status.Error = ""
	}
	var out QQBotDiscoverStatus
	var done chan struct{}
	if sess == nil {
		out = QQBotDiscoverStatus{
			State:   QQBotDiscoverIdle,
			Targets: []QQBotDiscoveredTarget{},
		}
	} else {
		out = cloneQQBotDiscoverStatus(sess.status)
		done = sess.done
	}
	s.qqDiscoverMu.Unlock()
	if done != nil {
		select {
		case <-done:
		case <-time.After(qqBotDiscoverStopWait):
		}
	}
	return out
}

// StartQQBotDiscover validates credentials and launches a bounded WebSocket Gateway listener
// to capture user_openid, group_openid, or channel_id from incoming QQ events.
func (s *Service) StartQQBotDiscover(ctx context.Context, req QQBotDiscoverRequest) (QQBotDiscoverStatus, error) {
	creds, err := s.resolveQQDiscoverCredentials(ctx, req)
	if err != nil {
		return QQBotDiscoverStatus{}, err
	}

	ttl := s.qqDiscoverTTL
	if ttl <= 0 {
		ttl = qqBotDiscoverDefaultTTL
	}

	// Verify credentials & resolve WebSocket Gateway URL synchronously so auth/network
	// problems surface immediately in the start response.
	accessToken, err := s.getQQBotAccessToken(ctx, creds.apiBaseURL, creds.tokenURL, creds.appID, creds.clientSecret, false, true)
	if err != nil {
		return QQBotDiscoverStatus{}, apierr.BadRequest(apierr.CodeValidationFailed, "获取 QQ 机器人 AccessToken 失败: "+redactSecretErr(err, creds.clientSecret).Error())
	}
	wsURL, err := s.fetchQQBotGatewayURL(ctx, creds.apiBaseURL, accessToken, creds.clientSecret)
	if err != nil {
		return QQBotDiscoverStatus{}, apierr.BadRequest(apierr.CodeValidationFailed, "获取 QQ 机器人 WebSocket 网关失败: "+redactSecretErr(err, creds.clientSecret, accessToken).Error())
	}
	if err := s.validateQQGatewayURL(ctx, wsURL); err != nil {
		return QQBotDiscoverStatus{}, apierr.BadRequest(apierr.CodeValidationFailed, "WebSocket 网关地址被安全策略拒绝: "+redactSecretErr(err, creds.clientSecret, accessToken).Error())
	}

	// Cancel any existing session and wait briefly for it to close before opening a new
	// shard [0,1] connection so old and new WebSocket sessions do not kick each other.
	s.qqDiscoverMu.Lock()
	oldSess := s.qqDiscover
	if oldSess != nil && oldSess.cancel != nil {
		oldSess.cancel()
	}
	s.qqDiscoverMu.Unlock()

	if oldSess != nil && oldSess.done != nil {
		select {
		case <-oldSess.done:
		case <-time.After(qqBotDiscoverStopWait):
			return QQBotDiscoverStatus{}, apierr.New(http.StatusConflict, apierr.CodeConflict, "旧监听会话正在关闭中，请稍候重试")
		}
	}

	now := s.now().UTC()
	sessCtx, cancel := context.WithTimeout(context.Background(), ttl)

	s.qqDiscoverMu.Lock()
	// If another Start raced while we waited, cancel it cleanly before replacing.
	if s.qqDiscover != nil && s.qqDiscover != oldSess && s.qqDiscover.cancel != nil {
		s.qqDiscover.cancel()
	}
	s.qqDiscoverSeq++
	sessID := fmt.Sprintf("qqd-%d", s.qqDiscoverSeq)
	sess := &qqBotDiscoverSession{
		id:     sessID,
		cancel: cancel,
		done:   make(chan struct{}),
		status: QQBotDiscoverStatus{
			State:      QQBotDiscoverConnecting,
			SessionID:  sessID,
			TargetHint: creds.targetHint,
			StartedAt:  db.FormatUTC(now),
			ExpiresAt:  db.FormatUTC(now.Add(ttl)),
			Targets:    []QQBotDiscoveredTarget{},
		},
		repliedSet: make(map[string]struct{}),
	}
	s.qqDiscover = sess
	out := cloneQQBotDiscoverStatus(sess.status)
	s.qqDiscoverMu.Unlock()

	go s.runQQBotDiscoverLoop(sessCtx, sess, wsURL, accessToken, creds)
	return out, nil
}

func (s *Service) resolveQQDiscoverCredentials(ctx context.Context, req QQBotDiscoverRequest) (qqDiscoverCredentials, error) {
	st, err := s.loadStoredQQBotConfig(ctx)
	if err != nil {
		return qqDiscoverCredentials{}, err
	}

	appID := strings.TrimSpace(req.AppID)
	if appID == "" {
		appID = st.cfg.AppID
	}
	if appID == "" {
		return qqDiscoverCredentials{}, apierr.BadRequest(apierr.CodeValidationFailed, "请先填写 AppID").WithField("app_id")
	}

	clientSecret := strings.TrimSpace(req.ClientSecret)
	if clientSecret == "" {
		if st.clientSecretEnc == "" {
			return qqDiscoverCredentials{}, apierr.BadRequest(apierr.CodeValidationFailed, "请先填写 ClientSecret").WithField("client_secret")
		}
		if s.keys == nil {
			return qqDiscoverCredentials{}, apierr.Internal("keyring is not configured")
		}
		raw, decErr := s.keys.Decrypt(crypto.PurposeQQBotSecret, st.clientSecretEnc, []byte(qqBotSecretAAD))
		if decErr != nil {
			return qqDiscoverCredentials{}, apierr.BadRequest(apierr.CodeValidationFailed, "已保存的 ClientSecret 无法解密，请重新输入")
		}
		clientSecret = strings.TrimSpace(string(raw))
		clear(raw)
		if clientSecret == "" {
			return qqDiscoverCredentials{}, apierr.BadRequest(apierr.CodeValidationFailed, "请先填写 ClientSecret").WithField("client_secret")
		}
	}

	targetHint := strings.TrimSpace(req.TargetType)
	if targetHint == "" {
		targetHint = st.cfg.TargetType
	}
	if targetHint != "" && !isValidQQBotTargetType(targetHint) {
		return qqDiscoverCredentials{}, apierr.BadRequest(apierr.CodeValidationFailed, "invalid target_type").
			WithField("target_type").
			WithAllowedValues(ValidQQBotTargetTypes()...)
	}

	apiBase := st.cfg.APIBaseURL
	if req.APIBaseURL != nil {
		apiBase = strings.TrimRight(strings.TrimSpace(*req.APIBaseURL), "/")
	}
	if apiBase == "" {
		apiBase = DefaultQQBotAPIBase
	}
	if err := s.validateAPIBaseURL(ctx, apiBase); err != nil {
		return qqDiscoverCredentials{}, err
	}

	tokenURL := st.cfg.TokenURL
	if req.TokenURL != nil {
		tokenURL = strings.TrimSpace(*req.TokenURL)
	}
	if tokenURL != "" {
		if err := s.validateAPIBaseURL(ctx, tokenURL); err != nil {
			return qqDiscoverCredentials{}, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("token_url rejected: %v", err)).
				WithField("token_url")
		}
	}

	replyInQQ := true
	if req.ReplyInQQ != nil {
		replyInQQ = *req.ReplyInQQ
	}

	return qqDiscoverCredentials{
		appID:        appID,
		clientSecret: clientSecret,
		apiBaseURL:   apiBase,
		tokenURL:     tokenURL,
		targetHint:   targetHint,
		replyInQQ:    replyInQQ,
	}, nil
}

func (s *Service) fetchQQBotGatewayURL(ctx context.Context, apiBase, accessToken, clientSecret string) (string, error) {
	base := strings.TrimRight(strings.TrimSpace(apiBase), "/")
	if base == "" {
		base = DefaultQQBotAPIBase
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/gateway", nil)
	if err != nil {
		return "", redactSecretErr(err, clientSecret, accessToken)
	}
	req.Header.Set("Authorization", "QQBot "+accessToken)

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return "", redactSecretErr(err, clientSecret, accessToken)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))

	var parsed struct {
		URL     string `json:"url"`
		Code    int    `json:"code"`
		ErrCode int    `json:"err_code"`
		Message string `json:"message"`
	}
	_ = json.Unmarshal(body, &parsed)
	bizCode := parsed.ErrCode
	if bizCode == 0 {
		bizCode = parsed.Code
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || bizCode != 0 {
		msg := strings.TrimSpace(parsed.Message)
		if msg == "" {
			msg = string(body)
		}
		return "", fmt.Errorf("status %d (code=%d): %s", resp.StatusCode, bizCode, truncateSecretText(msg, clientSecret, accessToken))
	}
	wsURL := strings.TrimSpace(parsed.URL)
	if wsURL == "" {
		return "", errors.New("gateway response returned empty url")
	}
	return wsURL, nil
}

func (s *Service) validateQQGatewayURL(ctx context.Context, raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("parse gateway url: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	allowWS := s.customHTTPClient && s.resolver == nil
	if allowWS {
		if scheme != "wss" && scheme != "ws" {
			return fmt.Errorf("unsupported gateway scheme %q", u.Scheme)
		}
	} else if scheme != "wss" {
		return fmt.Errorf("gateway url scheme must be wss (got %q)", u.Scheme)
	}
	if u.Opaque != "" {
		return errors.New("opaque gateway url is not allowed")
	}
	if u.Host == "" || u.Hostname() == "" {
		return errors.New("gateway url host is required")
	}
	if u.User != nil {
		return errors.New("gateway url userinfo is not allowed")
	}
	if strings.Contains(u.Hostname(), "%") {
		return fmt.Errorf("zone-scoped gateway host %q is not allowed", u.Hostname())
	}
	if !allowWS {
		if _, err := netguard.ResolveAllowedIPs(ctx, u.Hostname(), s.resolver); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) newQQGatewayHTTPClient() (*http.Client, func()) {
	if s.customHTTPClient && s.resolver == nil && s.httpClient != nil {
		return &http.Client{
			Timeout:   15 * time.Second,
			Transport: s.httpClient.Transport,
		}, func() {}
	}
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	transport := &http.Transport{
		Proxy:               nil,
		DialContext:         netguard.DialValidatedContext(dialer, s.resolver),
		TLSHandshakeTimeout: 10 * time.Second,
	}
	client := &http.Client{
		Timeout:   15 * time.Second,
		Transport: transport,
	}
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) > 3 {
			return errors.New("stopped after 3 redirects")
		}
		if req.URL.Opaque != "" {
			return errors.New("gateway redirect rejected: opaque url is not allowed")
		}
		if req.URL.User != nil {
			return errors.New("gateway redirect rejected: userinfo is not allowed")
		}
		scheme := strings.ToLower(req.URL.Scheme)
		if scheme != "wss" && scheme != "https" {
			return fmt.Errorf("gateway redirect rejected: scheme %q is not allowed", req.URL.Scheme)
		}
		if _, err := netguard.ResolveAllowedIPs(req.Context(), req.URL.Hostname(), s.resolver); err != nil {
			return fmt.Errorf("gateway redirect rejected: %w", err)
		}
		return nil
	}
	return client, transport.CloseIdleConnections
}

func buildQQIntentCandidates(targetHint string) []int {
	combined := qqIntentGroupAndC2C | qqIntentPublicGuild
	if targetHint == QQBotTargetChannel {
		return []int{combined, qqIntentPublicGuild, qqIntentGroupAndC2C}
	}
	return []int{combined, qqIntentGroupAndC2C, qqIntentPublicGuild}
}

func (s *Service) runQQBotDiscoverLoop(ctx context.Context, sess *qqBotDiscoverSession, wsURL, accessToken string, creds qqDiscoverCredentials) {
	defer func() {
		sess.cancel()
		close(sess.done)
	}()

	candidates := buildQQIntentCandidates(creds.targetHint)
	var (
		lastErr       error
		lastCloseCode websocket.StatusCode
		reconnects    int
	)

	for i := 0; i < len(candidates); i++ {
		if ctx.Err() != nil {
			s.finishQQBotDiscover(sess, "")
			return
		}
		// Reset per-attempt error state so a fallback success never reports an earlier error.
		lastErr = nil
		lastCloseCode = 0

		intents := candidates[i]
		closeCode, connErr := s.runQQBotGatewayOnce(ctx, sess, wsURL, accessToken, intents, creds)
		if ctx.Err() != nil {
			s.finishQQBotDiscover(sess, "")
			return
		}
		if closeCode == qqWSCloseDisallowedIntent || closeCode == qqWSCloseInvalidIntent {
			lastCloseCode = closeCode
			lastErr = fmt.Errorf("QQ 网关拒绝事件订阅权限 (code=%d)", closeCode)
			// Try narrower intent bitmasks before failing.
			continue
		}
		if closeCode == qqWSCloseAuthFailed {
			s.finishQQBotDiscover(sess, "QQ 网关鉴权失败 (code=4004)，请检查 AppID 与 ClientSecret 是否正确")
			return
		}
		if errors.Is(connErr, errQQReconnectRequested) {
			if reconnects < 2 {
				reconnects++
				i-- // retry the same intent mask
				if !sleepContext(ctx, 500*time.Millisecond) {
					s.finishQQBotDiscover(sess, "")
					return
				}
				continue
			}
			lastErr = errors.New("QQ 网关多次要求重连，请稍后重新点击「自动获取聊天 ID」")
			break
		}
		if closeCode == websocket.StatusNormalClosure || closeCode == websocket.StatusGoingAway {
			break
		}
		if connErr != nil {
			lastCloseCode = closeCode
			lastErr = redactSecretErr(connErr, creds.clientSecret, accessToken)
		}
		break
	}

	if lastErr != nil {
		msg := lastErr.Error()
		switch lastCloseCode {
		case qqWSCloseDisallowedIntent:
			msg = "QQ 开放平台拒绝事件订阅（code=4014）：请确认机器人已开启单聊/群聊或频道消息事件权限"
		case qqWSCloseInvalidIntent:
			msg = "QQ 开放平台认为事件订阅参数无效（code=4013）：请检查机器人能力配置"
		}
		s.finishQQBotDiscover(sess, msg)
		return
	}
	s.finishQQBotDiscover(sess, "")
}

var errQQReconnectRequested = errors.New("qq gateway requested reconnect")

func (s *Service) runQQBotGatewayOnce(ctx context.Context, sess *qqBotDiscoverSession, wsURL, accessToken string, intents int, creds qqDiscoverCredentials) (websocket.StatusCode, error) {
	connCtx, connCancel := context.WithCancel(ctx)
	defer connCancel()

	wsHTTPClient, closeIdle := s.newQQGatewayHTTPClient()
	defer closeIdle()

	conn, _, err := websocket.Dial(connCtx, wsURL, &websocket.DialOptions{
		HTTPClient: wsHTTPClient,
	})
	if err != nil {
		return 0, fmt.Errorf("connect gateway: %w", err)
	}
	conn.SetReadLimit(2 << 20)

	var (
		writeMu    sync.Mutex
		lastSeq    atomic.Int64
		hasSeq     atomic.Bool
		hbWG       sync.WaitGroup
		replyWG    sync.WaitGroup
		replySem   = make(chan struct{}, qqBotDiscoverReplyConcLimit)
		hbStarted  bool
		identified bool
	)
	// Defer order is LIFO: cancel ctx and CloseNow() run before Wait() so blocked writes/replies abort promptly.
	defer replyWG.Wait()
	defer hbWG.Wait()
	defer conn.CloseNow()
	defer connCancel()

	sendJSON := func(v any) error {
		raw, mErr := json.Marshal(v)
		if mErr != nil {
			return mErr
		}
		writeMu.Lock()
		defer writeMu.Unlock()
		wCtx, wCancel := context.WithTimeout(connCtx, 5*time.Second)
		defer wCancel()
		return conn.Write(wCtx, websocket.MessageText, raw)
	}

	sendHeartbeat := func() error {
		var seq any
		if hasSeq.Load() {
			seq = lastSeq.Load()
		}
		return sendJSON(map[string]any{
			"op": qqWSOpHeartbeat,
			"d":  seq,
		})
	}

	for {
		_, data, readErr := conn.Read(connCtx)
		if readErr != nil {
			if ctx.Err() != nil {
				return 0, ctx.Err()
			}
			var closeErr websocket.CloseError
			if errors.As(readErr, &closeErr) {
				return closeErr.Code, fmt.Errorf("gateway closed (%d): %s", closeErr.Code, closeErr.Reason)
			}
			return 0, readErr
		}

		var env qqGatewayEnvelope
		if err := json.Unmarshal(data, &env); err != nil {
			continue
		}
		if env.S != nil {
			lastSeq.Store(*env.S)
			hasSeq.Store(true)
		}

		switch env.Op {
		case qqWSOpHello:
			var hello struct {
				HeartbeatInterval int `json:"heartbeat_interval"`
			}
			_ = json.Unmarshal(env.D, &hello)
			interval := time.Duration(hello.HeartbeatInterval) * time.Millisecond
			if interval <= 0 {
				interval = 30 * time.Second
			} else if interval > 60*time.Second {
				interval = 60 * time.Second
			} else if interval < 500*time.Millisecond {
				interval = 500 * time.Millisecond
			}
			if !hbStarted {
				hbStarted = true
				hbWG.Add(1)
				go func() {
					defer hbWG.Done()
					ticker := time.NewTicker(interval)
					defer ticker.Stop()
					for {
						select {
						case <-connCtx.Done():
							return
						case <-ticker.C:
							if err := sendHeartbeat(); err != nil {
								return
							}
						}
					}
				}()
			}
			if !identified {
				identified = true
				identifyPayload := map[string]any{
					"op": qqWSOpIdentify,
					"d": map[string]any{
						"token":   "QQBot " + accessToken,
						"intents": intents,
						"shard":   []int{0, 1},
					},
				}
				if err := sendJSON(identifyPayload); err != nil {
					return 0, fmt.Errorf("send identify: %w", err)
				}
			}

		case qqWSOpHeartbeat:
			_ = sendHeartbeat()

		case qqWSOpHeartbeatACK:
			// Keepalive acknowledged.

		case qqWSOpReconnect:
			return 0, errQQReconnectRequested

		case qqWSOpInvalidSession:
			return 0, errors.New("QQ 网关会话无效 (op=9)，请检查 AppID/ClientSecret 及事件订阅权限")

		case qqWSOpDispatch:
			if env.T == "READY" {
				var ready struct {
					User struct {
						Username string `json:"username"`
					} `json:"user"`
				}
				_ = json.Unmarshal(env.D, &ready)
				s.markQQBotDiscoverListening(sess, strings.TrimSpace(ready.User.Username), intents)
				continue
			}

			ev, ok := parseQQDiscoverEvent(env.T, env.D)
			if !ok {
				continue
			}
			// Mark listening if a server skipped READY or sent dispatch right away.
			s.markQQBotDiscoverListening(sess, "", intents)
			shouldReply := s.recordQQBotDiscoveredTarget(sess, ev, creds.replyInQQ)
			if shouldReply {
				select {
				case replySem <- struct{}{}:
					replyWG.Add(1)
					go func(e qqParsedEvent) {
						defer replyWG.Done()
						defer func() { <-replySem }()
						rCtx, rCancel := context.WithTimeout(connCtx, 8*time.Second)
						defer rCancel()
						if err := s.sendQQBotDiscoveryReply(rCtx, creds.apiBaseURL, accessToken, creds.clientSecret, e); err != nil {
							slog.Warn("qqbot discovery passive reply failed",
								"target_type", e.targetType,
								"err", redactSecretErr(err, creds.clientSecret, accessToken),
							)
							s.releaseQQBotTargetReply(sess, e.targetType, e.targetID)
							return
						}
						s.markQQBotTargetReplied(sess, e.targetType, e.targetID)
					}(ev)
				default:
					// Passive reply concurrency cap reached; allow future retry.
					s.releaseQQBotTargetReply(sess, ev.targetType, ev.targetID)
				}
			}
		}
	}
}

func isSafeDiscoveredTargetID(id string) bool {
	if id == "" || id == "." || id == ".." {
		return false
	}
	return validateQQBotTargetID(id) == nil
}

func parseQQDiscoverEvent(eventType string, raw json.RawMessage) (qqParsedEvent, bool) {
	var ev qqParsedEvent
	switch eventType {
	case "C2C_MESSAGE_CREATE":
		var d struct {
			ID      string `json:"id"`
			Content string `json:"content"`
			Author  struct {
				UserOpenID string `json:"user_openid"`
				ID         string `json:"id"`
			} `json:"author"`
		}
		if err := json.Unmarshal(raw, &d); err != nil {
			return qqParsedEvent{}, false
		}
		tid := strings.TrimSpace(d.Author.UserOpenID)
		if tid == "" {
			tid = strings.TrimSpace(d.Author.ID)
		}
		ev = qqParsedEvent{
			targetType:     QQBotTargetC2C,
			targetID:       tid,
			eventType:      eventType,
			msgID:          strings.TrimSpace(d.ID),
			messagePreview: cleanDiscoverPreview(d.Content),
			canReply:       strings.TrimSpace(d.ID) != "",
		}

	case "FRIEND_ADD":
		var d struct {
			OpenID string `json:"openid"`
			Author struct {
				UserOpenID string `json:"user_openid"`
			} `json:"author"`
		}
		if err := json.Unmarshal(raw, &d); err != nil {
			return qqParsedEvent{}, false
		}
		tid := strings.TrimSpace(d.OpenID)
		if tid == "" {
			tid = strings.TrimSpace(d.Author.UserOpenID)
		}
		ev = qqParsedEvent{
			targetType:     QQBotTargetC2C,
			targetID:       tid,
			eventType:      eventType,
			messagePreview: "已添加机器人好友",
			canReply:       false,
		}

	case "GROUP_AT_MESSAGE_CREATE", "GROUP_MESSAGE_CREATE":
		var d struct {
			ID          string `json:"id"`
			Content     string `json:"content"`
			GroupOpenID string `json:"group_openid"`
			Author      struct {
				MemberOpenID string `json:"member_openid"`
			} `json:"author"`
		}
		if err := json.Unmarshal(raw, &d); err != nil {
			return qqParsedEvent{}, false
		}
		ev = qqParsedEvent{
			targetType:     QQBotTargetGroup,
			targetID:       strings.TrimSpace(d.GroupOpenID),
			eventType:      eventType,
			msgID:          strings.TrimSpace(d.ID),
			messagePreview: cleanDiscoverPreview(d.Content),
			canReply:       strings.TrimSpace(d.ID) != "",
		}

	case "GROUP_ADD_ROBOT":
		var d struct {
			GroupOpenID string `json:"group_openid"`
		}
		if err := json.Unmarshal(raw, &d); err != nil {
			return qqParsedEvent{}, false
		}
		ev = qqParsedEvent{
			targetType:     QQBotTargetGroup,
			targetID:       strings.TrimSpace(d.GroupOpenID),
			eventType:      eventType,
			messagePreview: "已将机器人拉入群聊",
			canReply:       false,
		}

	case "AT_MESSAGE_CREATE", "MESSAGE_CREATE":
		var d struct {
			ID        string `json:"id"`
			ChannelID string `json:"channel_id"`
			GuildID   string `json:"guild_id"`
			Content   string `json:"content"`
			Author    struct {
				Username string `json:"username"`
			} `json:"author"`
		}
		if err := json.Unmarshal(raw, &d); err != nil {
			return qqParsedEvent{}, false
		}
		ev = qqParsedEvent{
			targetType:     QQBotTargetChannel,
			targetID:       strings.TrimSpace(d.ChannelID),
			eventType:      eventType,
			msgID:          strings.TrimSpace(d.ID),
			guildID:        strings.TrimSpace(d.GuildID),
			senderName:     cleanDiscoverText(d.Author.Username, 40),
			messagePreview: cleanDiscoverPreview(d.Content),
			canReply:       strings.TrimSpace(d.ID) != "",
		}

	default:
		return qqParsedEvent{}, false
	}
	if !isSafeDiscoveredTargetID(ev.targetID) {
		return qqParsedEvent{}, false
	}
	return ev, true
}

func (s *Service) sendQQBotDiscoveryReply(ctx context.Context, apiBase, accessToken, clientSecret string, ev qqParsedEvent) error {
	base := strings.TrimRight(strings.TrimSpace(apiBase), "/")
	if base == "" {
		base = DefaultQQBotAPIBase
	}
	escapedTarget := url.PathEscape(ev.targetID)

	var label string
	var endpoint string
	var payload map[string]any

	switch ev.targetType {
	case QQBotTargetGroup:
		label = "群 OpenID (group)"
		endpoint = base + "/v2/groups/" + escapedTarget + "/messages"
		payload = map[string]any{
			"content":  fmt.Sprintf("已获取当前%s：\n%s\n请返回 Lite-Plus Next 面板点击「填入此 ID」。", label, ev.targetID),
			"msg_type": 0,
			"msg_id":   ev.msgID,
			"msg_seq":  1,
		}
	case QQBotTargetChannel:
		label = "子频道 Channel ID (channel)"
		endpoint = base + "/channels/" + escapedTarget + "/messages"
		payload = map[string]any{
			"content": fmt.Sprintf("已获取当前%s：\n%s\n请返回 Lite-Plus Next 面板点击「填入此 ID」。", label, ev.targetID),
			"msg_id":  ev.msgID,
		}
	default:
		label = "用户 OpenID (c2c)"
		endpoint = base + "/v2/users/" + escapedTarget + "/messages"
		payload = map[string]any{
			"content":  fmt.Sprintf("已获取当前%s：\n%s\n请返回 Lite-Plus Next 面板点击「填入此 ID」。", label, ev.targetID),
			"msg_type": 0,
			"msg_id":   ev.msgID,
			"msg_seq":  1,
		}
	}

	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return redactSecretErr(err, clientSecret, accessToken)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "QQBot "+accessToken)

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return redactSecretErr(err, clientSecret, accessToken)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))

	var qqResp struct {
		Code    int    `json:"code"`
		ErrCode int    `json:"err_code"`
		Message string `json:"message"`
	}
	_ = json.Unmarshal(body, &qqResp)
	bizCode := qqResp.ErrCode
	if bizCode == 0 {
		bizCode = qqResp.Code
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || bizCode != 0 {
		return fmt.Errorf("reply status %d (code=%d): %s", resp.StatusCode, bizCode, truncateSecretText(string(body), clientSecret, accessToken))
	}
	return nil
}

func (s *Service) markQQBotDiscoverListening(sess *qqBotDiscoverSession, botName string, intents int) {
	s.qqDiscoverMu.Lock()
	defer s.qqDiscoverMu.Unlock()
	if s.qqDiscover != sess {
		return
	}
	if sess.status.State == QQBotDiscoverConnecting {
		sess.status.State = QQBotDiscoverListening
	}
	if botName != "" {
		sess.status.BotName = cleanDiscoverText(botName, 64)
	}
	if intents != 0 {
		sess.status.ActiveIntents = intents
	}
}

func (s *Service) recordQQBotDiscoveredTarget(sess *qqBotDiscoverSession, ev qqParsedEvent, replyInQQ bool) bool {
	s.qqDiscoverMu.Lock()
	defer s.qqDiscoverMu.Unlock()
	if s.qqDiscover != sess {
		return false
	}
	key := ev.targetType + ":" + ev.targetID
	nowStr := db.FormatUTC(s.now().UTC())

	alreadyReplied := false
	existingIdx := -1
	for i, t := range sess.status.Targets {
		if t.TargetType == ev.targetType && t.TargetID == ev.targetID {
			existingIdx = i
			alreadyReplied = t.Replied
			break
		}
	}

	item := QQBotDiscoveredTarget{
		TargetType:     ev.targetType,
		TargetID:       ev.targetID,
		EventType:      ev.eventType,
		SenderName:     ev.senderName,
		GuildID:        ev.guildID,
		MessagePreview: ev.messagePreview,
		Replied:        alreadyReplied,
		SeenAt:         nowStr,
	}
	if existingIdx >= 0 {
		sess.status.Targets = append(sess.status.Targets[:existingIdx], sess.status.Targets[existingIdx+1:]...)
	}
	sess.status.Targets = append([]QQBotDiscoveredTarget{item}, sess.status.Targets...)
	if len(sess.status.Targets) > qqBotDiscoverMaxTargets {
		// Evict oldest targets and drop their repliedSet entries so state stays bounded and consistent.
		for _, evicted := range sess.status.Targets[qqBotDiscoverMaxTargets:] {
			delete(sess.repliedSet, evicted.TargetType+":"+evicted.TargetID)
		}
		sess.status.Targets = sess.status.Targets[:qqBotDiscoverMaxTargets]
	}

	if !replyInQQ || !ev.canReply {
		return false
	}
	if sess.replyCount >= qqBotDiscoverMaxReplies {
		return false
	}
	if _, seen := sess.repliedSet[key]; seen {
		return false
	}
	sess.repliedSet[key] = struct{}{}
	sess.replyCount++
	return true
}

func (s *Service) releaseQQBotTargetReply(sess *qqBotDiscoverSession, targetType, targetID string) {
	s.qqDiscoverMu.Lock()
	defer s.qqDiscoverMu.Unlock()
	if s.qqDiscover != sess {
		return
	}
	key := targetType + ":" + targetID
	if _, ok := sess.repliedSet[key]; ok {
		delete(sess.repliedSet, key)
		if sess.replyCount > 0 {
			sess.replyCount--
		}
	}
}

func (s *Service) markQQBotTargetReplied(sess *qqBotDiscoverSession, targetType, targetID string) {
	s.qqDiscoverMu.Lock()
	defer s.qqDiscoverMu.Unlock()
	if s.qqDiscover != sess {
		return
	}
	for i := range sess.status.Targets {
		if sess.status.Targets[i].TargetType == targetType && sess.status.Targets[i].TargetID == targetID {
			sess.status.Targets[i].Replied = true
			return
		}
	}
}

func (s *Service) finishQQBotDiscover(sess *qqBotDiscoverSession, errMsg string) {
	s.qqDiscoverMu.Lock()
	defer s.qqDiscoverMu.Unlock()
	if s.qqDiscover != sess {
		return
	}
	// If already stopped externally, leave its final state intact.
	if sess.status.State != QQBotDiscoverConnecting && sess.status.State != QQBotDiscoverListening {
		return
	}
	if errMsg != "" {
		sess.status.State = QQBotDiscoverError
		sess.status.Error = errMsg
		return
	}
	sess.status.State = QQBotDiscoverCompleted
	sess.status.Error = ""
}

func cloneQQBotDiscoverStatus(st QQBotDiscoverStatus) QQBotDiscoverStatus {
	out := st
	if len(st.Targets) == 0 {
		out.Targets = []QQBotDiscoveredTarget{}
	} else {
		out.Targets = make([]QQBotDiscoveredTarget, len(st.Targets))
		copy(out.Targets, st.Targets)
	}
	return out
}

func cleanDiscoverPreview(s string) string {
	// Strip official QQ mention placeholders like <@123456> or <@!123456> without eating literal "<@ ... >" text.
	s = reQQMentionTag.ReplaceAllString(s, " ")
	return cleanDiscoverText(s, 60)
}

func cleanDiscoverText(s string, maxRunes int) string {
	var b strings.Builder
	prevSpace := false
	for _, r := range strings.TrimSpace(s) {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			if !prevSpace && b.Len() > 0 {
				b.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		b.WriteRune(r)
		prevSpace = false
	}
	res := strings.TrimSpace(b.String())
	if maxRunes <= 0 {
		return res
	}
	runes := []rune(res)
	if len(runes) > maxRunes {
		return string(runes[:maxRunes]) + "..."
	}
	return res
}
