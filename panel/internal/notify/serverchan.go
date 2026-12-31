package notify

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

const (
	serverChanKeyAAD       = "notify_serverchan_config:1"
	maxServerChanSendKeyLn = 256

	ServerChanEditionTurbo = "turbo"
	ServerChanEditionSC3   = "sc3"
	ServerChanEditionMax   = "max"
)

var (
	reServerChanMax   = regexp.MustCompile(`^scx-(\d+)-`)
	reServerChanSC3   = regexp.MustCompile(`^sctp(\d+)t`)
	reRedactTGBotPath = regexp.MustCompile(`/bot[^/\s"']+`)
	reRedactAuthTok   = regexp.MustCompile(`(?i)\b(Bearer|QQBot)\s+[^\s"']+`)
	reRedactSC3Path   = regexp.MustCompile(`/send/[^/\s"']+\.send`)
	reRedactSCTPath   = regexp.MustCompile(`/SCT[^/\s"']+\.send`)
)

// ServerChanConfig is the redacted API view of the singleton ServerChan configuration.
type ServerChanConfig struct {
	Enabled         bool   `json:"enabled"`
	HasSendKey      bool   `json:"has_send_key"`
	SendKeyMasked   string `json:"send_key_masked,omitempty"`
	CredentialError bool   `json:"credential_error,omitempty"`
	DetectedEdition string `json:"detected_edition,omitempty"` // "max" | "sc3" | "turbo" | ""
	APIBaseURL      string `json:"api_base_url,omitempty"`
	Channel         string `json:"channel,omitempty"`
	OpenID          string `json:"openid,omitempty"`
	Tags            string `json:"tags,omitempty"`
	NoIP            bool   `json:"noip"`
	UpdatedAt       string `json:"updated_at"`
}

// UpdateServerChanConfigRequest updates the singleton ServerChan configuration.
type UpdateServerChanConfigRequest struct {
	Enabled    bool    `json:"enabled"`
	SendKey    *string `json:"send_key,omitempty"` // omitted/nil preserves existing; empty string clears it
	APIBaseURL string  `json:"api_base_url,omitempty"`
	Channel    string  `json:"channel,omitempty"`
	OpenID     string  `json:"openid,omitempty"`
	Tags       string  `json:"tags,omitempty"`
	NoIP       bool    `json:"noip"`
}

// TestServerChanRequest optionally overrides saved ServerChan settings to verify connectivity before saving.
// Pointer string fields distinguish omitted (nil -> use stored value) from explicit empty ("" -> clear override).
type TestServerChanRequest struct {
	SendKey    string  `json:"send_key,omitempty"`
	APIBaseURL *string `json:"api_base_url,omitempty"`
	Channel    *string `json:"channel,omitempty"`
	OpenID     *string `json:"openid,omitempty"`
	Tags       *string `json:"tags,omitempty"`
	NoIP       *bool   `json:"noip,omitempty"`
	Message    string  `json:"message,omitempty"`
}

type storedServerChanConfig struct {
	cfg        ServerChanConfig
	sendKeyEnc string
}

// DetectServerChanEdition inspects a ServerChan SendKey prefix per official serverchan-sdk routing rules:
//   - scx-<uid>-<token> -> Server酱 Max
//   - sctp<uid>t<token> -> Server酱³ (SC3)
//   - otherwise         -> Server酱 Turbo (SCT)
func DetectServerChanEdition(sendKey string) (edition string, uid string) {
	key := strings.TrimSpace(sendKey)
	if key == "" {
		return "", ""
	}
	if m := reServerChanMax.FindStringSubmatch(key); len(m) == 2 {
		return ServerChanEditionMax, m[1]
	}
	if m := reServerChanSC3.FindStringSubmatch(key); len(m) == 2 {
		return ServerChanEditionSC3, m[1]
	}
	return ServerChanEditionTurbo, ""
}

func resolveServerChanEndpoint(sendKey, customBase string) (endpoint string, edition string, useBearer bool) {
	key := strings.TrimSpace(sendKey)
	edition, uid := DetectServerChanEdition(key)
	base := strings.TrimRight(strings.TrimSpace(customBase), "/")
	escapedKey := url.PathEscape(key)

	switch edition {
	case ServerChanEditionMax:
		// Official ServerChan Max v1 API: POST https://<uid>.max.ft07.com/v1/send with Authorization: Bearer <SendKey>
		if base == "" {
			base = fmt.Sprintf("https://%s.max.ft07.com", uid)
		}
		return base + "/v1/send", edition, true
	case ServerChanEditionSC3:
		// Official ServerChan³ API: POST https://<uid>.push.ft07.com/send/<SendKey>.send
		if base == "" {
			base = fmt.Sprintf("https://%s.push.ft07.com", uid)
		}
		return base + "/send/" + escapedKey + ".send", edition, false
	default:
		// Official ServerChan Turbo API: POST https://sctapi.ftqq.com/<SendKey>.send
		if base == "" {
			base = "https://sctapi.ftqq.com"
		}
		return base + "/" + escapedKey + ".send", ServerChanEditionTurbo, false
	}
}

func validateServerChanSendKey(key string) error {
	if len(key) > maxServerChanSendKeyLn {
		return apierr.BadRequest(apierr.CodeValidationFailed, "send_key exceeds maximum length (256 bytes)").
			WithField("send_key")
	}
	if strings.ContainsAny(key, " \t\r\n/?#\\") {
		return apierr.BadRequest(apierr.CodeValidationFailed, "send_key contains invalid whitespace or URL control characters").
			WithField("send_key")
	}
	for _, r := range key {
		if unicode.IsControl(r) || r > unicode.MaxASCII {
			return apierr.BadRequest(apierr.CodeValidationFailed, "send_key must contain printable ASCII characters only").
				WithField("send_key")
		}
	}
	return nil
}

// GetServerChanConfig returns the redacted singleton ServerChan configuration.
func (s *Service) GetServerChanConfig(ctx context.Context) (*ServerChanConfig, error) {
	st, err := s.loadStoredServerChanConfig(ctx)
	if err != nil {
		return nil, err
	}
	out := st.cfg
	return &out, nil
}

// UpdateServerChanConfig validates and persists the singleton ServerChan configuration.
func (s *Service) UpdateServerChanConfig(ctx context.Context, req UpdateServerChanConfigRequest) (*ServerChanConfig, error) {
	existing, err := s.loadStoredServerChanConfig(ctx)
	if err != nil {
		return nil, err
	}

	apiBase := strings.TrimRight(strings.TrimSpace(req.APIBaseURL), "/")
	// Validate any custom URL when enabling or changing api_base_url; allow disabling/revoking
	// credentials offline even if a previously saved custom proxy is currently unreachable.
	if apiBase != "" && (req.Enabled || apiBase != existing.cfg.APIBaseURL) {
		if err := s.validateAPIBaseURL(ctx, apiBase); err != nil {
			return nil, err
		}
	}

	keyEnc := existing.sendKeyEnc
	if req.SendKey != nil {
		trimmedKey := strings.TrimSpace(*req.SendKey)
		if trimmedKey == "" {
			keyEnc = ""
		} else {
			if err := validateServerChanSendKey(trimmedKey); err != nil {
				return nil, err
			}
			if s.keys == nil {
				return nil, apierr.Internal("keyring is not configured")
			}
			keyBytes := []byte(trimmedKey)
			enc, encErr := s.keys.Encrypt(crypto.PurposeServerChanKey, keyBytes, []byte(serverChanKeyAAD))
			clear(keyBytes)
			if encErr != nil {
				return nil, fmt.Errorf("encrypt serverchan send_key: %w", encErr)
			}
			keyEnc = enc
		}
	}

	if req.Enabled && keyEnc == "" {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "send_key is required when ServerChan notifications are enabled").
			WithField("send_key")
	}

	nowStr := db.FormatUTC(s.now().UTC())
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO notify_serverchan_config (
			id, enabled, send_key_enc, api_base_url, channel, openid, tags, noip, updated_at
		) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			enabled = excluded.enabled,
			send_key_enc = excluded.send_key_enc,
			api_base_url = excluded.api_base_url,
			channel = excluded.channel,
			openid = excluded.openid,
			tags = excluded.tags,
			noip = excluded.noip,
			updated_at = excluded.updated_at
	`,
		boolToInt(req.Enabled),
		keyEnc,
		apiBase,
		strings.TrimSpace(req.Channel),
		strings.TrimSpace(req.OpenID),
		strings.TrimSpace(req.Tags),
		boolToInt(req.NoIP),
		nowStr,
	)
	if err != nil {
		return nil, fmt.Errorf("upsert notify_serverchan_config: %w", err)
	}
	return s.GetServerChanConfig(ctx)
}

// SendServerChanTest sends an immediate verification message using stored config or request overrides.
func (s *Service) SendServerChanTest(ctx context.Context, req TestServerChanRequest) error {
	st, err := s.loadStoredServerChanConfig(ctx)
	if err != nil {
		return err
	}

	sendKey := strings.TrimSpace(req.SendKey)
	if sendKey == "" {
		if st.sendKeyEnc == "" {
			return apierr.BadRequest(apierr.CodeValidationFailed, "send_key is not configured").WithField("send_key")
		}
		if s.keys == nil {
			return apierr.Internal("keyring is not configured")
		}
		raw, decErr := s.keys.Decrypt(crypto.PurposeServerChanKey, st.sendKeyEnc, []byte(serverChanKeyAAD))
		if decErr != nil {
			return fmt.Errorf("decrypt serverchan send_key: %w", decErr)
		}
		defer clear(raw)
		sendKey = strings.TrimSpace(string(raw))
	} else if err := validateServerChanSendKey(sendKey); err != nil {
		return err
	}

	apiBase := st.cfg.APIBaseURL
	if req.APIBaseURL != nil {
		apiBase = strings.TrimRight(strings.TrimSpace(*req.APIBaseURL), "/")
	}
	if apiBase != "" {
		if err := s.validateAPIBaseURL(ctx, apiBase); err != nil {
			return err
		}
	}

	channel := st.cfg.Channel
	if req.Channel != nil {
		channel = strings.TrimSpace(*req.Channel)
	}
	openid := st.cfg.OpenID
	if req.OpenID != nil {
		openid = strings.TrimSpace(*req.OpenID)
	}
	tags := st.cfg.Tags
	if req.Tags != nil {
		tags = strings.TrimSpace(*req.Tags)
	}
	noip := st.cfg.NoIP
	if req.NoIP != nil {
		noip = *req.NoIP
	}

	ev := Event{
		Type:       EventLogin,
		Severity:   SeverityInfo,
		Title:      "Lite-Plus Next 测试通知",
		Body:       "Server酱 通知渠道测试成功，配置有效。",
		OccurredAt: s.now().UTC(),
	}
	if customMsg := strings.TrimSpace(req.Message); customMsg != "" {
		ev.Body = customMsg
	}

	cfg := ServerChanConfig{
		APIBaseURL: apiBase,
		Channel:    channel,
		OpenID:     openid,
		Tags:       tags,
		NoIP:       noip,
	}
	return s.sendServerChanWithRetry(ctx, cfg, sendKey, ev)
}

func (s *Service) dispatchServerChan(ctx context.Context, ev Event) error {
	st, err := s.loadStoredServerChanConfig(ctx)
	if err != nil {
		return err
	}
	if !st.cfg.Enabled || st.sendKeyEnc == "" {
		return nil
	}
	if s.keys == nil {
		return errors.New("keyring is not configured")
	}
	rawKey, err := s.keys.Decrypt(crypto.PurposeServerChanKey, st.sendKeyEnc, []byte(serverChanKeyAAD))
	if err != nil {
		return fmt.Errorf("decrypt serverchan send_key: %w", err)
	}
	defer clear(rawKey)
	sendKey := strings.TrimSpace(string(rawKey))
	if sendKey == "" {
		return nil
	}
	return s.sendServerChanWithRetry(ctx, st.cfg, sendKey, ev)
}

// RenderServerChanMessage formats ev into title, Markdown desp, and short summary
// respecting ServerChan Turbo's 32-char title limit and SC3/Max Markdown rendering.
func RenderServerChanMessage(ev Event, edition string) (title, desp, short string) {
	icon := eventIcon(ev)
	rawTitle := strings.TrimSpace(ev.Title)
	if rawTitle == "" {
		rawTitle = defaultEventTitle(ev)
	}
	titleLimit := 64
	if edition == ServerChanEditionTurbo {
		titleLimit = 32
	}
	title = truncateRunes(icon+" "+rawTitle, titleLimit)

	var b strings.Builder
	if ev.NodeName != "" {
		b.WriteString("**节点**: ")
		b.WriteString(ev.NodeName)
		b.WriteString("\n\n")
	}
	body := strings.TrimSpace(ev.Body)
	if body != "" {
		b.WriteString(body)
		b.WriteString("\n\n")
	}
	ts := ev.OccurredAt
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	cst := time.FixedZone("CST", 8*3600)
	b.WriteString("**时间**: ")
	b.WriteString(ts.In(cst).Format("2006-01-02 15:04:05 CST"))
	desp = b.String()

	var shortParts []string
	if ev.NodeName != "" {
		shortParts = append(shortParts, ev.NodeName)
	}
	if body != "" {
		firstLine := strings.TrimSpace(strings.Split(body, "\n")[0])
		if firstLine != "" {
			shortParts = append(shortParts, firstLine)
		}
	}
	if len(shortParts) > 0 {
		short = truncateRunes(strings.Join(shortParts, " · "), 64)
	}
	return title, desp, short
}

func truncateRunes(s string, max int) string {
	if max <= 0 || utf8.RuneCountInString(s) <= max {
		return s
	}
	runes := []rune(s)
	if max == 1 {
		return string(runes[:1])
	}
	return string(runes[:max-1]) + "…"
}

func (s *Service) sendServerChanWithRetry(ctx context.Context, cfg ServerChanConfig, sendKey string, ev Event) error {
	var lastErr error
	backoff := 500 * time.Millisecond
	for attempt := 0; attempt <= maxRetryCount; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			default:
			}
			s.sleep(backoff)
			backoff *= 2
		}

		retryable, err := s.sendServerChanOnce(ctx, cfg, sendKey, ev)
		if err == nil {
			return nil
		}
		lastErr = err
		if !retryable {
			return err
		}
	}
	return fmt.Errorf("serverchan send failed after %d retries: %w", maxRetryCount, lastErr)
}

func (s *Service) sendServerChanOnce(ctx context.Context, cfg ServerChanConfig, sendKey string, ev Event) (retryable bool, err error) {
	endpoint, edition, useBearer := resolveServerChanEndpoint(sendKey, cfg.APIBaseURL)
	title, desp, short := RenderServerChanMessage(ev, edition)

	payload := map[string]any{
		"title": title,
		"desp":  desp,
	}
	if short != "" {
		payload["short"] = short
	}
	if edition == ServerChanEditionTurbo {
		if cfg.Channel != "" {
			payload["channel"] = cfg.Channel
		}
		if cfg.OpenID != "" {
			payload["openid"] = cfg.OpenID
		}
		if cfg.NoIP {
			payload["noip"] = 1
		}
	} else if cfg.Tags != "" {
		// tags is supported by ServerChan³ (SC3) and ServerChan Max.
		payload["tags"] = cfg.Tags
	}

	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return false, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return false, redactSecretErr(err, sendKey)
	}
	req.Header.Set("Content-Type", "application/json")
	if useBearer {
		req.Header.Set("Authorization", "Bearer "+sendKey)
	}

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return true, redactSecretErr(err, sendKey)
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		var scResp struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
			Info    string `json:"info"`
		}
		if jsonErr := json.Unmarshal(respBody, &scResp); jsonErr == nil && scResp.Code != 0 {
			reason := strings.TrimSpace(scResp.Message)
			if reason == "" {
				reason = strings.TrimSpace(scResp.Info)
			}
			if reason == "" {
				reason = string(respBody)
			}
			return false, fmt.Errorf("serverchan api rejected message (code=%d): %s", scResp.Code, truncateSecretText(reason, sendKey))
		}
		return false, nil
	}

	safeBody := truncateSecretText(string(respBody), sendKey)
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		return true, fmt.Errorf("serverchan api status %d: %s", resp.StatusCode, safeBody)
	}
	return false, fmt.Errorf("serverchan api status %d: %s", resp.StatusCode, safeBody)
}

func (s *Service) loadStoredServerChanConfig(ctx context.Context) (*storedServerChanConfig, error) {
	var st storedServerChanConfig
	var enabled, noip int

	err := s.db.QueryRowContext(ctx, `
		SELECT enabled, send_key_enc, api_base_url, channel, openid, tags, noip, updated_at
		FROM notify_serverchan_config
		WHERE id = 1
	`).Scan(
		&enabled, &st.sendKeyEnc, &st.cfg.APIBaseURL,
		&st.cfg.Channel, &st.cfg.OpenID, &st.cfg.Tags, &noip, &st.cfg.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return &st, nil
	}
	if err != nil {
		return nil, fmt.Errorf("query notify_serverchan_config: %w", err)
	}

	st.cfg.Enabled = enabled == 1
	st.cfg.NoIP = noip == 1
	st.cfg.HasSendKey = st.sendKeyEnc != ""
	if st.sendKeyEnc != "" && s.keys != nil {
		raw, decErr := s.keys.Decrypt(crypto.PurposeServerChanKey, st.sendKeyEnc, []byte(serverChanKeyAAD))
		if decErr != nil {
			st.cfg.CredentialError = true
		} else {
			key := strings.TrimSpace(string(raw))
			clear(raw)
			st.cfg.SendKeyMasked = maskToken(key)
			st.cfg.DetectedEdition, _ = DetectServerChanEdition(key)
		}
	}
	return &st, nil
}

func sanitizeSecretString(s string, secrets ...string) string {
	for _, sec := range secrets {
		trimmed := strings.TrimSpace(sec)
		if trimmed == "" {
			continue
		}
		s = strings.ReplaceAll(s, trimmed, "[REDACTED]")
		if pe := url.PathEscape(trimmed); pe != "" && pe != trimmed {
			s = strings.ReplaceAll(s, pe, "[REDACTED]")
		}
		if qe := url.QueryEscape(trimmed); qe != "" && qe != trimmed {
			s = strings.ReplaceAll(s, qe, "[REDACTED]")
		}
	}
	s = reRedactTGBotPath.ReplaceAllString(s, "/bot[REDACTED]")
	s = reRedactAuthTok.ReplaceAllString(s, "$1 [REDACTED]")
	s = reRedactSC3Path.ReplaceAllString(s, "/send/[REDACTED].send")
	s = reRedactSCTPath.ReplaceAllString(s, "/[REDACTED].send")
	return s
}

func redactSecretErr(err error, secrets ...string) error {
	if err == nil {
		return nil
	}
	var ue *url.Error
	var msg string
	if errors.As(err, &ue) && ue.Err != nil {
		msg = fmt.Sprintf("%s request failed: %v", ue.Op, ue.Err)
	} else {
		msg = err.Error()
	}
	return errors.New(sanitizeSecretString(msg, secrets...))
}

func truncateSecretText(raw string, secrets ...string) string {
	s := sanitizeSecretString(strings.TrimSpace(raw), secrets...)
	return truncateRunes(s, 512)
}
