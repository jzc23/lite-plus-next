package notify

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

const (
	// DefaultQQBotAPIBase is the unified official QQ Bot OpenAPI base URL (bot.q.qq.com/wiki).
	DefaultQQBotAPIBase = "https://api.bot.qq.com"
	// DefaultQQBotLegacyTokenURL is used automatically when api_base_url points at legacy *.sgroup.qq.com hosts.
	DefaultQQBotLegacyTokenURL = "https://bots.qq.com/app/getAppAccessToken"

	qqBotSecretAAD = "notify_qqbot_config:1"

	QQBotTargetC2C     = "c2c"
	QQBotTargetGroup   = "group"
	QQBotTargetChannel = "channel"

	qqBotTokenRefreshLead = 60 * time.Second
	qqBotTokenCacheMax    = 32
)

// QQBotConfig is the redacted API view of the singleton QQ Bot configuration.
type QQBotConfig struct {
	Enabled            bool   `json:"enabled"`
	AppID              string `json:"app_id"`
	HasClientSecret    bool   `json:"has_client_secret"`
	ClientSecretMasked string `json:"client_secret_masked,omitempty"`
	CredentialError    bool   `json:"credential_error,omitempty"`
	TargetType         string `json:"target_type"` // "c2c" | "group" | "channel"
	TargetID           string `json:"target_id"`   // user_openid | group_openid | channel_id
	APIBaseURL         string `json:"api_base_url"`
	TokenURL           string `json:"token_url,omitempty"`
	UpdatedAt          string `json:"updated_at"`
}

// UpdateQQBotConfigRequest updates the singleton QQ Bot configuration.
type UpdateQQBotConfigRequest struct {
	Enabled      bool    `json:"enabled"`
	AppID        string  `json:"app_id"`
	ClientSecret *string `json:"client_secret,omitempty"` // omitted/nil preserves existing; empty string clears it
	TargetType   string  `json:"target_type"`             // "c2c" | "group" | "channel"
	TargetID     string  `json:"target_id"`
	APIBaseURL   string  `json:"api_base_url,omitempty"`
	TokenURL     string  `json:"token_url,omitempty"`
}

// TestQQBotRequest optionally overrides saved QQ Bot settings to verify connectivity before saving.
// Pointer string fields distinguish omitted (nil -> use stored value) from explicit empty ("" -> clear override).
type TestQQBotRequest struct {
	AppID        string  `json:"app_id,omitempty"`
	ClientSecret string  `json:"client_secret,omitempty"`
	TargetType   string  `json:"target_type,omitempty"`
	TargetID     string  `json:"target_id,omitempty"`
	APIBaseURL   *string `json:"api_base_url,omitempty"`
	TokenURL     *string `json:"token_url,omitempty"`
	Message      string  `json:"message,omitempty"`
}

type storedQQBotConfig struct {
	cfg             QQBotConfig
	clientSecretEnc string
}

type qqTokenCacheEntry struct {
	token     string
	expiresAt time.Time
}

type qqTokenFlight struct {
	done  chan struct{}
	token string
	err   error
}

// ValidQQBotTargetTypes returns the 3 official QQ Bot active message target types.
func ValidQQBotTargetTypes() []string {
	return []string{QQBotTargetC2C, QQBotTargetGroup, QQBotTargetChannel}
}

func isValidQQBotTargetType(t string) bool {
	switch t {
	case QQBotTargetC2C, QQBotTargetGroup, QQBotTargetChannel:
		return true
	default:
		return false
	}
}

func resolveQQBotTokenURL(apiBase, explicitTokenURL string) string {
	if trimmed := strings.TrimSpace(explicitTokenURL); trimmed != "" {
		return trimmed
	}
	base := strings.TrimRight(strings.TrimSpace(apiBase), "/")
	if base == "" {
		base = DefaultQQBotAPIBase
	}
	if u, err := url.Parse(base); err == nil {
		host := strings.ToLower(u.Hostname())
		if host == "sgroup.qq.com" || strings.HasSuffix(host, ".sgroup.qq.com") {
			return DefaultQQBotLegacyTokenURL
		}
	}
	return base + "/app/getAppAccessToken"
}

func validateQQBotTargetID(id string) error {
	if len(id) > 256 {
		return apierr.BadRequest(apierr.CodeValidationFailed, "target_id exceeds maximum length (256 bytes)").
			WithField("target_id")
	}
	if strings.ContainsAny(id, " \t\r\n/?#\\") {
		return apierr.BadRequest(apierr.CodeValidationFailed, "target_id contains invalid whitespace or URL path characters").
			WithField("target_id")
	}
	for _, r := range id {
		if unicode.IsControl(r) {
			return apierr.BadRequest(apierr.CodeValidationFailed, "target_id contains invalid control characters").
				WithField("target_id")
		}
	}
	return nil
}

// GetQQBotConfig returns the redacted singleton QQ Bot configuration.
func (s *Service) GetQQBotConfig(ctx context.Context) (*QQBotConfig, error) {
	st, err := s.loadStoredQQBotConfig(ctx)
	if err != nil {
		return nil, err
	}
	out := st.cfg
	return &out, nil
}

// UpdateQQBotConfig validates and persists the singleton QQ Bot configuration.
func (s *Service) UpdateQQBotConfig(ctx context.Context, req UpdateQQBotConfigRequest) (*QQBotConfig, error) {
	targetType := strings.TrimSpace(req.TargetType)
	if targetType == "" {
		targetType = QQBotTargetC2C
	}
	if !isValidQQBotTargetType(targetType) {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid target_type").
			WithField("target_type").
			WithAllowedValues(ValidQQBotTargetTypes()...)
	}

	existing, err := s.loadStoredQQBotConfig(ctx)
	if err != nil {
		return nil, err
	}

	apiBase := strings.TrimRight(strings.TrimSpace(req.APIBaseURL), "/")
	if apiBase == "" {
		apiBase = DefaultQQBotAPIBase
	}
	// Validate api_base_url when enabling or modifying it; allow disabling/clearing credentials
	// offline even if the default or previously saved custom domain is currently unreachable.
	if req.Enabled || (apiBase != DefaultQQBotAPIBase && apiBase != existing.cfg.APIBaseURL) {
		if err := s.validateAPIBaseURL(ctx, apiBase); err != nil {
			return nil, err
		}
	}

	tokenURL := strings.TrimSpace(req.TokenURL)
	if tokenURL != "" && (req.Enabled || tokenURL != existing.cfg.TokenURL) {
		if err := s.validateAPIBaseURL(ctx, tokenURL); err != nil {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("token_url rejected: %v", err)).
				WithField("token_url")
		}
	}

	appID := strings.TrimSpace(req.AppID)
	targetID := strings.TrimSpace(req.TargetID)
	if targetID != "" {
		if err := validateQQBotTargetID(targetID); err != nil {
			return nil, err
		}
	}

	secretEnc := existing.clientSecretEnc
	if req.ClientSecret != nil {
		trimmedSec := strings.TrimSpace(*req.ClientSecret)
		if trimmedSec == "" {
			secretEnc = ""
		} else {
			if s.keys == nil {
				return nil, apierr.Internal("keyring is not configured")
			}
			secBytes := []byte(trimmedSec)
			enc, encErr := s.keys.Encrypt(crypto.PurposeQQBotSecret, secBytes, []byte(qqBotSecretAAD))
			clear(secBytes)
			if encErr != nil {
				return nil, fmt.Errorf("encrypt qqbot client_secret: %w", encErr)
			}
			secretEnc = enc
		}
	}

	if req.Enabled {
		if appID == "" {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "app_id is required when QQBot notifications are enabled").
				WithField("app_id")
		}
		if secretEnc == "" {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "client_secret is required when QQBot notifications are enabled").
				WithField("client_secret")
		}
		if targetID == "" {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "target_id is required when QQBot notifications are enabled").
				WithField("target_id")
		}
	}

	nowStr := db.FormatUTC(s.now().UTC())
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO notify_qqbot_config (
			id, enabled, app_id, client_secret_enc, target_type, target_id, api_base_url, token_url, updated_at
		) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			enabled = excluded.enabled,
			app_id = excluded.app_id,
			client_secret_enc = excluded.client_secret_enc,
			target_type = excluded.target_type,
			target_id = excluded.target_id,
			api_base_url = excluded.api_base_url,
			token_url = excluded.token_url,
			updated_at = excluded.updated_at
	`,
		boolToInt(req.Enabled),
		appID,
		secretEnc,
		targetType,
		targetID,
		apiBase,
		tokenURL,
		nowStr,
	)
	if err != nil {
		return nil, fmt.Errorf("upsert notify_qqbot_config: %w", err)
	}

	s.clearQQTokenCache()
	if req.ClientSecret != nil || appID != existing.cfg.AppID || apiBase != existing.cfg.APIBaseURL || tokenURL != existing.cfg.TokenURL {
		s.ClearQQBotDiscover()
	} else if !req.Enabled {
		s.StopQQBotDiscover()
	}
	return s.GetQQBotConfig(ctx)
}

// SendQQBotTest sends an immediate verification message using stored config or request overrides.
// Test invocations bypass writing to the global token cache so transient test credentials never pollute runtime cache.
func (s *Service) SendQQBotTest(ctx context.Context, req TestQQBotRequest) error {
	st, err := s.loadStoredQQBotConfig(ctx)
	if err != nil {
		return err
	}

	appID := strings.TrimSpace(req.AppID)
	if appID == "" {
		appID = st.cfg.AppID
	}
	if appID == "" {
		return apierr.BadRequest(apierr.CodeValidationFailed, "app_id is required").WithField("app_id")
	}

	clientSecret := strings.TrimSpace(req.ClientSecret)
	if clientSecret == "" {
		if st.clientSecretEnc == "" {
			return apierr.BadRequest(apierr.CodeValidationFailed, "client_secret is not configured").WithField("client_secret")
		}
		if s.keys == nil {
			return apierr.Internal("keyring is not configured")
		}
		raw, decErr := s.keys.Decrypt(crypto.PurposeQQBotSecret, st.clientSecretEnc, []byte(qqBotSecretAAD))
		if decErr != nil {
			return fmt.Errorf("decrypt qqbot client_secret: %w", decErr)
		}
		defer clear(raw)
		clientSecret = strings.TrimSpace(string(raw))
	}

	targetType := strings.TrimSpace(req.TargetType)
	if targetType == "" {
		targetType = st.cfg.TargetType
	}
	if targetType == "" {
		targetType = QQBotTargetC2C
	}
	if !isValidQQBotTargetType(targetType) {
		return apierr.BadRequest(apierr.CodeValidationFailed, "invalid target_type").
			WithField("target_type").
			WithAllowedValues(ValidQQBotTargetTypes()...)
	}

	targetID := strings.TrimSpace(req.TargetID)
	if targetID == "" {
		targetID = st.cfg.TargetID
	}
	if targetID == "" {
		return apierr.BadRequest(apierr.CodeValidationFailed, "target_id is required").WithField("target_id")
	}
	if err := validateQQBotTargetID(targetID); err != nil {
		return err
	}

	apiBase := st.cfg.APIBaseURL
	if req.APIBaseURL != nil {
		apiBase = strings.TrimRight(strings.TrimSpace(*req.APIBaseURL), "/")
	}
	if apiBase == "" {
		apiBase = DefaultQQBotAPIBase
	}
	if err := s.validateAPIBaseURL(ctx, apiBase); err != nil {
		return err
	}

	tokenURL := st.cfg.TokenURL
	if req.TokenURL != nil {
		tokenURL = strings.TrimSpace(*req.TokenURL)
	}
	if tokenURL != "" {
		if err := s.validateAPIBaseURL(ctx, tokenURL); err != nil {
			return apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("token_url rejected: %v", err)).
				WithField("token_url")
		}
	}

	msg := strings.TrimSpace(req.Message)
	if msg == "" {
		msg = RenderMessage(Event{
			Type:       EventLogin,
			Severity:   SeverityInfo,
			Title:      "Lite-Plus Next 测试通知",
			Body:       "QQ 机器人通知渠道测试成功，配置有效。",
			OccurredAt: s.now().UTC(),
		})
	}

	cfg := QQBotConfig{
		AppID:      appID,
		TargetType: targetType,
		TargetID:   targetID,
		APIBaseURL: apiBase,
		TokenURL:   tokenURL,
	}
	return s.sendQQBotWithRetry(ctx, cfg, clientSecret, msg, true)
}

func (s *Service) dispatchQQBot(ctx context.Context, ev Event) error {
	st, err := s.loadStoredQQBotConfig(ctx)
	if err != nil {
		return err
	}
	if !st.cfg.Enabled || st.cfg.AppID == "" || st.clientSecretEnc == "" || st.cfg.TargetID == "" {
		return nil
	}
	if s.keys == nil {
		return errors.New("keyring is not configured")
	}
	rawSec, err := s.keys.Decrypt(crypto.PurposeQQBotSecret, st.clientSecretEnc, []byte(qqBotSecretAAD))
	if err != nil {
		return fmt.Errorf("decrypt qqbot client_secret: %w", err)
	}
	defer clear(rawSec)
	clientSecret := strings.TrimSpace(string(rawSec))
	if clientSecret == "" {
		return nil
	}
	return s.sendQQBotWithRetry(ctx, st.cfg, clientSecret, RenderMessage(ev), false)
}

func (s *Service) sendQQBotWithRetry(ctx context.Context, cfg QQBotConfig, clientSecret, text string, skipCache bool) error {
	var lastErr error
	backoff := 500 * time.Millisecond
	tokenRefreshed := false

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

		token, err := s.getQQBotAccessToken(ctx, cfg.APIBaseURL, cfg.TokenURL, cfg.AppID, clientSecret, false, skipCache)
		if err != nil {
			lastErr = err
			if isQQTokenRetryableErr(err) {
				continue
			}
			return err
		}

		retryable, authExpired, err := s.sendQQBotMessageOnce(ctx, cfg, token, clientSecret, text)
		if err == nil {
			return nil
		}
		// If the cached token was rejected (401 or token-invalid code), refresh once immediately.
		if authExpired && !tokenRefreshed {
			tokenRefreshed = true
			freshTok, tokErr := s.getQQBotAccessToken(ctx, cfg.APIBaseURL, cfg.TokenURL, cfg.AppID, clientSecret, true, skipCache)
			if tokErr != nil {
				return tokErr
			}
			retryable2, _, err2 := s.sendQQBotMessageOnce(ctx, cfg, freshTok, clientSecret, text)
			if err2 == nil {
				return nil
			}
			lastErr = err2
			if !retryable2 {
				return err2
			}
			continue
		}

		lastErr = err
		if !retryable {
			return err
		}
	}
	return fmt.Errorf("qqbot send failed after %d retries: %w", maxRetryCount, lastErr)
}

func (s *Service) sendQQBotMessageOnce(ctx context.Context, cfg QQBotConfig, accessToken, clientSecret, text string) (retryable bool, authExpired bool, err error) {
	base := strings.TrimRight(strings.TrimSpace(cfg.APIBaseURL), "/")
	if base == "" {
		base = DefaultQQBotAPIBase
	}
	escapedTarget := url.PathEscape(strings.TrimSpace(cfg.TargetID))

	var endpoint string
	var payload map[string]any
	switch cfg.TargetType {
	case QQBotTargetGroup:
		// Official OpenAPI v2 Group Active Message: POST /v2/groups/{group_openid}/messages
		endpoint = base + "/v2/groups/" + escapedTarget + "/messages"
		payload = map[string]any{
			"content":  text,
			"msg_type": 0,
		}
	case QQBotTargetChannel:
		// Official Guild Channel Message: POST /channels/{channel_id}/messages
		endpoint = base + "/channels/" + escapedTarget + "/messages"
		payload = map[string]any{
			"content": text,
		}
	default:
		// Official OpenAPI v2 C2C Active Message: POST /v2/users/{user_openid}/messages
		endpoint = base + "/v2/users/" + escapedTarget + "/messages"
		payload = map[string]any{
			"content":  text,
			"msg_type": 0,
		}
	}

	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return false, false, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return false, false, redactSecretErr(err, clientSecret, accessToken)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "QQBot "+accessToken)

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return true, false, redactSecretErr(err, clientSecret, accessToken)
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))

	var qqResp struct {
		ID      string `json:"id"`
		Code    int    `json:"code"`
		ErrCode int    `json:"err_code"`
		Message string `json:"message"`
		TraceID string `json:"trace_id"`
	}
	_ = json.Unmarshal(respBody, &qqResp)
	bizCode := qqResp.ErrCode
	if bizCode == 0 {
		bizCode = qqResp.Code
	}
	tokenExpiredCode := bizCode == 11244 || bizCode == 100016

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		// Official docs: HTTP 200 can still carry a non-zero err_code / code.
		if bizCode != 0 {
			msg := strings.TrimSpace(qqResp.Message)
			if msg == "" {
				msg = string(respBody)
			}
			return false, tokenExpiredCode, fmt.Errorf("qqbot api rejected message (code=%d): %s", bizCode, truncateSecretText(msg, clientSecret, accessToken))
		}
		return false, false, nil
	}

	safeBody := truncateSecretText(string(respBody), clientSecret, accessToken)
	if resp.StatusCode == http.StatusUnauthorized || tokenExpiredCode {
		return false, true, fmt.Errorf("qqbot api unauthorized (status %d, code=%d): %s", resp.StatusCode, bizCode, safeBody)
	}
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		return true, false, fmt.Errorf("qqbot api status %d: %s", resp.StatusCode, safeBody)
	}
	if bizCode != 0 && strings.TrimSpace(qqResp.Message) != "" {
		return false, false, fmt.Errorf("qqbot api status %d (code=%d): %s", resp.StatusCode, bizCode, truncateSecretText(qqResp.Message, clientSecret, accessToken))
	}
	return false, false, fmt.Errorf("qqbot api status %d: %s", resp.StatusCode, safeBody)
}

type qqTokenRetryableError struct {
	err error
}

func (e *qqTokenRetryableError) Error() string { return e.err.Error() }
func (e *qqTokenRetryableError) Unwrap() error { return e.err }

func isQQTokenRetryableErr(err error) bool {
	var re *qqTokenRetryableError
	return errors.As(err, &re)
}

func (s *Service) getQQBotAccessToken(ctx context.Context, apiBase, explicitTokenURL, appID, clientSecret string, forceRefresh, skipCache bool) (string, error) {
	tokenURL := resolveQQBotTokenURL(apiBase, explicitTokenURL)
	if skipCache {
		tok, _, err := s.fetchQQBotAccessToken(ctx, tokenURL, appID, clientSecret)
		return tok, err
	}

	secHash := sha256.Sum256([]byte(clientSecret))
	cacheKey := tokenURL + "\x00" + appID + "\x00" + hex.EncodeToString(secHash[:])

	now := s.now().UTC()
	s.qqTokenCacheMu.Lock()
	if !forceRefresh && s.qqTokenCache != nil {
		if entry, ok := s.qqTokenCache[cacheKey]; ok && entry.token != "" && now.Before(entry.expiresAt) {
			tok := entry.token
			s.qqTokenCacheMu.Unlock()
			return tok, nil
		}
	}
	if forceRefresh && s.qqTokenCache != nil {
		delete(s.qqTokenCache, cacheKey)
	}
	// Singleflight deduplication for concurrent token refreshes on the same credential key.
	if s.qqTokenFlights == nil {
		s.qqTokenFlights = make(map[string]*qqTokenFlight)
	}
	if fl, inFlight := s.qqTokenFlights[cacheKey]; inFlight && !forceRefresh {
		s.qqTokenCacheMu.Unlock()
		select {
		case <-fl.done:
			return fl.token, fl.err
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	gen := s.qqTokenCacheGen
	fl := &qqTokenFlight{done: make(chan struct{})}
	s.qqTokenFlights[cacheKey] = fl
	s.qqTokenCacheMu.Unlock()

	tok, ttl, err := s.fetchQQBotAccessToken(ctx, tokenURL, appID, clientSecret)

	s.qqTokenCacheMu.Lock()
	fl.token = tok
	fl.err = err
	close(fl.done)
	if s.qqTokenFlights[cacheKey] == fl {
		delete(s.qqTokenFlights, cacheKey)
	}
	// Only populate cache if credentials/cache were not cleared while this request was in flight.
	if err == nil && tok != "" && s.qqTokenCacheGen == gen {
		// Official docs: refresh within the last 60 seconds before expiry while the previous token stays valid.
		var cacheDuration time.Duration
		if ttl > qqBotTokenRefreshLead {
			cacheDuration = ttl - qqBotTokenRefreshLead
		} else {
			cacheDuration = ttl / 2
			if cacheDuration < time.Second {
				cacheDuration = time.Second
			}
		}
		if s.qqTokenCache == nil {
			s.qqTokenCache = make(map[string]qqTokenCacheEntry)
		}
		s.evictQQTokenCacheLocked(now)
		s.qqTokenCache[cacheKey] = qqTokenCacheEntry{
			token:     tok,
			expiresAt: now.Add(cacheDuration),
		}
	}
	s.qqTokenCacheMu.Unlock()

	return tok, err
}

func (s *Service) evictQQTokenCacheLocked(now time.Time) {
	if len(s.qqTokenCache) < qqBotTokenCacheMax {
		return
	}
	for k, v := range s.qqTokenCache {
		if !now.Before(v.expiresAt) {
			delete(s.qqTokenCache, k)
		}
	}
	// Hard cap eviction: remove earliest-expiring entries if still at capacity.
	for len(s.qqTokenCache) >= qqBotTokenCacheMax {
		var oldestKey string
		var oldestExp time.Time
		first := true
		for k, v := range s.qqTokenCache {
			if first || v.expiresAt.Before(oldestExp) {
				oldestKey = k
				oldestExp = v.expiresAt
				first = false
			}
		}
		if first {
			break
		}
		delete(s.qqTokenCache, oldestKey)
	}
}

func (s *Service) fetchQQBotAccessToken(ctx context.Context, tokenURL, appID, clientSecret string) (string, time.Duration, error) {
	reqBody, err := json.Marshal(map[string]string{
		"appId":        appID,
		"clientSecret": clientSecret,
	})
	if err != nil {
		return "", 0, err
	}
	defer clear(reqBody)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, bytes.NewReader(reqBody))
	if err != nil {
		return "", 0, redactSecretErr(err, clientSecret)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return "", 0, &qqTokenRetryableError{err: redactSecretErr(err, clientSecret)}
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	defer clear(respBody)

	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		return "", 0, &qqTokenRetryableError{
			err: fmt.Errorf("getAppAccessToken status %d: %s", resp.StatusCode, truncateSecretText(string(respBody), clientSecret)),
		}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", 0, fmt.Errorf("getAppAccessToken status %d: %s", resp.StatusCode, truncateSecretText(string(respBody), clientSecret))
	}

	var parsed struct {
		AccessToken string          `json:"access_token"`
		ExpiresIn   json.RawMessage `json:"expires_in"`
		Code        int             `json:"code"`
		ErrCode     int             `json:"err_code"`
		Message     string          `json:"message"`
	}
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return "", 0, fmt.Errorf("decode access_token response: %w", err)
	}
	bizCode := parsed.ErrCode
	if bizCode == 0 {
		bizCode = parsed.Code
	}
	if bizCode != 0 {
		msg := strings.TrimSpace(parsed.Message)
		if msg == "" {
			msg = string(respBody)
		}
		return "", 0, fmt.Errorf("getAppAccessToken rejected (code=%d): %s", bizCode, truncateSecretText(msg, clientSecret))
	}
	if strings.TrimSpace(parsed.AccessToken) == "" {
		return "", 0, fmt.Errorf("getAppAccessToken returned empty access_token: %s", truncateSecretText(string(respBody), clientSecret))
	}

	ttlSec := parseFlexibleInt(parsed.ExpiresIn, 7200)
	return parsed.AccessToken, time.Duration(ttlSec) * time.Second, nil
}

func (s *Service) clearQQTokenCache() {
	s.qqTokenCacheMu.Lock()
	s.qqTokenCacheGen++
	clear(s.qqTokenCache)
	s.qqTokenCache = nil
	s.qqTokenFlights = nil
	s.qqTokenCacheMu.Unlock()
}

// parseFlexibleInt parses JSON numbers (7200) or quoted numeric strings ("7200").
func parseFlexibleInt(raw json.RawMessage, fallback int) int {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return fallback
	}
	if n, err := strconv.Atoi(trimmed); err == nil && n > 0 {
		return n
	}
	var str string
	if err := json.Unmarshal(raw, &str); err == nil {
		if n, err := strconv.Atoi(strings.TrimSpace(str)); err == nil && n > 0 {
			return n
		}
	}
	return fallback
}

func (s *Service) loadStoredQQBotConfig(ctx context.Context) (*storedQQBotConfig, error) {
	var st storedQQBotConfig
	var enabled int

	err := s.db.QueryRowContext(ctx, `
		SELECT enabled, app_id, client_secret_enc, target_type, target_id, api_base_url, token_url, updated_at
		FROM notify_qqbot_config
		WHERE id = 1
	`).Scan(
		&enabled, &st.cfg.AppID, &st.clientSecretEnc,
		&st.cfg.TargetType, &st.cfg.TargetID, &st.cfg.APIBaseURL, &st.cfg.TokenURL, &st.cfg.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		st.cfg = QQBotConfig{
			Enabled:    false,
			TargetType: QQBotTargetC2C,
			APIBaseURL: DefaultQQBotAPIBase,
		}
		return &st, nil
	}
	if err != nil {
		return nil, fmt.Errorf("query notify_qqbot_config: %w", err)
	}

	st.cfg.Enabled = enabled == 1
	if st.cfg.TargetType == "" {
		st.cfg.TargetType = QQBotTargetC2C
	}
	if st.cfg.APIBaseURL == "" {
		st.cfg.APIBaseURL = DefaultQQBotAPIBase
	}
	st.cfg.HasClientSecret = st.clientSecretEnc != ""
	if st.clientSecretEnc != "" && s.keys != nil {
		raw, decErr := s.keys.Decrypt(crypto.PurposeQQBotSecret, st.clientSecretEnc, []byte(qqBotSecretAAD))
		if decErr != nil {
			st.cfg.CredentialError = true
		} else {
			sec := strings.TrimSpace(string(raw))
			clear(raw)
			st.cfg.ClientSecretMasked = maskToken(sec)
		}
	}
	return &st, nil
}
