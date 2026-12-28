package api

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/lite-plus/lite-plus-next/panel/internal/audit"
	"github.com/lite-plus/lite-plus-next/panel/internal/auth"
	"github.com/lite-plus/lite-plus-next/panel/internal/config"
	"github.com/lite-plus/lite-plus-next/panel/internal/ws"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
)

// ModuleRegistrar allows Phase 2 feature modules (nodemgt, sub, cf, ops, billing, notify, ai)
// to mount their locked /api/v1/* handlers without touching Milestone 1 core routing.
type ModuleRegistrar func(mux *http.ServeMux, deps RouteDeps)

// RouteDeps exposes shared auth, audit, and WSS hub dependencies to mounted Phase 2 modules.
type RouteDeps struct {
	Auth            *auth.Service
	Audit           *audit.Service
	Hub             *ws.Hub
	RegisterDynamic func(fn func(w http.ResponseWriter, r *http.Request) bool)
}

// Server wires all Milestone 1 HTTP routes, middleware, WSS hub, and Phase 2 mount hooks.
type Server struct {
	cfg             config.Config
	auth            *auth.Service
	audit           *audit.Service
	hub             *ws.Hub
	mux             *http.ServeMux
	dynamicHandlers []func(w http.ResponseWriter, r *http.Request) bool
	panelAccessGate func(r *http.Request) bool
	onTOTPChanged   func(ctx context.Context, enabled bool)
}

// NewServer constructs the HTTP router with all Milestone 1 endpoints and optional Phase 2 registrars.
func NewServer(cfg config.Config, authSvc *auth.Service, auditSvc *audit.Service, hub *ws.Hub, modules ...ModuleRegistrar) *Server {
	s := &Server{
		cfg:   cfg,
		auth:  authSvc,
		audit: auditSvc,
		hub:   hub,
		mux:   http.NewServeMux(),
	}
	s.registerMilestone1Routes()

	deps := RouteDeps{
		Auth:  authSvc,
		Audit: auditSvc,
		Hub:   hub,
		RegisterDynamic: func(fn func(w http.ResponseWriter, r *http.Request) bool) {
			if fn != nil {
				s.dynamicHandlers = append(s.dynamicHandlers, fn)
			}
		},
	}
	for _, register := range modules {
		if register != nil {
			register(s.mux, deps)
		}
	}

	if cfg.StaticWebDir != "" {
		s.mux.Handle("/", s.spaFileServer(cfg.StaticWebDir))
	}
	return s
}

func (s *Server) registerMilestone1Routes() {
	m := s.mux

	maxBody := func(limit int64, h http.HandlerFunc) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.Body = http.MaxBytesReader(w, r.Body, limit)
			h(w, r)
		})
	}

	// Public health, install, login & passkey login endpoints
	m.HandleFunc("GET /api/v1/health", s.handleHealth)
	m.HandleFunc("GET /api/v1/install/status", s.handleInstallStatus)
	m.Handle("POST /api/v1/install/setup", maxBody(maxAuthJSONBodyBytes, s.handleInstallSetup))
	m.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	m.HandleFunc("POST /api/v1/auth/login/totp", s.handleLoginTOTP)
	m.HandleFunc("POST /api/v1/auth/passkey/login/begin", s.handlePasskeyLoginBegin)
	m.HandleFunc("POST /api/v1/auth/passkey/login/finish", s.handlePasskeyLoginFinish)

	// Agent multiplexed WSS endpoint
	m.Handle("/api/agent/ws", s.hub)

	// Authenticated routes (Cookie Session or Bearer Token)
	authed := func(h http.HandlerFunc) http.Handler {
		return s.auth.Authenticate(h)
	}
	readScoped := func(h http.HandlerFunc) http.Handler {
		return s.auth.Authenticate(s.auth.RequireScope(auth.ScopeAIRead, s.audit)(h))
	}
	sessionOnly := func(h http.HandlerFunc) http.Handler {
		return s.auth.Authenticate(s.auth.RequireSessionOnly(s.audit)(h))
	}
	sessionStepUp := func(h http.HandlerFunc) http.Handler {
		return s.auth.Authenticate(s.auth.RequireSessionOnly(s.audit)(s.auth.RequireStepUp()(h)))
	}

	m.Handle("GET /api/v1/auth/me", authed(s.handleMe))
	m.Handle("POST /api/v1/auth/logout", authed(s.handleLogout))
	m.Handle("POST /api/v1/auth/session/touch", sessionOnly(s.handleSessionTouch))
	m.Handle("PUT /api/v1/auth/password-login", sessionOnly(s.handleSetPasswordEnabled))
	m.Handle("PUT /api/v1/auth/username", sessionOnly(s.handleChangeUsername))
	m.Handle("PUT /api/v1/auth/password", sessionOnly(s.handleChangePassword))
	m.Handle("GET /api/v1/auth/sessions", sessionOnly(s.handleListSessions))
	m.Handle("POST /api/v1/auth/sessions/revoke", sessionOnly(s.handleRevokeSessions))
	m.Handle("DELETE /api/v1/auth/sessions/{id}", sessionOnly(s.handleRevokeSessionByID))

	// TOTP & Step-Up (Session-only; disable requires step-up)
	m.Handle("POST /api/v1/auth/totp/setup", sessionOnly(s.handleTOTPSetup))
	m.Handle("POST /api/v1/auth/totp/confirm", sessionOnly(s.handleTOTPConfirm))
	m.Handle("POST /api/v1/auth/totp/disable", sessionStepUp(s.handleTOTPDisable))
	m.Handle("POST /api/v1/auth/step-up/totp", sessionOnly(s.handleStepUpTOTP))
	m.Handle("POST /api/v1/auth/step-up/passkey/begin", sessionOnly(s.handlePasskeyStepUpBegin))
	m.Handle("POST /api/v1/auth/step-up/passkey/finish", sessionOnly(s.handlePasskeyStepUpFinish))

	// Passkey management (Session-only)
	m.Handle("GET /api/v1/auth/passkeys", sessionOnly(s.handleListPasskeys))
	m.Handle("POST /api/v1/auth/passkeys/register/begin", sessionOnly(s.handlePasskeyRegisterBegin))
	m.Handle("POST /api/v1/auth/passkeys/register/finish", sessionOnly(s.handlePasskeyRegisterFinish))
	m.Handle("PATCH /api/v1/auth/passkeys/{id}", sessionOnly(s.handlePasskeyRename))
	m.Handle("DELETE /api/v1/auth/passkeys/{id}", sessionOnly(s.handlePasskeyDelete))

	// Scoped AI / Site API Tokens (Session-only management)
	m.Handle("GET /api/v1/tokens", sessionOnly(s.handleListTokens))
	m.Handle("POST /api/v1/tokens", sessionOnly(s.handleCreateToken))
	m.Handle("DELETE /api/v1/tokens/{id}", sessionOnly(s.handleDeleteToken))

	// Structured Audit Logs (Admin session or ai:read+)
	m.Handle("GET /api/v1/audit-logs", readScoped(s.handleListAuditLogs))
}

// SetOnAdminActivity registers a hook fired on authenticated admin/API HTTP requests
// (used to drive adaptive fast/idle agent reporting cadence).
func (s *Server) SetOnAdminActivity(fn func()) {
	if s.auth != nil {
		s.auth.SetOnActivity(fn)
	}
}

// SetOnTOTPChanged registers a hook invoked whenever admin TOTP 2FA is enabled or disabled
// (used to auto-sync the shared TOTP secret with isolated SSH 2FA KV).
func (s *Server) SetOnTOTPChanged(fn func(ctx context.Context, enabled bool)) {
	s.onTOTPChanged = fn
}

// SetPanelAccessGate registers an optional outer middleware gate enforcing panel public access lockdown.
func (s *Server) SetPanelAccessGate(fn func(r *http.Request) bool) {
	s.panelAccessGate = fn
}

// Handler returns the root http.Handler wrapped with access gate, CORS headers, and dynamic non-API dispatchers.
func (s *Server) Handler() http.Handler {
	var h http.Handler = s.mux
	if len(s.dynamicHandlers) > 0 {
		dyn := append([]func(http.ResponseWriter, *http.Request) bool(nil), s.dynamicHandlers...)
		next := h
		h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && !strings.HasPrefix(r.URL.Path, "/api/") {
				for _, fn := range dyn {
					if fn(w, r) {
						return
					}
				}
			}
			next.ServeHTTP(w, r)
		})
	}
	h = s.csrfSameOriginMiddleware(h)
	h = s.corsMiddleware(h)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.panelAccessGate != nil && !s.panelAccessGate(r) {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		h.ServeHTTP(w, r)
	})
}

func normalizeOriginKey(raw string) (scheme, hostPort string, ok bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.User != nil {
		return "", "", false
	}
	scheme = strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", "", false
	}
	if u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", "", false
	}
	hostPort, ok = normalizeHostPort(scheme, u.Host)
	return scheme, hostPort, ok
}

func normalizeHostPort(scheme, rawHost string) (string, bool) {
	rawHost = strings.TrimSpace(rawHost)
	if rawHost == "" {
		return "", false
	}
	u, err := url.Parse(scheme + "://" + rawHost)
	if err != nil || u.Host == "" || u.User != nil {
		return "", false
	}
	hostname := strings.ToLower(u.Hostname())
	if hostname == "" {
		return "", false
	}
	port := u.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else if scheme == "http" {
			port = "80"
		}
	}
	return net.JoinHostPort(hostname, port), true
}

func buildAllowedOriginSet(origins []string) map[string]struct{} {
	allowed := make(map[string]struct{}, len(origins))
	for _, raw := range origins {
		if scheme, hp, ok := normalizeOriginKey(raw); ok {
			allowed[scheme+"://"+hp] = struct{}{}
		}
	}
	return allowed
}

func (s *Server) csrfSameOriginMiddleware(next http.Handler) http.Handler {
	allowedOrigins := buildAllowedOriginSet(s.cfg.CORSAllowedOrigins)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(r.Header.Get("Authorization"))), "bearer ") {
			next.ServeHTTP(w, r)
			return
		}

		rawOrigin := strings.TrimSpace(r.Header.Get("Origin"))
		originTrusted := false
		if rawOrigin != "" {
			oScheme, oHostPort, ok := normalizeOriginKey(rawOrigin)
			if !ok {
				apierr.WriteError(w, apierr.Forbidden("AUTH_FORBIDDEN", "invalid Origin header"))
				return
			}
			if _, inWhitelist := allowedOrigins[oScheme+"://"+oHostPort]; inWhitelist {
				originTrusted = true
			} else {
				if r.TLS != nil && oScheme != "https" {
					apierr.WriteError(w, apierr.Forbidden("AUTH_FORBIDDEN", "origin scheme mismatch"))
					return
				}
				if rHostPort, rOk := normalizeHostPort(oScheme, r.Host); rOk && rHostPort == oHostPort {
					originTrusted = true
				} else if auth.IsTrustedProxyRequest(r) {
					if xfh := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Host"), ",")[0]); xfh != "" {
						if xfHostPort, xfOk := normalizeHostPort(oScheme, xfh); xfOk && xfHostPort == oHostPort {
							originTrusted = true
						}
					}
				}
				if !originTrusted {
					apierr.WriteError(w, apierr.Forbidden("AUTH_FORBIDDEN", "origin does not match request host"))
					return
				}
			}
		}

		if !originTrusted {
			sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
			if sfs == "cross-site" || sfs == "same-site" {
				apierr.WriteError(w, apierr.Forbidden("AUTH_FORBIDDEN", "cross-site request rejected"))
				return
			}
		}

		ct := strings.TrimSpace(r.Header.Get("Content-Type"))
		isMultipartUpload := r.Method == http.MethodPost && r.URL.Path == "/api/v1/decoy-templates/upload"
		if isMultipartUpload {
			if !strings.HasPrefix(strings.ToLower(ct), "multipart/form-data") {
				apierr.WriteError(w, apierr.Forbidden("AUTH_FORBIDDEN", "request Content-Type must be multipart/form-data"))
				return
			}
		} else if ct != "" || r.ContentLength != 0 {
			if !strings.HasPrefix(strings.ToLower(ct), "application/json") {
				apierr.WriteError(w, apierr.Forbidden("AUTH_FORBIDDEN", "request Content-Type must be application/json"))
				return
			}
		}

		next.ServeHTTP(w, r)
	})
}

func (s *Server) corsMiddleware(next http.Handler) http.Handler {
	allowed := buildAllowedOriginSet(s.cfg.CORSAllowedOrigins)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := strings.TrimSpace(r.Header.Get("Origin"))
		if origin != "" {
			if scheme, hp, ok := normalizeOriginKey(origin); ok {
				if _, match := allowed[scheme+"://"+hp]; match {
					w.Header().Set("Access-Control-Allow-Origin", origin)
					w.Header().Set("Access-Control-Allow-Credentials", "true")
					w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Lite-Client, X-Passkey-Challenge-ID, Idempotency-Key")
					w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
					w.Header().Set("Vary", "Origin")
				}
			}
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func isStaticAssetPath(p string) bool {
	ext := strings.ToLower(filepath.Ext(p))
	switch ext {
	case ".ico", ".svg", ".png", ".jpg", ".jpeg", ".webp", ".gif", ".avif",
		".css", ".js", ".mjs", ".map", ".wasm",
		".woff", ".woff2", ".ttf", ".eot", ".otf",
		".json", ".txt", ".xml", ".pdf":
		return true
	}
	return false
}

func (s *Server) spaFileServer(root string) http.Handler {
	fsHandler := http.FileServer(http.Dir(root))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			http.NotFound(w, r)
			return
		}
		clean := filepath.Clean(strings.TrimPrefix(r.URL.Path, "/"))
		candidate := filepath.Join(root, clean)
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			fsHandler.ServeHTTP(w, r)
			return
		}
		// Never mis-serve index.html (200 text/html) for missing static assets (.ico, .svg, .png, .js, etc.).
		if isStaticAssetPath(r.URL.Path) {
			http.NotFound(w, r)
			return
		}
		http.ServeFile(w, r, filepath.Join(root, "index.html"))
	})
}
