package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/audit"
	"github.com/lite-plus/lite-plus-next/panel/internal/auth"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
)

const (
	maxAuthJSONBodyBytes    int64 = 16 * 1024
	maxPasskeyJSONBodyBytes int64 = 64 * 1024
)

func decodeAuthJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxAuthJSONBodyBytes)
	return json.NewDecoder(r.Body).Decode(dst)
}

func safeAuditReason(err error) string {
	var ae *apierr.Error
	if errors.As(err, &ae) && ae.Code != "" {
		return ae.Code
	}
	return "internal_error"
}

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type loginTOTPRequest struct {
	ChallengeToken string `json:"challenge_token"`
	Code           string `json:"code"`
}

type totpCodeRequest struct {
	Code string `json:"code"`
}

type passkeyBeginRegisterRequest struct {
	Name string `json:"name"`
}

type passkeyRenameRequest struct {
	Name string `json:"name"`
}

type meResponse struct {
	AuthMethod       string          `json:"auth_method"`
	Scope            auth.Scope      `json:"scope"`
	Admin            *auth.AdminInfo `json:"admin,omitempty"`
	TokenID          string          `json:"token_id,omitempty"`
	TokenName        string          `json:"token_name,omitempty"`
	StepUpVerifiedAt *string         `json:"step_up_verified_at,omitempty"`
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if err := decodeAuthJSON(w, r, &req); err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
		return
	}
	username := strings.TrimSpace(req.Username)
	ip := auth.ClientIP(r)

	res, err := s.auth.LoginWithPassword(r.Context(), username, req.Password, ip, r.UserAgent())
	if err != nil {
		_ = s.audit.RecordMap(r.Context(), audit.Entry{
			ActorType:  audit.ActorAdmin,
			ClientName: "web-admin",
			Action:     "auth.login",
			IP:         ip,
			Status:     audit.StatusDenied,
		}, map[string]any{"username": username, "error": err.Error()})
		apierr.WriteError(w, err)
		return
	}

	if !res.RequiresTOTP && res.Session != nil {
		s.auth.SetSessionCookie(w, res.SessionToken, res.Session.ExpiresAt)
		_ = s.audit.RecordMap(r.Context(), audit.Entry{
			ActorType:  audit.ActorAdmin,
			ActorID:    res.Admin.ID,
			ClientName: "web-admin",
			Action:     "auth.login",
			IP:         ip,
			Status:     audit.StatusOK,
		}, map[string]any{"method": "password", "username": res.Admin.Username})
	}
	apierr.WriteJSON(w, http.StatusOK, res)
}

func (s *Server) handleLoginTOTP(w http.ResponseWriter, r *http.Request) {
	var req loginTOTPRequest
	if err := decodeAuthJSON(w, r, &req); err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
		return
	}
	ip := auth.ClientIP(r)
	res, err := s.auth.CompleteTOTPLogin(r.Context(), strings.TrimSpace(req.ChallengeToken), strings.TrimSpace(req.Code), ip)
	if err != nil {
		_ = s.audit.RecordMap(r.Context(), audit.Entry{
			ActorType:  audit.ActorAdmin,
			ClientName: "web-admin",
			Action:     "auth.login.totp",
			IP:         ip,
			Status:     audit.StatusDenied,
		}, map[string]any{"error": err.Error()})
		apierr.WriteError(w, err)
		return
	}

	s.auth.SetSessionCookie(w, res.SessionToken, res.Session.ExpiresAt)
	_ = s.audit.RecordMap(r.Context(), audit.Entry{
		ActorType:  audit.ActorAdmin,
		ActorID:    res.Admin.ID,
		ClientName: "web-admin",
		Action:     "auth.login",
		IP:         ip,
		Status:     audit.StatusOK,
	}, map[string]any{"method": "password+totp", "username": res.Admin.Username})

	apierr.WriteJSON(w, http.StatusOK, res)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if ok && p.SessionID != "" {
		_ = s.auth.DestroySession(r.Context(), p.SessionID)
		_ = s.audit.Record(r.Context(), audit.Entry{
			ActorType:  p.ActorType,
			ActorID:    p.AdminID,
			ClientName: p.ClientName,
			Action:     "auth.logout",
			IP:         auth.ClientIP(r),
			Status:     audit.StatusOK,
		})
	}
	s.auth.ClearSessionCookie(w)
	apierr.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	resp := meResponse{
		AuthMethod: p.AuthMethod,
		Scope:      p.Scope,
		TokenID:    p.TokenID,
		TokenName:  p.TokenName,
	}
	if admin, err := s.auth.GetAdminByID(r.Context(), p.AdminID); err == nil {
		resp.Admin = admin
	}
	if p.StepUpVerifiedAt != nil {
		formatted := db.FormatUTC(*p.StepUpVerifiedAt)
		resp.StepUpVerifiedAt = &formatted
	}
	apierr.WriteJSON(w, http.StatusOK, resp)
}

func (s *Server) handleSessionTouch(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	sess, err := s.auth.TouchSession(r.Context(), p.SessionID)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"expires_at":      db.FormatUTC(sess.ExpiresAt),
		"idle_expires_at": db.FormatUTC(sess.IdleExpiresAt),
	})
}

func (s *Server) handleTOTPSetup(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	admin, err := s.auth.GetAdminByID(r.Context(), p.AdminID)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	if admin != nil && admin.TOTPEnabled {
		fresh, err := s.auth.IsStepUpFresh(r.Context(), p.SessionID, p.AdminID)
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		if !fresh {
			apierr.WriteError(w, apierr.Forbidden(apierr.CodeAuthStepUpRequired,
				"step-up verification is required to reconfigure TOTP").
				WithSuggestion("verify via TOTP or Passkey step-up and retry"))
			return
		}
	}
	res, err := s.auth.BeginTOTPSetup(r.Context(), p.AdminID, p.Username)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, res)
}

func (s *Server) handleTOTPConfirm(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	var req totpCodeRequest
	if err := decodeAuthJSON(w, r, &req); err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
		return
	}
	ip := auth.ClientIP(r)
	if allowed, retryAfter := s.auth.CheckReauthAllowed(ip, p.AdminID); !allowed {
		apierr.WriteError(w, apierr.TooManyRequests(apierr.CodeAuthRateLimited,
			fmt.Sprintf("too many failed verification attempts, locked for %ds", int(retryAfter.Seconds()))).
			WithSuggestion("wait 3 minutes before retrying"))
		return
	}
	if err := s.auth.ConfirmTOTPSetup(r.Context(), p.AdminID, req.Code); err != nil {
		var ae *apierr.Error
		if errors.As(err, &ae) && (ae.Code == apierr.CodeAuthTOTPInvalid || ae.Code == apierr.CodeAuthTOTPReplayed) {
			s.auth.RecordReauthFailure(ip, p.AdminID)
		}
		apierr.WriteError(w, err)
		return
	}
	s.auth.ResetReauthFailures(ip, p.AdminID)
	if s.onTOTPChanged != nil {
		go func() {
			bgCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			s.onTOTPChanged(bgCtx, true)
		}()
	}
	if err := s.auth.MarkStepUpVerified(r.Context(), p.SessionID); err != nil {
		apierr.WriteError(w, err)
		return
	}
	_ = s.audit.Record(r.Context(), audit.Entry{
		ActorType:    audit.ActorAdmin,
		ActorID:      p.AdminID,
		ClientName:   p.ClientName,
		Action:       "auth.totp.enable",
		ResourceType: "admin",
		ResourceID:   p.AdminID,
		IP:           ip,
		Status:       audit.StatusOK,
	})
	apierr.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleTOTPDisable(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	if err := s.auth.DisableTOTP(r.Context(), p.AdminID); err != nil {
		apierr.WriteError(w, err)
		return
	}
	if s.onTOTPChanged != nil {
		go func() {
			bgCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			s.onTOTPChanged(bgCtx, false)
		}()
	}
	_ = s.audit.Record(r.Context(), audit.Entry{
		ActorType:    audit.ActorAdmin,
		ActorID:      p.AdminID,
		ClientName:   p.ClientName,
		Action:       "auth.totp.disable",
		ResourceType: "admin",
		ResourceID:   p.AdminID,
		IP:           auth.ClientIP(r),
		Status:       audit.StatusOK,
	})
	apierr.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleStepUpTOTP(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	var req totpCodeRequest
	if err := decodeAuthJSON(w, r, &req); err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
		return
	}
	ip := auth.ClientIP(r)
	if allowed, retryAfter := s.auth.CheckReauthAllowed(ip, p.AdminID); !allowed {
		apierr.WriteError(w, apierr.TooManyRequests(apierr.CodeAuthRateLimited,
			fmt.Sprintf("too many failed verification attempts, locked for %ds", int(retryAfter.Seconds()))).
			WithSuggestion("wait 3 minutes before retrying"))
		return
	}
	if err := s.auth.VerifyTOTP(r.Context(), p.AdminID, req.Code); err != nil {
		var ae *apierr.Error
		if errors.As(err, &ae) && (ae.Code == apierr.CodeAuthTOTPInvalid || ae.Code == apierr.CodeAuthTOTPReplayed) {
			s.auth.RecordReauthFailure(ip, p.AdminID)
		}
		apierr.WriteError(w, err)
		return
	}
	s.auth.ResetReauthFailures(ip, p.AdminID)
	if err := s.auth.MarkStepUpVerified(r.Context(), p.SessionID); err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, map[string]any{
		"ok":                  true,
		"step_up_verified_at": db.FormatUTC(db.NowUTC()),
	})
}

func (s *Server) handlePasskeyStepUpBegin(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	challengeID, options, err := s.auth.BeginPasskeyStepUp(r.Context(), p.AdminID, p.SessionID, auth.ClientIP(r))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, map[string]any{
		"challenge_id": challengeID,
		"options":      options,
	})
}

func (s *Server) handlePasskeyStepUpFinish(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	challengeID := strings.TrimSpace(r.URL.Query().Get("challenge_id"))
	if challengeID == "" {
		challengeID = strings.TrimSpace(r.Header.Get("X-Passkey-Challenge-ID"))
	}
	if challengeID == "" {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeValidationFailed, "challenge_id query parameter or header is required").WithField("challenge_id"))
		return
	}
	ip := auth.ClientIP(r)
	r.Body = http.MaxBytesReader(w, r.Body, maxPasskeyJSONBodyBytes)
	if err := s.auth.FinishPasskeyStepUp(r.Context(), p.AdminID, p.SessionID, ip, challengeID, r); err != nil {
		_ = s.audit.RecordMap(r.Context(), audit.Entry{
			ActorType:    audit.ActorAdmin,
			ActorID:      p.AdminID,
			ClientName:   p.ClientName,
			Action:       "auth.step_up.passkey",
			ResourceType: "admin",
			ResourceID:   p.AdminID,
			IP:           ip,
			Status:       audit.StatusDenied,
		}, map[string]any{"reason": safeAuditReason(err)})
		apierr.WriteError(w, err)
		return
	}
	_ = s.audit.Record(r.Context(), audit.Entry{
		ActorType:    audit.ActorAdmin,
		ActorID:      p.AdminID,
		ClientName:   p.ClientName,
		Action:       "auth.step_up.passkey",
		ResourceType: "admin",
		ResourceID:   p.AdminID,
		IP:           ip,
		Status:       audit.StatusOK,
	})
	apierr.WriteJSON(w, http.StatusOK, map[string]any{
		"ok":                  true,
		"step_up_verified_at": db.FormatUTC(db.NowUTC()),
	})
}

func (s *Server) handlePasskeyLoginBegin(w http.ResponseWriter, r *http.Request) {
	challengeID, assertion, err := s.auth.BeginDiscoverablePasskeyLogin(r.Context(), auth.ClientIP(r))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, map[string]any{
		"challenge_id": challengeID,
		"options":      assertion,
	})
}

func (s *Server) handlePasskeyLoginFinish(w http.ResponseWriter, r *http.Request) {
	challengeID := strings.TrimSpace(r.URL.Query().Get("challenge_id"))
	if challengeID == "" {
		challengeID = strings.TrimSpace(r.Header.Get("X-Passkey-Challenge-ID"))
	}
	if challengeID == "" {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeValidationFailed, "challenge_id query parameter or header is required").WithField("challenge_id"))
		return
	}
	ip := auth.ClientIP(r)
	r.Body = http.MaxBytesReader(w, r.Body, maxPasskeyJSONBodyBytes)
	admin, err := s.auth.FinishDiscoverablePasskeyLogin(r.Context(), ip, challengeID, r)
	if err != nil {
		_ = s.audit.RecordMap(r.Context(), audit.Entry{
			ActorType:  audit.ActorAdmin,
			ClientName: "web-admin",
			Action:     "auth.passkey.login",
			IP:         ip,
			Status:     audit.StatusDenied,
		}, map[string]any{"error": err.Error()})
		apierr.WriteError(w, err)
		return
	}

	rawTok, sess, err := s.auth.CreateSession(r.Context(), admin.ID, ip, r.UserAgent(), true)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	s.auth.SetSessionCookie(w, rawTok, sess.ExpiresAt)
	s.auth.EmitLoginEvent(r.Context(), auth.LoginEvent{
		Success:  true,
		Username: admin.Username,
		Method:   "passkey",
		IP:       ip,
	})
	_ = s.audit.RecordMap(r.Context(), audit.Entry{
		ActorType:  audit.ActorAdmin,
		ActorID:    admin.ID,
		ClientName: "web-admin",
		Action:     "auth.login",
		IP:         ip,
		Status:     audit.StatusOK,
	}, map[string]any{"method": "passkey", "username": admin.Username})

	apierr.WriteJSON(w, http.StatusOK, auth.LoginResult{
		RequiresTOTP: false,
		Session:      sess,
		Admin:        admin,
	})
}

func (s *Server) handleListPasskeys(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	items, err := s.auth.ListPasskeys(r.Context(), p.AdminID)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handlePasskeyRegisterBegin(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	var req passkeyBeginRegisterRequest
	r.Body = http.MaxBytesReader(w, r.Body, maxAuthJSONBodyBytes)
	_ = json.NewDecoder(r.Body).Decode(&req)
	challengeID, creation, err := s.auth.BeginPasskeyRegistration(r.Context(), p.AdminID, req.Name)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, map[string]any{
		"challenge_id": challengeID,
		"options":      creation,
	})
}

func (s *Server) handlePasskeyRegisterFinish(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	challengeID := strings.TrimSpace(r.URL.Query().Get("challenge_id"))
	if challengeID == "" {
		challengeID = strings.TrimSpace(r.Header.Get("X-Passkey-Challenge-ID"))
	}
	if challengeID == "" {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeValidationFailed, "challenge_id is required").WithField("challenge_id"))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxPasskeyJSONBodyBytes)
	summary, err := s.auth.FinishPasskeyRegistration(r.Context(), p.AdminID, challengeID, r)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	_ = s.audit.RecordMap(r.Context(), audit.Entry{
		ActorType:    audit.ActorAdmin,
		ActorID:      p.AdminID,
		ClientName:   p.ClientName,
		Action:       "auth.passkey.register",
		ResourceType: "passkey",
		ResourceID:   summary.ID,
		IP:           auth.ClientIP(r),
		Status:       audit.StatusOK,
	}, map[string]any{"name": summary.Name})
	apierr.WriteJSON(w, http.StatusCreated, summary)
}

func (s *Server) handlePasskeyRename(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	id := r.PathValue("id")
	var req passkeyRenameRequest
	if err := decodeAuthJSON(w, r, &req); err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
		return
	}
	if err := s.auth.RenamePasskey(r.Context(), p.AdminID, id, req.Name); err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handlePasskeyDelete(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	id := r.PathValue("id")
	if err := s.auth.DeletePasskey(r.Context(), p.AdminID, id); err != nil {
		apierr.WriteError(w, err)
		return
	}
	_ = s.audit.Record(r.Context(), audit.Entry{
		ActorType:    audit.ActorAdmin,
		ActorID:      p.AdminID,
		ClientName:   p.ClientName,
		Action:       "auth.passkey.delete",
		ResourceType: "passkey",
		ResourceID:   id,
		IP:           auth.ClientIP(r),
		Status:       audit.StatusOK,
	})
	apierr.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

type setPasswordEnabledRequest struct {
	Enabled         bool   `json:"enabled"`
	CurrentPassword string `json:"current_password,omitempty"`
}

func (s *Server) handleSetPasswordEnabled(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	var req setPasswordEnabledRequest
	if err := decodeAuthJSON(w, r, &req); err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
		return
	}
	ip := auth.ClientIP(r)
	if err := s.auth.CheckPasswordLoginToggleAuth(r.Context(), p.AdminID, p.SessionID, req.CurrentPassword, ip); err != nil {
		_ = s.audit.RecordMap(r.Context(), audit.Entry{
			ActorType:    audit.ActorAdmin,
			ActorID:      p.AdminID,
			ClientName:   p.ClientName,
			Action:       "auth.password_login.update",
			ResourceType: "admin",
			ResourceID:   p.AdminID,
			IP:           ip,
			Status:       audit.StatusDenied,
		}, map[string]any{"reason": safeAuditReason(err)})
		apierr.WriteError(w, err)
		return
	}
	if err := s.auth.SetPasswordEnabled(r.Context(), p.AdminID, req.Enabled); err != nil {
		apierr.WriteError(w, err)
		return
	}
	_ = s.audit.RecordMap(r.Context(), audit.Entry{
		ActorType:    audit.ActorAdmin,
		ActorID:      p.AdminID,
		ClientName:   p.ClientName,
		Action:       "auth.password_login.update",
		ResourceType: "admin",
		ResourceID:   p.AdminID,
		IP:           ip,
		Status:       audit.StatusOK,
	}, map[string]any{"password_enabled": req.Enabled})
	apierr.WriteJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"password_enabled": req.Enabled,
	})
}

type changeUsernameRequest struct {
	NewUsername     string `json:"new_username"`
	CurrentPassword string `json:"current_password,omitempty"`
}

func (s *Server) handleChangeUsername(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	var req changeUsernameRequest
	if err := decodeAuthJSON(w, r, &req); err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
		return
	}
	ip := auth.ClientIP(r)
	res, err := s.auth.ChangeUsername(r.Context(), p.AdminID, p.SessionID, req.NewUsername, req.CurrentPassword, ip)
	if err != nil {
		_ = s.audit.RecordMap(r.Context(), audit.Entry{
			ActorType:    audit.ActorAdmin,
			ActorID:      p.AdminID,
			ClientName:   p.ClientName,
			Action:       "auth.username.update",
			ResourceType: "admin",
			ResourceID:   p.AdminID,
			IP:           ip,
			Status:       audit.StatusDenied,
		}, map[string]any{"reason": safeAuditReason(err)})
		apierr.WriteError(w, err)
		return
	}
	_ = s.audit.RecordMap(r.Context(), audit.Entry{
		ActorType:    audit.ActorAdmin,
		ActorID:      p.AdminID,
		ClientName:   p.ClientName,
		Action:       "auth.username.update",
		ResourceType: "admin",
		ResourceID:   p.AdminID,
		IP:           ip,
		Status:       audit.StatusOK,
	}, map[string]any{
		"old_username": res.OldUsername,
		"new_username": res.Admin.Username,
	})
	apierr.WriteJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"admin": res.Admin,
	})
}

type changePasswordRequest struct {
	CurrentPassword string `json:"current_password,omitempty"`
	NewPassword     string `json:"new_password"`
	RevokeAll       bool   `json:"revoke_all"`
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	var req changePasswordRequest
	if err := decodeAuthJSON(w, r, &req); err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
		return
	}
	ip := auth.ClientIP(r)
	res, err := s.auth.ChangePassword(r.Context(), p.AdminID, p.SessionID, req.CurrentPassword, req.NewPassword, req.RevokeAll, ip, r.UserAgent())
	if err != nil {
		_ = s.audit.RecordMap(r.Context(), audit.Entry{
			ActorType:    audit.ActorAdmin,
			ActorID:      p.AdminID,
			ClientName:   p.ClientName,
			Action:       "auth.password.update",
			ResourceType: "admin",
			ResourceID:   p.AdminID,
			IP:           ip,
			Status:       audit.StatusDenied,
		}, map[string]any{"reason": safeAuditReason(err)})
		apierr.WriteError(w, err)
		return
	}
	if res.SessionRotated && res.NewSession != nil {
		s.auth.SetSessionCookie(w, res.NewSessionToken, res.NewSession.ExpiresAt)
	} else if res.CurrentRevoked {
		s.auth.ClearSessionCookie(w)
	}
	_ = s.audit.RecordMap(r.Context(), audit.Entry{
		ActorType:    audit.ActorAdmin,
		ActorID:      p.AdminID,
		ClientName:   p.ClientName,
		Action:       "auth.password.update",
		ResourceType: "admin",
		ResourceID:   p.AdminID,
		IP:           ip,
		Status:       audit.StatusOK,
	}, map[string]any{
		"revoked_count":   res.RevokedCount,
		"current_revoked": res.CurrentRevoked,
		"session_rotated": res.SessionRotated,
	})
	apierr.WriteJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"revoked_count":   res.RevokedCount,
		"current_revoked": res.CurrentRevoked,
		"session_rotated": res.SessionRotated,
	})
}

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	items, err := s.auth.ListSessions(r.Context(), p.AdminID, p.SessionID)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

type revokeSessionsRequest struct {
	Scope string `json:"scope"`
}

func (s *Server) handleRevokeSessions(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	var req revokeSessionsRequest
	if err := decodeAuthJSON(w, r, &req); err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
		return
	}
	ip := auth.ClientIP(r)
	res, err := s.auth.RevokeSessions(r.Context(), p.AdminID, p.SessionID, req.Scope)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	if res.CurrentRevoked {
		s.auth.ClearSessionCookie(w)
	}
	s.auth.EmitSecurityEvent(auth.SecurityEvent{
		Kind:           "sessions_revoked",
		Username:       p.Username,
		IP:             ip,
		Scope:          strings.TrimSpace(req.Scope),
		RevokedCount:   res.RevokedCount,
		CurrentRevoked: res.CurrentRevoked,
	})
	_ = s.audit.RecordMap(r.Context(), audit.Entry{
		ActorType:    audit.ActorAdmin,
		ActorID:      p.AdminID,
		ClientName:   p.ClientName,
		Action:       "auth.sessions.revoke",
		ResourceType: "admin",
		ResourceID:   p.AdminID,
		IP:           ip,
		Status:       audit.StatusOK,
	}, map[string]any{
		"scope":           strings.TrimSpace(req.Scope),
		"revoked_count":   res.RevokedCount,
		"current_revoked": res.CurrentRevoked,
	})
	apierr.WriteJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"revoked_count":   res.RevokedCount,
		"current_revoked": res.CurrentRevoked,
	})
}

func (s *Server) handleRevokeSessionByID(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	id := strings.TrimSpace(r.PathValue("id"))
	ip := auth.ClientIP(r)
	currentRevoked, err := s.auth.RevokeSessionByID(r.Context(), p.AdminID, p.SessionID, id)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	if currentRevoked {
		s.auth.ClearSessionCookie(w)
	}
	s.auth.EmitSecurityEvent(auth.SecurityEvent{
		Kind:           "sessions_revoked",
		Username:       p.Username,
		IP:             ip,
		Scope:          "single",
		RevokedCount:   1,
		CurrentRevoked: currentRevoked,
	})
	_ = s.audit.RecordMap(r.Context(), audit.Entry{
		ActorType:    audit.ActorAdmin,
		ActorID:      p.AdminID,
		ClientName:   p.ClientName,
		Action:       "auth.session.revoke",
		ResourceType: "admin_session",
		ResourceID:   id,
		IP:           ip,
		Status:       audit.StatusOK,
	}, map[string]any{"current_revoked": currentRevoked})
	apierr.WriteJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"current_revoked": currentRevoked,
	})
}
