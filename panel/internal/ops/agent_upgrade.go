package ops

import (
	"bufio"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/audit"
	"github.com/lite-plus/lite-plus-next/panel/internal/auth"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/panel/internal/notify"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/buildinfo"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
	"github.com/lite-plus/lite-plus-next/shared/netguard"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

const (
	UpgradeModeManual     = "manual"
	UpgradeModeIdle       = "idle"
	UpgradeModeWindow     = "window"
	UpgradeModeWindowIdle = "window_idle"
	UpgradeModeImmediate  = "immediate"

	DefaultUpgradeIdleSeconds = 180
	DefaultUpgradeWindowStart = "03:00"
	DefaultUpgradeWindowEnd   = "05:00"
	DefaultUpgradeTimezone    = "Asia/Shanghai"

	defaultAgentReleaseRepo  = "xiaoyonghaoe/lite-plus-next"
	releaseChecksumCacheTTL  = 10 * time.Minute
	maxCachedReleaseTags     = 3
	maxCachedChecksumsMap    = 16
	maxCachedAgentBinarySize = 200 * 1024 * 1024
	upgradeNotifyDedupTTL    = 60 * time.Second
)

var (
	safeVersionTagRe = regexp.MustCompile(`^[vV]?[0-9A-Za-z._-]{1,64}$`)
	safeAgentAssetRe = regexp.MustCompile(`^lite-agent-linux-(amd64|arm64)$`)
	safeRepoRe       = regexp.MustCompile(`^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$`)
	sha256HexRe      = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type refMutex struct {
	mu   sync.Mutex
	refs int
}

type cachedChecksums struct {
	entries   map[string]string
	sigs      map[string]string // optional hex Ed25519 signature per asset
	fetchedAt time.Time
}

type upgradeBackoffEntry struct {
	failures  int
	nextTryAt time.Time
}

// ValidUpgradeModes returns all supported per-server agent upgrade modes.
func ValidUpgradeModes() []string {
	return []string{
		UpgradeModeManual,
		UpgradeModeIdle,
		UpgradeModeWindow,
		UpgradeModeWindowIdle,
		UpgradeModeImmediate,
	}
}

// IsValidUpgradeMode checks whether m is a supported upgrade policy mode.
func IsValidUpgradeMode(m string) bool {
	switch strings.ToLower(strings.TrimSpace(m)) {
	case UpgradeModeManual, UpgradeModeIdle, UpgradeModeWindow, UpgradeModeWindowIdle, UpgradeModeImmediate:
		return true
	default:
		return false
	}
}

func isValidHHMM(raw string) bool {
	parts := strings.Split(strings.TrimSpace(raw), ":")
	if len(parts) != 2 {
		return false
	}
	h, err1 := strconv.Atoi(parts[0])
	m, err2 := strconv.Atoi(parts[1])
	return err1 == nil && err2 == nil && h >= 0 && h <= 23 && m >= 0 && m <= 59
}

func isSafeVersionTag(v string) bool {
	v = strings.TrimSpace(v)
	return safeVersionTagRe.MatchString(v) && !strings.Contains(v, "..")
}

// PanelVersion returns the current Panel build version (target version for managed Agents).
func (s *Service) PanelVersion() string {
	if s.panelVersionFn != nil {
		if v := strings.TrimSpace(s.panelVersionFn()); v != "" {
			return v
		}
	}
	return buildinfo.Version
}

func (s *Service) agentReleaseRepo() string {
	if env := strings.TrimSpace(os.Getenv("LITE_AGENT_RELEASE_REPO")); env != "" && safeRepoRe.MatchString(env) && !strings.Contains(env, "..") {
		return env
	}
	if s.upgradeReleaseRepo != "" && safeRepoRe.MatchString(s.upgradeReleaseRepo) {
		return s.upgradeReleaseRepo
	}
	return defaultAgentReleaseRepo
}

func (s *Service) releaseCacheDir() (string, error) {
	base := strings.TrimSpace(s.dataDir)
	if base == "" {
		return "", errors.New("panel data_dir is not configured for release cache")
	}
	return filepath.Join(base, "releases"), nil
}

// TriggerUpgradeRequest is the body of POST /api/v1/servers/{uuid}/upgrade.
type TriggerUpgradeRequest struct {
	Action         string `json:"action"`                    // stage | apply | cancel | rollback | reset
	Force          bool   `json:"force,omitempty"`           // apply immediately regardless of policy
	AllowDowngrade bool   `json:"allow_downgrade,omitempty"` // explicit opt-in to downgrade
	TargetVersion  string `json:"target_version,omitempty"`  // defaults to PanelVersion()
	Reason         string `json:"reason,omitempty"`          // optional reason for cancel/rollback/reset
}

// TriggerUpgradeResponse returns the Agent's structured ack for a single-node upgrade RPC.
type TriggerUpgradeResponse struct {
	ServerUUID    string                          `json:"server_uuid"`
	Action        string                          `json:"action"`
	TargetVersion string                          `json:"target_version"`
	Ack           wsproto.AgentUpgradeAckResponse `json:"ack"`
}

// BatchUpgradeRequest is the body of POST /api/v1/servers/upgrade-batch.
type BatchUpgradeRequest struct {
	UUIDs          []string `json:"uuids,omitempty"` // omitted/nil => all online outdated self-upgradeable nodes; explicit non-nil empty/blank => 400
	Action         string   `json:"action"`          // stage | apply | cancel
	Force          bool     `json:"force,omitempty"`
	AllowDowngrade bool     `json:"allow_downgrade,omitempty"`
	TargetVersion  string   `json:"target_version,omitempty"`
}

// BatchUpgradeItem summarizes one server's result inside a batch operation.
type BatchUpgradeItem struct {
	ServerUUID string `json:"server_uuid"`
	ServerName string `json:"server_name"`
	OK         bool   `json:"ok"`
	State      string `json:"state,omitempty"`
	Detail     string `json:"detail,omitempty"`
}

// AgentUpgradeHistoryItem is a persisted audit/history record for a node's upgrade lifecycle.
type AgentUpgradeHistoryItem struct {
	ID          int64  `json:"id"`
	ServerUUID  string `json:"server_uuid"`
	Action      string `json:"action"`
	FromVersion string `json:"from_version"`
	ToVersion   string `json:"to_version"`
	Status      string `json:"status"`
	Detail      string `json:"detail"`
	Actor       string `json:"actor"`
	CreatedAt   string `json:"created_at"`
}

type releaseAssetInfo struct {
	Tag       string
	Version   string
	Asset     string
	SHA256    string
	Signature string
	ProxyURL  string
	DirectURL string
}

func (s *Service) serverUpgradeLock(uuid string) *sync.Mutex {
	s.upgradeMu.Lock()
	defer s.upgradeMu.Unlock()
	m, ok := s.serverUpgradeLocks[uuid]
	if !ok {
		m = &sync.Mutex{}
		s.serverUpgradeLocks[uuid] = m
	}
	return m
}

// TriggerServerUpgrade executes Stage, Apply, Cancel, Rollback, or Reset on one server.
func (s *Service) TriggerServerUpgrade(ctx context.Context, uuid string, req TriggerUpgradeRequest, reqHost string) (*TriggerUpgradeResponse, error) {
	lock := s.serverUpgradeLock(uuid)
	lock.Lock()
	defer lock.Unlock()

	srv, err := s.GetServer(ctx, uuid)
	if err != nil {
		return nil, err
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		action = "apply"
	}
	switch action {
	case "stage", "apply", "cancel", "rollback", "reset":
	default:
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "action must be stage, apply, cancel, rollback, or reset").
			WithField("action").
			WithAllowedValues("stage", "apply", "cancel", "rollback", "reset")
	}

	actor := actorLabelFromContext(ctx)

	// Reset: acknowledge & clear rolled_back / failed / stuck state and lift circuit breaker.
	if action == "reset" {
		if s.hub != nil && srv.Online {
			rpcCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			_, _ = s.hub.CallRPC(rpcCtx, uuid, wsproto.TypeAgentUpgradeCancel, wsproto.AgentUpgradeCancelPayload{
				Reason: "admin_reset_state",
			})
			cancel()
		}
		nowStr := db.FormatUTC(s.now().UTC())
		if _, dbErr := s.db.ExecContext(ctx, `
			UPDATE servers
			SET upgrade_status = 'idle',
			    upgrade_staged_version = '',
			    upgrade_error = '',
			    upgrade_rolled_back_version = '',
			    updated_at = ?
			WHERE uuid = ?
		`, nowStr, uuid); dbErr != nil {
			return nil, fmt.Errorf("reset server upgrade state: %w", dbErr)
		}
		s.mu.Lock()
		if nt, ok := s.telemetry[uuid]; ok {
			nt.lastUpgradeStatus = "idle"
			nt.lastStagedVersion = ""
			nt.lastUpgradeError = ""
		}
		s.mu.Unlock()
		s.clearUpgradeBackoff(uuid)
		detail := "已确认异常并重置升级状态（已解除自动升级熔断）"
		if strings.TrimSpace(req.Reason) != "" {
			detail += ": " + truncateString(strings.TrimSpace(req.Reason), 200)
		}
		s.recordUpgradeHistory(ctx, uuid, "reset", srv.AgentVersion, "", "ok", detail, actor)
		return &TriggerUpgradeResponse{
			ServerUUID:    uuid,
			Action:        action,
			TargetVersion: s.PanelVersion(),
			Ack: wsproto.AgentUpgradeAckResponse{
				OK:             true,
				State:          "idle",
				CurrentVersion: srv.AgentVersion,
				HasBackup:      srv.HasUpgradeBackup,
				Detail:         detail,
			},
		}, nil
	}

	if action == "cancel" {
		if s.hub == nil {
			return nil, apierr.New(http.StatusServiceUnavailable, apierr.CodeAgentOffline, "WSS hub unavailable")
		}
		rpcCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		reply, rpcErr := s.hub.CallRPC(rpcCtx, uuid, wsproto.TypeAgentUpgradeCancel, wsproto.AgentUpgradeCancelPayload{
			Reason: firstNonEmpty(req.Reason, "admin_cancelled"),
		})
		if rpcErr != nil {
			return nil, rpcErr
		}
		var ack wsproto.AgentUpgradeAckResponse
		_ = reply.DecodePayload(&ack)
		s.persistServerUpgradeState(ctx, uuid, "idle", "", "")
		s.recordUpgradeHistory(ctx, uuid, "cancel", srv.AgentVersion, srv.UpgradeStagedVersion, "ok", ack.Detail, actor)
		return &TriggerUpgradeResponse{
			ServerUUID:    uuid,
			Action:        action,
			TargetVersion: srv.UpgradeStagedVersion,
			Ack:           ack,
		}, nil
	}

	if action == "rollback" {
		if !srv.Capabilities.SelfUpgrade {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "该节点不支持非 root 自回滚")
		}
		if s.hub == nil {
			return nil, apierr.New(http.StatusServiceUnavailable, apierr.CodeAgentOffline, "WSS hub unavailable")
		}
		rpcCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		reply, rpcErr := s.hub.CallRPC(rpcCtx, uuid, wsproto.TypeAgentUpgradeRollback, wsproto.AgentUpgradeRollbackPayload{
			Reason: firstNonEmpty(req.Reason, "管理员手动触发回滚"),
		})
		if rpcErr != nil {
			return nil, rpcErr
		}
		var ack wsproto.AgentUpgradeAckResponse
		_ = reply.DecodePayload(&ack)
		if ack.OK {
			s.persistServerUpgradeState(ctx, uuid, "applying", "", "")
			s.recordUpgradeHistory(ctx, uuid, "rollback", srv.AgentVersion, "backup", "applying", ack.Detail, actor)
		} else {
			s.recordUpgradeHistory(ctx, uuid, "rollback", srv.AgentVersion, "backup", "failed", ack.Detail, actor)
		}
		return &TriggerUpgradeResponse{
			ServerUUID:    uuid,
			Action:        action,
			TargetVersion: "backup",
			Ack:           ack,
		}, nil
	}

	targetVer := strings.TrimSpace(req.TargetVersion)
	if targetVer == "" {
		targetVer = s.PanelVersion()
	}
	if !isSafeVersionTag(targetVer) {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid target_version").WithField("target_version")
	}

	// Anti-downgrade guard unless explicitly opted-in.
	if !req.AllowDowngrade && buildinfo.IsValidSemVer(srv.AgentVersion) && buildinfo.IsValidSemVer(targetVer) {
		if buildinfo.CompareVersions(targetVer, srv.AgentVersion) < 0 {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("拒绝降级（当前节点 %s > 目标 %s），如需降级请显式允许 allow_downgrade=true", srv.AgentVersion, targetVer)).WithField("target_version")
		}
	}

	if !srv.Capabilities.SelfUpgrade {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "该节点当前不支持非 root 在线自升级，请先在节点执行一次 install-agent.sh --upgrade 迁移目录结构")
	}
	if s.hub == nil {
		return nil, apierr.New(http.StatusServiceUnavailable, apierr.CodeAgentOffline, "WSS hub unavailable")
	}

	// Stage first when action == "stage", OR when action == "apply" and targetVer is not yet staged.
	needStage := action == "stage" ||
		(srv.UpgradeStatus != "staged" && srv.UpgradeStatus != "waiting_idle") ||
		buildinfo.CompareVersions(srv.UpgradeStagedVersion, targetVer) != 0

	if needStage {
		info, rerr := s.resolveReleaseAsset(ctx, srv, targetVer, reqHost)
		if rerr != nil {
			s.persistServerUpgradeState(ctx, uuid, "failed", srv.UpgradeStagedVersion, "获取发布版本清单失败")
			s.recordUpgradeHistory(ctx, uuid, "stage", srv.AgentVersion, targetVer, "failed", rerr.Error(), actor)
			return nil, apierr.New(http.StatusBadGateway, apierr.CodeInternalError, "获取发布版本清单失败，请检查主控网络或发布版本是否存在")
		}
		s.persistServerUpgradeState(ctx, uuid, "staging", "", "")

		rpcCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
		reply, rpcErr := s.hub.CallRPC(rpcCtx, uuid, wsproto.TypeAgentUpgradeStage, wsproto.AgentUpgradeStagePayload{
			TargetVersion:  info.Version,
			DownloadURL:    info.ProxyURL,
			FallbackURL:    info.DirectURL,
			SHA256:         info.SHA256,
			Signature:      info.Signature,
			AllowDowngrade: req.AllowDowngrade,
		})
		cancel()
		if rpcErr != nil {
			s.persistServerUpgradeState(ctx, uuid, "failed", "", rpcErr.Error())
			s.recordUpgradeHistory(ctx, uuid, "stage", srv.AgentVersion, info.Version, "failed", rpcErr.Error(), actor)
			return nil, rpcErr
		}
		var stageAck wsproto.AgentUpgradeAckResponse
		_ = reply.DecodePayload(&stageAck)
		if !stageAck.OK {
			s.persistServerUpgradeState(ctx, uuid, "failed", "", stageAck.Detail)
			s.recordUpgradeHistory(ctx, uuid, "stage", srv.AgentVersion, info.Version, "failed", stageAck.Detail, actor)
			return &TriggerUpgradeResponse{
				ServerUUID:    uuid,
				Action:        action,
				TargetVersion: info.Version,
				Ack:           stageAck,
			}, nil
		}
		s.persistServerUpgradeState(ctx, uuid, stageAck.State, stageAck.StagedVersion, "")
		s.clearUpgradeBackoff(uuid)
		s.recordUpgradeHistory(ctx, uuid, "stage", srv.AgentVersion, info.Version, "staged", stageAck.Detail, actor)
		if action == "stage" {
			return &TriggerUpgradeResponse{
				ServerUUID:    uuid,
				Action:        action,
				TargetVersion: info.Version,
				Ack:           stageAck,
			}, nil
		}
	}

	// Phase 2: Apply
	applyMode := srv.UpgradeMode
	if req.Force || applyMode == "" || applyMode == UpgradeModeManual {
		applyMode = UpgradeModeImmediate
	}
	rpcCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	reply, rpcErr := s.hub.CallRPC(rpcCtx, uuid, wsproto.TypeAgentUpgradeApply, wsproto.AgentUpgradeApplyPayload{
		TargetVersion: buildinfo.NormalizeVersion(targetVer),
		Mode:          applyMode,
		IdleSeconds:   srv.UpgradeIdleSeconds,
		WindowStart:   srv.UpgradeWindowStart,
		WindowEnd:     srv.UpgradeWindowEnd,
		Timezone:      srv.UpgradeTimezone,
		Force:         req.Force || applyMode == UpgradeModeImmediate,
	})
	if rpcErr != nil {
		s.recordUpgradeHistory(ctx, uuid, "apply", srv.AgentVersion, targetVer, "failed", rpcErr.Error(), actor)
		return nil, rpcErr
	}
	var applyAck wsproto.AgentUpgradeAckResponse
	_ = reply.DecodePayload(&applyAck)
	if applyAck.OK {
		s.persistServerUpgradeState(ctx, uuid, applyAck.State, applyAck.StagedVersion, "")
		s.recordUpgradeHistory(ctx, uuid, "apply", srv.AgentVersion, buildinfo.NormalizeVersion(targetVer), applyAck.State, applyAck.Detail, actor)
	} else {
		s.persistServerUpgradeState(ctx, uuid, "failed", srv.UpgradeStagedVersion, applyAck.Detail)
		s.recordUpgradeHistory(ctx, uuid, "apply", srv.AgentVersion, buildinfo.NormalizeVersion(targetVer), "failed", applyAck.Detail, actor)
	}
	return &TriggerUpgradeResponse{
		ServerUUID:    uuid,
		Action:        action,
		TargetVersion: buildinfo.NormalizeVersion(targetVer),
		Ack:           applyAck,
	}, nil
}

func (s *Service) persistServerUpgradeState(ctx context.Context, uuid, status, stagedVer, errMsg string) {
	nowStr := db.FormatUTC(s.now().UTC())
	_, _ = s.db.ExecContext(ctx, `
		UPDATE servers
		SET upgrade_status = ?, upgrade_staged_version = ?, upgrade_error = ?, updated_at = ?
		WHERE uuid = ?
	`, status, stagedVer, truncateString(errMsg, 512), nowStr, uuid)
}

func (s *Service) recordUpgradeHistory(ctx context.Context, uuid, action, fromVer, toVer, status, detail, actor string) {
	nowStr := db.FormatUTC(s.now().UTC())
	_, _ = s.db.ExecContext(ctx, `
		INSERT INTO agent_upgrade_history(server_uuid, action, from_version, to_version, status, detail, actor, created_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?)
	`, uuid, action, truncateString(fromVer, 64), truncateString(toVer, 64), truncateString(status, 32), truncateString(detail, 512), truncateString(actor, 64), nowStr)
}

// ListServerUpgradeHistory returns the most recent upgrade history records for a server.
func (s *Service) ListServerUpgradeHistory(ctx context.Context, uuid string, limit int) ([]AgentUpgradeHistoryItem, error) {
	if _, err := s.GetServer(ctx, uuid); err != nil {
		return nil, err
	}
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, server_uuid, action, from_version, to_version, status, detail, actor, created_at
		FROM agent_upgrade_history
		WHERE server_uuid = ?
		ORDER BY id DESC
		LIMIT ?
	`, uuid, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]AgentUpgradeHistoryItem, 0)
	for rows.Next() {
		var it AgentUpgradeHistoryItem
		if err := rows.Scan(&it.ID, &it.ServerUUID, &it.Action, &it.FromVersion, &it.ToVersion, &it.Status, &it.Detail, &it.Actor, &it.CreatedAt); err == nil {
			out = append(out, it)
		}
	}
	return out, rows.Err()
}

// handleAgentUpgradeResultEvent updates SQLite (including persistent circuit breaker column),
// records agent_upgrade_history, and dispatches a single deduplicated Telegram notification
// (relying on s.notifier.Send for alert_events persistence so alert_events is never double-written).
func (s *Service) handleAgentUpgradeResultEvent(ctx context.Context, nodeUUID string, ev wsproto.EventNotifyPayload) {
	outcome := ""
	fromVer := ""
	toVer := ""
	detail := truncateString(strings.TrimSpace(ev.Message), 512)
	if ev.Meta != nil {
		if v, ok := ev.Meta["outcome"].(string); ok {
			outcome = strings.ToLower(strings.TrimSpace(v))
		}
		if v, ok := ev.Meta["from_version"].(string); ok {
			fromVer = truncateString(strings.TrimSpace(v), 64)
		}
		if v, ok := ev.Meta["to_version"].(string); ok {
			toVer = truncateString(strings.TrimSpace(v), 64)
		}
		if v, ok := ev.Meta["detail"].(string); ok && strings.TrimSpace(v) != "" {
			detail = truncateString(strings.TrimSpace(v), 512)
		}
	}

	now := s.now().UTC()
	nowStr := db.FormatUTC(now)
	srvName := s.lookupServerName(ctx, nodeUUID)
	if srvName == "" {
		srvName = nodeUUID
	}

	// Deduplicate repeated agent event deliveries within 60s window.
	dedupKey := nodeUUID + ":" + outcome + ":" + toVer
	s.upgradeMu.Lock()
	if prevAt, ok := s.upgradeNotifyDedup[dedupKey]; ok && now.Sub(prevAt) < upgradeNotifyDedupTTL {
		s.upgradeMu.Unlock()
		return
	}
	s.upgradeNotifyDedup[dedupKey] = now
	if len(s.upgradeNotifyDedup) > 512 {
		for k, ts := range s.upgradeNotifyDedup {
			if now.Sub(ts) >= upgradeNotifyDedupTTL {
				delete(s.upgradeNotifyDedup, k)
			}
		}
	}
	s.upgradeMu.Unlock()

	switch outcome {
	case "succeeded":
		// Only clear upgrade_rolled_back_version if the newly succeeded version is >= the rolled-back version
		// (so an older/fallback version reporting succeeded never silently lifts a higher version's circuit breaker).
		var existingRB string
		_ = s.db.QueryRowContext(ctx, `SELECT upgrade_rolled_back_version FROM servers WHERE uuid = ?`, nodeUUID).Scan(&existingRB)
		clearRB := existingRB == "" || (toVer != "" && buildinfo.IsValidSemVer(toVer) && buildinfo.IsValidSemVer(existingRB) && buildinfo.CompareVersions(toVer, existingRB) >= 0)
		nextRB := existingRB
		if clearRB {
			nextRB = ""
		}

		_, _ = s.db.ExecContext(ctx, `
			UPDATE servers
			SET agent_version = CASE WHEN ? != '' THEN ? ELSE agent_version END,
			    upgrade_status = 'idle',
			    upgrade_staged_version = '',
			    upgrade_error = '',
			    upgrade_rolled_back_version = ?,
			    updated_at = ?
			WHERE uuid = ?
		`, toVer, toVer, nextRB, nowStr, nodeUUID)
		s.mu.Lock()
		if nt, ok := s.telemetry[nodeUUID]; ok {
			nt.lastUpgradeStatus = "idle"
			nt.lastStagedVersion = ""
			nt.lastUpgradeError = ""
			if toVer != "" {
				nt.lastAgentVersion = toVer
			}
		}
		s.mu.Unlock()
		s.clearUpgradeBackoff(nodeUUID)
		s.recordUpgradeHistory(ctx, nodeUUID, "result", fromVer, toVer, "succeeded", detail, "agent")

		title := "节点 Agent 升级成功"
		body := fmt.Sprintf("节点: %s\n版本变更: %s → %s", srvName, fromVer, toVer)
		if detail != "" {
			body += "\n说明: " + detail
		}
		if s.notifier != nil {
			_ = s.notifier.Send(ctx, notify.Event{
				Type:       notify.EventNodeOnlineOffline,
				Severity:   notify.SeverityRecovery,
				IsRecovery: true,
				NodeUUID:   nodeUUID,
				NodeName:   srvName,
				Title:      title,
				Body:       body,
				OccurredAt: now,
			})
		}

	case "rolled_back", "failed":
		status := "rolled_back"
		if outcome == "failed" {
			status = "failed"
		}
		if status == "rolled_back" {
			// Persist upgrade_rolled_back_version independently so subsequent idle heartbeats
			// NEVER erase the fleet circuit breaker until admin resets or a newer version succeeds.
			_, _ = s.db.ExecContext(ctx, `
				UPDATE servers
				SET upgrade_status = 'rolled_back',
				    upgrade_staged_version = '',
				    upgrade_error = ?,
				    upgrade_rolled_back_version = CASE WHEN ? != '' THEN ? ELSE upgrade_rolled_back_version END,
				    updated_at = ?
				WHERE uuid = ?
			`, detail, toVer, toVer, nowStr, nodeUUID)
		} else {
			_, _ = s.db.ExecContext(ctx, `
				UPDATE servers
				SET upgrade_status = 'failed',
				    upgrade_staged_version = '',
				    upgrade_error = ?,
				    updated_at = ?
				WHERE uuid = ?
			`, detail, nowStr, nodeUUID)
		}
		s.recordUpgradeHistory(ctx, nodeUUID, "result", fromVer, toVer, status, detail, "agent")

		title := "节点 Agent 升级异常已自动回滚"
		body := fmt.Sprintf("节点: %s\n目标版本: %s（已回滚至 %s）", srvName, toVer, fromVer)
		if outcome == "failed" {
			title = "节点 Agent 升级失败"
			body = fmt.Sprintf("节点: %s\n目标版本: %s（当前版本: %s）", srvName, toVer, fromVer)
		}
		if detail != "" {
			body += "\n原因: " + detail
		}
		if s.notifier != nil {
			_ = s.notifier.Send(ctx, notify.Event{
				Type:       notify.EventNodeOnlineOffline,
				Severity:   notify.SeverityCritical,
				IsRecovery: false,
				NodeUUID:   nodeUUID,
				NodeName:   srvName,
				Title:      title,
				Body:       body,
				OccurredAt: now,
			})
		}
	}
}

func (s *Service) resolveGitHubProxy(ctx context.Context, srvUUID string) (string, error) {
	raw := strings.TrimSpace(os.Getenv("GITHUB_PROXY"))
	if srvUUID != "" {
		if prof, err := s.GetDeploymentProfile(ctx, srvUUID); err == nil && strings.TrimSpace(prof.Config.GitHubProxy) != "" {
			raw = strings.TrimSpace(prof.Config.GitHubProxy)
		}
	}
	if raw == "" {
		return "", nil
	}
	if _, err := netguard.ValidateURLSyntax(raw, true); err != nil {
		return "", fmt.Errorf("invalid github_proxy URL (must be https): %w", err)
	}
	return strings.TrimRight(raw, "/"), nil
}

func (s *Service) resolveReleaseAsset(ctx context.Context, srv *Server, version string, reqHost string) (*releaseAssetInfo, error) {
	arch := strings.ToLower(strings.TrimSpace(srv.Arch))
	switch arch {
	case "arm64", "aarch64":
		arch = "arm64"
	default:
		arch = "amd64"
	}
	asset := "lite-agent-linux-" + arch
	tag := buildinfo.TagVersion(version)
	normVer := buildinfo.NormalizeVersion(version)

	ghProxy, err := s.resolveGitHubProxy(ctx, srv.UUID)
	if err != nil {
		return nil, err
	}

	checksums, sigs, err := s.fetchReleaseChecksums(ctx, tag, ghProxy)
	if err != nil {
		return nil, err
	}
	wantSHA, ok := checksums[asset]
	if !ok || !sha256HexRe.MatchString(wantSHA) {
		return nil, fmt.Errorf("checksums.txt for %s missing valid SHA256 for %s", tag, asset)
	}

	directURL := s.buildGitHubReleaseURL(tag, asset, ghProxy)
	customPanelURL := ""
	if prof, err := s.GetDeploymentProfile(ctx, srv.UUID); err == nil {
		customPanelURL = prof.Config.CustomPanelURL
	}
	panelBase := enforceHTTPSPanelBase(s.resolveInstallPanelURL(ctx, customPanelURL, reqHost))
	proxyURL := fmt.Sprintf("%s/api/agent/releases/%s/%s", panelBase, tag, asset)

	return &releaseAssetInfo{
		Tag:       tag,
		Version:   normVer,
		Asset:     asset,
		SHA256:    wantSHA,
		Signature: sigs[asset],
		ProxyURL:  proxyURL,
		DirectURL: directURL,
	}, nil
}

func (s *Service) buildGitHubReleaseURL(tag, asset, ghProxy string) string {
	base := fmt.Sprintf("https://github.com/%s/releases/download/%s/%s", s.agentReleaseRepo(), tag, asset)
	if p := strings.TrimRight(strings.TrimSpace(ghProxy), "/"); p != "" {
		return p + "/" + base
	}
	return base
}

func checksumCacheKey(tag, ghProxy string) string {
	p := strings.TrimRight(strings.TrimSpace(ghProxy), "/")
	if p == "" {
		return tag
	}
	sum := sha256.Sum256([]byte(p))
	return tag + "|" + hex.EncodeToString(sum[:6])
}

func isSharedDiskChecksumProxy(ghProxy string) bool {
	p := strings.TrimRight(strings.TrimSpace(ghProxy), "/")
	globalProxy := strings.TrimRight(strings.TrimSpace(os.Getenv("GITHUB_PROXY")), "/")
	return p == "" || p == globalProxy
}

func (s *Service) fetchReleaseChecksums(ctx context.Context, tag, ghProxy string) (map[string]string, map[string]string, error) {
	now := s.now().UTC()
	memKey := checksumCacheKey(tag, ghProxy)
	s.upgradeMu.Lock()
	if cached, ok := s.releaseChecksums[memKey]; ok && now.Sub(cached.fetchedAt) < releaseChecksumCacheTTL {
		entries := copyStringMap(cached.entries)
		sigs := copyStringMap(cached.sigs)
		s.upgradeMu.Unlock()
		return entries, sigs, nil
	}
	s.upgradeMu.Unlock()

	// Only read/write the shared disk checksums.txt cache for direct GitHub or global GITHUB_PROXY,
	// preventing a single node's custom deployment github_proxy from poisoning cluster-wide cache.
	useSharedDisk := isSharedDiskChecksumProxy(ghProxy)
	cacheDir, cacheErr := s.releaseCacheDir()
	localFile := ""
	if useSharedDisk && cacheErr == nil {
		localFile = filepath.Join(cacheDir, tag, "checksums.txt")
		// Check disk cache with TTL so stale/re-tagged checksums refresh automatically.
		if info, statErr := os.Stat(localFile); statErr == nil && now.Sub(info.ModTime().UTC()) < releaseChecksumCacheTTL {
			if raw, rerr := os.ReadFile(localFile); rerr == nil && len(raw) > 0 {
				parsed, sigs := parseChecksumsAndSigs(string(raw))
				if len(parsed) > 0 {
					s.cacheChecksums(memKey, parsed, sigs, now)
					return parsed, sigs, nil
				}
			}
		}
	}

	rawURL := s.buildGitHubReleaseURL(tag, "checksums.txt", ghProxy)
	if !s.upgradeCustomClient {
		if _, verr := netguard.ValidateHTTPSURL(ctx, rawURL, nil); verr != nil {
			return nil, nil, fmt.Errorf("release checksums URL rejected: %w", verr)
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, nil, err
	}
	resp, err := s.upgradeHTTPClient.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("download checksums.txt HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		return nil, nil, err
	}
	parsed, sigs := parseChecksumsAndSigs(string(body))
	if len(parsed) == 0 {
		return nil, nil, fmt.Errorf("empty or malformed checksums.txt for %s", tag)
	}

	if localFile != "" {
		_ = writeFileAtomicPanel(localFile, body, 0o640)
	}
	s.cacheChecksums(memKey, parsed, sigs, now)
	return parsed, sigs, nil
}

func (s *Service) cacheChecksums(tag string, parsed, sigs map[string]string, now time.Time) {
	s.upgradeMu.Lock()
	defer s.upgradeMu.Unlock()
	if len(s.releaseChecksums) >= maxCachedChecksumsMap {
		// Evict expired or oldest entry to bound memory strictly.
		var oldestKey string
		var oldestTime time.Time
		for k, v := range s.releaseChecksums {
			if now.Sub(v.fetchedAt) >= releaseChecksumCacheTTL {
				delete(s.releaseChecksums, k)
				continue
			}
			if oldestKey == "" || v.fetchedAt.Before(oldestTime) {
				oldestKey = k
				oldestTime = v.fetchedAt
			}
		}
		if len(s.releaseChecksums) >= maxCachedChecksumsMap && oldestKey != "" {
			delete(s.releaseChecksums, oldestKey)
		}
	}
	s.releaseChecksums[tag] = cachedChecksums{
		entries:   copyStringMap(parsed),
		sigs:      copyStringMap(sigs),
		fetchedAt: now,
	}
}

// ClearUpgradeCache clears in-memory checksum caches and removes cached release binaries from disk.
func (s *Service) ClearUpgradeCache() error {
	s.upgradeMu.Lock()
	s.releaseChecksums = make(map[string]cachedChecksums)
	s.upgradeMu.Unlock()

	cacheDir, err := s.releaseCacheDir()
	if err != nil {
		return nil
	}
	entries, err := os.ReadDir(cacheDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var firstErr error
	for _, e := range entries {
		if rerr := os.RemoveAll(filepath.Join(cacheDir, e.Name())); rerr != nil && firstErr == nil {
			firstErr = rerr
		}
	}
	return firstErr
}

func parseChecksumsAndSigs(raw string) (map[string]string, map[string]string) {
	sums := make(map[string]string)
	sigs := make(map[string]string)
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		sum := strings.ToLower(strings.TrimSpace(fields[0]))
		name := strings.TrimPrefix(strings.TrimSpace(fields[1]), "*")
		if sha256HexRe.MatchString(sum) && name != "" {
			sums[name] = sum
			// Optional 3rd column: sig:<128-hex-ed25519>
			if len(fields) >= 3 && strings.HasPrefix(strings.ToLower(fields[2]), "sig:") {
				sigHex := strings.TrimSpace(fields[2][4:])
				if len(sigHex) == 128 {
					if _, err := hex.DecodeString(sigHex); err == nil {
						sigs[name] = strings.ToLower(sigHex)
					}
				}
			}
		}
	}
	return sums, sigs
}

// lockAsset acquires a reference-counted per-asset mutex that is automatically evicted
// from assetDownloadLocks once the last waiter unlocks, avoiding unbounded map growth and lock races.
func (s *Service) lockAsset(key string) func() {
	s.upgradeMu.Lock()
	entry, ok := s.assetDownloadLocks[key]
	if !ok {
		entry = &refMutex{}
		s.assetDownloadLocks[key] = entry
	}
	entry.refs++
	s.upgradeMu.Unlock()

	entry.mu.Lock()
	return func() {
		entry.mu.Unlock()
		s.upgradeMu.Lock()
		entry.refs--
		if entry.refs <= 0 {
			delete(s.assetDownloadLocks, key)
		}
		s.upgradeMu.Unlock()
	}
}

// authenticateAgentBearer validates an Agent's Bearer token (current or 24h grace) against SQLite.
func (s *Service) authenticateAgentBearer(ctx context.Context, r *http.Request) (string, error) {
	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(strings.ToLower(authHeader), "bearer ") {
		return "", apierr.Unauthorized(apierr.CodeAuthRequired, "missing agent bearer token")
	}
	rawToken := strings.TrimSpace(authHeader[7:])
	if rawToken == "" {
		return "", apierr.Unauthorized(apierr.CodeAuthRequired, "empty agent bearer token")
	}
	tokenHash, err := s.keys.HMACToken(crypto.PurposeAgentTokenHMAC, rawToken)
	if err != nil {
		return "", err
	}
	var uuid string
	err = s.db.QueryRowContext(ctx, `SELECT uuid FROM servers WHERE token_hash = ?`, tokenHash).Scan(&uuid)
	if err == nil {
		return uuid, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", apierr.Internal("database authentication lookup failed")
	}

	var prevExp sql.NullString
	err = s.db.QueryRowContext(ctx, `SELECT uuid, previous_token_expires_at FROM servers WHERE previous_token_hash = ?`, tokenHash).Scan(&uuid, &prevExp)
	if err == nil {
		if prevExp.Valid && prevExp.String != "" {
			if expTime, perr := db.ParseUTC(prevExp.String); perr == nil && expTime.After(s.now().UTC()) {
				return uuid, nil
			}
		}
		return "", apierr.Unauthorized(apierr.CodeAuthRequired, "agent grace token expired")
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", apierr.Internal("database authentication lookup failed")
	}
	return "", apierr.Unauthorized(apierr.CodeAuthRequired, "invalid agent bearer token")
}

// handleAgentReleaseProxyDownload serves GET /api/agent/releases/{version}/{asset}
// authenticated by Agent Bearer token, caching verified binaries on the Panel disk so
// nodes without direct GitHub connectivity can still self-upgrade cleanly.
func (s *Service) handleAgentReleaseProxyDownload(w http.ResponseWriter, r *http.Request) {
	nodeUUID, err := s.authenticateAgentBearer(r.Context(), r)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	rawVer := strings.TrimSpace(r.PathValue("version"))
	asset := strings.TrimSpace(r.PathValue("asset"))
	if !isSafeVersionTag(rawVer) || !safeAgentAssetRe.MatchString(asset) {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid version or asset name"))
		return
	}
	cacheDir, cacheErr := s.releaseCacheDir()
	if cacheErr != nil {
		apierr.WriteError(w, apierr.New(http.StatusServiceUnavailable, apierr.CodeInternalError, "panel release cache directory is not configured"))
		return
	}

	tag := buildinfo.TagVersion(rawVer)
	ghProxy, proxyErr := s.resolveGitHubProxy(r.Context(), nodeUUID)
	if proxyErr != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeValidationFailed, proxyErr.Error()))
		return
	}

	checksums, _, err := s.fetchReleaseChecksums(r.Context(), tag, ghProxy)
	if err != nil {
		apierr.WriteError(w, apierr.New(http.StatusBadGateway, apierr.CodeInternalError, "failed to load release checksums"))
		return
	}
	wantSHA, ok := checksums[asset]
	if !ok || !sha256HexRe.MatchString(wantSHA) {
		apierr.WriteError(w, apierr.NotFound(apierr.CodeNotFound, "asset not found in release checksums"))
		return
	}

	cachePath := filepath.Join(cacheDir, tag, asset)
	unlockAsset := s.lockAsset(tag + "/" + asset)
	needFetch := true
	if ok, _ := verifyDiskFileSHA256(cachePath, wantSHA); ok {
		needFetch = false
	}
	if needFetch {
		// Detach upstream download context so one disconnecting agent cannot abort a shared cache fill.
		dlCtx, dlCancel := context.WithTimeout(context.WithoutCancel(r.Context()), 120*time.Second)
		dlErr := s.downloadAndCacheReleaseAsset(dlCtx, tag, asset, ghProxy, wantSHA, cachePath)
		dlCancel()
		if dlErr != nil {
			unlockAsset()
			apierr.WriteError(w, apierr.New(http.StatusBadGateway, apierr.CodeInternalError, "failed caching release asset"))
			return
		}
		s.pruneOldCachedReleaseTags(cacheDir, tag)
	}
	unlockAsset()

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Checksum-SHA256", wantSHA)
	http.ServeFile(w, r, cachePath)
}

func (s *Service) downloadAndCacheReleaseAsset(ctx context.Context, tag, asset, ghProxy, wantSHA, cachePath string) error {
	dir := filepath.Dir(cachePath)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	rawURL := s.buildGitHubReleaseURL(tag, asset, ghProxy)
	if !s.upgradeCustomClient {
		if _, verr := netguard.ValidateHTTPSURL(ctx, rawURL, nil); verr != nil {
			return fmt.Errorf("release asset URL rejected: %w", verr)
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	resp, err := s.upgradeHTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("upstream HTTP %d", resp.StatusCode)
	}
	f, err := os.CreateTemp(dir, ".asset-*")
	if err != nil {
		return err
	}
	tmpPath := f.Name()
	if err := f.Chmod(0o640); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, maxCachedAgentBinarySize+1))
	syncErr := f.Sync()
	closeErr := f.Close()
	if copyErr != nil || syncErr != nil || closeErr != nil {
		_ = os.Remove(tmpPath)
		if copyErr != nil {
			return copyErr
		}
		if syncErr != nil {
			return syncErr
		}
		return closeErr
	}
	if n == 0 || n > maxCachedAgentBinarySize {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("unexpected asset size %d", n)
	}
	got := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(got, wantSHA) {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("upstream sha256 mismatch: got %s want %s", got, wantSHA)
	}
	if err := os.Rename(tmpPath, cachePath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func (s *Service) pruneOldCachedReleaseTags(cacheDir, keepTag string) {
	entries, err := os.ReadDir(cacheDir)
	if err != nil || len(entries) <= maxCachedReleaseTags {
		return
	}
	type dirItem struct {
		name  string
		mtime time.Time
	}
	dirs := make([]dirItem, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() || e.Name() == keepTag {
			continue
		}
		if info, ierr := e.Info(); ierr == nil {
			dirs = append(dirs, dirItem{name: e.Name(), mtime: info.ModTime()})
		}
	}
	sort.Slice(dirs, func(i, j int) bool { return dirs[i].mtime.After(dirs[j].mtime) })
	keepOther := maxCachedReleaseTags - 1
	if keepOther < 0 {
		keepOther = 0
	}
	for i := keepOther; i < len(dirs); i++ {
		_ = os.RemoveAll(filepath.Join(cacheDir, dirs[i].name))
	}
}

func writeFileAtomicPanel(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func verifyDiskFileSHA256(path, wantHex string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return false, err
	}
	return strings.EqualFold(hex.EncodeToString(h.Sum(nil)), strings.TrimSpace(wantHex)), nil
}

// StartAgentUpgradeScheduler reconciles stale staging rows left from a prior panel restart,
// then periodically runs silent background pre-downloads (auto_stage) and arms idle/window
// watchers or strictly serial rolling upgrades (immediate mode).
func (s *Service) StartAgentUpgradeScheduler(ctx context.Context) {
	// Reset stale transient 'staging' states left over if Panel restarted mid-stage.
	_, _ = s.db.ExecContext(ctx, `UPDATE servers SET upgrade_status = 'idle' WHERE upgrade_status = 'staging'`)

	go func() {
		select {
		case <-ctx.Done():
			return
		case <-time.After(30 * time.Second):
		}
		ticker := time.NewTicker(60 * time.Second)
		defer ticker.Stop()
		for {
			s.RunAgentUpgradeSchedulerTick(ctx)
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}

func (s *Service) isInUpgradeBackoff(uuid string, now time.Time) bool {
	s.upgradeMu.Lock()
	defer s.upgradeMu.Unlock()
	b, ok := s.upgradeRetryBackoff[uuid]
	return ok && now.Before(b.nextTryAt)
}

func (s *Service) recordUpgradeBackoff(uuid string, now time.Time) {
	s.upgradeMu.Lock()
	defer s.upgradeMu.Unlock()
	b := s.upgradeRetryBackoff[uuid]
	b.failures++
	delay := 5 * time.Minute
	if b.failures == 2 {
		delay = 15 * time.Minute
	} else if b.failures >= 3 {
		delay = 30 * time.Minute
	}
	b.nextTryAt = now.Add(delay)
	s.upgradeRetryBackoff[uuid] = b
}

func (s *Service) clearUpgradeBackoff(uuid string) {
	s.upgradeMu.Lock()
	delete(s.upgradeRetryBackoff, uuid)
	s.upgradeMu.Unlock()
}

// RunAgentUpgradeSchedulerTick executes one pass of the auto-upgrade scheduler (exported for testing).
func (s *Service) RunAgentUpgradeSchedulerTick(ctx context.Context) {
	if s.hub == nil {
		return
	}
	servers, err := s.ListServers(ctx, "", "", "")
	if err != nil || len(servers) == 0 {
		return
	}

	targetVer := s.PanelVersion()
	if !buildinfo.IsValidSemVer(targetVer) {
		return
	}
	now := s.now().UTC()

	// Fleet-wide safety guards:
	// 1) Never start a second rolling immediate switch while any node is applying/verifying.
	// 2) Halt automatic immediate rolling switches if ANY node has rolled back from targetVer
	//    (tracked in persistent upgrade_rolled_back_version, immune to idle heartbeat overwrites!).
	rollingBusy := false
	rollbackHalted := false
	for _, srv := range servers {
		if srv.UpgradeStatus == "applying" || srv.UpgradeStatus == "verifying" {
			rollingBusy = true
		}
		if srv.UpgradeStatus == "rolled_back" ||
			(srv.UpgradeRolledBackVersion != "" && buildinfo.CompareVersions(srv.UpgradeRolledBackVersion, targetVer) == 0) {
			rollbackHalted = true
		}
	}

	for _, srv := range servers {
		if ctx.Err() != nil {
			return
		}
		if !srv.Online || !srv.Capabilities.SelfUpgrade || !srv.UpgradeAvailable {
			continue
		}
		if srv.UpgradeStatus == "staging" || srv.UpgradeStatus == "applying" || srv.UpgradeStatus == "verifying" || srv.UpgradeStatus == "rolled_back" {
			continue
		}
		if srv.UpgradeRolledBackVersion != "" && buildinfo.CompareVersions(srv.UpgradeRolledBackVersion, targetVer) == 0 {
			continue
		}
		if s.isInUpgradeBackoff(srv.UUID, now) {
			continue
		}

		// Step A: Silent background pre-download (0 disruption)
		isStaged := (srv.UpgradeStatus == "staged" || srv.UpgradeStatus == "waiting_idle") &&
			buildinfo.CompareVersions(srv.UpgradeStagedVersion, targetVer) == 0
		if !isStaged {
			if srv.UpgradeAutoStage {
				res, trigErr := s.TriggerServerUpgrade(ctx, srv.UUID, TriggerUpgradeRequest{
					Action:        "stage",
					TargetVersion: targetVer,
				}, "")
				if trigErr != nil || (res != nil && !res.Ack.OK) {
					s.recordUpgradeBackoff(srv.UUID, now)
				}
			}
			continue
		}

		// Step B: Switch policy execution once staged
		switch srv.UpgradeMode {
		case UpgradeModeManual:
			continue
		case UpgradeModeIdle, UpgradeModeWindow, UpgradeModeWindowIdle:
			if srv.UpgradeStatus == "staged" {
				res, trigErr := s.TriggerServerUpgrade(ctx, srv.UUID, TriggerUpgradeRequest{
					Action:        "apply",
					TargetVersion: targetVer,
				}, "")
				if trigErr != nil || (res != nil && !res.Ack.OK) {
					s.recordUpgradeBackoff(srv.UUID, now)
				}
			}
		case UpgradeModeImmediate:
			if !rollingBusy && !rollbackHalted {
				rollingBusy = true
				res, trigErr := s.TriggerServerUpgrade(ctx, srv.UUID, TriggerUpgradeRequest{
					Action:        "apply",
					Force:         true,
					TargetVersion: targetVer,
				}, "")
				if trigErr != nil || (res != nil && !res.Ack.OK) {
					s.recordUpgradeBackoff(srv.UUID, now)
				}
			}
		}
	}
}

// --- HTTP Handlers ---

func (s *Service) handleTriggerServerUpgrade(w http.ResponseWriter, r *http.Request) {
	uuid := r.PathValue("uuid")
	var req TriggerUpgradeRequest
	if r.Body != nil {
		raw, err := io.ReadAll(io.LimitReader(r.Body, 16*1024))
		if err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "failed to read request body"))
			return
		}
		if len(strings.TrimSpace(string(raw))) > 0 {
			if err := json.Unmarshal(raw, &req); err != nil {
				apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
				return
			}
		}
	}
	res, err := s.TriggerServerUpgrade(r.Context(), uuid, req, extractRequestPanelHost(r))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	auditStatus := audit.StatusOK
	if !res.Ack.OK {
		auditStatus = audit.StatusError
	}
	s.recordAudit(r, "servers.upgrade."+res.Action, "server", uuid, auditStatus, map[string]any{
		"target_version": res.TargetVersion,
		"state":          res.Ack.State,
		"ok":             res.Ack.OK,
		"error_code":     res.Ack.ErrorCode,
		"detail":         truncateString(res.Ack.Detail, 256),
	})
	apierr.WriteJSON(w, http.StatusOK, res)
}

func (s *Service) handleListServerUpgradeHistory(w http.ResponseWriter, r *http.Request) {
	uuid := r.PathValue("uuid")
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	items, err := s.ListServerUpgradeHistory(r.Context(), uuid, limit)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleClearUpgradeCache(w http.ResponseWriter, r *http.Request) {
	if err := s.ClearUpgradeCache(); err != nil {
		apierr.WriteError(w, err)
		return
	}
	s.recordAudit(r, "servers.upgrade.cache_clear", "server", "cache", audit.StatusOK, nil)
	apierr.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Service) handleBatchUpgradeServers(w http.ResponseWriter, r *http.Request) {
	var req BatchUpgradeRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
		return
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		action = "stage"
	}
	switch action {
	case "stage", "apply", "cancel":
	default:
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeValidationFailed, "batch action must be stage, apply, or cancel").WithField("action"))
		return
	}

	// Guard against explicit blank UUIDs (e.g. {"uuids":["   "]}) accidentally triggering fleet-wide upgrade.
	explicitTargetList := req.UUIDs != nil
	wantSet := make(map[string]struct{}, len(req.UUIDs))
	for _, u := range req.UUIDs {
		if t := strings.TrimSpace(u); t != "" {
			wantSet[t] = struct{}{}
		}
	}
	if explicitTargetList && len(wantSet) == 0 {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "uuids list contains no valid server UUIDs").WithField("uuids"))
		return
	}

	reqHost := extractRequestPanelHost(r)
	servers, err := s.ListServers(r.Context(), "", "", "")
	if err != nil {
		apierr.WriteError(w, err)
		return
	}

	targets := make([]Server, 0)
	for _, srv := range servers {
		if explicitTargetList {
			if _, ok := wantSet[srv.UUID]; ok {
				targets = append(targets, srv)
			}
		} else {
			if srv.Online && srv.Capabilities.SelfUpgrade && srv.UpgradeAvailable &&
				srv.UpgradeStatus != "staging" && srv.UpgradeStatus != "applying" &&
				srv.UpgradeStatus != "verifying" && srv.UpgradeStatus != "rolled_back" {
				targets = append(targets, srv)
			}
		}
	}

	// Bounded concurrency (up to 4 nodes in parallel for stage/cancel; strictly serial for apply).
	maxConc := 1
	if action == "stage" || action == "cancel" {
		maxConc = 4
	}
	results := make([]BatchUpgradeItem, len(targets))
	sem := make(chan struct{}, maxConc)
	var wg sync.WaitGroup
	for idx, srv := range targets {
		wg.Add(1)
		go func(i int, target Server) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			res, trigErr := s.TriggerServerUpgrade(r.Context(), target.UUID, TriggerUpgradeRequest{
				Action:         action,
				Force:          req.Force,
				AllowDowngrade: req.AllowDowngrade,
				TargetVersion:  req.TargetVersion,
			}, reqHost)
			if trigErr != nil {
				results[i] = BatchUpgradeItem{
					ServerUUID: target.UUID,
					ServerName: target.Name,
					OK:         false,
					Detail:     trigErr.Error(),
				}
				return
			}
			results[i] = BatchUpgradeItem{
				ServerUUID: target.UUID,
				ServerName: target.Name,
				OK:         res.Ack.OK,
				State:      res.Ack.State,
				Detail:     res.Ack.Detail,
			}
		}(idx, srv)
	}
	wg.Wait()

	okCount := 0
	for _, it := range results {
		if it.OK {
			okCount++
		}
	}
	partial := okCount > 0 && okCount < len(results)
	auditStatus := audit.StatusOK
	if len(results) > 0 && okCount < len(results) {
		// audit_logs.status CHECK constraint strictly allows ('ok','denied','error').
		auditStatus = audit.StatusError
	}
	s.recordAudit(r, "servers.upgrade.batch."+action, "server", "batch", auditStatus, map[string]any{
		"total":   len(results),
		"ok":      okCount,
		"fail":    len(results) - okCount,
		"partial": partial,
	})
	apierr.WriteJSON(w, http.StatusOK, map[string]any{"items": results})
}

func actorLabelFromContext(ctx context.Context) string {
	if p, ok := auth.PrincipalFromContext(ctx); ok {
		if p.AdminID != "" {
			return "admin:" + p.AdminID
		}
		if p.ClientName != "" {
			return p.ClientName
		}
	}
	return "system"
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

func copyStringMap(src map[string]string) map[string]string {
	if len(src) == 0 {
		return map[string]string{}
	}
	dst := make(map[string]string, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}
