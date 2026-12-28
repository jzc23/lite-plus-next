package nodemgt

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/audit"
	"github.com/lite-plus/lite-plus-next/panel/internal/auth"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/netguard"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

const (
	SystemRouteIDPanelAdminAllow = "sys-panel-admin-allow"
	SystemRouteIDPanelAdminBlock = "sys-panel-admin-block"
	SystemKindPanelAdminAllow    = "panel_admin_allow"
	SystemKindPanelAdminBlock    = "panel_admin_block"

	settingKeyTrustProxyHeaders = "panel_trust_proxy_headers"
	settingKeyTrustedProxyCIDRs = "panel_trusted_proxy_cidrs"
)

var defaultTrustedProxyCIDRs = []string{
	"127.0.0.1/8",
	"::1/128",
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
}

// PanelAccessUserRef summarizes a proxy user granted admin-level proxy access to the panel.
type PanelAccessUserRef struct {
	ID       string `json:"id"`
	Username string `json:"username"`
}

// PanelAccessConfig is the external JSON representation of panel access lockdown settings.
type PanelAccessConfig struct {
	BlockPublicPanel  bool                 `json:"block_public_panel"`
	AdminProxyOnly    bool                 `json:"admin_proxy_only"`
	AdminProxyUserIDs []string             `json:"admin_proxy_user_ids"`
	AdminProxyUsers   []PanelAccessUserRef `json:"admin_proxy_users"`
	PanelHostOverride string               `json:"panel_host_override,omitempty"`
	TrustProxyHeaders bool                 `json:"trust_proxy_headers"`
	TrustedProxyCIDRs string               `json:"trusted_proxy_cidrs,omitempty"`
	EffectivePort     int                  `json:"effective_port"`
	EffectiveDomains  []string             `json:"effective_domains"`
	EffectiveIPs      []string             `json:"effective_ips"`
	FirewallEnforced  bool                 `json:"firewall_enforced"`
	PanelHostNodeUUID string               `json:"panel_host_node_uuid,omitempty"`
	PanelHostNodeName string               `json:"panel_host_node_name,omitempty"`
	UpdatedAt         string               `json:"updated_at,omitempty"`
}

// PanelAccessConfigInput updates panel access lockdown and admin proxy-user routing settings.
type PanelAccessConfigInput struct {
	BlockPublicPanel  *bool     `json:"block_public_panel,omitempty"`
	AdminProxyOnly    *bool     `json:"admin_proxy_only,omitempty"`
	AdminProxyUserIDs *[]string `json:"admin_proxy_user_ids,omitempty"`
	PanelHostOverride *string   `json:"panel_host_override,omitempty"`
	TrustProxyHeaders *bool     `json:"trust_proxy_headers,omitempty"`
	TrustedProxyCIDRs *string   `json:"trusted_proxy_cidrs,omitempty"`
}

type panelAccessCacheEntry struct {
	blockPublicPanel bool
	allowedIPs       map[netip.Addr]struct{}
	loadedAt         time.Time
}

// SetPanelRuntimeEndpoint records the active panel listen port, TLS domain, and public IP
// so system-managed panel access routes automatically target the real panel endpoint.
func (s *Service) SetPanelRuntimeEndpoint(listenAddr, tlsDomain, tlsPublicIP string) {
	port := 0
	if _, pStr, err := net.SplitHostPort(strings.TrimSpace(listenAddr)); err == nil {
		if p, perr := strconv.Atoi(pStr); perr == nil && p > 0 && p <= 65535 {
			port = p
		}
	}
	s.panelAccessMu.Lock()
	s.panelListenPort = port
	s.panelTLSDomain = strings.ToLower(strings.TrimSpace(tlsDomain))
	s.panelTLSPublicIP = strings.TrimSpace(tlsPublicIP)
	s.panelAccessCache = nil
	s.panelAccessMu.Unlock()
}

func (s *Service) invalidatePanelAccessCache() {
	s.panelAccessMu.Lock()
	s.panelAccessCache = nil
	s.panelAccessMu.Unlock()
}

// SetEnvTrustedProxies stores the baseline trusted proxy CIDRs from LITE_TRUSTED_PROXIES
// so toggling trust_proxy_headers in the panel UI merges with or cleanly reverts to env defaults.
func (s *Service) SetEnvTrustedProxies(entries []string) {
	cp := make([]string, 0, len(entries))
	for _, e := range entries {
		if trimmed := strings.TrimSpace(e); trimmed != "" {
			cp = append(cp, trimmed)
		}
	}
	s.panelAccessMu.Lock()
	s.envTrustedProxies = cp
	s.panelAccessMu.Unlock()
}

func (s *Service) loadTrustedProxySettings(ctx context.Context) (enabled bool, cidrs string, err error) {
	if s.db == nil {
		return false, "", nil
	}
	var rawEnabled string
	if qerr := s.db.QueryRowContext(ctx, `SELECT value FROM system_settings WHERE key = ?`, settingKeyTrustProxyHeaders).Scan(&rawEnabled); qerr != nil && !errors.Is(qerr, sql.ErrNoRows) {
		return false, "", fmt.Errorf("query %s: %w", settingKeyTrustProxyHeaders, qerr)
	} else if qerr == nil {
		v := strings.ToLower(strings.TrimSpace(rawEnabled))
		enabled = v == "1" || v == "true"
	}
	if qerr := s.db.QueryRowContext(ctx, `SELECT value FROM system_settings WHERE key = ?`, settingKeyTrustedProxyCIDRs).Scan(&cidrs); qerr != nil && !errors.Is(qerr, sql.ErrNoRows) {
		return false, "", fmt.Errorf("query %s: %w", settingKeyTrustedProxyCIDRs, qerr)
	}
	return enabled, strings.TrimSpace(cidrs), nil
}

func splitTrustedProxyCIDRs(raw string) []string {
	var out []string
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r' || r == ';'
	}) {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func (s *Service) buildEffectiveTrustedProxies(enabled bool, cidrsRaw string) []string {
	s.panelAccessMu.RLock()
	base := append([]string(nil), s.envTrustedProxies...)
	s.panelAccessMu.RUnlock()

	if !enabled {
		return base
	}
	custom := splitTrustedProxyCIDRs(cidrsRaw)
	if len(custom) == 0 {
		return dedupStrings(append(base, defaultTrustedProxyCIDRs...))
	}
	return dedupStrings(append(base, custom...))
}

// ApplyTrustedProxyConfig loads the persisted reverse-proxy trust setting from system_settings
// and applies it to auth.SetTrustedProxies immediately (used on startup).
func (s *Service) ApplyTrustedProxyConfig(ctx context.Context) error {
	enabled, cidrs, err := s.loadTrustedProxySettings(ctx)
	if err != nil {
		return err
	}
	return auth.SetTrustedProxies(s.buildEffectiveTrustedProxies(enabled, cidrs))
}

// GetPanelHostOverride returns the persisted panel_host_override value without exposing nodemgt internals.
func (s *Service) GetPanelHostOverride(ctx context.Context) string {
	if s.db == nil {
		return ""
	}
	var override string
	if err := s.db.QueryRowContext(ctx, `SELECT panel_host_override FROM panel_access_config WHERE id = 1`).Scan(&override); err != nil {
		return ""
	}
	return strings.TrimSpace(override)
}

func (s *Service) collectPanelTargets(ctx context.Context, hostOverride string) (port int, domains []string, ips []string) {
	s.panelAccessMu.RLock()
	port = s.panelListenPort
	tlsDomain := s.panelTLSDomain
	tlsPublicIP := s.panelTLSPublicIP
	s.panelAccessMu.RUnlock()

	if port <= 0 {
		port = 8080
	}

	domSet := make(map[string]struct{})
	ipSet := make(map[string]struct{})

	addHost := func(raw string) {
		h := netguard.ExtractHostOnly(raw)
		if h == "" {
			return
		}
		if addr, err := netip.ParseAddr(h); err == nil {
			addr = addr.Unmap()
			if addr.Is4() {
				ipSet[addr.String()+"/32"] = struct{}{}
			} else {
				ipSet[addr.String()+"/128"] = struct{}{}
			}
			return
		}
		domSet["full:"+strings.ToLower(h)] = struct{}{}
	}

	addHost(tlsDomain)
	addHost(tlsPublicIP)
	for _, piece := range strings.Split(hostOverride, ",") {
		addHost(piece)
	}
	// Always include loopback addresses so same-host proxy -> 127.0.0.1:<port> is covered.
	ipSet["127.0.0.1/32"] = struct{}{}
	ipSet["::1/128"] = struct{}{}

	// Include local non-loopback host interface IPs (for same-host proxy dialing panel's public IP).
	if ifAddrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range ifAddrs {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP != nil {
				if addr, ok2 := netip.AddrFromSlice(ipNet.IP); ok2 {
					addr = addr.Unmap()
					if addr.IsGlobalUnicast() {
						if addr.Is4() {
							ipSet[addr.String()+"/32"] = struct{}{}
						} else {
							ipSet[addr.String()+"/128"] = struct{}{}
						}
					}
				}
			}
		}
	}

	domains = make([]string, 0, len(domSet))
	for d := range domSet {
		domains = append(domains, d)
	}
	ips = make([]string, 0, len(ipSet))
	for ip := range ipSet {
		ips = append(ips, ip)
	}
	return port, domains, ips
}

// GetPanelAccessConfig returns the current panel public lockdown & admin proxy-user access configuration.
func (s *Service) GetPanelAccessConfig(ctx context.Context) (*PanelAccessConfig, error) {
	var blockPub, adminOnly int
	var userIDsJSON, hostOverride, updatedAt string
	err := s.db.QueryRowContext(ctx, `
		SELECT block_public_panel, admin_proxy_only, admin_proxy_user_ids_json, panel_host_override, updated_at
		FROM panel_access_config
		WHERE id = 1
	`).Scan(&blockPub, &adminOnly, &userIDsJSON, &hostOverride, &updatedAt)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("query panel_access_config: %w", err)
	}

	var userIDs []string
	if userIDsJSON != "" {
		_ = json.Unmarshal([]byte(userIDsJSON), &userIDs)
	}
	userIDs = dedupStrings(userIDs)

	users := make([]PanelAccessUserRef, 0, len(userIDs))
	for _, uid := range userIDs {
		var uname string
		if qerr := s.db.QueryRowContext(ctx, `SELECT username FROM proxy_users WHERE id = ?`, uid).Scan(&uname); qerr == nil {
			users = append(users, PanelAccessUserRef{ID: uid, Username: uname})
		}
	}

	port, domains, ips := s.collectPanelTargets(ctx, hostOverride)
	hostUUID, hostName, hostOnline := s.DetectPanelHostNode(ctx)
	trustProxyHeaders, trustedProxyCIDRs, err := s.loadTrustedProxySettings(ctx)
	if err != nil {
		return nil, err
	}
	return &PanelAccessConfig{
		BlockPublicPanel:  blockPub == 1,
		AdminProxyOnly:    adminOnly == 1,
		AdminProxyUserIDs: userIDs,
		AdminProxyUsers:   users,
		PanelHostOverride: hostOverride,
		TrustProxyHeaders: trustProxyHeaders,
		TrustedProxyCIDRs: trustedProxyCIDRs,
		EffectivePort:     port,
		EffectiveDomains:  domains,
		EffectiveIPs:      ips,
		FirewallEnforced:  hostUUID != "" && hostOnline && port > 0,
		PanelHostNodeUUID: hostUUID,
		PanelHostNodeName: hostName,
		UpdatedAt:         updatedAt,
	}, nil
}

// UpdatePanelAccessConfig updates the two switches and admin proxy user list, then reconciles
// system-managed proxy routes and fans out snapshots to all online nodes.
func (s *Service) UpdatePanelAccessConfig(ctx context.Context, in PanelAccessConfigInput) (*PanelAccessConfig, error) {
	cur, err := s.GetPanelAccessConfig(ctx)
	if err != nil {
		return nil, err
	}

	blockPub := cur.BlockPublicPanel
	if in.BlockPublicPanel != nil {
		blockPub = *in.BlockPublicPanel
	}
	adminOnly := cur.AdminProxyOnly
	if in.AdminProxyOnly != nil {
		adminOnly = *in.AdminProxyOnly
	}
	userIDs := cur.AdminProxyUserIDs
	if in.AdminProxyUserIDs != nil {
		clean := dedupStrings(*in.AdminProxyUserIDs)
		for _, uid := range clean {
			var exists int
			if qerr := s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM proxy_users WHERE id = ?`, uid).Scan(&exists); qerr != nil || exists == 0 {
				return nil, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("proxy user %q not found", uid)).
					WithField("admin_proxy_user_ids")
			}
		}
		userIDs = clean
	}
	if adminOnly && len(userIDs) == 0 {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "at least one admin proxy user must be selected when admin_proxy_only is enabled").
			WithField("admin_proxy_user_ids")
	}
	hostOverride := cur.PanelHostOverride
	if in.PanelHostOverride != nil {
		hostOverride = strings.TrimSpace(*in.PanelHostOverride)
	}
	trustProxyHeaders := cur.TrustProxyHeaders
	if in.TrustProxyHeaders != nil {
		trustProxyHeaders = *in.TrustProxyHeaders
	}
	trustedProxyCIDRs := cur.TrustedProxyCIDRs
	if in.TrustedProxyCIDRs != nil {
		trustedProxyCIDRs = strings.TrimSpace(*in.TrustedProxyCIDRs)
	}

	// Validate trusted proxy CIDRs strictly before starting DB writes or mutating memory.
	if trustedProxyCIDRs != "" {
		if _, perr := auth.ParseTrustedProxies(splitTrustedProxyCIDRs(trustedProxyCIDRs)); perr != nil {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, perr.Error()).WithField("trusted_proxy_cidrs")
		}
	}
	effectiveTrusted := s.buildEffectiveTrustedProxies(trustProxyHeaders, trustedProxyCIDRs)
	parsedPrefixes, err := auth.ParseTrustedProxies(effectiveTrusted)
	if err != nil {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, err.Error()).WithField("trusted_proxy_cidrs")
	}

	userIDsBytes, _ := json.Marshal(userIDs)
	nowStr := db.FormatUTC(s.now())

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin panel access tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO panel_access_config(
			id, block_public_panel, admin_proxy_only, admin_proxy_user_ids_json, panel_host_override, updated_at
		) VALUES(1, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			block_public_panel = excluded.block_public_panel,
			admin_proxy_only = excluded.admin_proxy_only,
			admin_proxy_user_ids_json = excluded.admin_proxy_user_ids_json,
			panel_host_override = excluded.panel_host_override,
			updated_at = excluded.updated_at
	`, boolToInt(blockPub), boolToInt(adminOnly), string(userIDsBytes), hostOverride, nowStr); err != nil {
		return nil, fmt.Errorf("upsert panel_access_config: %w", err)
	}

	trustVal := "0"
	if trustProxyHeaders {
		trustVal = "1"
	}
	for _, kv := range [][2]string{
		{settingKeyTrustProxyHeaders, trustVal},
		{settingKeyTrustedProxyCIDRs, trustedProxyCIDRs},
	} {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO system_settings(key, value, updated_at) VALUES(?, ?, ?)
			ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
		`, kv[0], kv[1], nowStr); err != nil {
			return nil, fmt.Errorf("upsert system_settings %s: %w", kv[0], err)
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit panel access tx: %w", err)
	}

	// Only update runtime auth state after persistence commits cleanly.
	auth.SetTrustedProxyPrefixes(parsedPrefixes)
	s.invalidatePanelAccessCache()

	routeChanged := adminOnly != cur.AdminProxyOnly ||
		hostOverride != cur.PanelHostOverride ||
		!equalSortedStrings(userIDs, cur.AdminProxyUserIDs)
	fwChanged := blockPub != cur.BlockPublicPanel || hostOverride != cur.PanelHostOverride

	if routeChanged {
		if err := s.reconcilePanelAccessSystemRoutes(ctx, adminOnly, userIDs, hostOverride); err != nil {
			return nil, err
		}
	}
	if fwChanged {
		_ = s.SyncPanelLockdownFirewall(ctx)
	}
	return s.GetPanelAccessConfig(ctx)
}

func equalSortedStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	ca := append([]string(nil), a...)
	cb := append([]string(nil), b...)
	sort.Strings(ca)
	sort.Strings(cb)
	for i := range ca {
		if ca[i] != cb[i] {
			return false
		}
	}
	return true
}

// SetPublicPanelAccess directly toggles Switch 1 (permanent public panel open/close),
// intended for Telegram Bot emergency menu and programmatic toggles.
func (s *Service) SetPublicPanelAccess(ctx context.Context, open bool) (*PanelAccessConfig, error) {
	block := !open
	return s.UpdatePanelAccessConfig(ctx, PanelAccessConfigInput{
		BlockPublicPanel: &block,
	})
}

func (s *Service) reconcilePanelAccessSystemRoutes(ctx context.Context, adminOnly bool, userIDs []string, hostOverride string) error {
	nowStr := db.FormatUTC(s.now())
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if !adminOnly {
		_, _ = tx.ExecContext(ctx, `DELETE FROM routes WHERE system_managed = 1 AND system_kind IN (?, ?)`,
			SystemKindPanelAdminAllow, SystemKindPanelAdminBlock)
		if err := tx.Commit(); err != nil {
			return err
		}
		s.pushSnapshotsToAllNodes(ctx)
		return nil
	}

	port, domains, ips := s.collectPanelTargets(ctx, hostOverride)
	domJSON, _ := json.Marshal(domains)
	ipJSON, _ := json.Marshal(ips)
	userJSON, _ := json.Marshal(userIDs)
	portStr := strconv.Itoa(port)

	// Load all managed server UUIDs so route_nodes stays populated for UI consistency.
	nodeRows, err := tx.QueryContext(ctx, `SELECT uuid FROM servers ORDER BY created_at ASC`)
	if err != nil {
		return err
	}
	var allNodes []string
	for nodeRows.Next() {
		var u string
		if nodeRows.Scan(&u) == nil && u != "" {
			allNodes = append(allNodes, u)
		}
	}
	_ = nodeRows.Close()

	upsertSysRoute := func(id, name, kind string, prio int, targetOutbound, usersJSON string) error {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO routes(
				id, name, priority, enabled, domains_json, ips_json, ports, network,
				protocols_json, sources_json, target_outbound_tag, failover_policy, backup_outbound_tag,
				system_managed, system_kind, user_ids_json, created_at, updated_at
			) VALUES(?, ?, ?, 1, ?, ?, ?, 'tcp', '[]', '[]', ?, 'none', '', 1, ?, ?, ?, ?)
			ON CONFLICT(id) DO UPDATE SET
				name = excluded.name,
				priority = excluded.priority,
				enabled = 1,
				domains_json = excluded.domains_json,
				ips_json = excluded.ips_json,
				ports = excluded.ports,
				network = excluded.network,
				target_outbound_tag = excluded.target_outbound_tag,
				system_managed = 1,
				system_kind = excluded.system_kind,
				user_ids_json = excluded.user_ids_json,
				updated_at = excluded.updated_at
		`, id, name, prio, string(domJSON), string(ipJSON), portStr, targetOutbound, kind, usersJSON, nowStr, nowStr); err != nil {
			return err
		}
		_, _ = tx.ExecContext(ctx, `DELETE FROM route_nodes WHERE route_id = ?`, id)
		for _, nid := range allNodes {
			_, _ = tx.ExecContext(ctx, `INSERT OR IGNORE INTO route_nodes(route_id, node_uuid) VALUES(?, ?)`, id, nid)
		}
		return nil
	}

	if len(userIDs) > 0 {
		if err := upsertSysRoute(
			SystemRouteIDPanelAdminAllow,
			"[系统] 管理员代理访问面板（放行）",
			SystemKindPanelAdminAllow,
			-20,
			"direct",
			string(userJSON),
		); err != nil {
			return err
		}
	} else {
		_, _ = tx.ExecContext(ctx, `DELETE FROM routes WHERE id = ?`, SystemRouteIDPanelAdminAllow)
	}

	if err := upsertSysRoute(
		SystemRouteIDPanelAdminBlock,
		"[系统] 非管理员代理访问面板（阻断）",
		SystemKindPanelAdminBlock,
		-10,
		"block",
		"[]",
	); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return err
	}
	s.pushSnapshotsToAllNodes(ctx)
	return nil
}

func (s *Service) pushSnapshotsToAllNodes(ctx context.Context) {
	if s.hub == nil {
		return
	}
	for _, nid := range s.hub.OnlineNodes() {
		go func(nodeID string) {
			pctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_ = s.PushNodeSnapshot(pctx, nodeID)
		}(nid)
	}
}

// DetectPanelHostNode locates the managed server record running on the same host as lite-panel
// (by matching panelTLSPublicIP or local host network interface IPs), preferring an online node.
func (s *Service) DetectPanelHostNode(ctx context.Context) (nodeUUID, nodeName string, online bool) {
	localIPs := make(map[netip.Addr]struct{})
	addAddr := func(raw string) {
		if a, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil {
			a = a.Unmap()
			if !a.IsLoopback() && !a.IsUnspecified() {
				localIPs[a] = struct{}{}
			}
		}
	}

	s.panelAccessMu.RLock()
	addAddr(s.panelTLSPublicIP)
	s.panelAccessMu.RUnlock()

	if ifAddrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range ifAddrs {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP != nil {
				if addr, ok2 := netip.AddrFromSlice(ipNet.IP); ok2 {
					addr = addr.Unmap()
					if !addr.IsLoopback() && !addr.IsUnspecified() {
						localIPs[addr] = struct{}{}
					}
				}
			}
		}
	}
	if len(localIPs) == 0 {
		return "", "", false
	}

	rows, err := s.db.QueryContext(ctx, `SELECT uuid, name, ipv4, ipv6, online FROM servers ORDER BY online DESC, created_at ASC`)
	if err != nil {
		return "", "", false
	}
	defer rows.Close()

	for rows.Next() {
		var uuid, name, v4, v6 string
		var onInt int
		if rows.Scan(&uuid, &name, &v4, &v6, &onInt) != nil {
			continue
		}
		matched := false
		for _, raw := range []string{v4, v6} {
			if a, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil {
				if _, ok := localIPs[a.Unmap()]; ok {
					matched = true
					break
				}
			}
		}
		if matched {
			return uuid, name, onInt == 1 || s.isNodeOnline(uuid)
		}
	}
	return "", "", false
}

// PanelLockdownFirewallRules synthesizes Priority-1 kernel nftables DROP rules for the panel host node
// when Switch 1 (block_public_panel) is enabled:
//   - Allows loopback (handled by `iif lo accept` at chain top)
//   - Allows all managed server IPs + host local IPs to reach the panel TCP port (Priority 1, allow)
//   - Silently DROPs all other public IPv4 & IPv6 packets to the panel TCP port (Priority 1, deny -> nft drop)
//
// Port scanners receive zero response (timeout/filtered) instead of TCP handshake / TLS cert / HTTP 403.
func (s *Service) PanelLockdownFirewallRules(ctx context.Context, nodeUUID string) []wsproto.FirewallRuleSpec {
	s.panelAccessMu.RLock()
	port := s.panelListenPort
	pubIP := s.panelTLSPublicIP
	s.panelAccessMu.RUnlock()
	if port <= 0 || nodeUUID == "" {
		return nil
	}

	var blockPub int
	if err := s.db.QueryRowContext(ctx, `SELECT block_public_panel FROM panel_access_config WHERE id = 1`).Scan(&blockPub); err != nil || blockPub == 0 {
		return nil
	}

	hostUUID, _, _ := s.DetectPanelHostNode(ctx)
	if hostUUID == "" || hostUUID != nodeUUID {
		return nil
	}

	v4Set := make(map[string]struct{})
	v6Set := make(map[string]struct{})
	addAllowed := func(raw string) {
		a, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil {
			return
		}
		a = a.Unmap()
		if a.IsLoopback() || a.IsUnspecified() || a.IsLinkLocalUnicast() {
			return
		}
		if a.Is4() {
			v4Set[a.String()+"/32"] = struct{}{}
		} else {
			v6Set[a.String()+"/128"] = struct{}{}
		}
	}

	addAllowed(pubIP)
	if ifAddrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range ifAddrs {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP != nil {
				if addr, ok2 := netip.AddrFromSlice(ipNet.IP); ok2 {
					addAllowed(addr.String())
				}
			}
		}
	}
	if rows, err := s.db.QueryContext(ctx, `SELECT ipv4, ipv6 FROM servers`); err == nil {
		for rows.Next() {
			var v4, v6 string
			if rows.Scan(&v4, &v6) == nil {
				addAllowed(v4)
				addAllowed(v6)
			}
		}
		_ = rows.Close()
	}

	v4List := make([]string, 0, len(v4Set))
	for c := range v4Set {
		v4List = append(v4List, c)
	}
	sort.Strings(v4List)

	v6List := make([]string, 0, len(v6Set))
	for c := range v6Set {
		v6List = append(v6List, c)
	}
	sort.Strings(v6List)

	portStr := strconv.Itoa(port)
	rules := make([]wsproto.FirewallRuleSpec, 0, len(v4List)+len(v6List)+2)
	for i, cidr := range v4List {
		rules = append(rules, wsproto.FirewallRuleSpec{
			ID:       fmt.Sprintf("sys-panel-allow-v4-%03d", i),
			Action:   "allow",
			Protocol: "tcp",
			Port:     portStr,
			Source:   cidr,
			Stack:    "v4",
			Priority: 1,
			Enabled:  true,
			Origin:   "host",
			Comment:  "panel-lockdown-allow",
		})
	}
	for i, cidr := range v6List {
		rules = append(rules, wsproto.FirewallRuleSpec{
			ID:       fmt.Sprintf("sys-panel-allow-v6-%03d", i),
			Action:   "allow",
			Protocol: "tcp",
			Port:     portStr,
			Source:   cidr,
			Stack:    "v6",
			Priority: 1,
			Enabled:  true,
			Origin:   "host",
			Comment:  "panel-lockdown-allow",
		})
	}
	// Lexicographically after "sys-panel-allow-*" at Priority 1 -> silently DROPs all other public traffic.
	rules = append(rules,
		wsproto.FirewallRuleSpec{
			ID:       "sys-panel-z-deny-v4",
			Action:   "deny",
			Protocol: "tcp",
			Port:     portStr,
			Source:   "",
			Stack:    "v4",
			Priority: 1,
			Enabled:  true,
			Origin:   "host",
			Comment:  "panel-lockdown-drop",
		},
		wsproto.FirewallRuleSpec{
			ID:       "sys-panel-z-deny-v6",
			Action:   "deny",
			Protocol: "tcp",
			Port:     portStr,
			Source:   "",
			Stack:    "v6",
			Priority: 1,
			Enabled:  true,
			Origin:   "host",
			Comment:  "panel-lockdown-drop",
		},
	)
	return rules
}

// SyncPanelLockdownFirewall bumps firewall revision on the panel host node (if managed by an agent)
// and pushes firewall.apply so Switch 1 toggles & server IP changes take effect immediately in nftables.
func (s *Service) SyncPanelLockdownFirewall(ctx context.Context) error {
	s.invalidatePanelAccessCache()
	hostUUID, _, _ := s.DetectPanelHostNode(ctx)
	if hostUUID == "" {
		return nil
	}
	nowStr := db.FormatUTC(s.now())
	_, _ = s.db.ExecContext(ctx, `
		INSERT INTO firewall_node_policies(node_uuid, revision, updated_at)
		VALUES(?, 1, ?)
		ON CONFLICT(node_uuid) DO UPDATE SET revision = revision + 1, updated_at = excluded.updated_at
	`, hostUUID, nowStr)
	return s.pushFirewallApply(ctx, hostUUID)
}

// IsPanelRequestAllowed enforces Switch 1 (block_public_panel) in the root HTTP middleware.
// When enabled, only loopback, host local IPs, managed server IPs (so proxy traffic & remote agents work),
// and Agent-authenticated endpoints (/api/agent/ws, /api/agent/decoy-templates/) are permitted.
func (s *Service) IsPanelRequestAllowed(r *http.Request) bool {
	if r == nil {
		return true
	}
	// Agent endpoints carry independent HMAC-verified Agent tokens and must never be locked out
	// even if a managed server's public IP changes.
	p := r.URL.Path
	if strings.HasPrefix(p, "/api/agent/") {
		return true
	}

	entry := s.getPanelAccessCache(r.Context())
	if !entry.blockPublicPanel {
		return true
	}

	// Extract verified peer IP (respects LITE_TRUSTED_PROXIES if configured, RemoteAddr by default).
	ipStr := auth.ClientIP(r)
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() {
		return true
	}
	_, allowed := entry.allowedIPs[addr]
	return allowed
}

func (s *Service) getPanelAccessCache(ctx context.Context) *panelAccessCacheEntry {
	s.panelAccessMu.RLock()
	cached := s.panelAccessCache
	s.panelAccessMu.RUnlock()
	if cached != nil && time.Since(cached.loadedAt) < 15*time.Second {
		return cached
	}

	var blockPub int
	_ = s.db.QueryRowContext(ctx, `SELECT block_public_panel FROM panel_access_config WHERE id = 1`).Scan(&blockPub)

	allowed := make(map[netip.Addr]struct{})
	addIP := func(raw string) {
		if a, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil {
			allowed[a.Unmap()] = struct{}{}
		}
	}

	s.panelAccessMu.RLock()
	addIP(s.panelTLSPublicIP)
	s.panelAccessMu.RUnlock()

	if ifAddrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range ifAddrs {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP != nil {
				if addr, ok2 := netip.AddrFromSlice(ipNet.IP); ok2 {
					allowed[addr.Unmap()] = struct{}{}
				}
			}
		}
	}

	if rows, err := s.db.QueryContext(ctx, `SELECT ipv4, ipv6 FROM servers`); err == nil {
		for rows.Next() {
			var v4, v6 string
			if rows.Scan(&v4, &v6) == nil {
				addIP(v4)
				addIP(v6)
			}
		}
		_ = rows.Close()
	}

	entry := &panelAccessCacheEntry{
		blockPublicPanel: blockPub == 1,
		allowedIPs:       allowed,
		loadedAt:         time.Now(),
	}
	s.panelAccessMu.Lock()
	s.panelAccessCache = entry
	s.panelAccessMu.Unlock()
	return entry
}

func (s *Service) handleGetPanelAccess(w http.ResponseWriter, r *http.Request) {
	cfg, err := s.GetPanelAccessConfig(r.Context())
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, cfg)
}

func (s *Service) handleUpdatePanelAccess(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		raw, err := readBodyLimited(r)
		if err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "failed to read body"))
			return
		}
		var in PanelAccessConfigInput
		if err := json.Unmarshal(raw, &in); err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid json payload"))
			return
		}
		cfg, err := s.UpdatePanelAccessConfig(r.Context(), in)
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		recordAudit(r, auditSvc, "settings.panel_access.update", "panel_access_config", "1", map[string]any{
			"block_public_panel":   cfg.BlockPublicPanel,
			"admin_proxy_only":     cfg.AdminProxyOnly,
			"admin_proxy_user_ids": cfg.AdminProxyUserIDs,
			"panel_host_override":  cfg.PanelHostOverride,
			"trust_proxy_headers":  cfg.TrustProxyHeaders,
			"trusted_proxy_cidrs":  cfg.TrustedProxyCIDRs,
		})
		apierr.WriteJSON(w, http.StatusOK, cfg)
	}
}
