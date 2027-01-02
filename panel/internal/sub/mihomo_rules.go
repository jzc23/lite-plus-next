package sub

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/netguard"
)

const (
	settingKeyMihomoSubConfig   = "sub_mihomo_config"
	settingKeyMihomoMetaCatalog = "sub_mihomo_meta_catalog"

	DefaultMihomoTestURL      = "https://www.gstatic.com/generate_204"
	DefaultMihomoRulesCDNBase = "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta"

	MihomoRulesModePrepend = "prepend"
	MihomoRulesModeReplace = "replace"

	mihomoMetaCatalogTTL   = 6 * time.Hour
	maxMihomoCustomBytes   = 128 * 1024
	maxMihomoMetaRules     = 200
	maxMihomoExtraGroups   = 24
	maxMihomoProxyGroups   = 32
	metaRulesGitHubTreeAPI = "https://api.github.com/repos/MetaCubeX/meta-rules-dat/git/trees/meta?recursive=1"
)

var (
	validMetaRuleNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._!@-]{0,127}$`)
	builtInGroupNames   = map[string]struct{}{
		"proxy":     {},
		"auto":      {},
		"ai":        {},
		"streaming": {},
		"crypto":    {},
		"direct":    {},
		"reject":    {},
	}
	validProxyGroupTypes = map[string]struct{}{
		"select":       {},
		"url-test":     {},
		"fallback":     {},
		"load-balance": {},
	}
)

// MihomoProxyGroup defines a user-customizable Mihomo proxy-group entry.
type MihomoProxyGroup struct {
	Name              string   `json:"name"`                          // Custom group name (Chinese/emoji/English)
	Type              string   `json:"type"`                          // "select" | "url-test" | "fallback" | "load-balance"
	Proxies           []string `json:"proxies,omitempty"`             // Optional referenced group names or DIRECT/REJECT placed before nodes
	IncludeAllProxies *bool    `json:"include_all_proxies,omitempty"` // Whether to include subscription nodes (default true)
	Filter            string   `json:"filter,omitempty"`              // Optional regex filter on node names (e.g. "HK|香港")
	Interval          int      `json:"interval,omitempty"`            // Health-check interval in seconds (default 300)
	Tolerance         int      `json:"tolerance,omitempty"`           // Latency tolerance in ms for url-test (default 50)
}

// MihomoMetaRuleItem represents one selected rule set from MetaCubeX/meta-rules-dat@meta.
type MihomoMetaRuleItem struct {
	Kind      string `json:"kind"`                 // "geosite" | "geoip"
	Name      string `json:"name"`                 // e.g. "openai", "cn", "category-ads-all"
	Target    string `json:"target"`               // e.g. custom group name, "DIRECT", "REJECT"
	NoResolve *bool  `json:"no_resolve,omitempty"` // defaults to true when kind == "geoip" to prevent DNS leaks
	Enabled   bool   `json:"enabled"`
}

// MihomoSubConfig holds panel-wide Mihomo/FlClash subscription customization settings.
type MihomoSubConfig struct {
	Enabled      bool                 `json:"enabled"`
	UnifiedDelay bool                 `json:"unified_delay"`
	TestURL      string               `json:"test_url"`
	RulesCDNBase string               `json:"rules_cdn_base"`
	Mode         string               `json:"mode"` // "prepend" | "replace"
	ProxyGroups  []MihomoProxyGroup   `json:"proxy_groups"`
	MatchTarget  string               `json:"match_target,omitempty"`
	ExtraGroups  []string             `json:"extra_groups"`
	MetaRules    []MihomoMetaRuleItem `json:"meta_rules"`
	CustomRules  string               `json:"custom_rules"`
	UpdatedAt    string               `json:"updated_at,omitempty"`
}

// MihomoMetaCatalog lists available geosite and geoip .mrs rules from MetaCubeX/meta-rules-dat@meta.
type MihomoMetaCatalog struct {
	Source    string   `json:"source"` // "github" | "builtin"
	Ref       string   `json:"ref"`
	FetchedAt string   `json:"fetched_at,omitempty"`
	Geosite   []string `json:"geosite"`
	GeoIP     []string `json:"geoip"`
}

// CompileOptions passes optional subscription compiler settings (currently Mihomo customization).
type CompileOptions struct {
	Mihomo *MihomoSubConfig
}

// DefaultMihomoSubConfig returns the default Mihomo subscription configuration.
func DefaultMihomoSubConfig() MihomoSubConfig {
	return MihomoSubConfig{
		Enabled:      false,
		UnifiedDelay: false,
		TestURL:      DefaultMihomoTestURL,
		RulesCDNBase: DefaultMihomoRulesCDNBase,
		Mode:         MihomoRulesModePrepend,
		ProxyGroups:  []MihomoProxyGroup{},
		MatchTarget:  "",
		ExtraGroups:  []string{},
		MetaRules:    []MihomoMetaRuleItem{},
		CustomRules:  "",
	}
}

func validateHTTPURL(raw, fieldName string) (string, error) {
	v := strings.TrimSpace(raw)
	if strings.ContainsAny(v, "\r\n\t ") {
		return "", apierr.BadRequest(apierr.CodeValidationFailed, fieldName+" must not contain whitespace or control characters").WithField(fieldName)
	}
	u, err := url.Parse(v)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", apierr.BadRequest(apierr.CodeValidationFailed, fieldName+" must be a valid http:// or https:// URL").WithField(fieldName)
	}
	return v, nil
}

// NormalizeAndValidateMihomoSubConfig normalizes defaults and strictly validates MihomoSubConfig.
func NormalizeAndValidateMihomoSubConfig(in MihomoSubConfig) (MihomoSubConfig, error) {
	out := in

	if strings.TrimSpace(out.TestURL) == "" {
		out.TestURL = DefaultMihomoTestURL
	} else {
		u, err := validateHTTPURL(out.TestURL, "test_url")
		if err != nil {
			return MihomoSubConfig{}, err
		}
		out.TestURL = u
	}

	if strings.TrimSpace(out.RulesCDNBase) == "" {
		out.RulesCDNBase = DefaultMihomoRulesCDNBase
	} else {
		u, err := validateHTTPURL(strings.TrimRight(strings.TrimSpace(out.RulesCDNBase), "/"), "rules_cdn_base")
		if err != nil {
			return MihomoSubConfig{}, err
		}
		out.RulesCDNBase = strings.TrimRight(u, "/")
	}

	mode := strings.ToLower(strings.TrimSpace(out.Mode))
	if mode == "" {
		mode = MihomoRulesModePrepend
	}
	if mode != MihomoRulesModePrepend && mode != MihomoRulesModeReplace {
		return MihomoSubConfig{}, apierr.BadRequest(apierr.CodeValidationFailed, "mode must be prepend or replace").
			WithField("mode").WithAllowedValues(MihomoRulesModePrepend, MihomoRulesModeReplace)
	}
	out.Mode = mode

	if len(out.ProxyGroups) > maxMihomoProxyGroups {
		return MihomoSubConfig{}, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("too many proxy_groups (max %d)", maxMihomoProxyGroups)).
			WithField("proxy_groups")
	}
	seenCustomGroups := make(map[string]struct{}, len(out.ProxyGroups))
	cleanCustomGroups := make([]MihomoProxyGroup, 0, len(out.ProxyGroups))
	for idx, g := range out.ProxyGroups {
		name := strings.TrimSpace(g.Name)
		if name == "" || strings.ContainsAny(name, "\r\n,\"'\\") || len(name) > 64 {
			return MihomoSubConfig{}, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("proxy_groups[%d].name %q is invalid", idx, g.Name)).
				WithField("proxy_groups")
		}
		low := strings.ToLower(name)
		if low == "direct" || low == "reject" {
			return MihomoSubConfig{}, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("proxy_groups[%d].name cannot be DIRECT or REJECT", idx)).
				WithField("proxy_groups")
		}
		if _, dup := seenCustomGroups[low]; dup {
			return MihomoSubConfig{}, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("duplicate proxy_group name %q", name)).
				WithField("proxy_groups")
		}
		seenCustomGroups[low] = struct{}{}

		gType := strings.ToLower(strings.TrimSpace(g.Type))
		if gType == "" {
			gType = "select"
		}
		if _, ok := validProxyGroupTypes[gType]; !ok {
			return MihomoSubConfig{}, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("proxy_groups[%d].type %q is invalid", idx, g.Type)).
				WithField("proxy_groups").WithAllowedValues("select", "url-test", "fallback", "load-balance")
		}

		incAll := true
		if g.IncludeAllProxies != nil {
			incAll = *g.IncludeAllProxies
		}

		seenRefs := make(map[string]struct{}, len(g.Proxies))
		cleanRefs := make([]string, 0, len(g.Proxies))
		for _, ref := range g.Proxies {
			rName := strings.TrimSpace(ref)
			if rName == "" {
				continue
			}
			if strings.ContainsAny(rName, "\r\n,\"'\\") || len(rName) > 64 {
				return MihomoSubConfig{}, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("proxy_groups[%d].proxies contains invalid entry %q", idx, ref)).
					WithField("proxy_groups")
			}
			rLow := strings.ToLower(rName)
			if rLow == low {
				continue // skip self-reference
			}
			if _, dup := seenRefs[rLow]; dup {
				continue
			}
			seenRefs[rLow] = struct{}{}
			cleanRefs = append(cleanRefs, rName)
		}

		if !incAll && len(cleanRefs) == 0 {
			return MihomoSubConfig{}, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("proxy_groups[%d] (%s) must include nodes or at least one referenced group", idx, name)).
				WithField("proxy_groups")
		}

		filter := strings.TrimSpace(g.Filter)
		if filter != "" {
			if len(filter) > 256 || strings.ContainsAny(filter, "\r\n") {
				return MihomoSubConfig{}, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("proxy_groups[%d].filter is invalid", idx)).
					WithField("proxy_groups")
			}
			if _, err := regexp.Compile(filter); err != nil {
				return MihomoSubConfig{}, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("proxy_groups[%d].filter invalid regex: %v", idx, err)).
					WithField("proxy_groups")
			}
		}

		interval := g.Interval
		if interval <= 0 {
			interval = 300
		} else if interval < 30 {
			interval = 30
		} else if interval > 86400 {
			interval = 86400
		}

		tolerance := g.Tolerance
		if tolerance < 0 {
			tolerance = 50
		} else if tolerance > 5000 {
			tolerance = 5000
		}

		cleanCustomGroups = append(cleanCustomGroups, MihomoProxyGroup{
			Name:              name,
			Type:              gType,
			Proxies:           cleanRefs,
			IncludeAllProxies: &incAll,
			Filter:            filter,
			Interval:          interval,
			Tolerance:         tolerance,
		})
	}
	out.ProxyGroups = cleanCustomGroups

	matchTarget := strings.TrimSpace(out.MatchTarget)
	if matchTarget != "" && (strings.ContainsAny(matchTarget, "\r\n,\"'\\") || len(matchTarget) > 64) {
		return MihomoSubConfig{}, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("invalid match_target %q", out.MatchTarget)).
			WithField("match_target")
	}
	out.MatchTarget = matchTarget

	seenGroups := make(map[string]struct{})
	cleanGroups := make([]string, 0, len(out.ExtraGroups))
	for _, g := range out.ExtraGroups {
		name := strings.TrimSpace(g)
		if name == "" {
			continue
		}
		if strings.ContainsAny(name, "\r\n,\"'\\") || len(name) > 48 {
			return MihomoSubConfig{}, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("invalid extra proxy group name %q", name)).
				WithField("extra_groups")
		}
		low := strings.ToLower(name)
		if _, isBuiltIn := builtInGroupNames[low]; isBuiltIn {
			continue
		}
		if _, dup := seenGroups[low]; dup {
			continue
		}
		seenGroups[low] = struct{}{}
		cleanGroups = append(cleanGroups, name)
	}
	if len(cleanGroups) > maxMihomoExtraGroups {
		return MihomoSubConfig{}, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("too many extra_groups (max %d)", maxMihomoExtraGroups)).
			WithField("extra_groups")
	}
	out.ExtraGroups = cleanGroups

	if len(out.MetaRules) > maxMihomoMetaRules {
		return MihomoSubConfig{}, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("too many meta_rules (max %d)", maxMihomoMetaRules)).
			WithField("meta_rules")
	}
	cleanMeta := make([]MihomoMetaRuleItem, 0, len(out.MetaRules))
	for idx, r := range out.MetaRules {
		kind := strings.ToLower(strings.TrimSpace(r.Kind))
		if kind != "geosite" && kind != "geoip" {
			return MihomoSubConfig{}, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("meta_rules[%d].kind must be geosite or geoip", idx)).
				WithField("meta_rules")
		}
		name := strings.TrimSpace(r.Name)
		name = strings.TrimSuffix(name, ".mrs")
		if name == "" || strings.Contains(name, "..") || !validMetaRuleNameRe.MatchString(name) {
			return MihomoSubConfig{}, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("meta_rules[%d].name %q is invalid", idx, r.Name)).
				WithField("meta_rules")
		}
		target := strings.TrimSpace(r.Target)
		if target == "" || strings.ContainsAny(target, "\r\n,\"'\\") || len(target) > 64 {
			return MihomoSubConfig{}, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("meta_rules[%d].target %q is invalid", idx, r.Target)).
				WithField("meta_rules")
		}
		var noResolve *bool
		if kind == "geoip" {
			v := true
			if r.NoResolve != nil {
				v = *r.NoResolve
			}
			noResolve = &v
		}
		cleanMeta = append(cleanMeta, MihomoMetaRuleItem{
			Kind:      kind,
			Name:      name,
			Target:    target,
			NoResolve: noResolve,
			Enabled:   r.Enabled,
		})
	}
	out.MetaRules = cleanMeta

	if len(out.ProxyGroups) > 0 {
		out.Mode = MihomoRulesModeReplace
		out.ExtraGroups = []string{}
	}

	if len(out.CustomRules) > maxMihomoCustomBytes {
		return MihomoSubConfig{}, apierr.BadRequest(apierr.CodeValidationFailed, "custom_rules exceeds 128 KiB limit").
			WithField("custom_rules")
	}
	out.CustomRules = strings.ReplaceAll(out.CustomRules, "\r\n", "\n")
	out.CustomRules = strings.ReplaceAll(out.CustomRules, "\r", "\n")
	for idx, rawLine := range strings.Split(out.CustomRules, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		for _, ch := range line {
			if ch < 0x20 && ch != '\t' {
				return MihomoSubConfig{}, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("custom_rules line %d contains control character", idx+1)).
					WithField("custom_rules")
			}
		}
	}

	return out, nil
}

// mihomoProviderKey returns a deterministic, collision-free, YAML-safe provider identifier for a MetaCubeX rule set.
func mihomoProviderKey(kind, name string) string {
	var b strings.Builder
	b.WriteString("meta_")
	b.WriteString(kind)
	b.WriteByte('_')
	for _, r := range strings.ToLower(name) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
		case r == '!':
			b.WriteString("not_")
		case r == '@':
			b.WriteString("_at_")
		case r == '.':
			b.WriteString("_dot_")
		case r == '_':
			b.WriteString("__")
		default:
			b.WriteByte('_')
		}
	}
	return b.String()
}

// parseMihomoCustomRuleLines extracts clean Mihomo rule lines from CustomRules text.
func parseMihomoCustomRuleLines(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		s := strings.TrimSpace(line)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		s = strings.TrimPrefix(s, "- ")
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		out = append(out, s)
	}
	return out
}

// GetMihomoSubConfig loads the current panel-wide Mihomo subscription config (falling back to defaults).
func (s *Service) GetMihomoSubConfig(ctx context.Context) (MihomoSubConfig, error) {
	def := DefaultMihomoSubConfig()
	if s.db == nil {
		return def, nil
	}
	var raw string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM system_settings WHERE key = ?`, settingKeyMihomoSubConfig).Scan(&raw)
	if err != nil {
		if err == sql.ErrNoRows {
			return def, nil
		}
		return def, err
	}
	if strings.TrimSpace(raw) == "" {
		return def, nil
	}
	var cfg MihomoSubConfig
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return def, nil
	}
	norm, err := NormalizeAndValidateMihomoSubConfig(cfg)
	if err != nil {
		return def, nil
	}
	return norm, nil
}

func (s *Service) compileOptions(ctx context.Context) *CompileOptions {
	cfg, err := s.GetMihomoSubConfig(ctx)
	if err != nil {
		return nil
	}
	return &CompileOptions{Mihomo: &cfg}
}

// SaveMihomoSubConfig validates and persists MihomoSubConfig into system_settings.
func (s *Service) SaveMihomoSubConfig(ctx context.Context, in MihomoSubConfig) (MihomoSubConfig, error) {
	norm, err := NormalizeAndValidateMihomoSubConfig(in)
	if err != nil {
		return MihomoSubConfig{}, err
	}
	nowStr := db.FormatUTC(s.now())
	norm.UpdatedAt = nowStr
	raw, err := json.Marshal(norm)
	if err != nil {
		return MihomoSubConfig{}, err
	}
	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO system_settings(key, value, updated_at)
		VALUES(?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
	`, settingKeyMihomoSubConfig, string(raw), nowStr); err != nil {
		return MihomoSubConfig{}, err
	}
	// Mark all users dirty for CF KV sync so edge subscriptions pick up the new Mihomo rules.
	s.MarkDirty(ctx, nil, false)
	return norm, nil
}

// GetMihomoMetaCatalog returns the list of available geosite/geoip .mrs rules from MetaCubeX/meta-rules-dat@meta.
// Results are cached in memory and system_settings for 6 hours, falling back to a curated built-in catalog on error.
func (s *Service) GetMihomoMetaCatalog(ctx context.Context, forceRefresh bool) MihomoMetaCatalog {
	if !forceRefresh {
		s.metaCatMu.RLock()
		if s.metaCatCache != nil && s.now().Sub(s.metaCatAt) < mihomoMetaCatalogTTL {
			c := *s.metaCatCache
			s.metaCatMu.RUnlock()
			return c
		}
		s.metaCatMu.RUnlock()

		// Check persisted cache in system_settings.
		if s.db != nil {
			var raw string
			if err := s.db.QueryRowContext(ctx, `SELECT value FROM system_settings WHERE key = ?`, settingKeyMihomoMetaCatalog).Scan(&raw); err == nil && raw != "" {
				var saved MihomoMetaCatalog
				if json.Unmarshal([]byte(raw), &saved) == nil && len(saved.Geosite) > 0 && len(saved.GeoIP) > 0 {
					if t, terr := time.Parse(time.RFC3339, saved.FetchedAt); terr == nil && s.now().Sub(t) < mihomoMetaCatalogTTL {
						s.metaCatMu.Lock()
						copied := saved
						s.metaCatCache = &copied
						s.metaCatAt = t
						s.metaCatMu.Unlock()
						return saved
					}
				}
			}
		}
	}

	if fetched, err := s.fetchMihomoMetaCatalogFromGitHub(ctx); err == nil && len(fetched.Geosite) > 0 {
		s.metaCatMu.Lock()
		copied := fetched
		s.metaCatCache = &copied
		s.metaCatAt = s.now()
		s.metaCatMu.Unlock()
		if s.db != nil {
			if b, merr := json.Marshal(fetched); merr == nil {
				_, _ = s.db.ExecContext(ctx, `
					INSERT INTO system_settings(key, value, updated_at)
					VALUES(?, ?, ?)
					ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
				`, settingKeyMihomoMetaCatalog, string(b), fetched.FetchedAt)
			}
		}
		return fetched
	}

	return builtinMihomoMetaCatalog()
}

func (s *Service) fetchMihomoMetaCatalogFromGitHub(ctx context.Context) (MihomoMetaCatalog, error) {
	reqCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, metaRulesGitHubTreeAPI, nil)
	if err != nil {
		return MihomoMetaCatalog{}, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "lite-plus-next")

	client := netguard.NewSafeHTTPSClient(15*time.Second, nil)
	resp, err := client.Do(req)
	if err != nil {
		return MihomoMetaCatalog{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return MihomoMetaCatalog{}, fmt.Errorf("github tree API returned HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
	if err != nil {
		return MihomoMetaCatalog{}, err
	}
	var tree struct {
		SHA  string `json:"sha"`
		Tree []struct {
			Path string `json:"path"`
			Type string `json:"type"`
		} `json:"tree"`
	}
	if err := json.Unmarshal(body, &tree); err != nil {
		return MihomoMetaCatalog{}, err
	}

	geositeSet := make(map[string]struct{})
	geoipSet := make(map[string]struct{})
	for _, entry := range tree.Tree {
		if entry.Type != "blob" || !strings.HasSuffix(entry.Path, ".mrs") {
			continue
		}
		if strings.HasPrefix(entry.Path, "geo/geosite/") {
			name := strings.TrimSuffix(strings.TrimPrefix(entry.Path, "geo/geosite/"), ".mrs")
			if name != "" && !strings.Contains(name, "/") && validMetaRuleNameRe.MatchString(name) {
				geositeSet[name] = struct{}{}
			}
		} else if strings.HasPrefix(entry.Path, "geo/geoip/") {
			name := strings.TrimSuffix(strings.TrimPrefix(entry.Path, "geo/geoip/"), ".mrs")
			if name != "" && !strings.Contains(name, "/") && validMetaRuleNameRe.MatchString(name) {
				geoipSet[name] = struct{}{}
			}
		}
	}

	geosite := make([]string, 0, len(geositeSet))
	for k := range geositeSet {
		geosite = append(geosite, k)
	}
	sort.Strings(geosite)

	geoip := make([]string, 0, len(geoipSet))
	for k := range geoipSet {
		geoip = append(geoip, k)
	}
	sort.Strings(geoip)

	return MihomoMetaCatalog{
		Source:    "github",
		Ref:       tree.SHA,
		FetchedAt: db.FormatUTC(s.now()),
		Geosite:   geosite,
		GeoIP:     geoip,
	}, nil
}

func builtinMihomoMetaCatalog() MihomoMetaCatalog {
	return MihomoMetaCatalog{
		Source: "builtin",
		Ref:    "meta",
		Geosite: []string{
			"anthropic", "apple", "apple-cn", "bahamut", "bilibili", "bing",
			"category-ads-all", "category-ai-!cn", "category-cryptocurrency",
			"category-dev", "category-games", "category-games@cn", "category-porn",
			"category-scholar-!cn", "cloudflare", "cn", "discord", "disney",
			"docker", "emby", "geolocation-!cn", "geolocation-cn", "github",
			"gitlab", "google", "google-cn", "google-gemini", "googlefcm",
			"icloud", "instagram", "jsdelivr", "line", "microsoft", "microsoft@cn",
			"netflix", "nvidia", "onedrive", "openai", "paypal", "pixiv",
			"private", "reddit", "spotify", "steam", "steam@cn", "telegram",
			"tiktok", "twitch", "twitter", "wikipedia", "youtube",
		},
		GeoIP: []string{
			"apple", "cloudflare", "cn", "de", "facebook", "fastly", "gb",
			"google", "hk", "jp", "kr", "netflix", "private", "sg", "telegram",
			"tw", "twitter", "us",
		},
	}
}
