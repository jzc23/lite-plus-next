package sub

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

func TestMihomoSubConfigUnifiedDelayAndTestURL(t *testing.T) {
	nodes := []SubNode{
		{
			Name:     "jp-01",
			Protocol: "vless",
			Server:   "198.51.100.10",
			Port:     443,
			UUID:     "11111111-2222-3333-4444-555555555555",
			Security: "reality",
			SNI:      "www.apple.com",
		},
	}

	cfg := DefaultMihomoSubConfig()
	cfg.Enabled = false
	cfg.UnifiedDelay = true
	cfg.TestURL = "https://cp.cloudflare.com/generate_204"

	mihomoOut := CompileTargetWithOptions(TargetMihomo, nodes, "alice", &CompileOptions{Mihomo: &cfg})
	if !strings.Contains(mihomoOut.Body, "unified-delay: true\n") {
		t.Fatalf("expected unified-delay: true in mihomo YAML, got:\n%s", mihomoOut.Body)
	}
	if !strings.Contains(mihomoOut.Body, `url: "https://cp.cloudflare.com/generate_204"`) {
		t.Fatalf("expected custom test_url in Auto group, got:\n%s", mihomoOut.Body)
	}
	if strings.Contains(mihomoOut.Body, "rule-providers:") {
		t.Fatalf("did not expect rule-providers when enabled=false, got:\n%s", mihomoOut.Body)
	}

	if !strings.Contains(mihomoOut.Body, "  - GEOIP,CN,DIRECT,no-resolve\n") {
		t.Fatalf("expected built-in GEOIP,CN,DIRECT,no-resolve in mihomo YAML, got:\n%s", mihomoOut.Body)
	}

	// Non-Mihomo targets must remain untouched.
	clashOut := CompileTargetWithOptions(TargetClash, nodes, "alice", &CompileOptions{Mihomo: &cfg})
	if strings.Contains(clashOut.Body, "unified-delay:") {
		t.Fatalf("clash target must not emit unified-delay")
	}
	if !strings.Contains(clashOut.Body, `url: "https://www.gstatic.com/generate_204"`) {
		t.Fatalf("clash target must keep default url-test URL")
	}
}

func TestMihomoMetaRulesProvidersPrependAndReplace(t *testing.T) {
	nodes := []SubNode{
		{
			Name:     "hk-01",
			Protocol: "trojan",
			Server:   "198.51.100.20",
			Port:     443,
			Password: "secret",
			Security: "tls",
			SNI:      "hk.example.com",
		},
	}

	noResolveTrue := true
	cfg := MihomoSubConfig{
		Enabled:      true,
		UnifiedDelay: true,
		TestURL:      "https://cp.cloudflare.com/generate_204",
		RulesCDNBase: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta",
		Mode:         MihomoRulesModePrepend,
		ExtraGroups:  []string{"Telegram", "Emby"},
		MetaRules: []MihomoMetaRuleItem{
			{Kind: "geosite", Name: "category-ads-all", Target: "REJECT", Enabled: true},
			{Kind: "geosite", Name: "geolocation-!cn", Target: "Proxy", Enabled: true},
			{Kind: "geoip", Name: "telegram", Target: "Telegram", Enabled: true}, // omitted NoResolve must default to true
			{Kind: "geoip", Name: "cn", Target: "DIRECT", NoResolve: &noResolveTrue, Enabled: false}, // disabled
		},
		CustomRules: "# comment line\n- DOMAIN-SUFFIX,emby.example.com,Emby\nIP-CIDR,10.0.0.0/8,DIRECT,no-resolve\n",
	}
	norm, err := NormalizeAndValidateMihomoSubConfig(cfg)
	if err != nil {
		t.Fatalf("NormalizeAndValidateMihomoSubConfig: %v", err)
	}
	if norm.MetaRules[2].NoResolve == nil || !*norm.MetaRules[2].NoResolve {
		t.Fatalf("expected geoip rule with omitted NoResolve to default to true")
	}

	prependOut := CompileTargetWithOptions(TargetMihomo, nodes, "alice", &CompileOptions{Mihomo: &norm})
	for _, want := range []string{
		`unified-delay: true`,
		`- name: "Telegram"`,
		`- name: "Emby"`,
		`rule-providers:`,
		`meta_geosite_category_ads_all:`,
		`behavior: domain`,
		`format: mrs`,
		`url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-ads-all.mrs"`,
		`meta_geosite_geolocation_not_cn:`,
		`meta_geoip_telegram:`,
		`behavior: ipcidr`,
		`url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/telegram.mrs"`,
		`- "DOMAIN-SUFFIX,emby.example.com,Emby"`,
		`- "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve"`,
		`- "RULE-SET,meta_geosite_category_ads_all,REJECT"`,
		`- "RULE-SET,meta_geosite_geolocation_not_cn,Proxy"`,
		`- "RULE-SET,meta_geoip_telegram,Telegram,no-resolve"`,
		`# Built-in Zero-Template Presets`,
		`- GEOIP,CN,DIRECT,no-resolve`,
	} {
		if !strings.Contains(prependOut.Body, want) {
			t.Errorf("prepend output missing %q\n%s", want, prependOut.Body)
		}
	}
	if strings.Contains(prependOut.Body, "meta_geoip_cn") {
		t.Errorf("disabled meta_rule should not be rendered")
	}

	// Replace mode must omit built-in presets and auto-append MATCH,🐟 漏网之鱼 when absent.
	norm.Mode = MihomoRulesModeReplace
	replaceOut := CompileTargetWithOptions(TargetMihomo, nodes, "alice", &CompileOptions{Mihomo: &norm})
	if strings.Contains(replaceOut.Body, "# Built-in Zero-Template Presets") {
		t.Errorf("replace mode should omit built-in presets")
	}
	if !strings.Contains(replaceOut.Body, `- name: "🐟 漏网之鱼"`) {
		t.Errorf("mihomo default groups should include selectable 🐟 漏网之鱼 group")
	}
	if !strings.Contains(replaceOut.Body, "  - \"MATCH,🐟 漏网之鱼\"\n") {
		t.Errorf("replace mode should ensure fallback MATCH,🐟 漏网之鱼, got:\n%s", replaceOut.Body)
	}
}

func TestMihomoSubConfigValidationAndPersistence(t *testing.T) {
	if _, err := NormalizeAndValidateMihomoSubConfig(MihomoSubConfig{TestURL: "ftp://bad.example.com"}); err == nil {
		t.Fatal("expected invalid test_url scheme to fail")
	}
	if _, err := NormalizeAndValidateMihomoSubConfig(MihomoSubConfig{
		MetaRules: []MihomoMetaRuleItem{{Kind: "geosite", Name: "../etc/passwd", Target: "DIRECT", Enabled: true}},
	}); err == nil {
		t.Fatal("expected path traversal rule name to fail")
	}

	ctx := context.Background()
	store, err := db.Open(ctx, filepath.Join(t.TempDir(), "sub_mihomo.db"))
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	defer store.Close()

	kr, err := crypto.NewKeyRing([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	svc := NewService(store.DB, kr, nil)

	saved, err := svc.SaveMihomoSubConfig(ctx, MihomoSubConfig{
		Enabled:      true,
		UnifiedDelay: true,
		TestURL:      "https://cp.cloudflare.com/generate_204",
		Mode:         MihomoRulesModePrepend,
		MetaRules: []MihomoMetaRuleItem{
			{Kind: "geosite", Name: "openai", Target: "AI", Enabled: true},
		},
	})
	if err != nil {
		t.Fatalf("SaveMihomoSubConfig: %v", err)
	}
	if saved.UpdatedAt == "" {
		t.Fatal("expected UpdatedAt to be populated")
	}

	got, err := svc.GetMihomoSubConfig(ctx)
	if err != nil {
		t.Fatalf("GetMihomoSubConfig: %v", err)
	}
	if !got.Enabled || !got.UnifiedDelay || got.TestURL != "https://cp.cloudflare.com/generate_204" || len(got.MetaRules) != 1 {
		t.Fatalf("unexpected persisted config: %+v", got)
	}

	// BuildKVPayload should pick up the saved Mihomo config.
	payload := svc.BuildKVPayload(&UserSubContext{
		UserID:   "u1",
		Username: "alice",
		Status:   "active",
		Nodes: []SubNode{
			{Name: "n1", Protocol: "trojan", Server: "198.51.100.1", Port: 443, Password: "p", Security: "tls"},
		},
	})
	if !strings.Contains(payload.Targets[TargetMihomo], "unified-delay: true") ||
		!strings.Contains(payload.Targets[TargetMihomo], "meta_geosite_openai") {
		t.Fatalf("expected KV payload mihomo target to contain saved rules, got:\n%s", payload.Targets[TargetMihomo])
	}
}

func TestMihomoCustomProxyGroupsAndMatchTarget(t *testing.T) {
	nodes := []SubNode{
		{Name: "日本-01", Protocol: "trojan", Server: "198.51.100.1", Port: 443, Password: "p", Security: "tls"},
		{Name: "新加坡-01", Protocol: "trojan", Server: "198.51.100.2", Port: 443, Password: "p", Security: "tls"},
	}
	incTrue := true
	incFalse := false
	cfg := MihomoSubConfig{
		Enabled:      true,
		UnifiedDelay: true,
		TestURL:      "https://cp.cloudflare.com/generate_204",
		Mode:         MihomoRulesModePrepend, // even if prepend, custom proxy_groups must not emit built-in Proxy/AI/Streaming/Crypto
		MatchTarget:  "🚀 节点选择",
		ProxyGroups: []MihomoProxyGroup{
			{Name: "🚀 节点选择", Type: "select", Proxies: []string{"⚡ 自动测速", "🇯🇵 日本节点"}, IncludeAllProxies: &incTrue},
			{Name: "⚡ 自动测速", Type: "url-test", IncludeAllProxies: &incTrue, Interval: 180, Tolerance: 40},
			{Name: "🇯🇵 日本节点", Type: "url-test", IncludeAllProxies: &incTrue, Filter: "日本|JP"},
			{Name: "🤖 我的AI", Type: "select", Proxies: []string{"🇯🇵 日本节点", "🚀 节点选择"}, IncludeAllProxies: &incFalse},
		},
		MetaRules: []MihomoMetaRuleItem{
			{Kind: "geosite", Name: "openai", Target: "🤖 我的AI", Enabled: true},
			{Kind: "geoip", Name: "cn", Target: "DIRECT", Enabled: true},
		},
	}

	norm, err := NormalizeAndValidateMihomoSubConfig(cfg)
	if err != nil {
		t.Fatalf("NormalizeAndValidateMihomoSubConfig: %v", err)
	}
	out := CompileTargetWithOptions(TargetMihomo, nodes, "alice", &CompileOptions{Mihomo: &norm})

	for _, want := range []string{
		`- name: "🚀 节点选择"`,
		`- name: "⚡ 自动测速"`,
		`interval: 180`,
		`tolerance: 40`,
		`- name: "🇯🇵 日本节点"`,
		`- name: "🤖 我的AI"`,
		`- "RULE-SET,meta_geosite_openai,🤖 我的AI"`,
		`- "RULE-SET,meta_geoip_cn,DIRECT,no-resolve"`,
		`- "MATCH,🚀 节点选择"`,
	} {
		if !strings.Contains(out.Body, want) {
			t.Errorf("custom proxy groups output missing %q\n%s", want, out.Body)
		}
	}
	// Hardcoded built-in groups must not appear when custom proxy_groups are defined.
	for _, forbidden := range []string{
		`- name: "Proxy"`,
		`- name: "Auto"`,
		`- name: "AI"`,
		`- name: "Streaming"`,
		`- name: "Crypto"`,
		`- MATCH,Proxy`,
	} {
		if strings.Contains(out.Body, forbidden) {
			t.Errorf("custom proxy groups output must not contain %q\n%s", forbidden, out.Body)
		}
	}

	// Verify regex filter excluded 新加坡-01 from 🇯🇵 日本节点.
	jpIdx := strings.Index(out.Body, `- name: "🇯🇵 日本节点"`)
	aiIdx := strings.Index(out.Body, `- name: "🤖 我的AI"`)
	if jpIdx < 0 || aiIdx <= jpIdx {
		t.Fatalf("unexpected group ordering in YAML")
	}
	jpBlock := out.Body[jpIdx:aiIdx]
	if !strings.Contains(jpBlock, `"日本-01"`) || strings.Contains(jpBlock, `"新加坡-01"`) {
		t.Errorf("expected 🇯🇵 日本节点 to only contain 日本-01, got:\n%s", jpBlock)
	}

	// Validation checks.
	if _, err := NormalizeAndValidateMihomoSubConfig(MihomoSubConfig{
		ProxyGroups: []MihomoProxyGroup{
			{Name: "MyGroup", Type: "select"},
			{Name: "mygroup", Type: "select"},
		},
	}); err == nil {
		t.Fatal("expected duplicate proxy_group name to fail")
	}
	if _, err := NormalizeAndValidateMihomoSubConfig(MihomoSubConfig{
		ProxyGroups: []MihomoProxyGroup{
			{Name: "BadRegex", Type: "select", Filter: "[unclosed"},
		},
	}); err == nil {
		t.Fatal("expected invalid regex filter to fail")
	}
	if _, err := NormalizeAndValidateMihomoSubConfig(MihomoSubConfig{
		ProxyGroups: []MihomoProxyGroup{
			{Name: "EmptyGroup", Type: "select", IncludeAllProxies: &incFalse},
		},
	}); err == nil {
		t.Fatal("expected group with no proxies and include_all_proxies=false to fail")
	}
}

