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
		`- DOMAIN-SUFFIX,emby.example.com,Emby`,
		`- IP-CIDR,10.0.0.0/8,DIRECT,no-resolve`,
		`- RULE-SET,meta_geosite_category_ads_all,REJECT`,
		`- RULE-SET,meta_geosite_geolocation_not_cn,Proxy`,
		`- RULE-SET,meta_geoip_telegram,Telegram,no-resolve`,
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

	// Replace mode must omit built-in presets and auto-append MATCH,Proxy when absent.
	norm.Mode = MihomoRulesModeReplace
	replaceOut := CompileTargetWithOptions(TargetMihomo, nodes, "alice", &CompileOptions{Mihomo: &norm})
	if strings.Contains(replaceOut.Body, "# Built-in Zero-Template Presets") {
		t.Errorf("replace mode should omit built-in presets")
	}
	if !strings.Contains(replaceOut.Body, "  - MATCH,Proxy\n") {
		t.Errorf("replace mode should ensure fallback MATCH,Proxy")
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
