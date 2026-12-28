package firewall

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	agentrt "github.com/lite-plus/lite-plus-next/agent/internal/runtime"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

func TestValidateAndNormalizePayload_PortRedirects(t *testing.T) {
	// Empty/nil PortRedirects is valid.
	p, err := ValidateAndNormalizePayload(wsproto.FirewallApplyPayload{SSHPort: 22})
	if err != nil {
		t.Fatalf("empty port_redirects should be valid: %v", err)
	}
	if len(p.PortRedirects) != 0 {
		t.Fatalf("expected 0 port_redirects, got %d", len(p.PortRedirects))
	}

	// Valid v4, v6, dual with normalization and deterministic sort.
	p, err = ValidateAndNormalizePayload(wsproto.FirewallApplyPayload{
		SSHPort: 22,
		PortRedirects: []wsproto.FirewallPortRedirectSpec{
			{ID: " z-rule ", Protocol: "UDP", SourcePorts: " 30000-40000 ", TargetPort: 8443, Stack: "V6"},
			{ID: "a-rule", Protocol: "udp", SourcePorts: "20000-30000", TargetPort: 443, Stack: "DUAL"},
			{ID: "a-rule", Protocol: "udp", SourcePorts: "20000-30000", TargetPort: 443, Stack: "v4"},
		},
	})
	if err != nil {
		t.Fatalf("valid port_redirects failed: %v", err)
	}
	if len(p.PortRedirects) != 3 {
		t.Fatalf("expected 3 redirects, got %d", len(p.PortRedirects))
	}
	if p.PortRedirects[0].ID != "a-rule" || p.PortRedirects[0].Stack != "dual" {
		t.Fatalf("unexpected sort[0]: %+v", p.PortRedirects[0])
	}
	if p.PortRedirects[1].ID != "a-rule" || p.PortRedirects[1].Stack != "v4" {
		t.Fatalf("unexpected sort[1]: %+v", p.PortRedirects[1])
	}
	if p.PortRedirects[2].ID != "z-rule" || p.PortRedirects[2].Stack != "v6" || p.PortRedirects[2].Protocol != "udp" || p.PortRedirects[2].SourcePorts != "30000-40000" {
		t.Fatalf("unexpected sort[2]: %+v", p.PortRedirects[2])
	}

	// Invalid cases.
	badCases := []struct {
		name string
		spec wsproto.FirewallPortRedirectSpec
	}{
		{"empty id", wsproto.FirewallPortRedirectSpec{ID: "  ", Protocol: "udp", SourcePorts: "20000-30000", TargetPort: 443, Stack: "v4"}},
		{"tcp protocol", wsproto.FirewallPortRedirectSpec{ID: "r1", Protocol: "tcp", SourcePorts: "20000-30000", TargetPort: 443, Stack: "v4"}},
		{"wildcard source", wsproto.FirewallPortRedirectSpec{ID: "r1", Protocol: "udp", SourcePorts: "*", TargetPort: 443, Stack: "v4"}},
		{"empty source", wsproto.FirewallPortRedirectSpec{ID: "r1", Protocol: "udp", SourcePorts: "", TargetPort: 443, Stack: "v4"}},
		{"bad port expr", wsproto.FirewallPortRedirectSpec{ID: "r1", Protocol: "udp", SourcePorts: "30000-20000", TargetPort: 443, Stack: "v4"}},
		{"target port 0", wsproto.FirewallPortRedirectSpec{ID: "r1", Protocol: "udp", SourcePorts: "20000-30000", TargetPort: 0, Stack: "v4"}},
		{"target port 65536", wsproto.FirewallPortRedirectSpec{ID: "r1", Protocol: "udp", SourcePorts: "20000-30000", TargetPort: 65536, Stack: "v4"}},
		{"invalid stack", wsproto.FirewallPortRedirectSpec{ID: "r1", Protocol: "udp", SourcePorts: "20000-30000", TargetPort: 443, Stack: "ipv4"}},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ValidateAndNormalizePayload(wsproto.FirewallApplyPayload{
				SSHPort:       22,
				PortRedirects: []wsproto.FirewallPortRedirectSpec{tc.spec},
			}); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestRenderNFTablesNATScript_AndFilterIsolation(t *testing.T) {
	// Empty -> delete-only liteplus_nat script.
	empty := RenderNFTablesNATScript(wsproto.FirewallApplyPayload{})
	if !strings.Contains(empty, "table inet liteplus_nat") || !strings.Contains(empty, "delete table inet liteplus_nat") {
		t.Fatalf("expected delete-only liteplus_nat script:\n%s", empty)
	}
	if strings.Contains(empty, "chain prerouting") || strings.Contains(empty, "redirect") {
		t.Fatalf("empty NAT script must not create prerouting chain:\n%s", empty)
	}

	// v4-only emits meta nfproto ipv4 only.
	v4Only := wsproto.FirewallApplyPayload{
		SSHPort: 22,
		PortRedirects: []wsproto.FirewallPortRedirectSpec{
			{ID: "hy2-v4", Protocol: "udp", SourcePorts: "20000-30000", TargetPort: 443, Stack: "v4"},
		},
	}
	sV4 := RenderNFTablesNATScript(v4Only)
	if !strings.Contains(sV4, `meta nfproto ipv4 udp dport 20000-30000 redirect to :443 comment "hy2-v4"`) {
		t.Fatalf("missing v4 redirect rule:\n%s", sV4)
	}
	if strings.Contains(sV4, "meta nfproto ipv6") {
		t.Fatalf("v4-only script must not contain ipv6 rule:\n%s", sV4)
	}
	if !HasPortRedirectsForStack(v4Only, "v4") || HasPortRedirectsForStack(v4Only, "v6") {
		t.Fatalf("HasPortRedirectsForStack mismatch for v4-only")
	}

	// Filter script remains strictly isolated from NAT/prerouting/redirect.
	filterScript := RenderNFTablesScript(v4Only)
	for _, forbidden := range []string{"liteplus_nat", "prerouting", "redirect to"} {
		if strings.Contains(filterScript, forbidden) {
			t.Fatalf("RenderNFTablesScript must remain filter-only, found %q:\n%s", forbidden, filterScript)
		}
	}

	// v6-only emits meta nfproto ipv6 only.
	v6Only := wsproto.FirewallApplyPayload{
		PortRedirects: []wsproto.FirewallPortRedirectSpec{
			{ID: "hy2-v6", Protocol: "udp", SourcePorts: "30000-40000", TargetPort: 8443, Stack: "v6"},
		},
	}
	sV6 := RenderNFTablesNATScript(v6Only)
	if !strings.Contains(sV6, `meta nfproto ipv6 udp dport 30000-40000 redirect to :8443 comment "hy2-v6"`) {
		t.Fatalf("missing v6 redirect rule:\n%s", sV6)
	}
	if strings.Contains(sV6, "meta nfproto ipv4") {
		t.Fatalf("v6-only script must not contain ipv4 rule:\n%s", sV6)
	}
	if HasPortRedirectsForStack(v6Only, "v4") || !HasPortRedirectsForStack(v6Only, "v6") {
		t.Fatalf("HasPortRedirectsForStack mismatch for v6-only")
	}

	// Dual emits both ipv4 and ipv6, and skips self-redirect where source_ports == target_port.
	dual := wsproto.FirewallApplyPayload{
		PortRedirects: []wsproto.FirewallPortRedirectSpec{
			{ID: "hy2-dual", Protocol: "udp", SourcePorts: "20000-30000", TargetPort: 443, Stack: "dual"},
			{ID: "self-noop", Protocol: "udp", SourcePorts: "443", TargetPort: 443, Stack: "dual"},
		},
	}
	sDual := RenderNFTablesNATScript(dual)
	if !strings.Contains(sDual, `meta nfproto ipv4 udp dport 20000-30000 redirect to :443 comment "hy2-dual"`) {
		t.Fatalf("missing dual ipv4 rule:\n%s", sDual)
	}
	if !strings.Contains(sDual, `meta nfproto ipv6 udp dport 20000-30000 redirect to :443 comment "hy2-dual"`) {
		t.Fatalf("missing dual ipv6 rule:\n%s", sDual)
	}
	if strings.Contains(sDual, "self-noop") {
		t.Fatalf("expected self-redirect rule to be skipped:\n%s", sDual)
	}
	if !HasPortRedirectsForStack(dual, "v4") || !HasPortRedirectsForStack(dual, "v6") {
		t.Fatalf("HasPortRedirectsForStack mismatch for dual")
	}
}

func TestRenderIPTablesNATScripts_AndFilterIsolation(t *testing.T) {
	// Empty -> "", "".
	v4Empty, v6Empty := RenderIPTablesNATScripts(wsproto.FirewallApplyPayload{})
	if v4Empty != "" || v6Empty != "" {
		t.Fatalf("expected empty scripts, got v4=%q v6=%q", v4Empty, v6Empty)
	}

	// v4-only.
	v4Only := wsproto.FirewallApplyPayload{
		SSHPort: 22,
		PortRedirects: []wsproto.FirewallPortRedirectSpec{
			{ID: "hy2-v4", Protocol: "udp", SourcePorts: "20000-30000", TargetPort: 443, Stack: "v4"},
		},
	}
	v4, v6 := RenderIPTablesNATScripts(v4Only)
	if v6 != "" {
		t.Fatalf("expected empty v6 script for v4-only, got:\n%s", v6)
	}
	for _, want := range []string{
		"*nat",
		":LITEPLUS_PREROUTING - [0:0]",
		"-F LITEPLUS_PREROUTING",
		"-A LITEPLUS_PREROUTING -p udp --dport 20000:30000 -j REDIRECT --to-ports 443",
		"COMMIT",
	} {
		if !strings.Contains(v4, want) {
			t.Fatalf("v4 NAT script missing %q:\n%s", want, v4)
		}
	}
	if strings.Contains(v4, "-F PREROUTING") {
		t.Fatalf("must never flush host PREROUTING:\n%s", v4)
	}

	// RenderIPTablesScripts stays strictly *filter-only.
	fv4, fv6 := RenderIPTablesScripts(v4Only)
	for _, s := range []string{fv4, fv6} {
		if strings.Contains(s, "*nat") || strings.Contains(s, "LITEPLUS_PREROUTING") || strings.Contains(s, "REDIRECT") {
			t.Fatalf("RenderIPTablesScripts must remain filter-only:\n%s", s)
		}
	}

	// v6-only.
	v6Only := wsproto.FirewallApplyPayload{
		PortRedirects: []wsproto.FirewallPortRedirectSpec{
			{ID: "hy2-v6", Protocol: "udp", SourcePorts: "30000-40000", TargetPort: 8443, Stack: "v6"},
		},
	}
	v4, v6 = RenderIPTablesNATScripts(v6Only)
	if v4 != "" {
		t.Fatalf("expected empty v4 script for v6-only, got:\n%s", v4)
	}
	if !strings.Contains(v6, "-A LITEPLUS_PREROUTING -p udp --dport 30000:40000 -j REDIRECT --to-ports 8443") {
		t.Fatalf("v6 NAT script missing expected rule:\n%s", v6)
	}
	if strings.Contains(v6, "-F PREROUTING") {
		t.Fatalf("must never flush host PREROUTING:\n%s", v6)
	}

	// dual + self-redirect skip.
	dual := wsproto.FirewallApplyPayload{
		PortRedirects: []wsproto.FirewallPortRedirectSpec{
			{ID: "hy2-dual", Protocol: "udp", SourcePorts: "20000-30000", TargetPort: 443, Stack: "dual"},
			{ID: "self-noop", Protocol: "udp", SourcePorts: "443", TargetPort: 443, Stack: "dual"},
		},
	}
	v4, v6 = RenderIPTablesNATScripts(dual)
	if v4 == "" || v6 == "" {
		t.Fatalf("expected both v4 and v6 scripts for dual, got v4=%q v6=%q", v4, v6)
	}
	for _, s := range []string{v4, v6} {
		if strings.Contains(s, "--dport 443 ") {
			t.Fatalf("expected self-redirect rule to be skipped:\n%s", s)
		}
		if strings.Contains(s, "-F PREROUTING") {
			t.Fatalf("must never flush host PREROUTING:\n%s", s)
		}
	}
}

type fakeNATIntegrityBackend struct {
	called    bool
	expectNFT bool
	expectV4  bool
	expectV6  bool
}

func (f *fakeNATIntegrityBackend) Detect(context.Context) (BackendKind, []string) {
	return BackendNFTables, nil
}
func (f *fakeNATIntegrityBackend) ScanHostRules(context.Context) ([]wsproto.FirewallRuleSpec, error) {
	return nil, nil
}
func (f *fakeNATIntegrityBackend) ApplyNFT(context.Context, string) error { return nil }
func (f *fakeNATIntegrityBackend) ExecSSHTemp(context.Context, [][]string) error {
	return nil
}
func (f *fakeNATIntegrityBackend) VerifyIntegrity(context.Context) (bool, error) {
	return true, nil
}
func (f *fakeNATIntegrityBackend) SetExpectedNAT(expectNFT bool, expectV4, expectV6 bool) {
	f.called = true
	f.expectNFT = expectNFT
	f.expectV4 = expectV4
	f.expectV6 = expectV6
}

func TestEffectivePortRedirects_ExcludesSelfRedirects(t *testing.T) {
	// Self-redirect only -> all false.
	selfOnly := wsproto.FirewallApplyPayload{
		PortRedirects: []wsproto.FirewallPortRedirectSpec{
			{ID: "self-v4", Protocol: "udp", SourcePorts: "443", TargetPort: 443, Stack: "v4"},
			{ID: "self-dual", Protocol: "udp", SourcePorts: "8443", TargetPort: 8443, Stack: "dual"},
		},
	}
	nft, v4, v6 := EffectivePortRedirects(selfOnly)
	if nft || v4 || v6 {
		t.Fatalf("expected all false for self-redirect-only payload, got nft=%v v4=%v v6=%v", nft, v4, v6)
	}
	if HasPortRedirectsForStack(selfOnly, "v4") || HasPortRedirectsForStack(selfOnly, "v6") {
		t.Fatalf("HasPortRedirectsForStack must exclude self-redirects")
	}

	// Self-redirect on v6 + real redirect on v4 -> nft=true, v4=true, v6=false.
	mixed := wsproto.FirewallApplyPayload{
		PortRedirects: []wsproto.FirewallPortRedirectSpec{
			{ID: "self-v6", Protocol: "udp", SourcePorts: "8443", TargetPort: 8443, Stack: "v6"},
			{ID: "real-v4", Protocol: "udp", SourcePorts: "20000-30000", TargetPort: 443, Stack: "v4"},
		},
	}
	nft, v4, v6 = EffectivePortRedirects(mixed)
	if !nft || !v4 || v6 {
		t.Fatalf("expected (true, true, false) for mixed payload, got nft=%v v4=%v v6=%v", nft, v4, v6)
	}
}

func TestManager_LoadSavedSnapshot_SetsExpectedNAT(t *testing.T) {
	t.Run("legacy snapshot falls back to EffectivePortRedirects", func(t *testing.T) {
		layout := agentrt.NewLayout(t.TempDir())
		if err := layout.EnsureDirs(); err != nil {
			t.Fatalf("EnsureDirs: %v", err)
		}
		snap := wsproto.FirewallApplyPayload{
			Revision: 7,
			SSHPort:  22,
			PortRedirects: []wsproto.FirewallPortRedirectSpec{
				{ID: "hy2-v4", Protocol: "udp", SourcePorts: "20000-30000", TargetPort: 443, Stack: "v4"},
				{ID: "self-v6", Protocol: "udp", SourcePorts: "8443", TargetPort: 8443, Stack: "v6"},
			},
		}
		data, err := json.Marshal(snap)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		if err := os.WriteFile(layout.FirewallSnapshotPath(), data, 0o600); err != nil {
			t.Fatalf("write snapshot: %v", err)
		}

		be := &fakeNATIntegrityBackend{}
		_ = NewManager(Config{Layout: layout, Backend: be})
		if !be.called {
			t.Fatal("expected loadSavedSnapshot to call SetExpectedNAT")
		}
		if !be.expectNFT || !be.expectV4 || be.expectV6 {
			t.Fatalf("unexpected SetExpectedNAT args: nft=%v v4=%v v6=%v", be.expectNFT, be.expectV4, be.expectV6)
		}
	})

	t.Run("persisted false NAT flags override non-empty PortRedirects", func(t *testing.T) {
		layout := agentrt.NewLayout(t.TempDir())
		if err := layout.EnsureDirs(); err != nil {
			t.Fatalf("EnsureDirs: %v", err)
		}
		f := false
		snap := savedFirewallSnapshot{
			FirewallApplyPayload: wsproto.FirewallApplyPayload{
				Revision: 8,
				SSHPort:  22,
				PortRedirects: []wsproto.FirewallPortRedirectSpec{
					{ID: "hy2-dual", Protocol: "udp", SourcePorts: "20000-30000", TargetPort: 443, Stack: "dual"},
				},
			},
			NATNFTApplied: &f,
			NATV4Applied:  &f,
			NATV6Applied:  &f,
		}
		data, err := json.Marshal(snap)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		if err := os.WriteFile(layout.FirewallSnapshotPath(), data, 0o600); err != nil {
			t.Fatalf("write snapshot: %v", err)
		}

		be := &fakeNATIntegrityBackend{}
		_ = NewManager(Config{Layout: layout, Backend: be})
		if !be.called {
			t.Fatal("expected loadSavedSnapshot to call SetExpectedNAT")
		}
		if be.expectNFT || be.expectV4 || be.expectV6 {
			t.Fatalf("expected persisted false NAT flags to win, got nft=%v v4=%v v6=%v", be.expectNFT, be.expectV4, be.expectV6)
		}
	})
}
