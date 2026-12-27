package firewall

import (
	"context"
	"errors"
	"strings"
	"testing"

	agentrt "github.com/lite-plus/lite-plus-next/agent/internal/runtime"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

func TestRenderIPTablesScripts_AndSSHTempCommands(t *testing.T) {
	payload := wsproto.FirewallApplyPayload{
		DefaultDenyV4:       true,
		DefaultDenyV6:       true,
		BlockPingV4:         true,
		BlockPingV6:         true,
		SSHPort:             2222,
		SSHWhitelistEnabled: true,
		SSHWhitelistCIDRs:   []string{"198.51.100.10/32", "2001:db8::1/128"},
		Rules: []wsproto.FirewallRuleSpec{
			{ID: "r1", Action: "allow", Protocol: "tcp", Port: "443", Stack: "v4", Priority: 10, Enabled: true},
			{ID: "r2", Action: "allow", Protocol: "udp", Port: "10000-20000", Stack: "v4", Priority: 20, Enabled: true},
			{ID: "r3", Action: "deny", Protocol: "tcp", Port: "8080", Source: "2001:db8::/32", Stack: "v6", Priority: 30, Enabled: true},
		},
	}

	v4, v6 := RenderIPTablesScripts(payload)
	for _, want := range []string{
		":LITEPLUS_INPUT - [0:0]",
		"-A LITEPLUS_INPUT -s 198.51.100.10/32 -p tcp --dport 2222 -j ACCEPT",
		"-A LITEPLUS_INPUT -p tcp --dport 2222 -j LITEPLUS_SSH_TEMP",
		"-A LITEPLUS_INPUT -p tcp --dport 2222 -j DROP",
		"-A LITEPLUS_INPUT -p icmp --icmp-type echo-request -j DROP",
		"-A LITEPLUS_INPUT -p tcp --dport 443 -j ACCEPT",
		"-A LITEPLUS_INPUT -p udp --dport 10000:20000 -j ACCEPT",
		"-A LITEPLUS_INPUT -j DROP",
		"COMMIT",
	} {
		if !strings.Contains(v4, want) {
			t.Fatalf("v4 iptables script missing %q:\n%s", want, v4)
		}
	}
	for _, want := range []string{
		"-A LITEPLUS_INPUT -s 2001:db8::1/128 -p tcp --dport 2222 -j ACCEPT",
		"-A LITEPLUS_INPUT -p ipv6-icmp --icmpv6-type echo-request -j DROP",
		"-A LITEPLUS_INPUT -s 2001:db8::/32 -p tcp --dport 8080 -j DROP",
		"-A LITEPLUS_INPUT -j DROP",
	} {
		if !strings.Contains(v6, want) {
			t.Fatalf("v6 ip6tables script missing %q:\n%s", want, v6)
		}
	}

	openCmds, err := BuildSSHTempIPTablesCommands(wsproto.FirewallSSHTempPayload{
		Action: "open",
		Scope:  "my_ip",
		IP:     "203.0.113.9",
	}, 2222)
	if err != nil || len(openCmds) != 1 || openCmds[0].Binary != "iptables" {
		t.Fatalf("unexpected openCmds: %+v (%v)", openCmds, err)
	}
	closeCmds, err := BuildSSHTempIPTablesCommands(wsproto.FirewallSSHTempPayload{Action: "close"}, 2222)
	if err != nil || len(closeCmds) != 2 {
		t.Fatalf("unexpected closeCmds: %+v (%v)", closeCmds, err)
	}
}

type mockPolicyAwareBackend struct {
	applied []wsproto.FirewallApplyPayload
	cleared int
	sshReqs []wsproto.FirewallSSHTempPayload
}

func (m *mockPolicyAwareBackend) Detect(context.Context) (BackendKind, []string) {
	return BackendIPTables, nil
}
func (m *mockPolicyAwareBackend) ScanHostRules(context.Context) ([]wsproto.FirewallRuleSpec, error) {
	return nil, nil
}
func (m *mockPolicyAwareBackend) ApplyNFT(context.Context, string) error {
	return errors.New("should use ApplyPolicy instead of ApplyNFT")
}
func (m *mockPolicyAwareBackend) ExecSSHTemp(context.Context, [][]string) error {
	return errors.New("should use ApplySSHTempPolicy instead of ExecSSHTemp")
}
func (m *mockPolicyAwareBackend) VerifyIntegrity(context.Context) (bool, error) { return true, nil }
func (m *mockPolicyAwareBackend) ApplyPolicy(_ context.Context, p wsproto.FirewallApplyPayload) error {
	m.applied = append(m.applied, p)
	return nil
}
func (m *mockPolicyAwareBackend) ClearPolicy(context.Context) error {
	m.cleared++
	return nil
}
func (m *mockPolicyAwareBackend) ApplySSHTempPolicy(_ context.Context, req wsproto.FirewallSSHTempPayload, _ int) error {
	m.sshReqs = append(m.sshReqs, req)
	return nil
}

func TestManager_PolicyAwareBackend_WatchdogRollbackAndSSHTemp(t *testing.T) {
	mb := &mockPolicyAwareBackend{}
	mgr := NewManager(Config{
		Layout:  agentrt.NewLayout(t.TempDir()),
		Backend: mb,
		WatchdogProbe: func(context.Context) error {
			return errors.New("panel unreachable")
		},
	})
	ack, err := mgr.Apply(context.Background(), wsproto.FirewallApplyPayload{
		DefaultDenyV4: true,
		SSHPort:       22,
	})
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !ack.RolledBack || len(mb.applied) != 1 || mb.cleared != 1 {
		t.Fatalf("expected rollback via ClearPolicy on watchdog failure, got ack=%+v applied=%d cleared=%d",
			ack, len(mb.applied), mb.cleared)
	}

	sshAck, err := mgr.ApplySSHTemp(context.Background(), wsproto.FirewallSSHTempPayload{
		Action: "open",
		Scope:  "all",
	})
	if err != nil || !sshAck.OK || len(mb.sshReqs) != 1 {
		t.Fatalf("expected PolicyAwareBackend ApplySSHTempPolicy, got ack=%+v reqs=%d err=%v", sshAck, len(mb.sshReqs), err)
	}
}

func TestRenderIPTablesScripts_ICMPv6EssentialRules(t *testing.T) {
	payload := wsproto.FirewallApplyPayload{
		DefaultDenyV4: true,
		DefaultDenyV6: true,
		BlockPingV4:   true,
		BlockPingV6:   true,
		SSHPort:       22,
	}

	v4, v6 := RenderIPTablesScripts(payload)

	if strings.Contains(v4, "ipv6-icmp") {
		t.Fatalf("v4 iptables script must not contain ipv6-icmp rules:\n%s", v4)
	}

	denyIdx := strings.Index(v6, "-A LITEPLUS_INPUT -j DROP")
	if denyIdx < 0 {
		t.Fatalf("missing default-deny rule in v6 ip6tables script:\n%s", v6)
	}

	estIdx := strings.Index(v6, "-A LITEPLUS_INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT")
	if estIdx < 0 {
		t.Fatalf("missing established,related rule in v6 ip6tables script:\n%s", v6)
	}

	errorRules := []string{
		"-A LITEPLUS_INPUT -p ipv6-icmp --icmpv6-type destination-unreachable -j ACCEPT",
		"-A LITEPLUS_INPUT -p ipv6-icmp --icmpv6-type packet-too-big -j ACCEPT",
		"-A LITEPLUS_INPUT -p ipv6-icmp --icmpv6-type time-exceeded -j ACCEPT",
		"-A LITEPLUS_INPUT -p ipv6-icmp --icmpv6-type parameter-problem -j ACCEPT",
	}
	for _, rule := range errorRules {
		idx := strings.Index(v6, rule)
		if idx < 0 {
			t.Fatalf("v6 ip6tables script missing ICMPv6 error rule %q:\n%s", rule, v6)
		}
		if idx <= estIdx || idx >= denyIdx {
			t.Fatalf("expected ICMPv6 error rule %q between established,related (%d) and DROP (%d), got %d:\n%s",
				rule, estIdx, denyIdx, idx, v6)
		}
	}

	// Ensure none of the error type lines contain --hl-eq 255
	for _, line := range strings.Split(v6, "\n") {
		for _, typ := range []string{"destination-unreachable", "packet-too-big", "time-exceeded", "parameter-problem"} {
			if strings.Contains(line, "--icmpv6-type "+typ) && strings.Contains(line, "--hl-eq 255") {
				t.Fatalf("ICMPv6 error rule must not require --hl-eq 255: %q", line)
			}
		}
		if strings.Contains(line, "echo-request") && strings.Contains(line, "-j ACCEPT") {
			t.Fatalf("ICMPv6 echo-request must not be accepted: %q", line)
		}
	}

	ndpRules := []string{
		"-A LITEPLUS_INPUT -p ipv6-icmp --icmpv6-type neighbor-solicitation -m hl --hl-eq 255 -j ACCEPT",
		"-A LITEPLUS_INPUT -p ipv6-icmp --icmpv6-type neighbor-advertisement -m hl --hl-eq 255 -j ACCEPT",
		"-A LITEPLUS_INPUT -p ipv6-icmp --icmpv6-type router-solicitation -m hl --hl-eq 255 -j ACCEPT",
		"-A LITEPLUS_INPUT -p ipv6-icmp --icmpv6-type router-advertisement -m hl --hl-eq 255 -j ACCEPT",
		"-A LITEPLUS_INPUT -p ipv6-icmp --icmpv6-type redirect -m hl --hl-eq 255 -j ACCEPT",
	}
	for _, rule := range ndpRules {
		idx := strings.Index(v6, rule)
		if idx < 0 {
			t.Fatalf("v6 ip6tables script missing ICMPv6 NDP rule %q:\n%s", rule, v6)
		}
		if idx <= estIdx || idx >= denyIdx {
			t.Fatalf("expected ICMPv6 NDP rule %q between established,related (%d) and DROP (%d), got %d:\n%s",
				rule, estIdx, denyIdx, idx, v6)
		}
	}

	blockPingV6 := "-A LITEPLUS_INPUT -p ipv6-icmp --icmpv6-type echo-request -j DROP"
	if !strings.Contains(v6, blockPingV6) {
		t.Fatalf("expected block-ping-v6 rule %q in v6 ip6tables script:\n%s", blockPingV6, v6)
	}
}
