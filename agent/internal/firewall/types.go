package firewall

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/georule"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

const (
	TableName            = "liteplus"
	ChainName            = "input"
	NATTableName         = "liteplus_nat"
	NATChainName         = "prerouting"
	IPTablesNATChainName = "LITEPLUS_PREROUTING"
	ChainPriority        = -150
	MaxCustomRules       = 200
	MaxCommentLen        = 120
	DefaultSSHPort       = 22
	DefaultSSHTTLSec     = 1800 // 30m default
	WatchdogTimeout      = 6 * time.Second
	TamperCheckEvery     = 3 * time.Second
)

// NATIntegrityBackend optionally verifies integrity of the managed NAT table/chains
// that were actually applied (skipping unavailable kernel features like ip6table_nat / inet nat <5.2).
type NATIntegrityBackend interface {
	SetExpectedNAT(expectNFT bool, expectV4, expectV6 bool)
}

// NATStatusBackend optionally reports which managed NAT table/chains were actually applied
// so persisted snapshots preserve degraded-kernel state across agent restarts.
type NATStatusBackend interface {
	AppliedNAT() (expectNFT, expectV4, expectV6 bool)
}

// BackendKind identifies the detected host firewall backend.
type BackendKind string

const (
	BackendUFW       BackendKind = "ufw"
	BackendFirewalld BackendKind = "firewalld"
	BackendIPTables  BackendKind = "iptables"
	BackendNFTables  BackendKind = "nftables"
	BackendNetsh     BackendKind = "netsh"
	BackendStub      BackendKind = "stub"
)

// DetectionSignals represents OS probe results used to deterministically select the Linux firewall backend.
type DetectionSignals struct {
	UFWActive              bool
	FirewalldActive        bool
	ThirdPartyIPTablesRule bool
	NFTablesAvailable      bool
	IPTablesAvailable      bool
	IsWindows              bool
}

// SelectBackend implements the locked Linux backend detection order (Spec Section 3.1):
// ufw -> firewalld -> iptables (when third-party INPUT rules exist) -> nftables -> iptables fallback.
func SelectBackend(sig DetectionSignals) (BackendKind, []string) {
	var conflicts []string
	if sig.UFWActive {
		conflicts = append(conflicts, string(BackendUFW))
	}
	if sig.FirewalldActive {
		conflicts = append(conflicts, string(BackendFirewalld))
	}
	if sig.IsWindows {
		return BackendNetsh, conflicts
	}
	if sig.UFWActive {
		return BackendUFW, conflicts
	}
	if sig.FirewalldActive {
		return BackendFirewalld, conflicts
	}
	if sig.ThirdPartyIPTablesRule && sig.IPTablesAvailable {
		return BackendIPTables, conflicts
	}
	if sig.NFTablesAvailable {
		return BackendNFTables, conflicts
	}
	if sig.IPTablesAvailable {
		return BackendIPTables, conflicts
	}
	return BackendStub, conflicts
}

// ValidateAndNormalizePayload validates a FirewallApplyPayload and enforces dual-stack interlock,
// max 200 rules, comment length, SSH lockout guard, and source/stack matching.
func ValidateAndNormalizePayload(p wsproto.FirewallApplyPayload) (wsproto.FirewallApplyPayload, error) {
	out := p
	if out.SSHPort <= 0 || out.SSHPort > 65535 {
		out.SSHPort = DefaultSSHPort
	}

	// Dual-stack interlock (Spec Section 3.1): block_ping and default_deny are interlocked across v4/v6.
	if out.BlockPingV4 || out.BlockPingV6 {
		out.BlockPingV4 = true
		out.BlockPingV6 = true
	}
	if out.DefaultDenyV4 || out.DefaultDenyV6 {
		out.DefaultDenyV4 = true
		out.DefaultDenyV6 = true
	}

	// Anti-lockout check when SSH tightening is explicitly enabled.
	if out.SSHWhitelistEnabled {
		var validCIDRs []string
		for _, raw := range out.SSHWhitelistCIDRs {
			norm, err := normalizeCIDR(raw)
			if err != nil {
				return out, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("invalid ssh whitelist cidr %q: %v", raw, err))
			}
			validCIDRs = append(validCIDRs, norm)
		}
		if len(validCIDRs) == 0 {
			return out, apierr.BadRequest(apierr.CodeSSHWhitelistLockout,
				"ssh_whitelist_enabled requires at least 1 valid trusted CIDR").
				WithSuggestion("Add at least one trusted IP/CIDR before enabling SSH tightening")
		}
		out.SSHWhitelistCIDRs = validCIDRs
	}

	if len(out.Rules) > MaxCustomRules {
		return out, apierr.BadRequest(apierr.CodeValidationFailed,
			fmt.Sprintf("too many firewall rules (%d > %d)", len(out.Rules), MaxCustomRules))
	}

	normRules := make([]wsproto.FirewallRuleSpec, 0, len(out.Rules))
	for _, r := range out.Rules {
		r.Action = strings.ToLower(strings.TrimSpace(r.Action))
		if r.Action != "allow" && r.Action != "deny" {
			return out, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("invalid rule action %q", r.Action))
		}
		r.Protocol = strings.ToLower(strings.TrimSpace(r.Protocol))
		if r.Protocol != "tcp" && r.Protocol != "udp" && r.Protocol != "both" {
			return out, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("invalid rule protocol %q", r.Protocol))
		}
		r.Stack = strings.ToLower(strings.TrimSpace(r.Stack))
		if r.Stack != "v4" && r.Stack != "v6" {
			return out, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("invalid rule stack %q", r.Stack))
		}
		r.Port = strings.TrimSpace(r.Port)
		if r.Port == "" {
			r.Port = "*"
		}
		if err := georule.ValidatePortExpr(r.Port); err != nil {
			return out, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("invalid rule port %q: %v", r.Port, err))
		}
		if len([]rune(r.Comment)) > MaxCommentLen {
			return out, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("rule comment exceeds %d chars", MaxCommentLen))
		}
		if r.Priority <= 0 || r.Priority > 9999 {
			r.Priority = 100
		}
		r.SourceKind = strings.ToLower(strings.TrimSpace(r.SourceKind))
		if r.SourceKind == "" {
			if strings.TrimSpace(r.Source) != "" {
				r.SourceKind = "cidr"
			} else {
				r.SourceKind = "any"
			}
		}
		switch r.SourceKind {
		case "any":
			r.Source = ""
			r.SourceRef = ""
		case "cidr":
			r.SourceRef = ""
			if strings.TrimSpace(r.Source) != "" {
				norm, err := normalizeCIDRForStack(r.Source, r.Stack)
				if err != nil {
					return out, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("rule source %q mismatches stack %s: %v", r.Source, r.Stack, err))
				}
				r.Source = norm
			}
		case "geoip", "geoip_not":
			ref := strings.ToLower(strings.TrimSpace(r.SourceRef))
			if ref == "" {
				return out, apierr.BadRequest(apierr.CodeValidationFailed, "geoip firewall rule requires non-empty source_ref")
			}
			if _, err := georule.ParseIPRule("geoip:" + ref); err != nil {
				return out, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("invalid geoip source_ref %q: %v", r.SourceRef, err))
			}
			r.Source = ""
			r.SourceRef = ref
		default:
			return out, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("invalid rule source_kind %q", r.SourceKind))
		}
		if r.Protocol == "both" {
			rTCP := r
			rTCP.Protocol = "tcp"
			rUDP := r
			rUDP.Protocol = "udp"
			normRules = append(normRules, rTCP, rUDP)
		} else {
			normRules = append(normRules, r)
		}
	}
	out.Rules = normRules

	if len(out.PortRedirects) > 0 {
		normRedirects := make([]wsproto.FirewallPortRedirectSpec, 0, len(out.PortRedirects))
		for _, r := range out.PortRedirects {
			r.ID = strings.TrimSpace(r.ID)
			if r.ID == "" {
				return out, apierr.BadRequest(apierr.CodeValidationFailed, "port redirect id must not be empty")
			}
			r.Protocol = strings.ToLower(strings.TrimSpace(r.Protocol))
			if r.Protocol != "udp" {
				return out, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("invalid port redirect protocol %q (only udp is supported)", r.Protocol))
			}
			r.Stack = strings.ToLower(strings.TrimSpace(r.Stack))
			if r.Stack != "v4" && r.Stack != "v6" && r.Stack != "dual" {
				return out, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("invalid port redirect stack %q (expected v4, v6, or dual)", r.Stack))
			}
			r.SourcePorts = strings.TrimSpace(r.SourcePorts)
			if r.SourcePorts == "" || r.SourcePorts == "*" {
				return out, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("port redirect %q source_ports must not be empty or wildcard", r.ID))
			}
			if err := georule.ValidatePortExpr(r.SourcePorts); err != nil {
				return out, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("invalid port redirect source_ports %q: %v", r.SourcePorts, err))
			}
			if r.TargetPort < 1 || r.TargetPort > 65535 {
				return out, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("invalid port redirect target_port %d (must be 1..65535)", r.TargetPort))
			}
			normRedirects = append(normRedirects, r)
		}
		sort.SliceStable(normRedirects, func(i, j int) bool {
			if normRedirects[i].ID != normRedirects[j].ID {
				return normRedirects[i].ID < normRedirects[j].ID
			}
			if normRedirects[i].Stack != normRedirects[j].Stack {
				return normRedirects[i].Stack < normRedirects[j].Stack
			}
			if normRedirects[i].SourcePorts != normRedirects[j].SourcePorts {
				return normRedirects[i].SourcePorts < normRedirects[j].SourcePorts
			}
			return normRedirects[i].TargetPort < normRedirects[j].TargetPort
		})
		out.PortRedirects = normRedirects
	} else {
		out.PortRedirects = nil
	}

	return out, nil
}

func normalizeCIDR(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return "", err
		}
		return p.Masked().String(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return "", err
	}
	a = a.Unmap()
	if a.Is4() {
		return netip.PrefixFrom(a, 32).String(), nil
	}
	return netip.PrefixFrom(a, 128).String(), nil
}

func normalizeCIDRForStack(raw, stack string) (string, error) {
	norm, err := normalizeCIDR(raw)
	if err != nil {
		return "", err
	}
	p := netip.MustParsePrefix(norm)
	if stack == "v4" && !p.Addr().Is4() {
		return "", fmt.Errorf("expected IPv4 source")
	}
	if stack == "v6" && !p.Addr().Is6() {
		return "", fmt.Errorf("expected IPv6 source")
	}
	return norm, nil
}
