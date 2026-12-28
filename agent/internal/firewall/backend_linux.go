//go:build linux

package firewall

import (
	"context"
	"fmt"
	"log/slog"
	"os/exec"
	"strings"
	"sync"
	"syscall"

	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

// Linux netlink constants for pure-Go NETLINK_NETFILTER probing (CGO_ENABLED=0).
const netlinkNetfilter = 12

// PlatformBackend executes host firewall operations on Linux via pure-Go Netlink probe
// and non-root CAP_NET_ADMIN nftables / iptables commands.
type PlatformBackend struct {
	mu            sync.Mutex
	appliedNFTNAT bool
	appliedV4NAT  bool
	appliedV6NAT  bool
}

// SetExpectedNAT configures which managed NAT table/chains VerifyIntegrity should check.
func (b *PlatformBackend) SetExpectedNAT(expectNFT bool, expectV4, expectV6 bool) {
	b.mu.Lock()
	b.appliedNFTNAT = expectNFT
	b.appliedV4NAT = expectV4
	b.appliedV6NAT = expectV6
	b.mu.Unlock()
}

// AppliedNAT returns which managed NAT table/chains are currently applied and expected by VerifyIntegrity.
func (b *PlatformBackend) AppliedNAT() (expectNFT, expectV4, expectV6 bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.appliedNFTNAT, b.appliedV4NAT, b.appliedV6NAT
}

// NewPlatformBackend returns the Linux firewall backend implementation.
func NewPlatformBackend() Backend {
	return &PlatformBackend{}
}

// HasNetlinkNetfilter checks whether the process can open a NETLINK_NETFILTER socket (CAP_NET_ADMIN).
func HasNetlinkNetfilter() bool {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, netlinkNetfilter)
	if err != nil {
		return false
	}
	_ = syscall.Close(fd)
	return true
}

func (b *PlatformBackend) Detect(ctx context.Context) (BackendKind, []string) {
	sig := DetectionSignals{
		UFWActive:              isUFWActive(ctx),
		FirewalldActive:        isFirewalldActive(ctx),
		ThirdPartyIPTablesRule: hasThirdPartyIPTables(ctx),
		NFTablesAvailable:      HasNetlinkNetfilter() && commandExists("nft"),
		IPTablesAvailable:      commandExists("iptables"),
	}
	return SelectBackend(sig)
}

func (b *PlatformBackend) ScanHostRules(ctx context.Context) ([]wsproto.FirewallRuleSpec, error) {
	if !commandExists("nft") {
		return nil, nil
	}
	out, err := exec.CommandContext(ctx, "nft", "list", "ruleset").Output()
	if err != nil {
		return nil, nil
	}
	// Extract non-managed tables/rules summary as host rules for snapshot/adopt.
	var rules []wsproto.FirewallRuleSpec
	lines := strings.Split(string(out), "\n")
	managedDepth := 0
	idx := 0
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if managedDepth > 0 {
			managedDepth += strings.Count(line, "{") - strings.Count(line, "}")
			if managedDepth < 0 {
				managedDepth = 0
			}
			continue
		}
		if isManagedNFTTableHeader(line) {
			managedDepth += strings.Count(line, "{") - strings.Count(line, "}")
			if managedDepth < 0 {
				managedDepth = 0
			}
			continue
		}
		if strings.Contains(line, "dport ") && (strings.Contains(line, "accept") || strings.Contains(line, "drop")) {
			idx++
			action := "allow"
			if strings.Contains(line, "drop") {
				action = "deny"
			}
			proto := "tcp"
			if strings.Contains(line, "udp dport") {
				proto = "udp"
			}
			rules = append(rules, wsproto.FirewallRuleSpec{
				ID:       fmt.Sprintf("host-%d", idx),
				Action:   action,
				Protocol: proto,
				Port:     extractDPort(line),
				Stack:    "v4",
				Priority: 100 + idx,
				Enabled:  true,
				Origin:   "host",
				Comment:  "host-detected",
			})
		}
	}
	return rules, nil
}

func (b *PlatformBackend) useNFT() bool {
	return HasNetlinkNetfilter() && commandExists("nft")
}

func (b *PlatformBackend) ApplyNFT(ctx context.Context, script string) error {
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nft apply failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// ApplyPolicy applies the normalized firewall payload via nftables when available,
// or falls back to iptables-restore / ip6tables-restore on legacy Linux kernels without nft.
func (b *PlatformBackend) ApplyPolicy(ctx context.Context, p wsproto.FirewallApplyPayload) error {
	return b.ApplyPolicyWithScript(ctx, p, RenderNFTablesScript(p))
}

// SupportsGeoIP reports whether Linux nftables is active and capable of loading dynamic GeoIP interval sets.
func (b *PlatformBackend) SupportsGeoIP(_ context.Context) bool {
	return b.useNFT()
}

// ApplyPolicyWithScript applies pre-rendered nftables script (including GeoIP sets) when nft is available,
// or falls back to iptables-restore / ip6tables-restore (rejecting GeoIP rules cleanly if nft is absent).
// NAT port redirects live in an isolated table/chain so older kernels lacking inet nat or ip6table_nat
// never break filter/SSH protection or cause VerifyIntegrity self-heal loops.
func (b *PlatformBackend) ApplyPolicyWithScript(ctx context.Context, p wsproto.FirewallApplyPayload, nftScript string) error {
	if b.useNFT() {
		if err := b.ApplyNFT(ctx, nftScript); err != nil {
			return err
		}
		if len(p.PortRedirects) == 0 {
			b.deleteNFTNATTable(ctx)
			b.SetExpectedNAT(false, false, false)
			return nil
		}
		natScript := RenderNFTablesNATScript(p)
		if !strings.Contains(natScript, "chain "+NATChainName) {
			b.deleteNFTNATTable(ctx)
			b.SetExpectedNAT(false, false, false)
			return nil
		}
		if err := b.ApplyNFT(ctx, natScript); err != nil {
			// Older Linux kernels (< 5.2) lack `inet nat` and return Operation not supported.
			// Keep filter/SSH rules applied and clear appliedNFTNAT so VerifyIntegrity won't loop.
			slog.Warn("nftables inet nat port redirect apply failed; filter/SSH rules remain active", "err", err)
			b.deleteNFTNATTable(ctx)
			b.SetExpectedNAT(false, false, false)
			return nil
		}
		b.SetExpectedNAT(true, false, false)
		return nil
	}
	if PayloadUsesGeoIP(p) {
		return fmt.Errorf("geoip firewall rules require Linux nftables backend (nft not available on host)")
	}
	if !commandExists("iptables-restore") {
		return fmt.Errorf("neither nft nor iptables-restore is available on host")
	}
	v4Script, v6Script := RenderIPTablesScripts(p)
	if err := runRestore(ctx, "iptables-restore", v4Script); err != nil {
		return err
	}
	if err := ensureIPTablesJump(ctx, "iptables"); err != nil {
		return err
	}
	if commandExists("ip6tables-restore") {
		if err := runRestore(ctx, "ip6tables-restore", v6Script); err != nil {
			return err
		}
		if err := ensureIPTablesJump(ctx, "ip6tables"); err != nil {
			return err
		}
	}

	v4NAT, v6NAT := RenderIPTablesNATScripts(p)
	var v4NATOK, v6NATOK bool
	if v4NAT != "" {
		if err := runRestore(ctx, "iptables-restore", v4NAT); err != nil {
			slog.Warn("iptables nat port redirect apply failed; filter/SSH rules remain active", "err", err)
			clearIPTablesNAT(ctx, "iptables")
		} else if err := ensureIPTablesNATJump(ctx, "iptables"); err != nil {
			slog.Warn("iptables nat PREROUTING jump failed; filter/SSH rules remain active", "err", err)
			clearIPTablesNAT(ctx, "iptables")
		} else {
			v4NATOK = true
		}
	} else {
		clearIPTablesNAT(ctx, "iptables")
	}

	if commandExists("ip6tables-restore") && commandExists("ip6tables") {
		if v6NAT != "" {
			if err := runRestore(ctx, "ip6tables-restore", v6NAT); err != nil {
				slog.Warn("ip6tables nat port redirect apply failed; v4 and filter/SSH rules remain active", "err", err)
				clearIPTablesNAT(ctx, "ip6tables")
			} else if err := ensureIPTablesNATJump(ctx, "ip6tables"); err != nil {
				slog.Warn("ip6tables nat PREROUTING jump failed; v4 and filter/SSH rules remain active", "err", err)
				clearIPTablesNAT(ctx, "ip6tables")
			} else {
				v6NATOK = true
			}
		} else {
			clearIPTablesNAT(ctx, "ip6tables")
		}
	}

	b.SetExpectedNAT(false, v4NATOK, v6NATOK)
	return nil
}

// ClearPolicy removes the managed nftables tables or flushes/unhooks LITEPLUS_INPUT and LITEPLUS_PREROUTING in iptables.
func (b *PlatformBackend) ClearPolicy(ctx context.Context) error {
	b.SetExpectedNAT(false, false, false)
	if b.useNFT() {
		filterErr := b.ApplyNFT(ctx, fmt.Sprintf("table inet %s\ndelete table inet %s\n", TableName, TableName))
		b.deleteNFTNATTable(ctx)
		return filterErr
	}
	for _, bin := range []string{"iptables", "ip6tables"} {
		if !commandExists(bin) {
			continue
		}
		_ = exec.CommandContext(ctx, bin, "-D", "INPUT", "-j", IPTablesChainName).Run()
		_ = exec.CommandContext(ctx, bin, "-F", IPTablesChainName).Run()
		_ = exec.CommandContext(ctx, bin, "-F", IPTablesSSHTempChain).Run()
		clearIPTablesNAT(ctx, bin)
	}
	return nil
}

func (b *PlatformBackend) deleteNFTNATTable(ctx context.Context) {
	_ = b.ApplyNFT(ctx, fmt.Sprintf("table inet %s\ndelete table inet %s\n", NATTableName, NATTableName))
}

func ensureIPTablesNATJump(ctx context.Context, bin string) error {
	if !commandExists(bin) {
		return nil
	}
	if err := exec.CommandContext(ctx, bin, "-t", "nat", "-C", "PREROUTING", "-j", IPTablesNATChainName).Run(); err == nil {
		return nil
	}
	if out, err := exec.CommandContext(ctx, bin, "-t", "nat", "-I", "PREROUTING", "1", "-j", IPTablesNATChainName).CombinedOutput(); err != nil {
		return fmt.Errorf("%s nat PREROUTING jump insert failed: %w: %s", bin, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func clearIPTablesNAT(ctx context.Context, bin string) {
	if !commandExists(bin) {
		return
	}
	for i := 0; i < 8; i++ {
		if err := exec.CommandContext(ctx, bin, "-t", "nat", "-D", "PREROUTING", "-j", IPTablesNATChainName).Run(); err != nil {
			break
		}
	}
	_ = exec.CommandContext(ctx, bin, "-t", "nat", "-F", IPTablesNATChainName).Run()
}

// ApplySSHTempPolicy applies temporary SSH access via nftables native-TTL sets when available,
// or via iptables/ip6tables LITEPLUS_SSH_TEMP fallback rules otherwise.
func (b *PlatformBackend) ApplySSHTempPolicy(ctx context.Context, req wsproto.FirewallSSHTempPayload, sshPort int) error {
	if b.useNFT() {
		cmds, err := BuildSSHTempNFTCommands(req)
		if err != nil {
			return err
		}
		return b.ExecSSHTemp(ctx, cmds)
	}
	cmds, err := BuildSSHTempIPTablesCommands(req, sshPort)
	if err != nil {
		return err
	}
	for _, c := range cmds {
		if !commandExists(c.Binary) {
			continue
		}
		cmd := exec.CommandContext(ctx, c.Binary, c.Args...)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("%s %v failed: %w: %s", c.Binary, c.Args, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

func runRestore(ctx context.Context, bin, script string) error {
	cmd := exec.CommandContext(ctx, bin, "--noflush")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s --noflush failed: %w: %s", bin, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func ensureIPTablesJump(ctx context.Context, bin string) error {
	if !commandExists(bin) {
		return nil
	}
	if err := exec.CommandContext(ctx, bin, "-C", "INPUT", "-j", IPTablesChainName).Run(); err == nil {
		return nil
	}
	if out, err := exec.CommandContext(ctx, bin, "-I", "INPUT", "1", "-j", IPTablesChainName).CombinedOutput(); err != nil {
		return fmt.Errorf("%s jump insert failed: %w: %s", bin, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (b *PlatformBackend) ExecSSHTemp(ctx context.Context, cmds [][]string) error {
	for _, args := range cmds {
		cmd := exec.CommandContext(ctx, "nft", args...)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("nft %v failed: %w: %s", args, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

func (b *PlatformBackend) VerifyIntegrity(ctx context.Context) (bool, error) {
	b.mu.Lock()
	expectNFT := b.appliedNFTNAT
	expectV4 := b.appliedV4NAT
	expectV6 := b.appliedV6NAT
	b.mu.Unlock()

	if b.useNFT() {
		out, err := exec.CommandContext(ctx, "nft", "list", "table", "inet", TableName).CombinedOutput()
		if err != nil {
			return false, nil
		}
		if !strings.Contains(string(out), "chain "+ChainName) {
			return false, nil
		}
		if expectNFT {
			natOut, err := exec.CommandContext(ctx, "nft", "list", "table", "inet", NATTableName).CombinedOutput()
			if err != nil {
				return false, nil
			}
			if !strings.Contains(string(natOut), "chain "+NATChainName) {
				return false, nil
			}
		}
		return true, nil
	}
	if commandExists("iptables") {
		if err := exec.CommandContext(ctx, "iptables", "-C", "INPUT", "-j", IPTablesChainName).Run(); err != nil {
			return false, nil
		}
		if expectV4 {
			if err := exec.CommandContext(ctx, "iptables", "-t", "nat", "-C", "PREROUTING", "-j", IPTablesNATChainName).Run(); err != nil {
				return false, nil
			}
		}
		if commandExists("ip6tables-restore") && commandExists("ip6tables") {
			if err := exec.CommandContext(ctx, "ip6tables", "-C", "INPUT", "-j", IPTablesChainName).Run(); err != nil {
				return false, nil
			}
			if expectV6 {
				if err := exec.CommandContext(ctx, "ip6tables", "-t", "nat", "-C", "PREROUTING", "-j", IPTablesNATChainName).Run(); err != nil {
					return false, nil
				}
			}
		}
		return true, nil
	}
	return true, nil
}

func commandExists(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

func isUFWActive(ctx context.Context) bool {
	if !commandExists("ufw") {
		return false
	}
	out, err := exec.CommandContext(ctx, "ufw", "status").Output()
	if err != nil {
		return false
	}
	return strings.Contains(strings.ToLower(string(out)), "status: active")
}

func isFirewalldActive(ctx context.Context) bool {
	if !commandExists("firewall-cmd") {
		return false
	}
	out, err := exec.CommandContext(ctx, "firewall-cmd", "--state").Output()
	if err != nil {
		return false
	}
	return strings.TrimSpace(strings.ToLower(string(out))) == "running"
}

func hasThirdPartyIPTables(ctx context.Context) bool {
	if !commandExists("iptables") {
		return false
	}
	out, err := exec.CommandContext(ctx, "iptables", "-S", "INPUT").Output()
	if err != nil {
		return false
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	return len(lines) > 1
}

func isManagedNFTTableHeader(line string) bool {
	for _, name := range []string{TableName, NATTableName, "liteplus_protection"} {
		prefix := "table inet " + name
		if line == prefix || strings.HasPrefix(line, prefix+" ") || strings.HasPrefix(line, prefix+"{") {
			return true
		}
	}
	return false
}

func extractDPort(line string) string {
	idx := strings.Index(line, "dport ")
	if idx < 0 {
		return "*"
	}
	fields := strings.Fields(line[idx+6:])
	if len(fields) == 0 {
		return "*"
	}
	return fields[0]
}
