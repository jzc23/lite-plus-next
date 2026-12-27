package georule

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// ValidatePortExpr strictly validates a firewall port expression:
// "*", a single decimal port 1..65535, or an inclusive "lo-hi" range.
// Rejects whitespace, signs, newlines, semicolons, braces, and other characters.
func ValidatePortExpr(port string) error {
	if port == "*" {
		return nil
	}
	if port == "" {
		return fmt.Errorf("port must be *, 1..65535, or lo-hi range")
	}
	if strings.Contains(port, "-") {
		parts := strings.Split(port, "-")
		if len(parts) != 2 {
			return fmt.Errorf("invalid port range %q", port)
		}
		lo, err1 := parseStrictPort(parts[0])
		hi, err2 := parseStrictPort(parts[1])
		if err1 != nil || err2 != nil || lo > hi {
			return fmt.Errorf("invalid port range %q", port)
		}
		return nil
	}
	if _, err := parseStrictPort(port); err != nil {
		return fmt.Errorf("port must be *, 1..65535, or lo-hi range")
	}
	return nil
}

func parseStrictPort(s string) (int, error) {
	if s == "" || len(s) > 5 {
		return 0, fmt.Errorf("invalid port %q", s)
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("invalid port %q", s)
		}
	}
	p, err := strconv.Atoi(s)
	if err != nil || p < 1 || p > 65535 {
		return 0, fmt.Errorf("invalid port %q", s)
	}
	return p, nil
}

// ValidateGeoIPCode validates a bare geodata geoip set code (e.g. "cn", "lan", "geolocation-!cn").
func ValidateGeoIPCode(code string) error {
	c := strings.ToLower(strings.TrimSpace(code))
	if c == "" {
		return fmt.Errorf("geoip code is required")
	}
	if !geoCodePattern.MatchString(c) {
		return fmt.Errorf("invalid geoip code %q", code)
	}
	return nil
}

// IsSafeFirewallToken reports whether s contains no characters capable of breaking
// nftables script structure or CLI argument parsing.
func IsSafeFirewallToken(s string) bool {
	return !strings.ContainsAny(s, "\r\n\x00;{}`$")
}

// ValidateFakeTLSDomain validates an MTProto Fake-TLS camouflage hostname.
// Rejects IP literals, localhost, .local/.internal domains, single-label hosts,
// invalid DNS labels, and hosts longer than 253 characters.
func ValidateFakeTLSDomain(raw string) error {
	host := strings.ToLower(strings.TrimSpace(raw))
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return fmt.Errorf("camouflage domain cannot be empty")
	}
	if len(host) > 253 {
		return fmt.Errorf("camouflage domain exceeds 253 characters")
	}
	if strings.ContainsAny(host, " \t\r\n/:@?#[]\\") {
		return fmt.Errorf("camouflage domain contains invalid characters")
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return fmt.Errorf("camouflage domain cannot be an IP address literal")
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
		return fmt.Errorf("camouflage domain %q is not allowed", host)
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return fmt.Errorf("camouflage domain must be a fully-qualified domain name")
	}
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return fmt.Errorf("camouflage domain contains an invalid label")
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return fmt.Errorf("camouflage domain label cannot start or end with '-'")
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return fmt.Errorf("camouflage domain contains invalid character")
			}
		}
	}
	return nil
}
