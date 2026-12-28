package georule

import (
	"fmt"
	"net/netip"
	"sort"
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

// Port hopping bounds and defaults shared across Panel, Agent, and exporters.
// Range helpers reuse PortRange (Start/End uint16, inclusive 1..65535) defined in parser.go.
const (
	MaxPortHoppingSegments    = 16
	maxRawPortHoppingSegments = 64
	DefaultHopIntervalSec     = 30
	MinHopIntervalSec         = 5
	MaxHopIntervalSec         = 600
)

// ParsePortHoppingSpec parses a port hopping specification into sorted, merged ranges.
// Accepts "," or ";" as segment separators (with optional surrounding whitespace) and
// "-" or ":" as range delimiters. Empty/whitespace input returns nil, nil.
// Rejects empty segments, invalid characters, reversed ranges, ports outside 1..65535,
// more than 64 raw segments, or more than MaxPortHoppingSegments after merging.
func ParsePortHoppingSpec(raw string) ([]PortRange, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}

	rawSegments := strings.FieldsFunc(trimmed, func(r rune) bool {
		return r == ',' || r == ';'
	})
	// Check raw delimiter count vs segment count to catch empty segments like "a," or "a,,b".
	delimCount := strings.Count(trimmed, ",") + strings.Count(trimmed, ";")
	if len(rawSegments) != delimCount+1 {
		return nil, fmt.Errorf("port hopping spec %q contains an empty segment", raw)
	}
	if len(rawSegments) > maxRawPortHoppingSegments {
		return nil, fmt.Errorf("port hopping spec has %d segments, maximum raw count is %d", len(rawSegments), maxRawPortHoppingSegments)
	}

	parsed := make([]PortRange, 0, len(rawSegments))
	for _, s := range rawSegments {
		seg := strings.TrimSpace(s)
		if seg == "" {
			return nil, fmt.Errorf("port hopping spec %q contains an empty segment", raw)
		}
		delims := strings.Count(seg, "-") + strings.Count(seg, ":")
		if delims > 1 {
			return nil, fmt.Errorf("invalid port hopping segment %q", seg)
		}
		if delims == 1 {
			sepIdx := strings.IndexAny(seg, "-:")
			lo, err1 := parseStrictPort(seg[:sepIdx])
			hi, err2 := parseStrictPort(seg[sepIdx+1:])
			if err1 != nil || err2 != nil || lo > hi {
				return nil, fmt.Errorf("invalid port hopping range %q", seg)
			}
			parsed = append(parsed, PortRange{Start: uint16(lo), End: uint16(hi)})
		} else {
			p, err := parseStrictPort(seg)
			if err != nil {
				return nil, fmt.Errorf("invalid port hopping port %q", seg)
			}
			parsed = append(parsed, PortRange{Start: uint16(p), End: uint16(p)})
		}
	}

	sort.Slice(parsed, func(i, j int) bool {
		if parsed[i].Start != parsed[j].Start {
			return parsed[i].Start < parsed[j].Start
		}
		return parsed[i].End < parsed[j].End
	})

	merged := make([]PortRange, 0, len(parsed))
	for _, r := range parsed {
		if len(merged) == 0 {
			merged = append(merged, r)
			continue
		}
		last := &merged[len(merged)-1]
		if int(r.Start) <= int(last.End)+1 {
			if r.End > last.End {
				last.End = r.End
			}
		} else {
			merged = append(merged, r)
		}
	}

	if len(merged) > MaxPortHoppingSegments {
		return nil, fmt.Errorf("port hopping spec has %d merged segments, maximum is %d", len(merged), MaxPortHoppingSegments)
	}
	return merged, nil
}

// FormatPortHoppingSpec formats port ranges in canonical hyphen/comma form
// (e.g. "20000-30000,40000-45000" or "5001").
func FormatPortHoppingSpec(ranges []PortRange) string {
	if len(ranges) == 0 {
		return ""
	}
	parts := make([]string, len(ranges))
	for i, r := range ranges {
		if r.Start == r.End {
			parts[i] = strconv.Itoa(int(r.Start))
		} else {
			parts[i] = strconv.Itoa(int(r.Start)) + "-" + strconv.Itoa(int(r.End))
		}
	}
	return strings.Join(parts, ",")
}

// FormatPortHoppingColon formats port ranges for sing-box server_ports, always
// using colon notation (single port 5001 -> "5001:5001", range -> "20000:30000").
func FormatPortHoppingColon(ranges []PortRange) []string {
	if len(ranges) == 0 {
		return nil
	}
	out := make([]string, len(ranges))
	for i, r := range ranges {
		out[i] = strconv.Itoa(int(r.Start)) + ":" + strconv.Itoa(int(r.End))
	}
	return out
}

// FormatPortHoppingLoon formats port ranges for Loon ("lo:hi" for ranges, "lo" for single ports, comma-joined).
func FormatPortHoppingLoon(ranges []PortRange) string {
	if len(ranges) == 0 {
		return ""
	}
	parts := make([]string, len(ranges))
	for i, r := range ranges {
		if r.Start == r.End {
			parts[i] = strconv.Itoa(int(r.Start))
		} else {
			parts[i] = strconv.Itoa(int(r.Start)) + ":" + strconv.Itoa(int(r.End))
		}
	}
	return strings.Join(parts, ",")
}

// FormatPortHoppingSemicolon formats port ranges in semicolon-joined hyphen form for Surge
// (e.g. "20000-30000;5001").
func FormatPortHoppingSemicolon(ranges []PortRange) string {
	if len(ranges) == 0 {
		return ""
	}
	parts := make([]string, len(ranges))
	for i, r := range ranges {
		if r.Start == r.End {
			parts[i] = strconv.Itoa(int(r.Start))
		} else {
			parts[i] = strconv.Itoa(int(r.Start)) + "-" + strconv.Itoa(int(r.End))
		}
	}
	return strings.Join(parts, ";")
}

// PortHoppingContains reports whether port falls within any range in ranges.
func PortHoppingContains(ranges []PortRange, port int) bool {
	for _, r := range ranges {
		if port >= int(r.Start) && port <= int(r.End) {
			return true
		}
	}
	return false
}

// PortHoppingOverlaps reports whether any range in a overlaps any range in b.
func PortHoppingOverlaps(a, b []PortRange) bool {
	for _, ra := range a {
		for _, rb := range b {
			if ra.Start <= rb.End && rb.Start <= ra.End {
				return true
			}
		}
	}
	return false
}

// ExcludeSinglePort returns a new slice with port removed from ranges, splitting
// any containing range around port and omitting single-port segments matching port.
func ExcludeSinglePort(ranges []PortRange, port int) []PortRange {
	if len(ranges) == 0 {
		return nil
	}
	var out []PortRange
	for _, r := range ranges {
		if port < int(r.Start) || port > int(r.End) {
			out = append(out, r)
			continue
		}
		if int(r.Start) < port {
			out = append(out, PortRange{Start: r.Start, End: uint16(port - 1)})
		}
		if port < int(r.End) {
			out = append(out, PortRange{Start: uint16(port + 1), End: r.End})
		}
	}
	return out
}

// NormalizeHopIntervalSec normalizes a port hopping interval in seconds.
// 0 defaults to DefaultHopIntervalSec; values outside [MinHopIntervalSec, MaxHopIntervalSec] error.
func NormalizeHopIntervalSec(sec int) (int, error) {
	if sec == 0 {
		return DefaultHopIntervalSec, nil
	}
	if sec < MinHopIntervalSec || sec > MaxHopIntervalSec {
		return 0, fmt.Errorf("hop interval %d must be between %d and %d seconds", sec, MinHopIntervalSec, MaxHopIntervalSec)
	}
	return sec, nil
}

// SplitURIAuthorityPorts extracts a port hopping spec from a URI authority before net/url.Parse runs.
// If the authority has no port or a single valid port, rawURI is returned unchanged with hoppingPorts="".
// If the authority has a multi-port/range spec, it is parsed and canonicalized, and cleanURI rewrites
// the authority port to primaryPort (ranges[0].Start).
func SplitURIAuthorityPorts(rawURI string) (cleanURI string, primaryPort int, hoppingPorts string, err error) {
	sepIdx := strings.Index(rawURI, "://")
	if sepIdx < 0 {
		return rawURI, 0, "", nil
	}
	schemeEnd := sepIdx + 3
	authEnd := len(rawURI)
	if idx := strings.IndexAny(rawURI[schemeEnd:], "/?#"); idx >= 0 {
		authEnd = schemeEnd + idx
	}
	authority := rawURI[schemeEnd:authEnd]

	hostPortStart := 0
	if at := strings.LastIndexByte(authority, '@'); at >= 0 {
		hostPortStart = at + 1
	}
	hostPort := authority[hostPortStart:]

	portStart := -1
	if strings.HasPrefix(hostPort, "[") {
		closeBracket := strings.IndexByte(hostPort, ']')
		if closeBracket < 0 {
			return rawURI, 0, "", fmt.Errorf("invalid IPv6 literal in URI authority")
		}
		rest := hostPort[closeBracket+1:]
		if rest == "" {
			return rawURI, 0, "", nil
		}
		if rest[0] != ':' {
			return rawURI, 0, "", fmt.Errorf("invalid URI authority after IPv6 literal")
		}
		portStart = closeBracket + 2
	} else {
		colon := strings.IndexByte(hostPort, ':')
		if colon < 0 {
			return rawURI, 0, "", nil
		}
		portStart = colon + 1
	}

	portPart := hostPort[portStart:]
	if portPart == "" {
		return rawURI, 0, "", nil
	}
	if !strings.ContainsAny(portPart, "-,:;") {
		p, err := parseStrictPort(portPart)
		if err != nil {
			return rawURI, 0, "", err
		}
		return rawURI, p, "", nil
	}

	ranges, err := ParsePortHoppingSpec(portPart)
	if err != nil {
		return rawURI, 0, "", err
	}
	if len(ranges) == 0 {
		return rawURI, 0, "", fmt.Errorf("empty port hopping spec in URI authority")
	}

	primaryPort = int(ranges[0].Start)
	hoppingPorts = FormatPortHoppingSpec(ranges)
	portAbsStart := schemeEnd + hostPortStart + portStart
	cleanURI = rawURI[:portAbsStart] + strconv.Itoa(primaryPort) + rawURI[authEnd:]
	return cleanURI, primaryPort, hoppingPorts, nil
}
