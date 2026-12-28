package netguard

import (
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// ExtractHostOnly strips an optional URL scheme, path, port, and IPv6 brackets,
// returning only the bare host portion.
func ExtractHostOnly(raw string) string {
	h := strings.TrimSpace(raw)
	if idx := strings.Index(h, "://"); idx >= 0 {
		h = h[idx+3:]
	}
	if slash := strings.Index(h, "/"); slash >= 0 {
		h = h[:slash]
	}
	if host, _, err := net.SplitHostPort(h); err == nil && host != "" {
		h = host
	}
	return strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(h), "]"), "[")
}

// SanitizePanelHost validates that raw is a safe public host or host:port
// (DNS hostname, IPv4, or bracketed/bare IPv6 with optional valid TCP port).
// It rejects shell metacharacters, schemes, paths, localhost, loopback, and unspecified IPs.
func SanitizePanelHost(raw string) string {
	h := strings.TrimSpace(raw)
	if h == "" || strings.Contains(h, "://") {
		return ""
	}
	host := h
	port := ""
	if strings.HasPrefix(h, "[") {
		if parsedHost, parsedPort, err := net.SplitHostPort(h); err == nil {
			host = parsedHost
			port = parsedPort
		} else if strings.HasSuffix(h, "]") {
			host = strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
		} else {
			return ""
		}
	} else if addr, err := netip.ParseAddr(h); err == nil {
		// Bare IPv4 or IPv6 literal without port.
		addr = addr.Unmap()
		if addr.IsLoopback() || addr.IsUnspecified() {
			return ""
		}
		if addr.Is6() {
			return "[" + addr.String() + "]"
		}
		return addr.String()
	} else if strings.Count(h, ":") == 1 {
		parsedHost, parsedPort, err := net.SplitHostPort(h)
		if err != nil {
			return ""
		}
		host = parsedHost
		port = parsedPort
	} else if strings.Contains(h, ":") {
		return ""
	}

	if port != "" {
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 {
			return ""
		}
	}

	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if addr.IsLoopback() || addr.IsUnspecified() {
			return ""
		}
		if addr.Is6() {
			if port != "" {
				return "[" + addr.String() + "]:" + port
			}
			return "[" + addr.String() + "]"
		}
		if port != "" {
			return addr.String() + ":" + port
		}
		return addr.String()
	}

	low := strings.ToLower(host)
	if low == "localhost" || !isValidDNSName(low) {
		return ""
	}
	if port != "" {
		return low + ":" + port
	}
	return low
}

// FormatURLHost wraps a bare IPv6 literal in square brackets for URL assembly.
func FormatURLHost(raw string) string {
	h := strings.TrimSpace(raw)
	if addr, err := netip.ParseAddr(h); err == nil && addr.Is6() {
		return "[" + addr.Unmap().String() + "]"
	}
	return h
}

func isValidDNSName(host string) bool {
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	if strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") {
		return false
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	return true
}
