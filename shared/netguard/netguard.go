// Package netguard validates outbound URLs and constructs SSRF-safe HTTP clients and dial guards.
package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// Resolver resolves hostnames to IP addresses. *net.Resolver implements it.
type Resolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

const maxRedirects = 3

var blockedPrefixes = []netip.Prefix{
	// IPv4 special-purpose, private, loopback, link-local, CGNAT, documentation and reserved ranges.
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),

	// IPv6 unspecified, loopback, IPv4-compatible, NAT64, discard-only, Teredo/6to4,
	// documentation, ULA, link-local/site-local and multicast ranges.
	netip.MustParsePrefix("::/96"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001::/32"),
	netip.MustParsePrefix("2001:10::/28"),
	netip.MustParsePrefix("2001:20::/28"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("fec0::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

// CheckAddr rejects any invalid, unspecified, loopback, private, link-local, CGNAT,
// NAT64, documentation, reserved, or multicast IP address.
func CheckAddr(addr netip.Addr) error {
	if !addr.IsValid() {
		return errors.New("invalid ip address")
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() || addr.IsLoopback() || addr.IsPrivate() || addr.IsMulticast() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsInterfaceLocalMulticast() {
		return fmt.Errorf("non-public address %s is not allowed", addr)
	}
	for _, prefix := range blockedPrefixes {
		if prefix.Contains(addr) {
			return fmt.Errorf("non-public address %s is not allowed", addr)
		}
	}
	return nil
}

// PublicOnlyDialerControl returns a net.Dialer Control hook that rejects connections
// to any non-public IP address right before connect(2) (mitigates DNS rebinding).
func PublicOnlyDialerControl() func(network, address string, c syscall.RawConn) error {
	return func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil {
			host, _, serr := net.SplitHostPort(address)
			if serr != nil {
				return fmt.Errorf("invalid dial address %q", address)
			}
			addr, perr := netip.ParseAddr(host)
			if perr != nil {
				return fmt.Errorf("invalid dial ip %q", host)
			}
			return CheckAddr(addr)
		}
		return CheckAddr(ap.Addr())
	}
}

// RejectDialerControl returns a net.Dialer Control hook that unconditionally fails closed.
func RejectDialerControl(reason string) func(network, address string, c syscall.RawConn) error {
	return func(_, _ string, _ syscall.RawConn) error {
		return errors.New(reason)
	}
}

// ValidateURL validates that raw is an http/https URL without userinfo and that
// every resolved A/AAAA address is a public destination. DNS failures are rejected.
func ValidateURL(ctx context.Context, raw string, r Resolver) (*url.URL, error) {
	return validateURLWithScheme(ctx, raw, r, false)
}

// ValidateHTTPSURL behaves like ValidateURL but additionally requires the https scheme.
func ValidateHTTPSURL(ctx context.Context, raw string, r Resolver) (*url.URL, error) {
	return validateURLWithScheme(ctx, raw, r, true)
}

// ValidateURLSyntax validates scheme, opaque form, host, userinfo, and zone-ID without DNS resolution.
func ValidateURLSyntax(raw string, httpsOnly bool) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("parse url: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if httpsOnly {
		if scheme != "https" {
			return nil, fmt.Errorf("url scheme must be https (got %q)", u.Scheme)
		}
	} else if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("unsupported url scheme %q", u.Scheme)
	}
	if u.Opaque != "" {
		return nil, errors.New("opaque url is not allowed")
	}
	host := u.Hostname()
	if host == "" {
		return nil, errors.New("url host is required")
	}
	if u.User != nil {
		return nil, errors.New("url userinfo is not allowed")
	}
	if strings.Contains(host, "%") {
		return nil, fmt.Errorf("zone-scoped host %q is not allowed", host)
	}
	return u, nil
}

func validateURLWithScheme(ctx context.Context, raw string, r Resolver, httpsOnly bool) (*url.URL, error) {
	u, err := ValidateURLSyntax(raw, httpsOnly)
	if err != nil {
		return nil, err
	}
	if _, err := ResolveAllowedIPs(ctx, u.Hostname(), r); err != nil {
		return nil, err
	}
	return u, nil
}

// NewSafeHTTPClient returns an HTTP client that dials only validated public IPs
// resolved through r and re-validates each redirect target (up to 3 redirect hops).
func NewSafeHTTPClient(timeout time.Duration, r Resolver) *http.Client {
	return newSafeClient(timeout, r, false)
}

// NewSafeHTTPSClient behaves like NewSafeHTTPClient but also enforces https on redirects.
func NewSafeHTTPSClient(timeout time.Duration, r Resolver) *http.Client {
	return newSafeClient(timeout, r, true)
}

func newSafeClient(timeout time.Duration, r Resolver, httpsOnly bool) *http.Client {
	if r == nil {
		r = net.DefaultResolver
	}
	dialTimeout := timeout
	if dialTimeout <= 0 {
		dialTimeout = 30 * time.Second
	}
	dialer := &net.Dialer{
		Timeout:   dialTimeout,
		KeepAlive: 30 * time.Second,
	}
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           DialValidatedContext(dialer, r),
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
	client := &http.Client{
		Timeout:   timeout,
		Transport: transport,
	}
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) > maxRedirects {
			return fmt.Errorf("stopped after %d redirects", maxRedirects)
		}
		if _, err := validateURLWithScheme(req.Context(), req.URL.String(), r, httpsOnly); err != nil {
			return fmt.Errorf("redirect target rejected: %w", err)
		}
		return nil
	}
	return client
}

// DialValidatedContext resolves host via r, verifies every returned IP is public, and dials it.
func DialValidatedContext(dialer *net.Dialer, r Resolver) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("invalid dial address %q: %w", addr, err)
		}
		addrs, err := ResolveAllowedIPs(ctx, host, r)
		if err != nil {
			return nil, err
		}
		var lastErr error
		for _, ip := range addrs {
			conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
			if ctx.Err() != nil {
				break
			}
		}
		if lastErr == nil {
			lastErr = errors.New("no allowed addresses available")
		}
		return nil, lastErr
	}
}

// ResolveAllowedIPs resolves host and rejects any non-public or zone-scoped address.
func ResolveAllowedIPs(ctx context.Context, host string, r Resolver) ([]netip.Addr, error) {
	if strings.Contains(host, "%") {
		return nil, fmt.Errorf("zone-scoped host %q is not allowed", host)
	}
	if ip := net.ParseIP(host); ip != nil {
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			return nil, fmt.Errorf("invalid ip address %q", host)
		}
		addr = addr.Unmap()
		if err := CheckAddr(addr); err != nil {
			return nil, fmt.Errorf("host %q: %w", host, err)
		}
		return []netip.Addr{addr}, nil
	}
	if r == nil {
		r = net.DefaultResolver
	}
	resolved, err := r.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("resolve %q: %w", host, err)
	}
	if len(resolved) == 0 {
		return nil, fmt.Errorf("resolve %q: no addresses returned", host)
	}
	out := make([]netip.Addr, 0, len(resolved))
	for _, ipAddr := range resolved {
		if len(ipAddr.IP) == 0 {
			return nil, fmt.Errorf("resolve %q: empty address returned", host)
		}
		if ipAddr.Zone != "" {
			return nil, fmt.Errorf("resolve %q: zone-scoped address %s is not allowed", host, ipAddr.IP)
		}
		addr, ok := netip.AddrFromSlice(ipAddr.IP)
		if !ok {
			return nil, fmt.Errorf("resolve %q: invalid address returned", host)
		}
		addr = addr.Unmap()
		if err := CheckAddr(addr); err != nil {
			return nil, fmt.Errorf("resolve %q: %w", host, err)
		}
		out = append(out, addr)
	}
	return out, nil
}
