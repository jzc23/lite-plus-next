package diag

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/lite-plus/lite-plus-next/agent/internal/proxy"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

const diagTestPin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestIsXrayOnlyOutboundRouting(t *testing.T) {
	cases := []struct {
		name string
		ob   wsproto.ProxyOutboundSpec
		want bool
	}{
		{
			name: "hysteria2+pin",
			ob: wsproto.ProxyOutboundSpec{
				Protocol: "hysteria2",
				Settings: map[string]any{"pinned_peer_cert_sha256": diagTestPin},
			},
			want: true,
		},
		{
			name: "ss+tls",
			ob: wsproto.ProxyOutboundSpec{
				Protocol: "shadowsocks",
				Settings: map[string]any{"security": "tls"},
			},
			want: true,
		},
		{
			name: "http+pin",
			ob: wsproto.ProxyOutboundSpec{
				Protocol: "http",
				Settings: map[string]any{"pinned_peer_cert_sha256": diagTestPin},
			},
			want: true,
		},
		{
			name: "http+tls+pin",
			ob: wsproto.ProxyOutboundSpec{
				Protocol: "http",
				Settings: map[string]any{"security": "tls", "pinned_peer_cert_sha256": diagTestPin},
			},
			want: true,
		},
		{
			name: "tuic+pin",
			ob: wsproto.ProxyOutboundSpec{
				Protocol: "tuic",
				Settings: map[string]any{"pinned_peer_cert_sha256": diagTestPin},
			},
			want: false,
		},
		{
			name: "anytls+pin",
			ob: wsproto.ProxyOutboundSpec{
				Protocol: "anytls",
				Settings: map[string]any{"pinned_peer_cert_sha256": diagTestPin},
			},
			want: false,
		},
		{
			name: "http+tls without pin",
			ob: wsproto.ProxyOutboundSpec{
				Protocol: "http",
				Settings: map[string]any{"security": "tls"},
			},
			want: false,
		},
		{
			name: "ss+none",
			ob: wsproto.ProxyOutboundSpec{
				Protocol: "shadowsocks",
				Settings: map[string]any{"security": "none"},
			},
			want: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := proxy.IsXrayOnlyOutbound(tc.ob); got != tc.want {
				t.Fatalf("proxy.IsXrayOnlyOutbound(%s) = %v, want %v", tc.name, got, tc.want)
			}
		})
	}
}

func TestBuildInMemoryOutboundDialerHTTPPinnedCertUsesXrayTLS(t *testing.T) {
	// Start a local TLS listener presenting a self-signed cert whose SHA-256 does NOT match diagTestPin.
	// If buildInMemoryOutboundDialer routes through xray with TLS+pin, dialing it must NOT succeed as
	// plaintext HTTP; it should return a dialer cleanly from xray and fail TLS/pin verification.
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatalf("tls listen: %v", err)
	}
	defer ln.Close()

	go func() {
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 128)
		_, _ = conn.Read(buf)
	}()

	addr := ln.Addr().(*net.TCPAddr)
	ob := wsproto.ProxyOutboundSpec{
		Tag:      "http-pin",
		Protocol: "http",
		Address:  "127.0.0.1",
		Port:     addr.Port,
		Settings: map[string]any{
			"security":                "",
			"pinned_peer_cert_sha256": diagTestPin,
		},
	}

	dialFn, cleanup, err := buildInMemoryOutboundDialer("http", ob, 2*time.Second)
	if err != nil {
		t.Fatalf("buildInMemoryOutboundDialer(http+pin) unexpected error: %v", err)
	}
	if cleanup == nil {
		t.Fatalf("expected non-nil cleanup from xray in-memory dialer (plaintext http dialer returns nil cleanup)")
	}
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, derr := dialFn(ctx, "tcp", "example.com:80")
	if derr == nil {
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		_, werr := conn.Write([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
		buf := make([]byte, 64)
		_, rerr := conn.Read(buf)
		if werr == nil && rerr == nil {
			t.Fatalf("expected TLS pin mismatch failure on write/read, got nil errors")
		}
	}
}
