package nodemgt_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/lite-plus/lite-plus-next/panel/internal/auth"
	"github.com/lite-plus/lite-plus-next/panel/internal/cf"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/panel/internal/nodemgt"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

func TestTrustProxyHeadersToggleAndPersistence(t *testing.T) {
	t.Cleanup(func() { _ = auth.SetTrustedProxies(nil) })
	_ = auth.SetTrustedProxies(nil)

	ctx := context.Background()
	store, err := db.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer store.Close()

	kr, _ := crypto.NewKeyRing(bytes.Repeat([]byte{0x33}, crypto.MasterKeyLen))
	cfSvc := cf.NewService(store.DB, kr, nil)
	svc := nodemgt.NewService(store.DB, kr, nil, cfSvc)

	makeReq := func(remoteAddr, xff, cfip string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = remoteAddr
		if xff != "" {
			r.Header.Set("X-Forwarded-For", xff)
		}
		if cfip != "" {
			r.Header.Set("CF-Connecting-IP", cfip)
		}
		return r
	}

	// 1. Default OFF: 127.0.0.1 ignores X-Forwarded-For.
	if got := auth.ClientIP(makeReq("127.0.0.1:54321", "203.0.113.99", "")); got != "127.0.0.1" {
		t.Fatalf("expected 127.0.0.1 when trust_proxy_headers=false, got %q", got)
	}

	// 2. Enable toggle with empty custom CIDRs (defaults to loopback + private RFC1918 proxies).
	on := true
	cfg, err := svc.UpdatePanelAccessConfig(ctx, nodemgt.PanelAccessConfigInput{
		TrustProxyHeaders: &on,
	})
	if err != nil {
		t.Fatalf("enable trust_proxy_headers: %v", err)
	}
	if !cfg.TrustProxyHeaders {
		t.Fatalf("expected TrustProxyHeaders=true, got %+v", cfg)
	}
	if got := auth.ClientIP(makeReq("127.0.0.1:54321", "203.0.113.99", "")); got != "203.0.113.99" {
		t.Fatalf("expected visitor public IP 203.0.113.99 from X-Forwarded-For, got %q", got)
	}
	if got := auth.ClientIP(makeReq("127.0.0.1:54321", "", "198.51.100.7")); got != "198.51.100.7" {
		t.Fatalf("expected visitor public IP 198.51.100.7 from CF-Connecting-IP, got %q", got)
	}
	// Spoofed header from untrusted public RemoteAddr must still be ignored.
	if got := auth.ClientIP(makeReq("198.51.100.200:4444", "1.2.3.4", "")); got != "198.51.100.200" {
		t.Fatalf("untrusted public RemoteAddr must ignore spoofed XFF, got %q", got)
	}

	// 3. Invalid CIDR must be rejected cleanly.
	bad := "not-a-cidr"
	if _, err := svc.UpdatePanelAccessConfig(ctx, nodemgt.PanelAccessConfigInput{
		TrustedProxyCIDRs: &bad,
	}); err == nil {
		t.Fatal("expected invalid trusted_proxy_cidrs to fail validation")
	}

	// 4. Simulated restart reloads persisted setting cleanly.
	_ = auth.SetTrustedProxies(nil)
	if err := svc.ApplyTrustedProxyConfig(ctx); err != nil {
		t.Fatalf("ApplyTrustedProxyConfig: %v", err)
	}
	if got := auth.ClientIP(makeReq("127.0.0.1:54321", "203.0.113.99", "")); got != "203.0.113.99" {
		t.Fatalf("expected persisted trust_proxy_headers after reload, got %q", got)
	}

	// 5. Disable toggle reverts to strict RemoteAddr.
	off := false
	if _, err := svc.UpdatePanelAccessConfig(ctx, nodemgt.PanelAccessConfigInput{
		TrustProxyHeaders: &off,
	}); err != nil {
		t.Fatalf("disable trust_proxy_headers: %v", err)
	}
	if got := auth.ClientIP(makeReq("127.0.0.1:54321", "203.0.113.99", "")); got != "127.0.0.1" {
		t.Fatalf("expected 127.0.0.1 after disabling trust_proxy_headers, got %q", got)
	}
}
