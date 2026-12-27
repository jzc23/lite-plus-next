package netguard

import (
	"context"
	"net/netip"
	"testing"
)

func TestCheckAddrAndValidateHTTPSURL(t *testing.T) {
	for _, blocked := range []string{
		"0.0.0.0",
		"127.0.0.1",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"169.254.169.254",
		"100.64.0.1",
		"::1",
		"fe80::1",
		"fc00::1",
		"::ffff:127.0.0.1",
	} {
		addr := netip.MustParseAddr(blocked)
		if err := CheckAddr(addr); err == nil {
			t.Fatalf("expected %s to be rejected", blocked)
		}
	}
	for _, allowed := range []string{"1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"} {
		addr := netip.MustParseAddr(allowed)
		if err := CheckAddr(addr); err != nil {
			t.Fatalf("expected %s to be allowed, got %v", allowed, err)
		}
	}

	ctx := context.Background()
	for _, badURL := range []string{
		"http://1.1.1.1/file.srs",
		"https://127.0.0.1/file.srs",
		"https://169.254.169.254/latest/meta-data",
		"https://user:pass@1.1.1.1/file.srs",
		"file:///etc/passwd",
	} {
		if _, err := ValidateHTTPSURL(ctx, badURL, nil); err == nil {
			t.Fatalf("expected ValidateHTTPSURL(%q) to fail", badURL)
		}
	}
	if _, err := ValidateHTTPSURL(ctx, "https://1.1.1.1/ok.srs", nil); err != nil {
		t.Fatalf("expected valid public https URL, got %v", err)
	}
}
