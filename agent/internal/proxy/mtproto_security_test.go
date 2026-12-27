package proxy

import (
	"context"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/lite-plus/lite-plus-next/shared/georule"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

func TestMTProtoDomainValidationAndFailClosed(t *testing.T) {
	// Valid Fake-TLS camouflage domain.
	if err := georule.ValidateFakeTLSDomain("www.cloudflare.com"); err != nil {
		t.Fatalf("expected valid domain: %v", err)
	}
	for _, bad := range []string{
		"",
		"127.0.0.1",
		"169.254.169.254",
		"::1",
		"localhost",
		"foo.localhost",
		"svc.local",
		"metadata.google.internal",
		"intranet",
		"bad_host.com",
		"www.example.com:443",
	} {
		if err := georule.ValidateFakeTLSDomain(bad); err == nil {
			t.Fatalf("expected Fake-TLS domain %q to be rejected", bad)
		}
	}

	runner := NewMTProtoRunner(nil, nil)

	// 1. Disallowed default secret host (127.0.0.1) must fail to start.
	loopbackSecret := "ee" + strings.Repeat("ab", 16) + hex.EncodeToString([]byte("127.0.0.1"))
	_, err := runner.startOneInbound(wsproto.ProxyInboundSpec{
		ID:       "inb-1",
		Tag:      "mt-loop",
		Core:     "mtproto",
		Protocol: "mtproto",
		Listen:   "127.0.0.1",
		Stack:    "ipv4",
		Port:     0,
		Settings: map[string]any{"mtproto_secret": loopbackSecret},
	}, nil, false)
	if err == nil {
		t.Fatal("expected loopback MTProto secret host to be rejected")
	}

	// 2. Empty-hostname secret error must NOT leak raw secret hex.
	emptyHostSecret := "ee" + strings.Repeat("cd", 16)
	_, err = runner.startOneInbound(wsproto.ProxyInboundSpec{
		ID:       "inb-2",
		Tag:      "mt-empty",
		Core:     "mtproto",
		Protocol: "mtproto",
		Listen:   "127.0.0.1",
		Stack:    "ipv4",
		Port:     0,
		Settings: map[string]any{"mtproto_secret": emptyHostSecret},
	}, nil, false)
	if err == nil {
		t.Fatal("expected empty-host MTProto secret to fail")
	}
	if strings.Contains(strings.ToLower(err.Error()), strings.Repeat("cd", 16)) {
		t.Fatalf("secret leaked in error message: %v", err)
	}

	// 3. Custom outbound tag with missing bridge must fail closed (never direct egress).
	validSecret := "ee" + strings.Repeat("ef", 16) + hex.EncodeToString([]byte("www.cloudflare.com"))
	_, err = runner.startOneInbound(wsproto.ProxyInboundSpec{
		ID:       "inb-3",
		Tag:      "mt-nobridge",
		Core:     "mtproto",
		Protocol: "mtproto",
		Listen:   "127.0.0.1",
		Stack:    "ipv4",
		Port:     0,
		Settings: map[string]any{
			"mtproto_secret":       validSecret,
			"mtproto_outbound_tag": "relay-hk",
		},
	}, map[string]*CrossCoreBridge{}, false)
	if err == nil {
		t.Fatal("expected missing outbound bridge to fail closed")
	}

	// 4. rejectMTProtoDialer always refuses egress.
	if _, derr := (rejectMTProtoDialer{}).DialContext(context.Background(), "tcp", "1.1.1.1:443"); derr == nil {
		t.Fatal("expected rejectMTProtoDialer to reject connections")
	}
}
