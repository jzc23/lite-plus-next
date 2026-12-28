package nodemgt_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/lite-plus/lite-plus-next/panel/internal/nodemgt"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
)

const testValidPinHex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
const testValidPinColon = "01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF"
const testOtherPinHex = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"

func assertBadRequest(t *testing.T, err error, substr string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected 400 error containing %q, got nil", substr)
	}
	var ae *apierr.Error
	if !errors.As(err, &ae) || ae.HTTPStatus != 400 {
		t.Fatalf("expected apierr HTTPStatus=400 containing %q, got %T: %v", substr, err, err)
	}
	if substr != "" && !strings.Contains(strings.ToLower(ae.Message), strings.ToLower(substr)) {
		t.Fatalf("expected error message containing %q, got %q", substr, ae.Message)
	}
}

func TestOutboundTLSPinValidationAndNormalization(t *testing.T) {
	ctx := context.Background()
	store, _, hub, _, svc := setupTestEnv(t)
	insertServer(t, store.DB, "node-pin", "Pin节点", "203.0.113.50", "", true, true)
	hub.online["node-pin"] = true

	// 1. Uppercase + colons normalized, security="none" auto-promoted to "tls".
	ob, _, err := svc.CreateOutbound(ctx, nodemgt.OutboundInput{
		Tag:       "pin-norm",
		Protocol:  "vless",
		Address:   "198.51.100.1",
		Port:      443,
		NodeUUIDs: []string{"node-pin"},
		Settings: map[string]any{
			"security":                "none",
			"pinned_peer_cert_sha256": testValidPinColon,
		},
		Secrets: map[string]any{"uuid": "11111111-1111-4111-8111-111111111111"},
	})
	if err != nil {
		t.Fatalf("CreateOutbound pin-norm: %v", err)
	}
	if ob.Settings["pinned_peer_cert_sha256"] != testValidPinHex {
		t.Fatalf("expected normalized pin %q, got %#v", testValidPinHex, ob.Settings["pinned_peer_cert_sha256"])
	}
	if ob.Settings["security"] != "tls" {
		t.Fatalf("expected security promoted to tls, got %#v", ob.Settings["security"])
	}

	// 2. Equal snake + camel aliases merge and delete camel key.
	ob2, _, err := svc.CreateOutbound(ctx, nodemgt.OutboundInput{
		Tag:       "pin-alias-eq",
		Protocol:  "hysteria2",
		Address:   "198.51.100.2",
		Port:      443,
		NodeUUIDs: []string{"node-pin"},
		Settings: map[string]any{
			"pinned_peer_cert_sha256": testValidPinColon,
			"pinnedPeerCertSha256":    testValidPinHex,
		},
		Secrets: map[string]any{"password": "pw"},
	})
	if err != nil {
		t.Fatalf("CreateOutbound pin-alias-eq: %v", err)
	}
	if ob2.Settings["pinned_peer_cert_sha256"] != testValidPinHex {
		t.Fatalf("expected normalized pin %q, got %#v", testValidPinHex, ob2.Settings["pinned_peer_cert_sha256"])
	}
	if _, hasCamel := ob2.Settings["pinnedPeerCertSha256"]; hasCamel {
		t.Fatalf("expected pinnedPeerCertSha256 alias deleted, got %#v", ob2.Settings)
	}

	// 3. Conflicting snake + camel aliases rejected.
	_, _, err = svc.CreateOutbound(ctx, nodemgt.OutboundInput{
		Tag:      "pin-alias-conflict",
		Protocol: "hysteria2",
		Address:  "198.51.100.3",
		Port:     443,
		Settings: map[string]any{
			"pinned_peer_cert_sha256": testValidPinHex,
			"pinnedPeerCertSha256":    testOtherPinHex,
		},
	})
	assertBadRequest(t, err, "conflicting")

	// 4. Invalid length / non-hex rejected.
	_, _, err = svc.CreateOutbound(ctx, nodemgt.OutboundInput{
		Tag:      "pin-short",
		Protocol: "vless",
		Address:  "198.51.100.4",
		Port:     443,
		Settings: map[string]any{
			"security":                "tls",
			"pinned_peer_cert_sha256": "abcd",
		},
	})
	assertBadRequest(t, err, "64")

	_, _, err = svc.CreateOutbound(ctx, nodemgt.OutboundInput{
		Tag:      "pin-nonhex",
		Protocol: "vless",
		Address:  "198.51.100.4",
		Port:     443,
		Settings: map[string]any{
			"security":                "tls",
			"pinned_peer_cert_sha256": "g" + testValidPinHex[1:],
		},
	})
	assertBadRequest(t, err, "hex")

	// 5. Conflict with reality rejected.
	_, _, err = svc.CreateOutbound(ctx, nodemgt.OutboundInput{
		Tag:      "pin-reality",
		Protocol: "vless",
		Address:  "198.51.100.5",
		Port:     443,
		Settings: map[string]any{
			"security":                "reality",
			"pinned_peer_cert_sha256": testValidPinHex,
		},
	})
	assertBadRequest(t, err, "reality")

	// 6. Shadowsocks invalid security rejected.
	_, _, err = svc.CreateOutbound(ctx, nodemgt.OutboundInput{
		Tag:      "ss-bad-sec",
		Protocol: "shadowsocks",
		Address:  "198.51.100.6",
		Port:     8388,
		Settings: map[string]any{
			"security": "reality",
		},
	})
	assertBadRequest(t, err, "shadowsocks")

	// 7. Unsupported protocols rejected with pin.
	for _, proto := range []string{"tuic", "anytls", "socks", "freedom"} {
		_, _, err = svc.CreateOutbound(ctx, nodemgt.OutboundInput{
			Tag:      "pin-bad-" + proto,
			Protocol: proto,
			Address:  "198.51.100.7",
			Port:     443,
			Settings: map[string]any{
				"pinned_peer_cert_sha256": testValidPinHex,
			},
		})
		assertBadRequest(t, err, proto)
	}

	// 8. JSON null for pin and security cleanly clears without fmt.Sprint(nil).
	var nullSettings map[string]any
	if err := json.Unmarshal([]byte(`{"security":null,"pinned_peer_cert_sha256":null,"pinnedPeerCertSha256":null}`), &nullSettings); err != nil {
		t.Fatalf("unmarshal nullSettings: %v", err)
	}
	obNull, _, err := svc.CreateOutbound(ctx, nodemgt.OutboundInput{
		Tag:       "pin-null",
		Protocol:  "vless",
		Address:   "198.51.100.8",
		Port:      443,
		NodeUUIDs: []string{"node-pin"},
		Settings:  nullSettings,
		Secrets:   map[string]any{"uuid": "11111111-1111-4111-8111-111111111111"},
	})
	if err != nil {
		t.Fatalf("CreateOutbound pin-null: %v", err)
	}
	if _, exists := obNull.Settings["pinned_peer_cert_sha256"]; exists {
		t.Fatalf("expected pinned_peer_cert_sha256 deleted for null, got %#v", obNull.Settings)
	}
	if _, exists := obNull.Settings["pinnedPeerCertSha256"]; exists {
		t.Fatalf("expected pinnedPeerCertSha256 deleted for null, got %#v", obNull.Settings)
	}

	// 9. Non-string types rejected for security and pin.
	_, _, err = svc.CreateOutbound(ctx, nodemgt.OutboundInput{
		Tag:      "sec-nonstring",
		Protocol: "vless",
		Address:  "198.51.100.9",
		Port:     443,
		Settings: map[string]any{
			"security": true,
		},
	})
	assertBadRequest(t, err, "settings.security must be a string")

	_, _, err = svc.CreateOutbound(ctx, nodemgt.OutboundInput{
		Tag:      "pin-nonstring",
		Protocol: "vless",
		Address:  "198.51.100.9",
		Port:     443,
		Settings: map[string]any{
			"pinned_peer_cert_sha256": 12345,
		},
	})
	assertBadRequest(t, err, "pinned_peer_cert_sha256 must be a string")

	// 10. ProbeOutbound draft carrying invalid pin returns 400.
	_, err = svc.ProbeOutbound(ctx, nodemgt.OutboundProbeRequest{
		NodeUUIDs: []string{"node-pin"},
		Draft: &nodemgt.OutboundInput{
			Tag:      "probe-bad-pin",
			Protocol: "hysteria2",
			Address:  "198.51.100.10",
			Port:     443,
			Settings: map[string]any{
				"pinned_peer_cert_sha256": "invalid-pin",
			},
			Secrets: map[string]any{"password": "pw"},
		},
	})
	assertBadRequest(t, err, "64")
}
