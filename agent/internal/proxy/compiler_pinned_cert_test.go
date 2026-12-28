package proxy

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
	xraycore "github.com/xtls/xray-core/core"
	confserial "github.com/xtls/xray-core/infra/conf/serial"

	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

const testPinnedCertSHA256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
const testPinnedCertSHA256Colon = "01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF"

func validateSingleXrayOutbound(t *testing.T, obMap map[string]any) {
	t.Helper()
	cfg := map[string]any{
		"log":       map[string]any{"loglevel": "none"},
		"outbounds": []map[string]any{obMap},
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal xray config: %v", err)
	}
	pb, err := confserial.LoadJSONConfig(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("xray LoadJSONConfig failed: %v\nconfig=%s", err, raw)
	}
	inst, err := xraycore.New(pb)
	if err != nil {
		t.Fatalf("xraycore.New failed: %v\nconfig=%s", err, raw)
	}
	_ = inst.Close()
}

func TestCompileXrayShadowsocksTLSWithPinnedCert(t *testing.T) {
	// security=none + pin should still promote to TLS, emit pinnedPeerCertSha256, and omit allowInsecure.
	ob := wsproto.ProxyOutboundSpec{
		Tag:      "ss-tls-pin",
		Protocol: "shadowsocks",
		Address:  "198.51.100.10",
		Port:     8443,
		Settings: map[string]any{
			"method":                  "2022-blake3-aes-128-gcm",
			"password":                "AAAAAAAAAAAAAAAAAAAAAA==",
			"security":                "none",
			"sni":                     "ss.example.com",
			"pinned_peer_cert_sha256": testPinnedCertSHA256Colon,
			"insecure":                true,
		},
	}
	if !IsXrayOnlyOutbound(ob) {
		t.Fatalf("expected ss+pin outbound to be xray-only")
	}
	m, err := CompileXrayOutbound(ob, "prefer_ipv4")
	if err != nil {
		t.Fatalf("CompileXrayOutbound: %v", err)
	}
	ss, ok := m["streamSettings"].(map[string]any)
	if !ok {
		t.Fatalf("expected streamSettings for ss+tls+pin, got %#v", m)
	}
	if ss["security"] != "tls" {
		t.Fatalf("expected security=tls, got %#v", ss["security"])
	}
	tlsCfg, ok := ss["tlsSettings"].(map[string]any)
	if !ok {
		t.Fatalf("expected tlsSettings, got %#v", ss)
	}
	if tlsCfg["pinnedPeerCertSha256"] != testPinnedCertSHA256 {
		t.Fatalf("expected normalized pin %q, got %#v", testPinnedCertSHA256, tlsCfg["pinnedPeerCertSha256"])
	}
	if _, hasAllow := tlsCfg["allowInsecure"]; hasAllow {
		t.Fatalf("allowInsecure must NOT be emitted in xray tlsSettings: %#v", tlsCfg)
	}
	validateSingleXrayOutbound(t, m)

	// Also verify explicit security=tls without pin routes to xray and emits streamSettings.
	obNoPin := wsproto.ProxyOutboundSpec{
		Tag:      "ss-tls",
		Protocol: "shadowsocks",
		Address:  "198.51.100.10",
		Port:     8443,
		Settings: map[string]any{
			"method":   "2022-blake3-aes-128-gcm",
			"password": "AAAAAAAAAAAAAAAAAAAAAA==",
			"security": "tls",
			"sni":      "ss.example.com",
		},
	}
	if !IsXrayOnlyOutbound(obNoPin) {
		t.Fatalf("expected ss+tls outbound to be xray-only")
	}
	m2, err := CompileXrayOutbound(obNoPin, "prefer_ipv4")
	if err != nil {
		t.Fatalf("CompileXrayOutbound ss-tls: %v", err)
	}
	ss2, ok := m2["streamSettings"].(map[string]any)
	if !ok || ss2["security"] != "tls" {
		t.Fatalf("expected streamSettings with security=tls, got %#v", m2)
	}
	validateSingleXrayOutbound(t, m2)
}

func TestCompileXrayShadowsocksPlainHasNoStreamSettings(t *testing.T) {
	ob := wsproto.ProxyOutboundSpec{
		Tag:      "ss-plain",
		Protocol: "shadowsocks",
		Address:  "198.51.100.11",
		Port:     8388,
		Settings: map[string]any{
			"method":   "2022-blake3-aes-128-gcm",
			"password": "AAAAAAAAAAAAAAAAAAAAAA==",
			"security": "none",
		},
	}
	if IsXrayOnlyOutbound(ob) {
		t.Fatalf("plain shadowsocks must NOT be xray-only")
	}
	m, err := CompileXrayOutbound(ob, "prefer_ipv4")
	if err != nil {
		t.Fatalf("CompileXrayOutbound: %v", err)
	}
	if _, hasSS := m["streamSettings"]; hasSS {
		t.Fatalf("expected plain shadowsocks to omit streamSettings, got %#v", m["streamSettings"])
	}
}

func TestCompileXrayHysteria2PinnedCertNoAllowInsecure(t *testing.T) {
	ob := wsproto.ProxyOutboundSpec{
		Tag:      "hy2-pin",
		Protocol: "hysteria2",
		Address:  "198.51.100.12",
		Port:     443,
		Settings: map[string]any{
			"password":             "hy2-pass",
			"sni":                  "hy2.example.com",
			"insecure":             true,
			"pinnedPeerCertSha256": testPinnedCertSHA256Colon,
		},
	}
	if !IsXrayOnlyOutbound(ob) {
		t.Fatalf("expected hysteria2+pin to be xray-only")
	}
	m, err := CompileXrayOutbound(ob, "prefer_ipv4")
	if err != nil {
		t.Fatalf("CompileXrayOutbound: %v", err)
	}
	ss := m["streamSettings"].(map[string]any)
	tlsCfg := ss["tlsSettings"].(map[string]any)
	if _, hasAllow := tlsCfg["allowInsecure"]; hasAllow {
		t.Fatalf("hysteria2 tlsSettings must NOT contain allowInsecure: %#v", tlsCfg)
	}
	if tlsCfg["pinnedPeerCertSha256"] != testPinnedCertSHA256 {
		t.Fatalf("expected pin %q, got %#v", testPinnedCertSHA256, tlsCfg["pinnedPeerCertSha256"])
	}
	validateSingleXrayOutbound(t, m)
}

func TestCompileXrayVlessTLSPinnedCertNoAllowInsecure(t *testing.T) {
	ob := wsproto.ProxyOutboundSpec{
		Tag:      "vless-pin",
		Protocol: "vless",
		Address:  "198.51.100.13",
		Port:     443,
		Settings: map[string]any{
			"uuid":                    "11111111-1111-4111-8111-111111111111",
			"security":                "none",
			"sni":                     "vless.example.com",
			"insecure":                true,
			"pinned_peer_cert_sha256": testPinnedCertSHA256,
		},
	}
	m, err := CompileXrayOutbound(ob, "prefer_ipv4")
	if err != nil {
		t.Fatalf("CompileXrayOutbound: %v", err)
	}
	ss := m["streamSettings"].(map[string]any)
	if ss["security"] != "tls" {
		t.Fatalf("expected security=none with pin to promote to tls, got %#v", ss["security"])
	}
	tlsCfg := ss["tlsSettings"].(map[string]any)
	if _, hasAllow := tlsCfg["allowInsecure"]; hasAllow {
		t.Fatalf("vless tlsSettings must NOT contain allowInsecure: %#v", tlsCfg)
	}
	if tlsCfg["pinnedPeerCertSha256"] != testPinnedCertSHA256 {
		t.Fatalf("expected pin %q, got %#v", testPinnedCertSHA256, tlsCfg["pinnedPeerCertSha256"])
	}
	validateSingleXrayOutbound(t, m)
}

func TestCompileXrayHTTPPinnedCertNoAllowInsecure(t *testing.T) {
	ob := wsproto.ProxyOutboundSpec{
		Tag:      "http-pin",
		Protocol: "http",
		Address:  "198.51.100.14",
		Port:     8443,
		Settings: map[string]any{
			"username":                "alice",
			"password":                "secret",
			"security":                "",
			"insecure":                true,
			"pinned_peer_cert_sha256": testPinnedCertSHA256,
		},
	}
	if !IsXrayOnlyOutbound(ob) {
		t.Fatalf("expected http+pin to be xray-only")
	}
	m, err := CompileXrayOutbound(ob, "prefer_ipv4")
	if err != nil {
		t.Fatalf("CompileXrayOutbound: %v", err)
	}
	ss, ok := m["streamSettings"].(map[string]any)
	if !ok {
		t.Fatalf("expected streamSettings for http+pin, got %#v", m)
	}
	if ss["security"] != "tls" {
		t.Fatalf("expected security=tls, got %#v", ss["security"])
	}
	tlsCfg := ss["tlsSettings"].(map[string]any)
	if _, hasAllow := tlsCfg["allowInsecure"]; hasAllow {
		t.Fatalf("http tlsSettings must NOT contain allowInsecure: %#v", tlsCfg)
	}
	if tlsCfg["pinnedPeerCertSha256"] != testPinnedCertSHA256 {
		t.Fatalf("expected pin %q, got %#v", testPinnedCertSHA256, tlsCfg["pinnedPeerCertSha256"])
	}
	validateSingleXrayOutbound(t, m)
}

func TestPlanCrossCoreBridgesPinnedHysteria2FromSingBoxInbound(t *testing.T) {
	payload := wsproto.ProxyConfigApplyPayload{
		DialStack: "prefer_ipv4",
		Inbounds: []wsproto.ProxyInboundSpec{
			{
				ID:        "sb-in",
				Tag:       "sb-in",
				Core:      CoreSingBox,
				Protocol:  "vless",
				Listen:    "127.0.0.1",
				Stack:     "ipv4",
				Port:      18444,
				Transport: "tcp",
				Security:  "none",
				Credentials: []wsproto.ExplicitCredential{
					{UserID: "u1", AuthUser: "u1", UUID: "11111111-1111-4111-8111-111111111111"},
				},
			},
		},
		Outbounds: []wsproto.ProxyOutboundSpec{
			{
				ID:       "hy2-pin",
				Tag:      "hy2-pin",
				Protocol: "hysteria2",
				Address:  "198.51.100.12",
				Port:     443,
				Settings: map[string]any{
					"password":                "pw",
					"sni":                     "hy2.example.com",
					"pinned_peer_cert_sha256": testPinnedCertSHA256,
				},
			},
		},
		Routes: []wsproto.ProxyRouteSpec{
			{
				ID:          "r1",
				Priority:    10,
				InboundTags: []string{"sb-in"},
				OutboundTag: "hy2-pin",
			},
		},
	}

	plan, err := PlanCrossCoreBridges(payload)
	if err != nil {
		t.Fatalf("PlanCrossCoreBridges: %v", err)
	}
	if _, ok := plan.SingBoxToXray["hy2-pin"]; !ok {
		t.Fatalf("expected SingBoxToXray bridge for pinned hysteria2, got %+v", plan)
	}
	opts := CompileOptions{BridgePlan: plan}
	singCfg, hasSing, err := CompileSingBoxConfig(payload, opts)
	if err != nil || !hasSing {
		t.Fatalf("CompileSingBoxConfig err=%v hasSing=%v", err, hasSing)
	}
	if _, err := singjson.UnmarshalExtendedContext[option.Options](NewSingBoxContext(t.Context()), singCfg); err != nil {
		t.Fatalf("sing-box config invalid: %v\n%s", err, singCfg)
	}
	xrayCfg, hasXray, err := CompileXrayConfig(payload, opts)
	if err != nil || !hasXray {
		t.Fatalf("CompileXrayConfig err=%v hasXray=%v", err, hasXray)
	}
	if !strings.Contains(string(xrayCfg), testPinnedCertSHA256) {
		t.Fatalf("expected xray config to contain pin, got %s", xrayCfg)
	}
	if strings.Contains(string(xrayCfg), "allowInsecure") {
		t.Fatalf("xray config must not contain allowInsecure: %s", xrayCfg)
	}
}

func TestPlanCrossCoreBridgesShadowsocksTLSFromSingBoxInbound(t *testing.T) {
	payload := wsproto.ProxyConfigApplyPayload{
		DialStack: "prefer_ipv4",
		Inbounds: []wsproto.ProxyInboundSpec{
			{
				ID:        "sb-in",
				Tag:       "sb-in",
				Core:      CoreSingBox,
				Protocol:  "vless",
				Listen:    "127.0.0.1",
				Stack:     "ipv4",
				Port:      18445,
				Transport: "tcp",
				Security:  "none",
				Credentials: []wsproto.ExplicitCredential{
					{UserID: "u1", AuthUser: "u1", UUID: "11111111-1111-4111-8111-111111111111"},
				},
			},
		},
		Outbounds: []wsproto.ProxyOutboundSpec{
			{
				ID:       "ss-tls",
				Tag:      "ss-tls",
				Protocol: "shadowsocks",
				Address:  "198.51.100.15",
				Port:     8443,
				Settings: map[string]any{
					"method":   "2022-blake3-aes-128-gcm",
					"password": "AAAAAAAAAAAAAAAAAAAAAA==",
					"security": "tls",
					"sni":      "ss.example.com",
				},
			},
		},
		Routes: []wsproto.ProxyRouteSpec{
			{
				ID:          "r1",
				Priority:    10,
				InboundTags: []string{"sb-in"},
				OutboundTag: "ss-tls",
			},
		},
	}

	plan, err := PlanCrossCoreBridges(payload)
	if err != nil {
		t.Fatalf("PlanCrossCoreBridges: %v", err)
	}
	if _, ok := plan.SingBoxToXray["ss-tls"]; !ok {
		t.Fatalf("expected SingBoxToXray bridge for shadowsocks+tls, got %+v", plan)
	}
}

func TestPinnedTuicAnyTLSNotXrayOnly(t *testing.T) {
	for _, proto := range []string{"tuic", "anytls"} {
		ob := wsproto.ProxyOutboundSpec{
			Tag:      proto + "-pin",
			Protocol: proto,
			Address:  "198.51.100.20",
			Port:     443,
			Settings: map[string]any{
				"uuid":                    "11111111-1111-4111-8111-111111111111",
				"password":                "pw",
				"pinned_peer_cert_sha256": testPinnedCertSHA256,
			},
		}
		if IsXrayOnlyOutbound(ob) {
			t.Fatalf("expected %s with pin NOT to be xray-only", proto)
		}
	}
}
