package nodemgt_test

import (
	"testing"

	"github.com/lite-plus/lite-plus-next/panel/internal/nodemgt"
)

const testSharePinHex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
const testSharePinColon = "01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF"

func TestParseShareURIPinSHA256AndPCS(t *testing.T) {
	// hysteria2 with pinSHA256 + insecure=1: sets pin, sets security=tls, deletes insecure.
	hy2, err := nodemgt.ParseShareURI("hysteria2://pw@198.51.100.1:443?sni=hy2.example.com&insecure=1&pinSHA256=" + testSharePinColon + "#HY2")
	if err != nil {
		t.Fatalf("ParseShareURI hy2: %v", err)
	}
	if hy2.Settings["pinned_peer_cert_sha256"] != testSharePinHex {
		t.Fatalf("expected normalized pin %q, got %#v", testSharePinHex, hy2.Settings["pinned_peer_cert_sha256"])
	}
	if hy2.Settings["security"] != "tls" {
		t.Fatalf("expected security=tls, got %#v", hy2.Settings["security"])
	}
	if _, hasInsecure := hy2.Settings["insecure"]; hasInsecure {
		t.Fatalf("expected insecure removed when pinSHA256 is set, got %#v", hy2.Settings)
	}

	// vless with pcs param: sets pin, promotes security=none -> tls, deletes insecure.
	vl, err := nodemgt.ParseShareURI("vless://11111111-1111-4111-8111-111111111111@198.51.100.2:443?security=none&allowInsecure=1&pcs=" + testSharePinHex + "#VL")
	if err != nil {
		t.Fatalf("ParseShareURI vless: %v", err)
	}
	if vl.Settings["pinned_peer_cert_sha256"] != testSharePinHex {
		t.Fatalf("expected pcs mapped to pinned_peer_cert_sha256=%q, got %#v", testSharePinHex, vl.Settings["pinned_peer_cert_sha256"])
	}
	if vl.Settings["security"] != "tls" {
		t.Fatalf("expected security=tls, got %#v", vl.Settings["security"])
	}
	if _, hasInsecure := vl.Settings["insecure"]; hasInsecure {
		t.Fatalf("expected insecure removed when pcs is set, got %#v", vl.Settings)
	}

	// tuic with pinSHA256: still writes pinned_peer_cert_sha256 so save validation rejects explicitly.
	tuic, err := nodemgt.ParseShareURI("tuic://11111111-1111-4111-8111-111111111111:pw@198.51.100.3:443?pinSHA256=" + testSharePinHex + "#TUIC")
	if err != nil {
		t.Fatalf("ParseShareURI tuic: %v", err)
	}
	if tuic.Settings["pinned_peer_cert_sha256"] != testSharePinHex {
		t.Fatalf("expected tuic pin preserved for explicit save validation, got %#v", tuic.Settings)
	}
}

func TestParseShareURIForInboundPreservesInsecureWithPinSHA256(t *testing.T) {
	inb, err := nodemgt.ParseShareURIForInbound("hysteria2://pw@198.51.100.1:443?sni=hy2.example.com&insecure=1&pinSHA256=" + testSharePinHex + "#HY2")
	if err != nil {
		t.Fatalf("ParseShareURIForInbound: %v", err)
	}
	if !inb.Settings.Insecure {
		t.Fatalf("expected Insecure=true preserved when parsing inbound with pinSHA256 (avoid silent double drop)")
	}
}
