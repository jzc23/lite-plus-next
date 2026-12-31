package sub

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestCompileNaiveAcrossTargets(t *testing.T) {
	nodes := []SubNode{
		{
			Name:      "Naive-H2",
			Protocol:  "naive",
			Server:    "naive.example.com",
			Port:      443,
			Username:  "u123",
			Password:  "secret-h2",
			Transport: "tcp",
			Security:  "tls",
			SNI:       "naive.example.com",
		},
		{
			Name:           "Naive-H3",
			Protocol:       "naive",
			Server:         "naive-h3.example.com",
			Port:           8443,
			Username:       "u123@v2",
			Password:       "secret-h3",
			Transport:      "quic",
			Security:       "tls",
			SNI:            "naive-h3.example.com",
			CongestionCtrl: "bbr",
		},
	}

	// 1. Mihomo / FlClash Concord
	mihomoOut := CompileTarget(TargetMihomo, nodes, "alice")
	if mihomoOut.NodeCount != 2 {
		t.Fatalf("mihomo expected 2 nodes, got %d (warnings=%v)", mihomoOut.NodeCount, mihomoOut.Warnings)
	}
	for _, want := range []string{
		`type: naive`,
		`username: "u123"`,
		`password: "secret-h2"`,
		`udp-over-tcp: true`,
		`quic: true`,
		`quic-congestion-control: "bbr"`,
	} {
		if !strings.Contains(mihomoOut.Body, want) {
			t.Fatalf("mihomo output missing %q:\n%s", want, mihomoOut.Body)
		}
	}

	// 2. sing-box JSON
	sbOut := CompileTarget(TargetSingBox, nodes, "alice")
	if sbOut.NodeCount != 2 {
		t.Fatalf("sing-box expected 2 nodes, got %d", sbOut.NodeCount)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(sbOut.Body), &doc); err != nil {
		t.Fatalf("unmarshal sing-box json: %v", err)
	}
	obs := doc["outbounds"].([]any)
	foundH2, foundH3 := false, false
	for _, raw := range obs {
		ob := raw.(map[string]any)
		if ob["type"] != "naive" {
			continue
		}
		if ob["tag"] == "Naive-H2" {
			foundH2 = true
			if ob["username"] != "u123" || ob["password"] != "secret-h2" || ob["quic"] != nil {
				t.Fatalf("unexpected Naive-H2 outbound: %#v", ob)
			}
		}
		if ob["tag"] == "Naive-H3" {
			foundH3 = true
			if ob["username"] != "u123@v2" || ob["quic"] != true || ob["quic_congestion_control"] != "bbr" {
				t.Fatalf("unexpected Naive-H3 outbound: %#v", ob)
			}
		}
	}
	if !foundH2 || !foundH3 {
		t.Fatalf("expected both Naive-H2 and Naive-H3 in sing-box output")
	}

	// 3. V2Ray / Share URI Base64
	v2Out := CompileTarget(TargetV2Ray, nodes, "alice")
	if v2Out.NodeCount != 2 {
		t.Fatalf("v2ray expected 2 nodes, got %d", v2Out.NodeCount)
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(v2Out.Body))
	if err != nil {
		t.Fatalf("decode v2ray base64: %v", err)
	}
	lines := string(decoded)
	if !strings.Contains(lines, "naive+https://u123:secret-h2@naive.example.com:443?padding=1#Naive-H2") ||
		!strings.Contains(lines, "naive+quic://u123%40v2:secret-h3@naive-h3.example.com:8443?padding=1#Naive-H3") {
		t.Fatalf("unexpected naive share URIs:\n%s", lines)
	}

	// 4. Incompatible targets must filter naive cleanly with warnings
	for _, tgt := range []string{TargetClash, TargetSurge, TargetSurgeMac, TargetStash, TargetLoon} {
		out := CompileTarget(tgt, nodes, "alice")
		if out.NodeCount != 0 || len(out.Warnings) < 2 {
			t.Fatalf("target %s: expected 0 nodes and >=2 warnings, got count=%d warnings=%v", tgt, out.NodeCount, out.Warnings)
		}
	}
}
