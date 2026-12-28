package sub

import (
	"encoding/json"
	"testing"
)

func TestBuildSingBoxOutboundHysteria2Obfs(t *testing.T) {
	t.Run("explicit salamander obfs", func(t *testing.T) {
		nodes := []SubNode{
			{
				Name:         "hy2-obfs",
				Protocol:     "hysteria2",
				Server:       "hy2.example.com",
				Port:         443,
				Password:     "secretpw",
				Security:     "tls",
				SNI:          "hy2.example.com",
				ObfsType:     "salamander",
				ObfsPassword: "obfs-password-123",
			},
		}

		ob := findSingBoxOutbound(t, CompileTarget(TargetSingBox, nodes, "alice").Body, "hy2-obfs")
		obfs, ok := ob["obfs"].(map[string]any)
		if !ok {
			t.Fatalf("expected obfs object in sing-box hysteria2 outbound, got: %#v", ob)
		}
		if obfs["type"] != "salamander" || obfs["password"] != "obfs-password-123" {
			t.Fatalf("unexpected obfs object: %#v", obfs)
		}
	})

	t.Run("empty obfs type defaults to salamander when password is set", func(t *testing.T) {
		nodes := []SubNode{
			{
				Name:         "hy2-obfs-default",
				Protocol:     "hysteria2",
				Server:       "hy2.example.com",
				Port:         443,
				Password:     "secretpw",
				Security:     "tls",
				SNI:          "hy2.example.com",
				ObfsPassword: "obfs-password-456",
			},
		}

		ob := findSingBoxOutbound(t, CompileTarget(TargetSingBox, nodes, "alice").Body, "hy2-obfs-default")
		obfs, ok := ob["obfs"].(map[string]any)
		if !ok {
			t.Fatalf("expected obfs object when obfs password is set, got: %#v", ob)
		}
		if obfs["type"] != "salamander" || obfs["password"] != "obfs-password-456" {
			t.Fatalf("unexpected obfs object: %#v", obfs)
		}
	})

	t.Run("omits obfs when password is empty or whitespace", func(t *testing.T) {
		nodes := []SubNode{
			{
				Name:     "hy2-no-obfs",
				Protocol: "hysteria2",
				Server:   "hy2.example.com",
				Port:     443,
				Password: "secretpw",
				Security: "tls",
				SNI:      "hy2.example.com",
			},
			{
				Name:         "hy2-type-only",
				Protocol:     "hysteria2",
				Server:       "hy2.example.com",
				Port:         443,
				Password:     "secretpw",
				Security:     "tls",
				SNI:          "hy2.example.com",
				ObfsType:     "salamander",
				ObfsPassword: "   ",
			},
		}

		body := CompileTarget(TargetSingBox, nodes, "alice").Body
		for _, tag := range []string{"hy2-no-obfs", "hy2-type-only"} {
			ob := findSingBoxOutbound(t, body, tag)
			if _, exists := ob["obfs"]; exists {
				t.Fatalf("expected no obfs field for %s, got: %#v", tag, ob["obfs"])
			}
		}
	})

	t.Run("obfs coexists with port hopping", func(t *testing.T) {
		nodes := []SubNode{
			{
				Name:             "hy2-obfs-hop",
				Protocol:         "hysteria2",
				Server:           "hy2.example.com",
				Port:             443,
				Password:         "secretpw",
				Security:         "tls",
				SNI:              "hy2.example.com",
				ObfsType:         "salamander",
				ObfsPassword:     "  hop-obfs-pw  ",
				PortHoppingPorts: "20000-30000",
				HopIntervalSec:   20,
			},
		}

		ob := findSingBoxOutbound(t, CompileTarget(TargetSingBox, nodes, "alice").Body, "hy2-obfs-hop")
		obfs, ok := ob["obfs"].(map[string]any)
		if !ok {
			t.Fatalf("expected obfs object, got: %#v", ob)
		}
		if obfs["type"] != "salamander" || obfs["password"] != "hop-obfs-pw" {
			t.Fatalf("unexpected obfs object: %#v", obfs)
		}
		if ob["hop_interval"] != "20s" {
			t.Fatalf("expected hop_interval=20s, got: %#v", ob["hop_interval"])
		}
		ports, ok := ob["server_ports"].([]any)
		if !ok || len(ports) != 1 || ports[0] != "20000:30000" {
			t.Fatalf("unexpected server_ports: %#v", ob["server_ports"])
		}
	})
}

func findSingBoxOutbound(t *testing.T, rawJSON, tag string) map[string]any {
	t.Helper()
	var doc struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal([]byte(rawJSON), &doc); err != nil {
		t.Fatalf("sing-box invalid JSON: %v\n%s", err, rawJSON)
	}
	for _, ob := range doc.Outbounds {
		if ob["tag"] == tag {
			return ob
		}
	}
	t.Fatalf("sing-box outbound %q not found:\n%s", tag, rawJSON)
	return nil
}
