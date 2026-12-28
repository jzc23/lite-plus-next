package sub_test

import (
	"strings"
	"testing"

	"github.com/lite-plus/lite-plus-next/panel/internal/sub"
)

func TestCompileMihomoIncludesVlessXHTTP(t *testing.T) {
	nodes := []sub.SubNode{
		{
			Name:             "VLESS-XHTTP-Reality",
			Protocol:         "vless",
			Server:           "edge.example.com",
			Port:             443,
			UUID:             "11111111-1111-4111-8111-111111111111",
			Transport:        "xhttp",
			Security:         "reality",
			SNI:              "www.apple.com",
			Fingerprint:      "chrome",
			RealityPublicKey: "pubkey-demo",
			RealityShortID:   "abcd1234",
			HTTPPath:         "/xh-path",
			HTTPHost:         "xh.example.com",
			HTTPMode:         "packet-up",
		},
	}

	out := sub.CompileTarget(sub.TargetMihomo, nodes, "test")
	if out.NodeCount != 1 {
		t.Fatalf("expected NodeCount=1, got %d (warnings=%v)", out.NodeCount, out.Warnings)
	}
	if len(out.Warnings) != 0 {
		t.Fatalf("expected no warnings, got %v", out.Warnings)
	}
	for _, want := range []string{
		"network: xhttp",
		"xhttp-opts:",
		`path: "/xh-path"`,
		`host: "xh.example.com"`,
		`mode: "packet-up"`,
		"reality-opts:",
		"      support-x25519mlkem768: true\n",
	} {
		if !strings.Contains(out.Body, want) {
			t.Fatalf("mihomo output missing %q:\n%s", want, out.Body)
		}
	}
}

func TestCompileClashRealityOptsIncludesSupportX25519MLKEM768(t *testing.T) {
	nodes := []sub.SubNode{
		{
			Name:             "VLESS-TCP-Reality",
			Protocol:         "vless",
			Server:           "edge.example.com",
			Port:             443,
			UUID:             "11111111-1111-4111-8111-111111111111",
			Transport:        "tcp",
			Security:         "reality",
			Flow:             "xtls-rprx-vision",
			SNI:              "www.apple.com",
			Fingerprint:      "chrome",
			RealityPublicKey: "pubkey-vless",
			RealityShortID:   "abcd1234",
		},
		{
			Name:             "AnyTLS-Reality",
			Protocol:         "anytls",
			Server:           "edge.example.com",
			Port:             8443,
			Password:         "pw-anytls",
			Transport:        "tcp",
			Security:         "reality",
			SNI:              "www.apple.com",
			Fingerprint:      "chrome",
			RealityPublicKey: "pubkey-anytls",
		},
	}

	out := sub.CompileTarget(sub.TargetMihomo, nodes, "test")
	if out.NodeCount != 2 {
		t.Fatalf("expected NodeCount=2, got %d (warnings=%v)", out.NodeCount, out.Warnings)
	}
	if got := strings.Count(out.Body, "      support-x25519mlkem768: true\n"); got != 2 {
		t.Fatalf("expected 2 support-x25519mlkem768: true entries, got %d:\n%s", got, out.Body)
	}
	if got := strings.Count(out.Body, "    reality-opts:\n"); got != 2 {
		t.Fatalf("expected 2 reality-opts blocks, got %d:\n%s", got, out.Body)
	}
}

func TestCompileMihomoIncludesVlessSplitHTTP(t *testing.T) {
	nodes := []sub.SubNode{
		{
			Name:      "VLESS-SplitHTTP",
			Protocol:  "vless",
			Server:    "edge.example.com",
			Port:      443,
			UUID:      "22222222-2222-4222-8222-222222222222",
			Transport: "splithttp",
			Security:  "tls",
			SNI:       "edge.example.com",
		},
	}

	out := sub.CompileTarget(sub.TargetMihomo, nodes, "test")
	if out.NodeCount != 1 {
		t.Fatalf("expected NodeCount=1, got %d (warnings=%v)", out.NodeCount, out.Warnings)
	}
	for _, want := range []string{
		"network: xhttp",
		"xhttp-opts:",
		`path: "/"`,
	} {
		if !strings.Contains(out.Body, want) {
			t.Fatalf("mihomo splithttp output missing %q:\n%s", want, out.Body)
		}
	}
	if strings.Contains(out.Body, "      host:") || strings.Contains(out.Body, "      mode:") {
		t.Fatalf("expected empty host/mode to be omitted in xhttp-opts:\n%s", out.Body)
	}

	// Mixed-case protocol with whitespace must match nodeIncompatibleReason/writeClashTransport.
	mixed := sub.CompileTarget(sub.TargetMihomo, []sub.SubNode{
		{
			Name:      "VLESS-UPPER",
			Protocol:  " VLESS ",
			Server:    "edge.example.com",
			Port:      443,
			UUID:      "22222222-2222-4222-8222-222222222222",
			Transport: " XHTTP ",
			Security:  "tls",
		},
	}, "test")
	if mixed.NodeCount != 1 || !strings.Contains(mixed.Body, "type: vless\n") || !strings.Contains(mixed.Body, "network: xhttp\n") {
		t.Fatalf("expected normalized VLESS XHTTP output, got count=%d body:\n%s", mixed.NodeCount, mixed.Body)
	}
}

func TestCompileMihomoFiltersNonVlessXHTTPWithWarning(t *testing.T) {
	protocols := []string{"vmess", "trojan", "shadowsocks"}
	transports := []string{"xhttp", "splithttp"}

	for _, proto := range protocols {
		for _, tr := range transports {
			t.Run(proto+"_"+tr, func(t *testing.T) {
				nodes := []sub.SubNode{
					{
						Name:      proto + "-" + tr,
						Protocol:  proto,
						Server:    "edge.example.com",
						Port:      443,
						UUID:      "33333333-3333-4333-8333-333333333333",
						Password:  "secret",
						Method:    "2022-blake3-aes-128-gcm",
						Transport: tr,
						Security:  "tls",
						SNI:       "edge.example.com",
					},
				}

				out := sub.CompileTarget(sub.TargetMihomo, nodes, "test")
				if out.NodeCount != 0 {
					t.Fatalf("expected NodeCount=0, got %d", out.NodeCount)
				}
				if strings.Contains(out.Body, "network: xhttp") {
					t.Fatalf("expected body not to contain network: xhttp:\n%s", out.Body)
				}
				joined := strings.Join(out.Warnings, "\n")
				if !strings.Contains(joined, "xhttp") || !strings.Contains(joined, "mihomo only supports xhttp transport for vless") {
					t.Fatalf("expected warning mentioning xhttp and reason, got %v", out.Warnings)
				}
			})
		}
	}
}

func TestCompileSingBoxFiltersXHTTPWithWarning(t *testing.T) {
	for _, tr := range []string{"xhttp", "splithttp"} {
		t.Run(tr, func(t *testing.T) {
			nodes := []sub.SubNode{
				{
					Name:      "VLESS-" + tr,
					Protocol:  "vless",
					Server:    "edge.example.com",
					Port:      443,
					UUID:      "44444444-4444-4444-8444-444444444444",
					Transport: tr,
					Security:  "tls",
					SNI:       "edge.example.com",
				},
			}

			out := sub.CompileTarget(sub.TargetSingBox, nodes, "test")
			if out.NodeCount != 0 {
				t.Fatalf("expected NodeCount=0, got %d", out.NodeCount)
			}
			joined := strings.Join(out.Warnings, "\n")
			if !strings.Contains(joined, "xhttp") {
				t.Fatalf("expected sing-box warning mentioning xhttp, got %v", out.Warnings)
			}
		})
	}
}

func TestCompileClassicClashFiltersXHTTP(t *testing.T) {
	for _, tr := range []string{"xhttp", "splithttp"} {
		t.Run(tr, func(t *testing.T) {
			nodes := []sub.SubNode{
				{
					Name:      "VMess-" + tr,
					Protocol:  "vmess",
					Server:    "edge.example.com",
					Port:      443,
					UUID:      "55555555-5555-4555-8555-555555555555",
					Transport: tr,
					Security:  "tls",
					SNI:       "edge.example.com",
				},
			}

			out := sub.CompileTarget(sub.TargetClash, nodes, "test")
			if out.NodeCount != 0 {
				t.Fatalf("expected NodeCount=0, got %d", out.NodeCount)
			}
			if strings.Contains(out.Body, "network: xhttp") {
				t.Fatalf("expected classic clash body not to contain network: xhttp:\n%s", out.Body)
			}
		})
	}
}

func TestCompileOtherTargetsFilterSplitHTTP(t *testing.T) {
	for _, target := range []string{sub.TargetStash, sub.TargetLoon, sub.TargetSurge} {
		t.Run(target, func(t *testing.T) {
			nodes := []sub.SubNode{
				{
					Name:      "VMess-splithttp",
					Protocol:  "vmess",
					Server:    "edge.example.com",
					Port:      443,
					UUID:      "66666666-6666-4666-8666-666666666666",
					Transport: "splithttp",
					Security:  "tls",
					SNI:       "edge.example.com",
				},
			}

			out := sub.CompileTarget(target, nodes, "test")
			if out.NodeCount != 0 {
				t.Fatalf("expected NodeCount=0 for %s, got %d (warnings=%v)", target, out.NodeCount, out.Warnings)
			}
		})
	}
}
