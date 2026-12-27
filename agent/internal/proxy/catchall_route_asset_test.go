package proxy

import (
	"bytes"
	"os"
	"strings"
	"testing"

	xraycore "github.com/xtls/xray-core/core"
	confserial "github.com/xtls/xray-core/infra/conf/serial"

	agentrt "github.com/lite-plus/lite-plus-next/agent/internal/runtime"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

func TestCompileXrayConditionlessCatchAllRoute(t *testing.T) {
	payload := wsproto.ProxyConfigApplyPayload{
		Revision:  1001,
		DialStack: "dual",
		Inbounds: []wsproto.ProxyInboundSpec{
			{
				ID:        "inb-1",
				Tag:       "inb-1",
				Core:      CoreXray,
				Protocol:  "vless",
				Listen:    "127.0.0.1",
				Stack:     "ipv4",
				Port:      44421,
				Transport: "tcp",
				Security:  "none",
				Credentials: []wsproto.ExplicitCredential{
					{UserID: "u1", AuthUser: "u1", UUID: "11111111-1111-4111-8111-111111111111"},
				},
			},
		},
		Outbounds: []wsproto.ProxyOutboundSpec{
			{
				ID:       "ob-v4",
				Tag:      "direct-v4",
				Protocol: "freedom",
				Settings: map[string]any{"domain_strategy": "UseIPv4"},
			},
		},
		Routes: []wsproto.ProxyRouteSpec{
			{
				ID:             "rt-catchall-v4",
				Priority:       100,
				OutboundTag:    "direct-v4",
				FailoverPolicy: "none",
			},
		},
	}

	raw, ok, err := CompileXrayConfig(payload, CompileOptions{GeodataDir: t.TempDir(), CertsDir: t.TempDir()})
	if err != nil || !ok {
		t.Fatalf("CompileXrayConfig failed: ok=%v err=%v", ok, err)
	}
	if !strings.Contains(string(raw), `"network": "tcp,udp"`) {
		t.Fatalf("expected conditionless Xray route to synthesize network tcp,udp, got:\n%s", string(raw))
	}

	pbCfg, err := confserial.LoadJSONConfig(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("xray LoadJSONConfig rejected catch-all route: %v\n%s", err, string(raw))
	}
	inst, err := xraycore.New(pbCfg)
	if err != nil {
		t.Fatalf("xraycore.New rejected catch-all route: %v\n%s", err, string(raw))
	}
	_ = inst.Close()
}

func TestNewManagerSetsXrayLocationAssetWhenUnset(t *testing.T) {
	t.Setenv("XRAY_LOCATION_ASSET", "")
	layout := agentrt.NewLayout(t.TempDir())
	_ = NewManager(ManagerConfig{Layout: layout})
	if got := os.Getenv("XRAY_LOCATION_ASSET"); got != layout.GeodataDir() {
		t.Fatalf("expected XRAY_LOCATION_ASSET=%q, got %q", layout.GeodataDir(), got)
	}
}
