package proxy

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xtls/xray-core/common/geodata"
	"google.golang.org/protobuf/proto"

	agentrt "github.com/lite-plus/lite-plus-next/agent/internal/runtime"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

func writeMinimalGeodata(t *testing.T, dir, siteCode, ipCode string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir geodata dir: %v", err)
	}
	siteList := &geodata.GeoSiteList{
		Entry: []*geodata.GeoSite{
			{
				Code: strings.ToUpper(siteCode),
				Domain: []*geodata.Domain{
					{
						Type:  geodata.Domain_Domain,
						Value: "liteplustest.example",
					},
				},
			},
		},
	}
	siteBytes, err := proto.Marshal(siteList)
	if err != nil {
		t.Fatalf("marshal GeoSiteList: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "geosite.dat"), siteBytes, 0o644); err != nil {
		t.Fatalf("write geosite.dat: %v", err)
	}

	ipList := &geodata.GeoIPList{
		Entry: []*geodata.GeoIP{
			{
				Code: strings.ToUpper(ipCode),
				Cidr: []*geodata.CIDR{
					{
						Ip:     net.ParseIP("203.0.113.0").To4(),
						Prefix: 24,
					},
				},
			},
		},
	}
	ipBytes, err := proto.Marshal(ipList)
	if err != nil {
		t.Fatalf("marshal GeoIPList: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "geoip.dat"), ipBytes, 0o644); err != nil {
		t.Fatalf("write geoip.dat: %v", err)
	}
}

func makeXrayGeodataPayload(port int, siteTag, ipTag string) wsproto.ProxyConfigApplyPayload {
	return wsproto.ProxyConfigApplyPayload{
		Revision:  1,
		DialStack: "ipv4",
		Inbounds: []wsproto.ProxyInboundSpec{
			{
				ID:        "inb-geodata",
				Tag:       "inb-geodata",
				Core:      CoreXray,
				Protocol:  "vless",
				Listen:    "127.0.0.1",
				Stack:     "ipv4",
				Port:      port,
				Transport: "tcp",
				Security:  "none",
				Credentials: []wsproto.ExplicitCredential{
					{UserID: "u1", AuthUser: "u1", UUID: "11111111-1111-4111-8111-111111111111"},
				},
			},
		},
		Routes: []wsproto.ProxyRouteSpec{
			{
				ID:          "rt-geodata",
				Priority:    100,
				InboundTags: []string{"inb-geodata"},
				Domains:     []string{"geosite:" + siteTag},
				IPs:         []string{"geoip:" + ipTag},
				OutboundTag: "direct",
			},
		},
	}
}

func unsetEnv(t *testing.T, key string) {
	t.Helper()
	prev, had := os.LookupEnv(key)
	if err := os.Unsetenv(key); err != nil {
		t.Fatalf("unsetenv %s: %v", key, err)
	}
	t.Cleanup(func() {
		if had {
			_ = os.Setenv(key, prev)
		} else {
			_ = os.Unsetenv(key)
		}
	})
}

func TestXrayAssetLocationEnv(t *testing.T) {
	t.Run("SetsXRAYLocationAssetFromGeodataDir", func(t *testing.T) {
		unsetEnv(t, "XRAY_LOCATION_ASSET")
		unsetEnv(t, "xray.location.asset")

		layout := agentrt.NewLayout(t.TempDir())
		if err := layout.EnsureDirs(); err != nil {
			t.Fatalf("EnsureDirs: %v", err)
		}
		writeMinimalGeodata(t, layout.GeodataDir(), "liteplustestonly", "liteplustestonly")

		mgr := NewManager(ManagerConfig{Layout: layout})
		defer mgr.Stop(context.Background())

		port := reserveFreeTCPPort(t)
		_, err := mgr.ApplyConfig(context.Background(), makeXrayGeodataPayload(port, "liteplustestonly", "liteplustestonly"))
		if err != nil {
			t.Fatalf("ApplyConfig with geosite/geoip rules failed: %v", err)
		}
		if got := os.Getenv("XRAY_LOCATION_ASSET"); got != layout.GeodataDir() {
			t.Fatalf("expected XRAY_LOCATION_ASSET=%q, got %q", layout.GeodataDir(), got)
		}
	})

	t.Run("PreservesExplicitXRAYLocationAsset", func(t *testing.T) {
		customDir := t.TempDir()
		writeMinimalGeodata(t, customDir, "liteplustestcustom", "liteplustestcustom")

		unsetEnv(t, "xray.location.asset")
		t.Setenv("XRAY_LOCATION_ASSET", customDir)

		layout := agentrt.NewLayout(t.TempDir())
		if err := layout.EnsureDirs(); err != nil {
			t.Fatalf("EnsureDirs: %v", err)
		}

		mgr := NewManager(ManagerConfig{Layout: layout})
		defer mgr.Stop(context.Background())

		port := reserveFreeTCPPort(t)
		_, err := mgr.ApplyConfig(context.Background(), makeXrayGeodataPayload(port, "liteplustestcustom", "liteplustestcustom"))
		if err != nil {
			t.Fatalf("ApplyConfig with explicit XRAY_LOCATION_ASSET failed: %v", err)
		}
		if got := os.Getenv("XRAY_LOCATION_ASSET"); got != customDir {
			t.Fatalf("expected explicit XRAY_LOCATION_ASSET=%q preserved, got %q", customDir, got)
		}
	})

	t.Run("NewManagerWiresInjectedXrayRunnerGeodataDir", func(t *testing.T) {
		unsetEnv(t, "XRAY_LOCATION_ASSET")
		unsetEnv(t, "xray.location.asset")

		layout := agentrt.NewLayout(t.TempDir())
		if err := layout.EnsureDirs(); err != nil {
			t.Fatalf("EnsureDirs: %v", err)
		}
		writeMinimalGeodata(t, layout.GeodataDir(), "liteplustestinjected", "liteplustestinjected")

		xr := NewXrayRunner(nil)
		mgr := NewManager(ManagerConfig{
			Layout:     layout,
			XrayRunner: xr,
		})
		defer mgr.Stop(context.Background())

		port := reserveFreeTCPPort(t)
		_, err := mgr.ApplyConfig(context.Background(), makeXrayGeodataPayload(port, "liteplustestinjected", "liteplustestinjected"))
		if err != nil {
			t.Fatalf("ApplyConfig with injected XrayRunner failed: %v", err)
		}
		if got := os.Getenv("XRAY_LOCATION_ASSET"); got != layout.GeodataDir() {
			t.Fatalf("expected XRAY_LOCATION_ASSET=%q, got %q", layout.GeodataDir(), got)
		}
	})

	t.Run("OverridesEmptyXrayLocationAssetEnv", func(t *testing.T) {
		t.Setenv("xray.location.asset", "")
		t.Setenv("XRAY_LOCATION_ASSET", "")

		layout := agentrt.NewLayout(t.TempDir())
		if err := layout.EnsureDirs(); err != nil {
			t.Fatalf("EnsureDirs: %v", err)
		}
		writeMinimalGeodata(t, layout.GeodataDir(), "liteplustestempty", "liteplustestempty")

		mgr := NewManager(ManagerConfig{Layout: layout})
		defer mgr.Stop(context.Background())

		port := reserveFreeTCPPort(t)
		_, err := mgr.ApplyConfig(context.Background(), makeXrayGeodataPayload(port, "liteplustestempty", "liteplustestempty"))
		if err != nil {
			t.Fatalf("ApplyConfig with empty xray.location.asset failed: %v", err)
		}
		if got := os.Getenv("XRAY_LOCATION_ASSET"); got != layout.GeodataDir() {
			t.Fatalf("expected XRAY_LOCATION_ASSET=%q, got %q", layout.GeodataDir(), got)
		}
		if v, found := os.LookupEnv("xray.location.asset"); found {
			t.Fatalf("expected empty xray.location.asset to be unset, got %q", v)
		}
	})
}
