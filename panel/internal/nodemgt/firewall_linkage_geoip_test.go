package nodemgt_test

import (
	"context"
	"testing"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/nodemgt"
)

func TestInboundGeoIPFirewallApplyDoesNotDeadlockSingleConnSQLite(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	store, _, hub, _, svc := setupTestEnv(t)
	sqlDB := store.DB
	sqlDB.SetMaxOpenConns(1)

	// Mark node-relay as supporting nftables GeoIP sets and seed a geoip_srs manifest entry.
	if _, err := sqlDB.ExecContext(ctx, `
		UPDATE servers
		SET online = 1,
		    capabilities_json = '{"remote_protocol":2,"firewall":true,"firewall_version":2,"firewall_geoip":true}'
		WHERE uuid = 'node-relay'
	`); err != nil {
		t.Fatalf("update server caps: %v", err)
	}
	if _, err := sqlDB.ExecContext(ctx, `
		INSERT INTO system_settings (key, value, updated_at)
		VALUES ('geodata_manifest', '{"built_at":"2027-01-01T00:00:00Z","assets":[{"kind":"geoip_srs","code":"cn","url":"https://cdn.jsdelivr.net/gh/xiaoyonghaoe/geo-rules@release/srs/geoip/cn.srs","sha256":"deadbeef"}]}', '2027-01-01T00:00:00Z')
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
	`); err != nil {
		t.Fatalf("seed geodata_manifest: %v", err)
	}

	fwPublic := false
	geoRules := []nodemgt.FirewallGeoRule{{Mode: "include", Code: "cn"}}
	start := time.Now()
	inb, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID:         "node-relay",
		Name:             "vless-geoip-cn",
		Protocol:         "vless",
		Core:             "sing-box",
		Port:             20443,
		Stack:            "ipv4",
		Transport:        "tcp",
		Security:         "none",
		FirewallPublic:   &fwPublic,
		FirewallGeoRules: &geoRules,
	})
	if err != nil {
		t.Fatalf("CreateInbound with GeoIP firewall rule failed: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("CreateInbound with GeoIP firewall took too long (%v); possible SQLite lock contention", elapsed)
	}
	if len(inb.FirewallGeoRules) != 1 || inb.FirewallGeoRules[0].Code != "cn" {
		t.Fatalf("expected saved geo rule cn, got %+v", inb.FirewallGeoRules)
	}

	payload, ok := lastFirewallApplyForNode(t, hub, "node-relay")
	if !ok {
		t.Fatal("expected firewall.apply frame pushed to online node-relay")
	}
	if len(payload.GeoAssets) != 1 || payload.GeoAssets[0].Code != "cn" {
		t.Fatalf("expected geoip_srs asset for cn in firewall.apply payload, got %+v", payload.GeoAssets)
	}
}
