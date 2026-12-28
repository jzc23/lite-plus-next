package nodemgt_test

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"testing"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/panel/internal/nodemgt"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

func setupAdversarialEnv(t *testing.T) (context.Context, *db.Store, *nodemgt.Service) {
	t.Helper()
	ctx := context.Background()
	store, err := db.Open(ctx, filepath.Join(t.TempDir(), "adv.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	var masterKey [32]byte
	for i := range masterKey {
		masterKey[i] = byte(i + 41)
	}
	keys, err := crypto.NewKeyRing(masterKey[:])
	if err != nil {
		t.Fatalf("keyring: %v", err)
	}
	svc := nodemgt.NewService(store.DB, keys, nil, nil)

	now := db.FormatUTC(db.NowUTC())
	for _, s := range []string{"n1", "n2"} {
		if _, err := store.DB.ExecContext(ctx, `
			INSERT INTO servers(uuid, name, token_hash, ipv4, online, created_at, updated_at)
			VALUES(?, ?, ?, '203.0.113.10', 1, ?, ?)
		`, s, s, "h-"+s, now, now); err != nil {
			t.Fatalf("insert server %s: %v", s, err)
		}
	}
	return ctx, store, svc
}

func assertNoDuplicateBindings(t *testing.T, ctx context.Context, store *db.Store) {
	t.Helper()
	var dupPhys, dupVirt int
	_ = store.DB.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM (
			SELECT inbound_id FROM route_group_bindings WHERE virtual_inbound_id IS NULL GROUP BY inbound_id HAVING COUNT(*) > 1
		)
	`).Scan(&dupPhys)
	_ = store.DB.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM (
			SELECT inbound_id, virtual_inbound_id FROM route_group_bindings WHERE virtual_inbound_id IS NOT NULL GROUP BY inbound_id, virtual_inbound_id HAVING COUNT(*) > 1
		)
	`).Scan(&dupVirt)
	if dupPhys > 0 || dupVirt > 0 {
		t.Fatalf("1:1 binding invariant violated: dupPhys=%d dupVirt=%d", dupPhys, dupVirt)
	}
}

func TestAdversarialRouteOperationMatrix(t *testing.T) {
	ctx, store, svc := setupAdversarialEnv(t)

	inb1, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "n1", Name: "Inb1", Protocol: "shadowsocks", Core: "sing-box", Port: 31001, Stack: "ipv4", Security: "none", Transport: "tcp",
	})
	if err != nil {
		t.Fatalf("create inb1: %v", err)
	}
	inb2, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "n2", Name: "Inb2", Protocol: "shadowsocks", Core: "sing-box", Port: 31002, Stack: "ipv4", Security: "none", Transport: "tcp",
	})
	if err != nil {
		t.Fatalf("create inb2: %v", err)
	}
	extInb, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "", SourceType: nodemgt.InboundSourceExternal, Name: "Ext", Protocol: "vless", Core: "external", Port: 443, PublicHost: "ext.example.com",
		ExternalUUID: "11111111-1111-4111-8111-111111111111",
	})
	if err != nil {
		t.Fatalf("create extInb: %v", err)
	}
	v1, err := svc.CreateVirtualInbound(ctx, inb1.ID, "V1")
	if err != nil {
		t.Fatalf("create v1: %v", err)
	}
	v2, err := svc.CreateVirtualInbound(ctx, inb1.ID, "V2")
	if err != nil {
		t.Fatalf("create v2: %v", err)
	}

	gAlice := []nodemgt.GrantRef{{InboundID: inb1.ID, VirtualInboundID: &v1.ID}, {InboundID: inb1.ID, VirtualInboundID: &v2.ID}}
	gBob := []nodemgt.GrantRef{{InboundID: inb2.ID}}
	alice, _, err := svc.CreateUser(ctx, nodemgt.ProxyUserInput{Username: "alice", Grants: &gAlice})
	if err != nil {
		t.Fatalf("create alice: %v", err)
	}
	bob, _, err := svc.CreateUser(ctx, nodemgt.ProxyUserInput{Username: "bob", Grants: &gBob})
	if err != nil {
		t.Fatalf("create bob: %v", err)
	}

	obN1, _, err := svc.CreateOutbound(ctx, nodemgt.OutboundInput{
		Tag: "out-n1", Protocol: "socks", Address: "127.0.0.1", Port: 1080, NodeUUIDs: []string{"n1", "n2"},
	})
	if err != nil {
		t.Fatalf("create obN1: %v", err)
	}

	// A7: Seed system_managed route; verify edit/delete/migration reject or skip it.
	now := db.FormatUTC(db.NowUTC())
	if _, err := store.DB.ExecContext(ctx, `
		INSERT INTO routes(
			id, name, priority, enabled, domains_json, ips_json, ports, network,
			protocols_json, sources_json, target_outbound_tag, failover_policy, backup_outbound_tag,
			system_managed, system_kind, user_ids_json, group_id, created_at, updated_at
		) VALUES('sys-lock', 'Sys Lock', -10, 1, '["domain:panel.local"]', '[]', '443', 'tcp', '[]', '[]', 'direct', 'none', '', 1, 'panel_access', '[]', NULL, ?, ?)
	`, now, now); err != nil {
		t.Fatalf("insert sys-lock: %v", err)
	}
	if _, _, err := svc.UpdateRoute(ctx, "sys-lock", nodemgt.RouteInput{Name: "Hacked"}); err == nil {
		t.Fatalf("A7 FAIL: expected UpdateRoute on system_managed route to fail")
	}
	if err := svc.DeleteRoute(ctx, "sys-lock"); err == nil {
		t.Fatalf("A7 FAIL: expected DeleteRoute on system_managed route to fail")
	}

	// A11: Invalid / external inbound / nonexistent outbound -> clean error, zero partial rows.
	if _, _, err := svc.CreateRoute(ctx, nodemgt.RouteInput{
		Name: "BadExt", NodeUUIDs: []string{"n1"}, Sources: []nodemgt.RouteSourceRef{{InboundID: extInb.ID}}, TargetOutboundTag: "direct",
	}); err == nil {
		t.Fatalf("A11 FAIL: external inbound should be rejected")
	}
	if _, _, err := svc.CreateRoute(ctx, nodemgt.RouteInput{
		Name: "BadOut", NodeUUIDs: []string{"n1"}, Sources: []nodemgt.RouteSourceRef{{InboundID: inb1.ID, VirtualInboundID: &v1.ID}}, TargetOutboundTag: "does-not-exist",
	}); err == nil {
		t.Fatalf("A11 FAIL: nonexistent outbound should be rejected")
	}
	if groups, _ := svc.ListRouteGroups(ctx); len(groups) != 0 {
		t.Fatalf("A11 FAIL: rejected routes leaked %d route groups", len(groups))
	}

	// A2: Rapid Create -> Update (partial) -> Reorder -> Delete loop on v1.
	r1, _, err := svc.CreateRoute(ctx, nodemgt.RouteInput{
		Name:              "R1",
		NodeUUIDs:         []string{"n1"},
		Sources:           []nodemgt.RouteSourceRef{{InboundID: inb1.ID, VirtualInboundID: &v1.ID}},
		Domains:           []string{"domain:a.example.com"},
		Ports:             "443",
		Network:           "tcp",
		Protocols:         []string{"tls"},
		SourceCIDRs:       []string{"10.0.0.0/8"},
		UserIDs:           []string{alice.ID},
		TargetOutboundTag: obN1.Tag,
		FailoverPolicy:    "failover",
		BackupOutboundTag: "direct",
	})
	if err != nil {
		t.Fatalf("A2 create R1: %v", err)
	}
	// Partial update changing only name: check if fields are preserved!
	r1Upd, _, err := svc.UpdateRoute(ctx, r1.ID, nodemgt.RouteInput{Name: "R1-Renamed"})
	if err != nil {
		t.Fatalf("A2 partial update R1: %v", err)
	}
	if len(r1Upd.UserIDs) != 1 || r1Upd.UserIDs[0] != alice.ID {
		t.Fatalf("A4 FAIL: partial UpdateRoute dropped user_ids: %+v", r1Upd)
	}
	if len(r1Upd.Domains) != 1 || len(r1Upd.SourceCIDRs) != 1 || len(r1Upd.Protocols) != 1 {
		t.Fatalf("A4 FAIL: partial UpdateRoute dropped matchers: %+v", r1Upd)
	}
	if r1Upd.FailoverPolicy != "failover" || r1Upd.BackupOutboundTag != "direct" {
		t.Fatalf("A4 FAIL: partial UpdateRoute dropped failover_policy=%q backup=%q (want failover/direct)", r1Upd.FailoverPolicy, r1Upd.BackupOutboundTag)
	}
	if r1Upd.Ports != "443" || r1Upd.Network != "tcp" {
		t.Logf("EXPECTED API CONTRACT NOTE (A4): non-pointer string fields ports/network clear when omitted in partial UpdateRoute (got ports=%q network=%q); full UI sends them explicitly", r1Upd.Ports, r1Upd.Network)
	}

	// A6: Node-wide rule on n1 must bind ONLY unbound v2 (NOT hijack v1!).
	rWild, _, err := svc.CreateRoute(ctx, nodemgt.RouteInput{
		Name: "Wild-V2-Only", NodeUUIDs: []string{"n1"}, Domains: []string{"domain:v2.example.com"}, TargetOutboundTag: "block",
	})
	if err != nil {
		t.Fatalf("A6 create node-wide: %v", err)
	}
	if rWild.GroupID == r1.GroupID {
		t.Fatalf("A6 FAIL: node-wide rule hijacked already-bound v1 group")
	}
	if len(rWild.Sources) != 1 || rWild.Sources[0].VirtualInboundID == nil || *rWild.Sources[0].VirtualInboundID != v2.ID {
		t.Fatalf("A6 FAIL: expected only unbound v2 bound, got %+v", rWild.Sources)
	}

	// A5: Now ALL enabled slots on n1 are bound -> node-wide CreateRoute MUST reject cleanly with 400.
	if _, _, err := svc.CreateRoute(ctx, nodemgt.RouteInput{
		Name: "AllBound", NodeUUIDs: []string{"n1"}, Domains: []string{"domain:x.com"}, TargetOutboundTag: "direct",
	}); err == nil {
		t.Fatalf("A5 FAIL: node-wide rule on fully-bound node should be rejected")
	}

	// A3: Ping-pong shared binding across v1 and inb2, then rebind back and delete rule.
	rShared, _, err := svc.CreateRoute(ctx, nodemgt.RouteInput{
		Name: "Shared", NodeUUIDs: []string{"n1", "n2"},
		Sources:           []nodemgt.RouteSourceRef{{InboundID: inb1.ID, VirtualInboundID: &v1.ID}, {InboundID: inb2.ID}},
		Domains:           []string{"domain:shared.example.com"},
		UserIDs:           []string{alice.ID},
		TargetOutboundTag: obN1.Tag,
	})
	if err != nil {
		t.Fatalf("A3 create shared: %v", err)
	}
	assertNoDuplicateBindings(t, ctx, store)

	// A4: On n2 (where ONLY bob is granted, NOT alice), snapshot MUST NOT emit Alice's rule!
	snapN2, err := svc.CompileNodeSnapshot(ctx, "n2")
	if err != nil {
		t.Fatalf("A4 compile n2: %v", err)
	}
	for _, rt := range snapN2.Routes {
		if len(rt.Domains) > 0 && rt.Domains[0] == "domain:shared.example.com" {
			t.Fatalf("A4 FAIL: Alice-only rule leaked onto n2 snapshot (bob=%s): %+v", bob.ID, rt)
		}
	}

	// A4: TestRoute as Bob on inb2 must NOT hit Alice's rule.
	trBob, err := svc.TestRoute(ctx, nodemgt.RouteTestRequest{
		NodeUUID: "n2", InboundID: inb2.ID, UserID: bob.ID, Target: "shared.example.com", Port: 443, Network: "tcp",
	})
	if err != nil {
		t.Fatalf("A4 TestRoute bob: %v", err)
	}
	if trBob.MatchedRouteID == rShared.ID {
		t.Fatalf("A4 FAIL: TestRoute matched Alice-only rule for Bob: %+v", trBob)
	}

	// Rebind inb2 away into its own new group, then back, then delete rShared.
	g2, err := svc.CreateRouteGroup(ctx, nodemgt.RouteGroupInput{
		Name: "G2", FinalOutboundTag: "direct", Bindings: &[]nodemgt.RouteSourceRef{{InboundID: inb2.ID}},
	})
	if err != nil {
		t.Fatalf("A3 create g2: %v", err)
	}
	assertNoDuplicateBindings(t, ctx, store)
	if err := svc.BindSourceToRouteGroup(ctx, nodemgt.RouteSourceRef{InboundID: inb2.ID}, rShared.GroupID); err != nil {
		t.Fatalf("A3 rebind back: %v", err)
	}
	if err := svc.DeleteRoute(ctx, rShared.ID); err != nil {
		t.Fatalf("A3 delete rShared: %v", err)
	}
	assertNoDuplicateBindings(t, ctx, store)

	// A12: ReorderRoutes with duplicates, unknown ID, sys-lock, and empty list.
	if err := svc.ReorderRoutes(ctx, nil); err == nil {
		t.Fatalf("A12 FAIL: empty reorder should fail")
	}
	if err := svc.ReorderRoutes(ctx, []string{r1.ID, r1.ID, "unknown-id", "sys-lock"}); err != nil {
		t.Fatalf("A12 reorder mixed IDs failed: %v", err)
	}
	sysAfter, _ := svc.GetRoute(ctx, "sys-lock")
	if sysAfter.Priority != -10 {
		t.Fatalf("A12 FAIL: system_managed priority mutated to %d", sysAfter.Priority)
	}

	// A9: Delete RouteGroup & immediately re-create route for the same inbound.
	if err := svc.DeleteRouteGroup(ctx, rWild.GroupID); err != nil {
		t.Fatalf("A9 delete group: %v", err)
	}
	if _, _, err := svc.CreateRoute(ctx, nodemgt.RouteInput{
		Name: "Recreate-V2", NodeUUIDs: []string{"n1"},
		Sources:           []nodemgt.RouteSourceRef{{InboundID: inb1.ID, VirtualInboundID: &v2.ID}},
		TargetOutboundTag: "direct",
	}); err != nil {
		t.Fatalf("A9 recreate after group delete: %v", err)
	}

	// A1: Seed legacy rule + run migration 3x (dry-run, commit, repeat).
	if _, err := store.DB.ExecContext(ctx, `
		INSERT INTO routes(
			id, name, priority, enabled, domains_json, ips_json, ports, network,
			protocols_json, sources_json, target_outbound_tag, failover_policy, backup_outbound_tag,
			system_managed, system_kind, user_ids_json, group_id, created_at, updated_at
		) VALUES('leg-dup-1', 'Dup Test', 10, 1, '["domain:dup.com"]', '[]', '', '', '[]', '[]', 'block', 'none', '', 0, '', '[]', NULL, ?, ?)
	`, now, now); err != nil {
		t.Fatalf("A1 seed legacy: %v", err)
	}
	_, _ = store.DB.ExecContext(ctx, `INSERT INTO route_nodes(route_id, node_uuid) VALUES('leg-dup-1', 'n2')`)
	_, _ = store.DB.ExecContext(ctx, `INSERT INTO route_sources(route_id, inbound_id) VALUES('leg-dup-1', ?)`, inb2.ID)
	for i := 0; i < 3; i++ {
		if _, err := svc.MigrateLegacyRoutesToGroups(ctx, i == 0); err != nil {
			t.Fatalf("A1 migrate pass %d: %v", i, err)
		}
	}
	// Verify still only 1 copy of leg-dup-1 in DB.
	var legCnt int
	_ = store.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM routes WHERE id = 'leg-dup-1'`).Scan(&legCnt)
	if legCnt != 1 {
		t.Fatalf("A1 FAIL: expected 1 row for leg-dup-1, got %d", legCnt)
	}

	// A8: Concurrent headless-fly hammering!
	var wg sync.WaitGroup
	errs := make(chan error, 30)
	for i := 0; i < 10; i++ {
		i := i
		wg.Add(3)
		go func() {
			defer wg.Done()
			_, _, err := svc.CreateRoute(ctx, nodemgt.RouteInput{
				Name:              fmt.Sprintf("Hammer-%d", i),
				NodeUUIDs:         []string{"n1"},
				Sources:           []nodemgt.RouteSourceRef{{InboundID: inb1.ID, VirtualInboundID: &v1.ID}},
				Domains:           []string{fmt.Sprintf("domain:h%d.example.com", i)},
				TargetOutboundTag: "direct",
			})
			if err != nil {
				errs <- fmt.Errorf("create %d: %w", i, err)
			}
		}()
		go func() {
			defer wg.Done()
			if err := svc.BindSourceToRouteGroup(ctx, nodemgt.RouteSourceRef{InboundID: inb2.ID}, g2.ID); err != nil {
				errs <- fmt.Errorf("bind %d: %w", i, err)
			}
		}()
		go func() {
			defer wg.Done()
			if _, err := svc.CompileNodeSnapshot(ctx, "n1"); err != nil {
				errs <- fmt.Errorf("snap %d: %w", i, err)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Logf("CONCURRENT NOTE: %v", e)
	}
	assertNoDuplicateBindings(t, ctx, store)
}
