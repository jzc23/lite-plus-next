package nodemgt_test

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/panel/internal/nodemgt"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

func TestRouteUnificationCreateUpdateDeleteAndUserIDs(t *testing.T) {
	ctx := context.Background()
	store, err := db.Open(ctx, filepath.Join(t.TempDir(), "unify.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer store.Close()

	var masterKey [32]byte
	for i := range masterKey {
		masterKey[i] = byte(i + 19)
	}
	keys, err := crypto.NewKeyRing(masterKey[:])
	if err != nil {
		t.Fatalf("keyring: %v", err)
	}
	svc := nodemgt.NewService(store.DB, keys, nil, nil)

	now := db.FormatUTC(db.NowUTC())
	for _, s := range []string{"node-a", "node-b"} {
		if _, err := store.DB.ExecContext(ctx, `
			INSERT INTO servers(uuid, name, token_hash, ipv4, online, created_at, updated_at)
			VALUES(?, ?, ?, '203.0.113.1', 1, ?, ?)
		`, s, s, "hash-"+s, now, now); err != nil {
			t.Fatalf("insert server %s: %v", s, err)
		}
	}

	inbA, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "node-a", Name: "InbA", Protocol: "shadowsocks", Core: "sing-box", Port: 20001, Stack: "ipv4", Security: "none", Transport: "tcp",
	})
	if err != nil {
		t.Fatalf("create inbA: %v", err)
	}
	inbB, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "node-b", Name: "InbB", Protocol: "shadowsocks", Core: "sing-box", Port: 20002, Stack: "ipv4", Security: "none", Transport: "tcp",
	})
	if err != nil {
		t.Fatalf("create inbB: %v", err)
	}

	grants := []nodemgt.GrantRef{{InboundID: inbA.ID}, {InboundID: inbB.ID}}
	alice, _, err := svc.CreateUser(ctx, nodemgt.ProxyUserInput{Username: "alice", Grants: &grants})
	if err != nil {
		t.Fatalf("create alice: %v", err)
	}
	bob, _, err := svc.CreateUser(ctx, nodemgt.ProxyUserInput{Username: "bob", Grants: &grants})
	if err != nil {
		t.Fatalf("create bob: %v", err)
	}

	// D1=A + D4=A: CreateRoute with 2 sources shares one RouteGroup and persists user_ids.
	rt, _, err := svc.CreateRoute(ctx, nodemgt.RouteInput{
		Name:              "Alice Block",
		NodeUUIDs:         []string{"node-a", "node-b"},
		Sources:           []nodemgt.RouteSourceRef{{InboundID: inbA.ID}, {InboundID: inbB.ID}},
		Domains:           []string{"domain:ads.example.com"},
		UserIDs:           []string{alice.ID},
		TargetOutboundTag: "block",
	})
	if err != nil {
		t.Fatalf("CreateRoute unified: %v", err)
	}
	if rt.GroupID == "" {
		t.Fatalf("expected unified CreateRoute to write into a RouteGroup, got empty GroupID")
	}

	// ListRoutes returns only group_id IS NULL (so 0 unmigrated orphan routes were created!).
	legacy, err := svc.ListRoutes(ctx, "")
	if err != nil {
		t.Fatalf("ListRoutes: %v", err)
	}
	if len(legacy) != 0 {
		t.Fatalf("expected 0 orphan legacy routes, got %d", len(legacy))
	}

	// Both inbounds share the exact same RouteGroup.
	groups, err := svc.ListRouteGroups(ctx)
	if err != nil || len(groups) != 1 || len(groups[0].Bindings) != 2 {
		t.Fatalf("expected 1 shared RouteGroup with 2 bindings, got %+v (err=%v)", groups, err)
	}
	if len(groups[0].Rules) != 1 || len(groups[0].Rules[0].UserIDs) != 1 || groups[0].Rules[0].UserIDs[0] != alice.ID {
		t.Fatalf("expected user_ids=[%s] preserved on RouteGroup rule, got %+v", alice.ID, groups[0].Rules)
	}

	// Snapshot strictly scopes the RouteGroup rule to Alice, never widening to Bob.
	snap, err := svc.CompileNodeSnapshot(ctx, "node-a")
	if err != nil {
		t.Fatalf("CompileNodeSnapshot: %v", err)
	}
	if len(snap.Routes) < 1 {
		t.Fatalf("expected compiled RouteGroup routes on node-a")
	}
	aliceKey := nodemgt.AuthUserKey(alice.ID, nil)
	bobKey := nodemgt.AuthUserKey(bob.ID, nil)
	rule := snap.Routes[0]
	if len(rule.AuthUsers) != 1 || rule.AuthUsers[0] != aliceKey {
		t.Fatalf("expected user-restricted RouteGroup rule scoped strictly to alice (%s), got %v (bob=%s)", aliceKey, rule.AuthUsers, bobKey)
	}

	// UpdateRoute works cleanly in place on group-backed rule.
	enFalse := false
	updated, _, err := svc.UpdateRoute(ctx, rt.ID, nodemgt.RouteInput{
		Name:    "Alice Block Updated",
		Enabled: &enFalse,
	})
	if err != nil {
		t.Fatalf("UpdateRoute on group-backed rule: %v", err)
	}
	if updated.Enabled || updated.Name != "Alice Block Updated" || updated.GroupID != rt.GroupID {
		t.Fatalf("unexpected updated route: %+v", updated)
	}

	// DeleteRoute deletes only the rule, keeping the RouteGroup and bindings intact.
	if err := svc.DeleteRoute(ctx, rt.ID); err != nil {
		t.Fatalf("DeleteRoute on group-backed rule: %v", err)
	}
	grpAfter, err := svc.GetRouteGroup(ctx, rt.GroupID)
	if err != nil {
		t.Fatalf("expected RouteGroup to remain after deleting rule: %v", err)
	}
	if len(grpAfter.Rules) != 0 || len(grpAfter.Bindings) != 2 {
		t.Fatalf("expected empty rules and 2 preserved bindings, got %+v", grpAfter)
	}

	// D3=A: Node-wide rule on node with unbound inbound expands to unbound slots into a shared RouteGroup.
	inbC, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "node-a", Name: "InbC", Protocol: "shadowsocks", Core: "sing-box", Port: 20003, Stack: "ipv4", Security: "none", Transport: "tcp",
	})
	if err != nil {
		t.Fatalf("create inbC: %v", err)
	}
	wild, _, err := svc.CreateRoute(ctx, nodemgt.RouteInput{
		Name:              "NodeA Unbound Only",
		NodeUUIDs:         []string{"node-a"},
		Domains:           []string{"domain:youtube.com"},
		TargetOutboundTag: "direct",
	})
	if err != nil {
		t.Fatalf("CreateRoute node-wide: %v", err)
	}
	if wild.GroupID == "" || wild.GroupID == rt.GroupID {
		t.Fatalf("expected node-wide rule to bind only unbound InbC in a new group, got %+v", wild)
	}
	if len(wild.Sources) != 1 || wild.Sources[0].InboundID != inbC.ID {
		t.Fatalf("expected only unbound InbC bound, got %+v", wild.Sources)
	}
}

func TestMigrateLegacyRoutesToGroupsIdempotent(t *testing.T) {
	ctx := context.Background()
	store, err := db.Open(ctx, filepath.Join(t.TempDir(), "migrate.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer store.Close()

	var masterKey [32]byte
	for i := range masterKey {
		masterKey[i] = byte(i + 29)
	}
	keys, err := crypto.NewKeyRing(masterKey[:])
	if err != nil {
		t.Fatalf("keyring: %v", err)
	}
	svc := nodemgt.NewService(store.DB, keys, nil, nil)

	now := db.FormatUTC(db.NowUTC())
	if _, err := store.DB.ExecContext(ctx, `
		INSERT INTO servers(uuid, name, token_hash, ipv4, online, created_at, updated_at)
		VALUES('srv1', 'SRV-1', 'h1', '203.0.113.10', 1, ?, ?)
	`, now, now); err != nil {
		t.Fatalf("insert server: %v", err)
	}

	inbBound, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "srv1", Name: "Bound", Protocol: "shadowsocks", Core: "sing-box", Port: 21001, Stack: "ipv4", Security: "none", Transport: "tcp",
	})
	if err != nil {
		t.Fatalf("create bound inbound: %v", err)
	}
	inbFree, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "srv1", Name: "Free", Protocol: "shadowsocks", Core: "sing-box", Port: 21002, Stack: "ipv4", Security: "none", Transport: "tcp",
	})
	if err != nil {
		t.Fatalf("create free inbound: %v", err)
	}

	existingGrp, err := svc.CreateRouteGroup(ctx, nodemgt.RouteGroupInput{
		Name:             "Existing Group",
		FinalOutboundTag: "direct",
		Bindings:         &[]nodemgt.RouteSourceRef{{InboundID: inbBound.ID}},
		Rules:            &[]nodemgt.RouteGroupRuleInput{},
	})
	if err != nil {
		t.Fatalf("create group: %v", err)
	}

	// Seed 3 raw legacy rows directly in DB:
	// 1. system_managed=1 (must be skipped)
	// 2. active legacy rule targeting unbound inbFree (must migrate active)
	// 3. shadowed legacy rule targeting bound inbBound (must merge as enabled=false per D2=A)
	for _, r := range []struct {
		id, name string
		sys      int
		inbID    string
	}{
		{"sys-1", "System Panel", 1, ""},
		{"leg-free", "Free Rule", 0, inbFree.ID},
		{"leg-shadow", "Shadowed Rule", 0, inbBound.ID},
	} {
		if _, err := store.DB.ExecContext(ctx, `
			INSERT INTO routes(
				id, name, priority, enabled, domains_json, ips_json, ports, network,
				protocols_json, sources_json, target_outbound_tag, failover_policy, backup_outbound_tag,
				system_managed, system_kind, user_ids_json, group_id, created_at, updated_at
			) VALUES(?, ?, 10, 1, '["domain:example.com"]', '[]', '', '', '[]', '[]', 'block', 'none', '', ?, '', '[]', NULL, ?, ?)
		`, r.id, r.name, r.sys, now, now); err != nil {
			t.Fatalf("insert route %s: %v", r.id, err)
		}
		if r.inbID != "" {
			_, _ = store.DB.ExecContext(ctx, `INSERT INTO route_nodes(route_id, node_uuid) VALUES(?, 'srv1')`, r.id)
			_, _ = store.DB.ExecContext(ctx, `INSERT INTO route_sources(route_id, inbound_id) VALUES(?, ?)`, r.id, r.inbID)
		}
	}

	// Dry-run must not mutate DB.
	dry, err := svc.MigrateLegacyRoutesToGroups(ctx, true)
	if err != nil {
		t.Fatalf("dry-run migrate: %v", err)
	}
	if dry.Total != 2 || dry.MigratedCount != 1 || dry.ShadowedDisabledCount != 1 {
		t.Fatalf("unexpected dry-run result: %+v", dry)
	}
	stillLegacy, _ := svc.ListRoutes(ctx, "")
	if len(stillLegacy) != 3 {
		t.Fatalf("dry-run mutated DB; expected 3 rows remaining, got %d", len(stillLegacy))
	}

	// Real commit.
	committed, err := svc.MigrateLegacyRoutesToGroups(ctx, false)
	if err != nil {
		t.Fatalf("commit migrate: %v", err)
	}
	if committed.MigratedCount != 1 || committed.ShadowedDisabledCount != 1 || len(committed.CreatedGroups) != 1 {
		t.Fatalf("unexpected commit result: %+v", committed)
	}

	// Only system_managed route remains with group_id IS NULL.
	after, _ := svc.ListRoutes(ctx, "")
	if len(after) != 1 || !after[0].SystemManaged {
		t.Fatalf("expected only system_managed route left in legacy list, got %+v", after)
	}

	// Shadowed rule merged into existing group with enabled=false.
	grpAfter, err := svc.GetRouteGroup(ctx, existingGrp.ID)
	if err != nil || len(grpAfter.Rules) != 1 || grpAfter.Rules[0].ID != "leg-shadow" || grpAfter.Rules[0].Enabled {
		t.Fatalf("expected leg-shadow merged into existingGrp with enabled=false, got %+v (err=%v)", grpAfter, err)
	}

	// Free rule migrated active into new group bound to inbFree.
	freeRt, err := svc.GetRoute(ctx, "leg-free")
	if err != nil || freeRt.GroupID == "" || !freeRt.Enabled {
		t.Fatalf("expected leg-free active in new group, got %+v (err=%v)", freeRt, err)
	}

	// Second run is a clean idempotent no-op.
	second, err := svc.MigrateLegacyRoutesToGroups(ctx, false)
	if err != nil || second.Total != 0 {
		t.Fatalf("expected idempotent 0 remaining on second run, got %+v (err=%v)", second, err)
	}
}
