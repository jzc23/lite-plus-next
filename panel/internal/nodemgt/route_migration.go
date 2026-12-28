package nodemgt

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strings"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

// LegacyRouteMigrationItem describes the planned or executed action for one legacy flat route.
type LegacyRouteMigrationItem struct {
	RouteID           string   `json:"route_id"`
	RouteName         string   `json:"route_name"`
	Action            string   `json:"action"` // migrated_active | shadowed_disabled | partial_shadowed_disabled | skipped_orphan
	TargetGroupIDs    []string `json:"target_group_ids,omitempty"`
	TargetGroupNames  []string `json:"target_group_names,omitempty"`
	ActiveSlotCount   int      `json:"active_slot_count"`
	ShadowedSlotCount int      `json:"shadowed_slot_count"`
	Detail            string   `json:"detail,omitempty"`
}

// LegacyRouteMigrationGroupSummary describes a new RouteGroup created during migration.
type LegacyRouteMigrationGroupSummary struct {
	GroupID      string `json:"group_id"`
	Name         string `json:"name"`
	BindingCount int    `json:"binding_count"`
	RuleCount    int    `json:"rule_count"`
}

// LegacyRouteMigrationResult is returned by POST /api/v1/routes/migrate-to-groups.
type LegacyRouteMigrationResult struct {
	DryRun                bool                               `json:"dry_run"`
	Total                 int                                `json:"total"`
	MigratedCount         int                                `json:"migrated_count"`
	ShadowedDisabledCount int                                `json:"shadowed_disabled_count"`
	SkippedCount          int                                `json:"skipped_count"`
	CreatedGroups         []LegacyRouteMigrationGroupSummary `json:"created_groups"`
	Items                 []LegacyRouteMigrationItem         `json:"items"`
	AffectedNodes         []string                           `json:"affected_nodes"`
}

func sourceRefKey(s RouteSourceRef) string {
	if s.VirtualInboundID == nil {
		return s.InboundID + "::p"
	}
	return fmt.Sprintf("%s::%d", s.InboundID, *s.VirtualInboundID)
}

func dedupSourceRefs(refs []RouteSourceRef) []RouteSourceRef {
	seen := make(map[string]struct{}, len(refs))
	out := make([]RouteSourceRef, 0, len(refs))
	for _, r := range refs {
		k := sourceRefKey(r)
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		return sourceRefKey(out[i]) < sourceRefKey(out[j])
	})
	return out
}

func signatureForSources(refs []RouteSourceRef) string {
	keys := make([]string, 0, len(refs))
	for _, r := range refs {
		keys = append(keys, sourceRefKey(r))
	}
	return strings.Join(keys, "|")
}

// expandNodeSources resolves all enabled managed physical/virtual inbound slots belonging to nodeUUIDs.
func (s *Service) expandNodeSources(ctx context.Context, nodeUUIDs []string) ([]RouteSourceRef, error) {
	if len(nodeUUIDs) == 0 {
		return nil, nil
	}
	out := make([]RouteSourceRef, 0)
	for _, nid := range dedupStrings(nodeUUIDs) {
		inbs, err := s.ListInbounds(ctx, nid, "")
		if err != nil {
			return nil, err
		}
		for _, inb := range inbs {
			if !inb.Enabled || inb.SourceType == InboundSourceExternal {
				continue
			}
			if len(inb.VirtualInbounds) == 0 {
				out = append(out, RouteSourceRef{
					InboundID:   inb.ID,
					InboundName: inb.Name,
					Core:        inb.Core,
				})
				continue
			}
			// Include bare physical slot when it has active users, plus every virtual inbound slot.
			var physUsers int
			_ = s.db.QueryRowContext(ctx, `
				SELECT COUNT(DISTINCT g.user_id)
				FROM user_grants g
				JOIN proxy_users u ON u.id = g.user_id
				WHERE g.inbound_id = ? AND g.virtual_inbound_id IS NULL AND u.status = 'active'
			`, inb.ID).Scan(&physUsers)
			if physUsers > 0 {
				out = append(out, RouteSourceRef{
					InboundID:   inb.ID,
					InboundName: inb.Name,
					Core:        inb.Core,
				})
			}
			for _, v := range inb.VirtualInbounds {
				vid := v.ID
				out = append(out, RouteSourceRef{
					InboundID:          inb.ID,
					InboundName:        inb.Name,
					VirtualInboundID:   &vid,
					VirtualInboundName: v.Name,
					Core:               inb.Core,
				})
			}
		}
	}
	return dedupSourceRefs(out), nil
}

// resolveBoundGroupForSlot returns the bound group_id for a slot, or empty string if unbound.
func (s *Service) resolveBoundGroupForSlot(ctx context.Context, src RouteSourceRef) string {
	var gid string
	if src.VirtualInboundID == nil {
		_ = s.db.QueryRowContext(ctx, `
			SELECT group_id FROM route_group_bindings WHERE inbound_id = ? AND virtual_inbound_id IS NULL LIMIT 1
		`, src.InboundID).Scan(&gid)
	} else {
		_ = s.db.QueryRowContext(ctx, `
			SELECT group_id FROM route_group_bindings WHERE inbound_id = ? AND virtual_inbound_id = ? LIMIT 1
		`, src.InboundID, *src.VirtualInboundID).Scan(&gid)
	}
	return gid
}

// MigrateLegacyRoutesToGroups idempotently moves all non-system-managed standalone routes
// (group_id IS NULL AND system_managed = 0) into 1:1 bound RouteGroups.
// - Unbound slots are grouped by source signature into shared RouteGroups preserving enabled state.
// - Slots already bound to a RouteGroup receive the rule with enabled = false (Decision 2=A) so live traffic never shifts unexpectedly.
// - Rules referencing no existing managed slots are reported as skipped_orphan.
func (s *Service) MigrateLegacyRoutesToGroups(ctx context.Context, dryRun bool) (*LegacyRouteMigrationResult, error) {
	allLegacy, err := s.ListRoutes(ctx, "")
	if err != nil {
		return nil, err
	}

	candidates := make([]Route, 0, len(allLegacy))
	for _, rt := range allLegacy {
		if !rt.SystemManaged && rt.GroupID == "" {
			candidates = append(candidates, rt)
		}
	}

	res := &LegacyRouteMigrationResult{
		DryRun:        dryRun,
		Total:         len(candidates),
		CreatedGroups: []LegacyRouteMigrationGroupSummary{},
		Items:         []LegacyRouteMigrationItem{},
		AffectedNodes: []string{},
	}
	if len(candidates) == 0 {
		return res, nil
	}

	groupNameCache := make(map[string]string)
	getGroupName := func(gid string) string {
		if n, ok := groupNameCache[gid]; ok {
			return n
		}
		var n string
		_ = s.db.QueryRowContext(ctx, `SELECT name FROM route_groups WHERE id = ?`, gid).Scan(&n)
		if n == "" {
			n = gid
		}
		groupNameCache[gid] = n
		return n
	}

	type plannedGroup struct {
		tempID   string
		realID   string
		name     string
		bindings []RouteSourceRef
		ruleCnt  int
	}
	plannedBySig := make(map[string]*plannedGroup)
	var plannedOrder []*plannedGroup

	type plannedAction struct {
		route          Route
		targetGroups   []string // group IDs or planned tempIDs
		shadowedGroups []string // existing bound group IDs where rule is inserted disabled
		unboundSig     string
		activeSlots    []RouteSourceRef
		shadowedSlots  []RouteSourceRef
		action         string
		detail         string
	}
	actions := make([]plannedAction, 0, len(candidates))
	affectedSet := make(map[string]struct{})
	addAffected := func(nodes ...string) {
		for _, n := range nodes {
			if strings.TrimSpace(n) != "" {
				affectedSet[n] = struct{}{}
			}
		}
	}

	// Track existing inbound existence so deleted inbound refs don't create bogus groups.
	inboundExists := func(inbID string) (string, bool) {
		var nodeUUID, srcType string
		err := s.db.QueryRowContext(ctx, `SELECT source_type, COALESCE(node_uuid, '') FROM inbounds WHERE id = ?`, inbID).
			Scan(&srcType, &nodeUUID)
		if err != nil || srcType == InboundSourceExternal || nodeUUID == "" {
			return "", false
		}
		return nodeUUID, true
	}

	for _, rt := range candidates {
		var resolvedSlots []RouteSourceRef
		if len(rt.Sources) > 0 {
			for _, src := range rt.Sources {
				if _, ok := inboundExists(src.InboundID); ok {
					resolvedSlots = append(resolvedSlots, src)
				}
			}
			resolvedSlots = dedupSourceRefs(resolvedSlots)
		} else {
			expanded, eerr := s.expandNodeSources(ctx, rt.NodeUUIDs)
			if eerr != nil {
				return nil, eerr
			}
			resolvedSlots = expanded
		}

		if len(resolvedSlots) == 0 {
			res.SkippedCount++
			res.Items = append(res.Items, LegacyRouteMigrationItem{
				RouteID:   rt.ID,
				RouteName: rt.Name,
				Action:    "skipped_orphan",
				Detail:    "未找到匹配的启用托管入站，保留原记录待人工确认",
			})
			continue
		}

		var activeSlots, shadowedSlots []RouteSourceRef
		shadowedGroupSet := make(map[string]struct{})
		for _, slot := range resolvedSlots {
			if nid, ok := inboundExists(slot.InboundID); ok {
				addAffected(nid)
			}
			if gid := s.resolveBoundGroupForSlot(ctx, slot); gid != "" {
				shadowedSlots = append(shadowedSlots, slot)
				shadowedGroupSet[gid] = struct{}{}
			} else {
				activeSlots = append(activeSlots, slot)
			}
		}

		shadowedGroups := make([]string, 0, len(shadowedGroupSet))
		for gid := range shadowedGroupSet {
			shadowedGroups = append(shadowedGroups, gid)
		}
		sort.Strings(shadowedGroups)

		pa := plannedAction{
			route:          rt,
			shadowedGroups: shadowedGroups,
			activeSlots:    activeSlots,
			shadowedSlots:  shadowedSlots,
		}

		var targetNames []string
		if len(activeSlots) > 0 {
			sig := signatureForSources(activeSlots)
			pa.unboundSig = sig
			pg, exists := plannedBySig[sig]
			if !exists {
				name := fmt.Sprintf("迁移路由组 · %s", rt.Name)
				if len(activeSlots) == 1 && activeSlots[0].InboundName != "" {
					name = fmt.Sprintf("迁移路由组 · %s", activeSlots[0].InboundName)
					if activeSlots[0].VirtualInboundName != "" {
						name += " [" + activeSlots[0].VirtualInboundName + "]"
					}
				}
				tempID := fmt.Sprintf("new-rg-%d", len(plannedOrder)+1)
				pg = &plannedGroup{
					tempID:   tempID,
					name:     name,
					bindings: activeSlots,
				}
				plannedBySig[sig] = pg
				plannedOrder = append(plannedOrder, pg)
			}
			pg.ruleCnt++
			pa.targetGroups = append(pa.targetGroups, pg.tempID)
			targetNames = append(targetNames, pg.name)
		}
		for _, gid := range shadowedGroups {
			pa.targetGroups = append(pa.targetGroups, gid)
			targetNames = append(targetNames, getGroupName(gid))
		}

		if len(activeSlots) > 0 && len(shadowedGroups) == 0 {
			pa.action = "migrated_active"
			pa.detail = fmt.Sprintf("迁入共享路由组并绑定 %d 个未绑定入口", len(activeSlots))
			res.MigratedCount++
		} else if len(activeSlots) == 0 && len(shadowedGroups) > 0 {
			pa.action = "shadowed_disabled"
			pa.detail = fmt.Sprintf("原入口已绑路由组，默认停用并入 %d 个路由组以免影响线上流量", len(shadowedGroups))
			res.ShadowedDisabledCount++
		} else {
			pa.action = "partial_shadowed_disabled"
			pa.detail = fmt.Sprintf("未绑定入口 (%d) 保持原启停状态迁入新组；已绑定入口 (%d) 默认停用并入原组", len(activeSlots), len(shadowedSlots))
			res.MigratedCount++
			res.ShadowedDisabledCount++
		}

		res.Items = append(res.Items, LegacyRouteMigrationItem{
			RouteID:           rt.ID,
			RouteName:         rt.Name,
			Action:            pa.action,
			TargetGroupIDs:    pa.targetGroups,
			TargetGroupNames:  targetNames,
			ActiveSlotCount:   len(activeSlots),
			ShadowedSlotCount: len(shadowedSlots),
			Detail:            pa.detail,
		})
		actions = append(actions, pa)
	}

	if dryRun {
		for _, pg := range plannedOrder {
			res.CreatedGroups = append(res.CreatedGroups, LegacyRouteMigrationGroupSummary{
				GroupID:      pg.tempID,
				Name:         pg.name,
				BindingCount: len(pg.bindings),
				RuleCount:    pg.ruleCnt,
			})
		}
		for nid := range affectedSet {
			res.AffectedNodes = append(res.AffectedNodes, nid)
		}
		sort.Strings(res.AffectedNodes)
		return res, nil
	}

	nowStr := db.FormatUTC(s.now())
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	// 1. Create new shared RouteGroups and bind their unbound slots 1:1.
	for _, pg := range plannedOrder {
		gid, err := crypto.NewUUIDv4()
		if err != nil {
			return nil, err
		}
		pg.realID = gid
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO route_groups(id, name, description, inherit_global_base, final_outbound_tag, is_global_base, created_at, updated_at)
			VALUES(?, ?, '从旧版扁平路由自动迁移', 0, 'direct', 0, ?, ?)
		`, gid, pg.name, nowStr, nowStr); err != nil {
			return nil, err
		}
		for _, src := range pg.bindings {
			if err := clearSourceBindingTx(ctx, tx, src); err != nil {
				return nil, err
			}
			var vidSQL sql.NullInt64
			if src.VirtualInboundID != nil {
				vidSQL = sql.NullInt64{Int64: *src.VirtualInboundID, Valid: true}
			}
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO route_group_bindings(group_id, inbound_id, virtual_inbound_id, created_at)
				VALUES(?, ?, ?, ?)
			`, gid, src.InboundID, vidSQL, nowStr); err != nil {
				return nil, err
			}
		}
		res.CreatedGroups = append(res.CreatedGroups, LegacyRouteMigrationGroupSummary{
			GroupID:      gid,
			Name:         pg.name,
			BindingCount: len(pg.bindings),
			RuleCount:    pg.ruleCnt,
		})
	}

	// Track next priority per existing group so migrated rules append cleanly below active ones.
	nextGroupPrio := make(map[string]int)
	allocPrio := func(gid string) int {
		if p, ok := nextGroupPrio[gid]; ok {
			nextGroupPrio[gid] = p + 10
			return p
		}
		var maxP int
		_ = tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(priority), 0) FROM routes WHERE group_id = ?`, gid).Scan(&maxP)
		next := maxP + 10
		nextGroupPrio[gid] = next + 10
		return next
	}

	// 2. Move each legacy route row into its target RouteGroup(s).
	for _, pa := range actions {
		rt := pa.route
		movedOriginal := false

		if pa.unboundSig != "" {
			pg := plannedBySig[pa.unboundSig]
			prio := allocPrio(pg.realID)
			if _, err := tx.ExecContext(ctx, `
				UPDATE routes SET group_id = ?, priority = ?, updated_at = ? WHERE id = ?
			`, pg.realID, prio, nowStr, rt.ID); err != nil {
				return nil, err
			}
			_, _ = tx.ExecContext(ctx, `DELETE FROM route_nodes WHERE route_id = ?`, rt.ID)
			_, _ = tx.ExecContext(ctx, `DELETE FROM route_sources WHERE route_id = ?`, rt.ID)
			movedOriginal = true
		}

		for _, gid := range pa.shadowedGroups {
			prio := allocPrio(gid)
			if !movedOriginal {
				// Move original row directly into the first shadowed group, disabled!
				if _, err := tx.ExecContext(ctx, `
					UPDATE routes SET group_id = ?, priority = ?, enabled = 0, updated_at = ? WHERE id = ?
				`, gid, prio, nowStr, rt.ID); err != nil {
					return nil, err
				}
				_, _ = tx.ExecContext(ctx, `DELETE FROM route_nodes WHERE route_id = ?`, rt.ID)
				_, _ = tx.ExecContext(ctx, `DELETE FROM route_sources WHERE route_id = ?`, rt.ID)
				movedOriginal = true
				continue
			}
			// Additional target group: clone rule as disabled.
			cloneID, err := crypto.NewUUIDv4()
			if err != nil {
				return nil, err
			}
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO routes(
					id, name, priority, enabled, domains_json, ips_json, ports, network,
					protocols_json, sources_json, target_outbound_tag, failover_policy, backup_outbound_tag,
					system_managed, system_kind, user_ids_json, group_id, created_at, updated_at
				)
				SELECT ?, name, ?, 0, domains_json, ips_json, ports, network,
				       protocols_json, sources_json, target_outbound_tag, failover_policy, backup_outbound_tag,
				       0, '', user_ids_json, ?, ?, ?
				FROM routes WHERE id = ?
			`, cloneID, prio, gid, nowStr, nowStr, rt.ID); err != nil {
				return nil, err
			}
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}

	for nid := range affectedSet {
		res.AffectedNodes = append(res.AffectedNodes, nid)
		_ = s.PushNodeSnapshot(ctx, nid)
	}
	sort.Strings(res.AffectedNodes)
	return res, nil
}
