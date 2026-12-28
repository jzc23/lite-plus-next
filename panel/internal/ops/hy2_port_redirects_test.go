package ops

import (
	"context"
	"testing"

	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

func TestOpsFirewallPayloadAndReconcileIncludeExtraPortRedirects(t *testing.T) {
	env := setupOpsTest(t)
	ctx := context.Background()

	created, err := env.svc.CreateServer(ctx, CreateServerRequest{
		Name: "hy2-redirect-node",
		IPv4: "203.0.113.77",
	})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	nodeUUID := created.Server.UUID

	// Ensure default state: no firewall_node_policies row, no firewall_rules, ssh_whitelist_enabled = 0.
	_, _ = env.store.DB.ExecContext(ctx, `DELETE FROM firewall_node_policies WHERE node_uuid = ?`, nodeUUID)
	_, _ = env.store.DB.ExecContext(ctx, `DELETE FROM firewall_rules WHERE node_uuid = ?`, nodeUUID)
	_, _ = env.store.DB.ExecContext(ctx, `UPDATE servers SET ssh_whitelist_enabled = 0 WHERE uuid = ?`, nodeUUID)

	if env.svc.nodeNeedsFirewallReconcile(ctx, nodeUUID) {
		t.Fatalf("expected nodeNeedsFirewallReconcile=false without policy/rules/redirects")
	}

	want := []wsproto.FirewallPortRedirectSpec{
		{
			ID:          "hy2hop-inb1-v4-0",
			Protocol:    "udp",
			SourcePorts: "20000-30000",
			TargetPort:  443,
			Stack:       "v4",
		},
	}
	env.svc.SetExtraPortRedirectsProvider(func(_ context.Context, nu string) []wsproto.FirewallPortRedirectSpec {
		if nu == nodeUUID {
			return want
		}
		return nil
	})

	if !env.svc.nodeNeedsFirewallReconcile(ctx, nodeUUID) {
		t.Fatalf("expected nodeNeedsFirewallReconcile=true when provider returns PortRedirects")
	}

	payload, err := env.svc.buildFirewallApplyPayload(ctx, nodeUUID)
	if err != nil {
		t.Fatalf("buildFirewallApplyPayload: %v", err)
	}
	if len(payload.PortRedirects) != 1 || payload.PortRedirects[0] != want[0] {
		t.Fatalf("expected PortRedirects=%+v, got %+v", want, payload.PortRedirects)
	}
}
