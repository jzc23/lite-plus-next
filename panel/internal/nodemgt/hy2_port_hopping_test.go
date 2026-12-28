package nodemgt_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/lite-plus/lite-plus-next/panel/internal/nodemgt"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

func lastFirewallApplyForNode(t *testing.T, hub *mockHub, nodeUUID string) (wsproto.FirewallApplyPayload, bool) {
	t.Helper()
	hub.mu.Lock()
	defer hub.mu.Unlock()
	for i := len(hub.sent) - 1; i >= 0; i-- {
		sf := hub.sent[i]
		if sf.NodeUUID == nodeUUID && sf.Frame.Type == wsproto.TypeFirewallApply {
			var p wsproto.FirewallApplyPayload
			if err := sf.Frame.DecodePayload(&p); err != nil {
				t.Fatalf("decode firewall.apply payload: %v", err)
			}
			return p, true
		}
	}
	return wsproto.FirewallApplyPayload{}, false
}

func clearSentFrames(hub *mockHub) {
	hub.mu.Lock()
	hub.sent = nil
	hub.mu.Unlock()
}

func createTestCert(t *testing.T, ctx context.Context, svc *nodemgt.Service, domain string) *nodemgt.Cert {
	t.Helper()
	cert, _, err := svc.CreateCert(ctx, nodemgt.CertInput{
		Mode:     "file",
		Domain:   domain,
		NodeUUID: "node-relay",
		CertPath: "/opt/lite-plus-agent/certs/" + domain + ".crt",
		KeyPath:  "/opt/lite-plus-agent/certs/" + domain + ".key",
	})
	if err != nil {
		t.Fatalf("create file cert %s: %v", domain, err)
	}
	return cert
}

func TestHy2PortHoppingCRUDAndJSONPartialUpdate(t *testing.T) {
	ctx := context.Background()
	_, _, _, _, svc := setupTestEnv(t)
	cert := createTestCert(t, ctx, svc, "hy2.example.com")

	// Create managed hy2 with non-canonical spec and 0 interval (defaults to 30).
	created, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "node-relay",
		Name:     "hy2-hop",
		Protocol: "hysteria2",
		Core:     "sing-box",
		Port:     443,
		Stack:    "dual",
		Security: "tls",
		CertID:   cert.ID,
		Settings: nodemgt.InboundSettings{
			SNI:              "hy2.example.com",
			PortHoppingPorts: "40000:45000, 20000-30000, 25000-35000",
		},
	})
	if err != nil {
		t.Fatalf("CreateInbound hy2: %v", err)
	}
	if created.Settings.PortHoppingPorts != "20000-35000,40000-45000" {
		t.Fatalf("expected canonical port_hopping_ports, got %q", created.Settings.PortHoppingPorts)
	}
	if created.Settings.HopIntervalSec != 30 {
		t.Fatalf("expected default hop_interval_sec=30, got %d", created.Settings.HopIntervalSec)
	}

	// Read back from DB.
	got, err := svc.GetInbound(ctx, created.ID)
	if err != nil {
		t.Fatalf("GetInbound: %v", err)
	}
	if got.Settings.PortHoppingPorts != "20000-35000,40000-45000" || got.Settings.HopIntervalSec != 30 {
		t.Fatalf("GetInbound lost hopping settings: %+v", got.Settings)
	}

	// Partial JSON update touching only SNI MUST preserve port_hopping_ports & hop_interval_sec.
	var partialIn nodemgt.InboundInput
	if err := json.Unmarshal([]byte(`{"settings":{"sni":"new.example.com"}}`), &partialIn); err != nil {
		t.Fatalf("unmarshal partialIn: %v", err)
	}
	if partialIn.Settings.HasPortHoppingPorts || partialIn.Settings.HasHopIntervalSec {
		t.Fatalf("expected Has* flags false for omitted keys: %+v", partialIn.Settings)
	}
	updated, _, err := svc.UpdateInbound(ctx, created.ID, partialIn)
	if err != nil {
		t.Fatalf("UpdateInbound partial SNI: %v", err)
	}
	if updated.Settings.SNI != "new.example.com" {
		t.Fatalf("expected updated sni, got %q", updated.Settings.SNI)
	}
	if updated.Settings.PortHoppingPorts != "20000-35000,40000-45000" || updated.Settings.HopIntervalSec != 30 {
		t.Fatalf("partial JSON update clobbered hopping settings: %+v", updated.Settings)
	}

	// Update hop_interval_sec only via JSON preserves port_hopping_ports.
	var intervalIn nodemgt.InboundInput
	if err := json.Unmarshal([]byte(`{"settings":{"hop_interval_sec":45}}`), &intervalIn); err != nil {
		t.Fatalf("unmarshal intervalIn: %v", err)
	}
	updated, _, err = svc.UpdateInbound(ctx, created.ID, intervalIn)
	if err != nil {
		t.Fatalf("UpdateInbound hop_interval_sec: %v", err)
	}
	if updated.Settings.PortHoppingPorts != "20000-35000,40000-45000" || updated.Settings.HopIntervalSec != 45 {
		t.Fatalf("unexpected hopping settings after interval update: %+v", updated.Settings)
	}

	// Explicit JSON clear {"settings":{"port_hopping_ports":""}} MUST clear both port_hopping_ports & hop_interval_sec.
	var clearIn nodemgt.InboundInput
	if err := json.Unmarshal([]byte(`{"settings":{"port_hopping_ports":""}}`), &clearIn); err != nil {
		t.Fatalf("unmarshal clearIn: %v", err)
	}
	if !clearIn.Settings.HasPortHoppingPorts {
		t.Fatalf("expected HasPortHoppingPorts=true for explicit empty string")
	}
	cleared, _, err := svc.UpdateInbound(ctx, created.ID, clearIn)
	if err != nil {
		t.Fatalf("UpdateInbound explicit clear: %v", err)
	}
	if cleared.Settings.PortHoppingPorts != "" || cleared.Settings.HopIntervalSec != 0 {
		t.Fatalf("expected both port hopping fields cleared, got %+v", cleared.Settings)
	}
}

func TestHy2PortHoppingValidation(t *testing.T) {
	ctx := context.Background()
	_, _, _, _, svc := setupTestEnv(t)
	cert := createTestCert(t, ctx, svc, "val.example.com")

	cases := []struct {
		name string
		in   nodemgt.InboundInput
	}{
		{
			name: "non-hy2 vless with port_hopping_ports",
			in: nodemgt.InboundInput{
				NodeUUID: "node-relay", Name: "vless-bad", Protocol: "vless", Core: "xray", Port: 8443, Security: "reality",
				Settings: nodemgt.InboundSettings{RealityDest: "127.0.0.1:8443", PortHoppingPorts: "20000-30000"},
			},
		},
		{
			name: "non-hy2 tuic with hop_interval_sec",
			in: nodemgt.InboundInput{
				NodeUUID: "node-relay", Name: "tuic-bad", Protocol: "tuic", Core: "sing-box", Port: 8444, Security: "tls", CertID: cert.ID,
				Settings: nodemgt.InboundSettings{HopIntervalSec: 30},
			},
		},
		{
			name: "bad range reversed",
			in: nodemgt.InboundInput{
				NodeUUID: "node-relay", Name: "hy2-rev", Protocol: "hysteria2", Core: "sing-box", Port: 443, Security: "tls", CertID: cert.ID,
				Settings: nodemgt.InboundSettings{PortHoppingPorts: "30000-20000"},
			},
		},
		{
			name: "bad range garbage",
			in: nodemgt.InboundInput{
				NodeUUID: "node-relay", Name: "hy2-garbage", Protocol: "hysteria2", Core: "sing-box", Port: 443, Security: "tls", CertID: cert.ID,
				Settings: nodemgt.InboundSettings{PortHoppingPorts: "abc-def"},
			},
		},
		{
			name: "interval below 5",
			in: nodemgt.InboundInput{
				NodeUUID: "node-relay", Name: "hy2-low", Protocol: "hysteria2", Core: "sing-box", Port: 443, Security: "tls", CertID: cert.ID,
				Settings: nodemgt.InboundSettings{PortHoppingPorts: "20000-30000", HopIntervalSec: 4},
			},
		},
		{
			name: "interval above 600",
			in: nodemgt.InboundInput{
				NodeUUID: "node-relay", Name: "hy2-high", Protocol: "hysteria2", Core: "sing-box", Port: 443, Security: "tls", CertID: cert.ID,
				Settings: nodemgt.InboundSettings{PortHoppingPorts: "20000-30000", HopIntervalSec: 601},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := svc.CreateInbound(ctx, tc.in)
			if err == nil {
				t.Fatalf("expected validation error for %s, got nil", tc.name)
			}
			var apiErr *apierr.Error
			if !errors.As(err, &apiErr) || apiErr.Code != apierr.CodeValidationFailed {
				t.Fatalf("expected VALIDATION_FAILED, got %v", err)
			}
		})
	}
}

func TestHy2PortHoppingBidirectionalCollisions(t *testing.T) {
	ctx := context.Background()
	_, _, _, _, svc := setupTestEnv(t)
	cert := createTestCert(t, ctx, svc, "col.example.com")

	// Existing TCP-only inbound at port 25000 (must NOT collide with UDP hopping range).
	if _, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "node-relay", Name: "tcp-25000", Protocol: "vless", Core: "xray", Port: 25000, Stack: "ipv4", Security: "reality",
		Settings: nodemgt.InboundSettings{RealityDest: "127.0.0.1:8443"},
	}); err != nil {
		t.Fatalf("create tcp-25000: %v", err)
	}

	// Existing hy2 on port 443 whose hopping range includes BOTH its own port (443) and TCP port 25000.
	hy2Main, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "node-relay", Name: "hy2-main", Protocol: "hysteria2", Core: "sing-box", Port: 443, Stack: "ipv4", Security: "tls", CertID: cert.ID,
		Settings: nodemgt.InboundSettings{PortHoppingPorts: "443,20000-30000", HopIntervalSec: 20},
	})
	if err != nil {
		t.Fatalf("expected own port & TCP-only port inside UDP hopping range to be allowed, got %v", err)
	}

	// Verify NodePortRedirects excludes own listener port 443.
	redirects := svc.NodePortRedirects(ctx, "node-relay")
	if len(redirects) != 1 || redirects[0].SourcePorts != "20000-30000" || redirects[0].TargetPort != 443 || redirects[0].Stack != "v4" {
		t.Fatalf("unexpected NodePortRedirects: %+v", redirects)
	}

	// 1. New UDP listener inside existing hopping range -> CONFLICT.
	_, _, err = svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "node-relay", Name: "tuic-conflict", Protocol: "tuic", Core: "sing-box", Port: 25000, Stack: "ipv4", Security: "tls", CertID: cert.ID,
	})
	assertConflict(t, "new udp inside existing hopping", err)

	// 2. New SS tcp,udp listener inside existing hopping range -> CONFLICT.
	_, _, err = svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "node-relay", Name: "ss-conflict", Protocol: "shadowsocks", Core: "xray", Port: 29999, Stack: "dual",
		Settings: nodemgt.InboundSettings{SSMethod: "2022-blake3-aes-128-gcm", SSNetwork: "tcp,udp"},
	})
	assertConflict(t, "new ss dual-stack udp inside existing hopping", err)

	// 3. New hopping range overlapping existing hopping range -> CONFLICT.
	_, _, err = svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "node-relay", Name: "hy2-overlap", Protocol: "hysteria2", Core: "sing-box", Port: 8443, Stack: "ipv4", Security: "tls", CertID: cert.ID,
		Settings: nodemgt.InboundSettings{PortHoppingPorts: "30000-35000"},
	})
	assertConflict(t, "overlapping hopping ranges", err)

	// 4. Same hopping range on non-overlapping stack (ipv6) -> ALLOWED.
	if _, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "node-relay", Name: "hy2-v6", Protocol: "hysteria2", Core: "sing-box", Port: 8443, Stack: "ipv6", Security: "tls", CertID: cert.ID,
		Settings: nodemgt.InboundSettings{PortHoppingPorts: "20000-30000"},
	}); err != nil {
		t.Fatalf("expected non-overlapping ipv6 stack to succeed, got %v", err)
	}

	// 5. Existing UDP listener at 40000, then new hopping range covering 40000 -> CONFLICT.
	if _, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "node-relay", Name: "tuic-40000", Protocol: "tuic", Core: "sing-box", Port: 40000, Stack: "ipv4", Security: "tls", CertID: cert.ID,
	}); err != nil {
		t.Fatalf("create tuic-40000: %v", err)
	}
	_, _, err = svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "node-relay", Name: "hy2-cover-udp", Protocol: "hysteria2", Core: "sing-box", Port: 9443, Stack: "ipv4", Security: "tls", CertID: cert.ID,
		Settings: nodemgt.InboundSettings{PortHoppingPorts: "39000-41000"},
	})
	assertConflict(t, "new hopping covering existing udp port", err)

	// Sanity: editing hy2Main itself keeps working (excludeID avoids self-collision).
	if _, _, err := svc.UpdateInbound(ctx, hy2Main.ID, nodemgt.InboundInput{Name: "hy2-main-renamed"}); err != nil {
		t.Fatalf("rename hy2Main: %v", err)
	}
}

func assertConflict(t *testing.T, label string, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: expected INBOUND_PORT_CONFLICT, got nil", label)
	}
	var apiErr *apierr.Error
	if !errors.As(err, &apiErr) || apiErr.Code != apierr.CodeInboundPortConflict {
		t.Fatalf("%s: expected INBOUND_PORT_CONFLICT, got %v", label, err)
	}
}

func TestHy2PortHoppingFirewallApplyWithoutFirewallAllow(t *testing.T) {
	ctx := context.Background()
	_, _, hub, _, svc := setupTestEnv(t)
	cert := createTestCert(t, ctx, svc, "fw.example.com")

	// 1. Create with firewall_allow = false MUST push firewall.apply with PortRedirects.
	clearSentFrames(hub)
	created, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID:      "node-relay",
		Name:          "hy2-nofw",
		Protocol:      "hysteria2",
		Core:          "sing-box",
		Port:          443,
		Stack:         "dual",
		Security:      "tls",
		CertID:        cert.ID,
		FirewallAllow: boolPtr(false),
		Settings:      nodemgt.InboundSettings{PortHoppingPorts: "400-500"},
	})
	if err != nil {
		t.Fatalf("CreateInbound: %v", err)
	}
	p, ok := lastFirewallApplyForNode(t, hub, "node-relay")
	if !ok {
		t.Fatalf("expected firewall.apply push on create with port hopping (firewall_allow=false)")
	}
	// 400-500 excluding 443 splits into 400-442 and 444-500 for both v4 and v6 = 4 specs.
	if len(p.PortRedirects) != 4 {
		t.Fatalf("expected 4 PortRedirects (2 ranges x 2 stacks), got %+v", p.PortRedirects)
	}

	// 2. Rename only does NOT push spurious firewall.apply.
	clearSentFrames(hub)
	if _, _, err := svc.UpdateInbound(ctx, created.ID, nodemgt.InboundInput{Name: "hy2-nofw-2"}); err != nil {
		t.Fatalf("rename: %v", err)
	}
	if _, ok := lastFirewallApplyForNode(t, hub, "node-relay"); ok {
		t.Fatalf("unexpected firewall.apply push on rename-only update")
	}

	// 3. Migrate node-relay -> node-land: old node gets empty PortRedirects, new node gets ipv4 redirects.
	clearSentFrames(hub)
	if _, _, err := svc.UpdateInbound(ctx, created.ID, nodemgt.InboundInput{
		NodeUUID: "node-land",
		Stack:    "ipv4",
	}); err != nil {
		t.Fatalf("migrate node: %v", err)
	}
	oldP, ok := lastFirewallApplyForNode(t, hub, "node-relay")
	if !ok || len(oldP.PortRedirects) != 0 {
		t.Fatalf("expected old node firewall.apply with 0 PortRedirects, ok=%v payload=%+v", ok, oldP.PortRedirects)
	}
	newP, ok := lastFirewallApplyForNode(t, hub, "node-land")
	if !ok || len(newP.PortRedirects) != 2 {
		t.Fatalf("expected new node firewall.apply with 2 v4 PortRedirects, ok=%v payload=%+v", ok, newP.PortRedirects)
	}

	// 4. Disable inbound -> pushes empty PortRedirects.
	clearSentFrames(hub)
	if _, _, err := svc.UpdateInbound(ctx, created.ID, nodemgt.InboundInput{Enabled: boolPtr(false)}); err != nil {
		t.Fatalf("disable: %v", err)
	}
	disP, ok := lastFirewallApplyForNode(t, hub, "node-land")
	if !ok || len(disP.PortRedirects) != 0 {
		t.Fatalf("expected empty PortRedirects on disable, ok=%v payload=%+v", ok, disP.PortRedirects)
	}

	// 5. Re-enable then clear via JSON -> pushes empty PortRedirects.
	if _, _, err := svc.UpdateInbound(ctx, created.ID, nodemgt.InboundInput{Enabled: boolPtr(true)}); err != nil {
		t.Fatalf("re-enable: %v", err)
	}
	clearSentFrames(hub)
	var clearIn nodemgt.InboundInput
	_ = json.Unmarshal([]byte(`{"settings":{"port_hopping_ports":""}}`), &clearIn)
	if _, _, err := svc.UpdateInbound(ctx, created.ID, clearIn); err != nil {
		t.Fatalf("clear hopping: %v", err)
	}
	clrP, ok := lastFirewallApplyForNode(t, hub, "node-land")
	if !ok || len(clrP.PortRedirects) != 0 {
		t.Fatalf("expected empty PortRedirects on clear, ok=%v payload=%+v", ok, clrP.PortRedirects)
	}

	// 6. Set hopping again, then DeleteInbound -> pushes empty PortRedirects AFTER DB delete.
	if _, _, err := svc.UpdateInbound(ctx, created.ID, nodemgt.InboundInput{
		Settings: nodemgt.InboundSettings{PortHoppingPorts: "22000-23000"},
	}); err != nil {
		t.Fatalf("set hopping before delete: %v", err)
	}
	clearSentFrames(hub)
	if _, err := svc.DeleteInbound(ctx, created.ID, false); err != nil {
		t.Fatalf("DeleteInbound: %v", err)
	}
	delP, ok := lastFirewallApplyForNode(t, hub, "node-land")
	if !ok || len(delP.PortRedirects) != 0 {
		t.Fatalf("expected empty PortRedirects on delete, ok=%v payload=%+v", ok, delP.PortRedirects)
	}
}

func TestHy2PortHoppingDeleteFirewallLinkedInboundRemovesPortRedirects(t *testing.T) {
	ctx := context.Background()
	_, _, hub, _, svc := setupTestEnv(t)
	cert := createTestCert(t, ctx, svc, "fwdel.example.com")

	created, _, err := svc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID:       "node-relay",
		Name:           "hy2-fw-linked",
		Protocol:       "hysteria2",
		Core:           "sing-box",
		Port:           443,
		Stack:          "ipv4",
		Security:       "tls",
		CertID:         cert.ID,
		FirewallPublic: boolPtr(true),
		Settings:       nodemgt.InboundSettings{PortHoppingPorts: "20000-21000", HopIntervalSec: 30},
	})
	if err != nil {
		t.Fatalf("CreateInbound: %v", err)
	}
	if !created.FirewallAllow {
		t.Fatalf("expected firewall_allow=true when firewall_public=true")
	}
	initP, ok := lastFirewallApplyForNode(t, hub, "node-relay")
	if !ok || len(initP.PortRedirects) != 1 || len(initP.Rules) == 0 {
		t.Fatalf("expected initial firewall.apply with PortRedirects and filter rules, ok=%v redirects=%+v rules=%+v", ok, initP.PortRedirects, initP.Rules)
	}

	clearSentFrames(hub)
	if _, err := svc.DeleteInbound(ctx, created.ID, false); err != nil {
		t.Fatalf("DeleteInbound: %v", err)
	}
	lastP, ok := lastFirewallApplyForNode(t, hub, "node-relay")
	if !ok {
		t.Fatalf("expected firewall.apply push after deleting firewall-linked hy2 inbound")
	}
	if len(lastP.PortRedirects) != 0 {
		t.Fatalf("expected last firewall.apply to have 0 PortRedirects after delete, got %+v", lastP.PortRedirects)
	}
	if len(lastP.Rules) != 0 {
		t.Fatalf("expected last firewall.apply to have 0 filter rules after delete, got %+v", lastP.Rules)
	}
}

func TestExternalHy2PortHoppingAndShareURI(t *testing.T) {
	ctx := context.Background()
	_, _, _, _, svc := setupTestEnv(t)

	dirtyCalls := 0
	svc.OnSubscriptionDirty = func(_ context.Context, _ []string, _ bool) {
		dirtyCalls++
	}

	// Parse URI with port range in authority.
	d1, err := nodemgt.ParseShareURIForInbound("hysteria2://pw@example.com:20000-50000?sni=example.com&hop-interval=25#n1")
	if err != nil {
		t.Fatalf("ParseShareURIForInbound authority range: %v", err)
	}
	if d1.Port != 20000 || d1.Settings.PortHoppingPorts != "20000-50000" || d1.Settings.HopIntervalSec != 25 || d1.Name != "n1" {
		t.Fatalf("unexpected draft 1: port=%d name=%q settings=%+v", d1.Port, d1.Name, d1.Settings)
	}

	// Parse URI with mport query param and hop_interval.
	d2, err := nodemgt.ParseShareURIForInbound("hysteria2://pw@example.com:443?mport=20000-30000,40000-45000&hop_interval=15#n2")
	if err != nil {
		t.Fatalf("ParseShareURIForInbound mport: %v", err)
	}
	if d2.Port != 443 || d2.Settings.PortHoppingPorts != "20000-30000,40000-45000" || d2.Settings.HopIntervalSec != 15 || d2.Name != "n2" {
		t.Fatalf("unexpected draft 2: port=%d name=%q settings=%+v", d2.Port, d2.Name, d2.Settings)
	}

	// Save external hy2 inbound & update; verify NodePortRedirects never includes it.
	ext, _, err := svc.CreateInbound(ctx, *d2)
	if err != nil {
		t.Fatalf("CreateInbound external hy2: %v", err)
	}
	if ext.Settings.PortHoppingPorts != "20000-30000,40000-45000" || ext.Settings.HopIntervalSec != 15 {
		t.Fatalf("external inbound lost hopping settings: %+v", ext.Settings)
	}
	if got := svc.NodePortRedirects(ctx, ""); len(got) != 0 {
		t.Fatalf("NodePortRedirects must exclude external inbounds, got %+v", got)
	}

	// Ensure dirty hook fires on update when a user is granted access.
	grants := []nodemgt.GrantRef{{InboundID: ext.ID}}
	if _, _, err := svc.CreateUser(ctx, nodemgt.ProxyUserInput{
		Username: "ext-user",
		Grants:   &grants,
	}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	dirtyCalls = 0
	var upd nodemgt.InboundInput
	_ = json.Unmarshal([]byte(`{"settings":{"hop_interval_sec":40}}`), &upd)
	extUpd, _, err := svc.UpdateInbound(ctx, ext.ID, upd)
	if err != nil {
		t.Fatalf("UpdateInbound external hy2: %v", err)
	}
	if extUpd.Settings.PortHoppingPorts != "20000-30000,40000-45000" || extUpd.Settings.HopIntervalSec != 40 {
		t.Fatalf("external partial update unexpected settings: %+v", extUpd.Settings)
	}
	if dirtyCalls == 0 {
		t.Fatalf("expected OnSubscriptionDirty to be invoked on external inbound update")
	}
}
