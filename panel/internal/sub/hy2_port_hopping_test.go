package sub

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-quic/hysteria"

	"github.com/lite-plus/lite-plus-next/panel/internal/cf"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/panel/internal/nodemgt"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

type hy2MockCFAPI struct {
	mu     sync.Mutex
	kv     map[string][]byte
	putCnt int
}

func newHy2MockCFAPI() *hy2MockCFAPI {
	return &hy2MockCFAPI{kv: make(map[string][]byte)}
}
func (m *hy2MockCFAPI) VerifyToken(context.Context, string, string) (cf.VerifyResult, error) {
	return cf.VerifyResult{Valid: true, Status: "active"}, nil
}
func (m *hy2MockCFAPI) ListDNSRecords(context.Context, string, string, string, string) ([]cf.DNSRecord, error) {
	return nil, nil
}
func (m *hy2MockCFAPI) CreateDNSRecord(_ context.Context, _, _ string, r cf.DNSRecord) (cf.DNSRecord, error) {
	return r, nil
}
func (m *hy2MockCFAPI) UpdateDNSRecord(_ context.Context, _, _, _ string, r cf.DNSRecord) (cf.DNSRecord, error) {
	return r, nil
}
func (m *hy2MockCFAPI) DeleteDNSRecord(context.Context, string, string, string) error { return nil }
func (m *hy2MockCFAPI) PutKV(_ context.Context, _, _, _, key string, value []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.kv[key] = append([]byte(nil), value...)
	m.putCnt++
	return nil
}
func (m *hy2MockCFAPI) GetKV(_ context.Context, _, _, _, key string) ([]byte, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.kv[key]
	return append([]byte(nil), v...), ok, nil
}
func (m *hy2MockCFAPI) DeleteKV(_ context.Context, _, _, _, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.kv, key)
	return nil
}
func (m *hy2MockCFAPI) putCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.putCnt
}

func TestHy2PortHoppingAllTargets(t *testing.T) {
	node := SubNode{
		Name:             "hy2-hop",
		Protocol:         "hysteria2",
		Server:           "hy2.example.com",
		Port:             443,
		Password:         "secretpw",
		Security:         "tls",
		SNI:              "hy2.example.com",
		PortHoppingPorts: "20000-30000,5001",
		HopIntervalSec:   15,
	}
	nodes := []SubNode{node}

	// v2ray (Base64) & shadowrocket alias
	for _, tgt := range []string{TargetV2Ray, "shadowrocket"} {
		res := CompileTarget(tgt, nodes, "alice")
		raw, err := base64.StdEncoding.DecodeString(res.Body)
		if err != nil {
			t.Fatalf("%s invalid base64: %v", tgt, err)
		}
		uri := string(raw)
		if !strings.Contains(uri, "mport=5001,20000-30000&hop-interval=15") {
			t.Fatalf("%s URI missing raw mport/hop-interval: %s", tgt, uri)
		}
		if strings.Contains(uri, "%2C") || strings.Contains(uri, "20000%2D") {
			t.Fatalf("%s URI must not percent-encode comma or hyphen in mport: %s", tgt, uri)
		}
		if strings.Contains(uri, "?&") || strings.Contains(uri, "?#") {
			t.Fatalf("%s URI has malformed query join: %s", tgt, uri)
		}
	}

	// No SNI / no other params: must not produce ?& or trailing ?
	bareNode := node
	bareNode.SNI = ""
	bareURI := FormatNodeShareURI(bareNode)
	wantBare := "hysteria2://secretpw@hy2.example.com:443?mport=5001,20000-30000&hop-interval=15#hy2-hop"
	if bareURI != wantBare {
		t.Fatalf("bare hy2 hopping URI: want %q, got %q", wantBare, bareURI)
	}

	// mihomo & stash
	for _, tgt := range []string{TargetMihomo, TargetStash} {
		res := CompileTarget(tgt, nodes, "alice")
		for _, want := range []string{
			"port: 443",
			`ports: "5001,20000-30000"`,
			"hop-interval: 15",
		} {
			if !strings.Contains(res.Body, want) {
				t.Fatalf("%s YAML missing %q:\n%s", tgt, want, res.Body)
			}
		}
	}

	// sing-box JSON + real sing-quic hysteria.ParsePorts validation
	sbRes := CompileTarget(TargetSingBox, nodes, "alice")
	var sbDoc struct {
		Outbounds []struct {
			Type        string   `json:"type"`
			Tag         string   `json:"tag"`
			ServerPort  int      `json:"server_port"`
			ServerPorts []string `json:"server_ports"`
			HopInterval string   `json:"hop_interval"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal([]byte(sbRes.Body), &sbDoc); err != nil {
		t.Fatalf("sing-box invalid JSON: %v\n%s", err, sbRes.Body)
	}
	var foundSB bool
	for _, ob := range sbDoc.Outbounds {
		if ob.Tag != "hy2-hop" {
			continue
		}
		foundSB = true
		if ob.ServerPort != 443 {
			t.Fatalf("sing-box server_port: want 443, got %d", ob.ServerPort)
		}
		wantPorts := []string{"5001:5001", "20000:30000"}
		if !reflect.DeepEqual(ob.ServerPorts, wantPorts) {
			t.Fatalf("sing-box server_ports: want %v, got %v", wantPorts, ob.ServerPorts)
		}
		if ob.HopInterval != "15s" {
			t.Fatalf("sing-box hop_interval: want %q, got %q", "15s", ob.HopInterval)
		}
		parsedPorts, err := hysteria.ParsePorts(ob.ServerPorts)
		if err != nil {
			t.Fatalf("sing-quic hysteria.ParsePorts rejected %v: %v", ob.ServerPorts, err)
		}
		if len(parsedPorts) == 0 {
			t.Fatalf("sing-quic hysteria.ParsePorts returned empty slice for %v", ob.ServerPorts)
		}
	}
	if !foundSB {
		t.Fatalf("sing-box output missing hy2-hop outbound:\n%s", sbRes.Body)
	}

	// surge & surge-mac
	for _, tgt := range []string{TargetSurge, TargetSurgeMac} {
		res := CompileTarget(tgt, nodes, "alice")
		for _, want := range []string{
			`port-hopping="5001;20000-30000"`,
			"port-hopping-interval=15",
		} {
			if !strings.Contains(res.Body, want) {
				t.Fatalf("%s conf missing %q:\n%s", tgt, want, res.Body)
			}
		}
	}

	// loon
	loonRes := CompileTarget(TargetLoon, nodes, "alice")
	for _, want := range []string{
		`server-ports="5001,20000:30000"`,
		"hop-interval=15",
	} {
		if !strings.Contains(loonRes.Body, want) {
			t.Fatalf("loon conf missing %q:\n%s", want, loonRes.Body)
		}
	}

	// classic clash still excludes hysteria2
	clashRes := CompileTarget(TargetClash, nodes, "alice")
	if clashRes.NodeCount != 0 || strings.Contains(clashRes.Body, "hy2-hop") || strings.Contains(clashRes.Body, "hysteria2") {
		t.Fatalf("classic clash must still exclude hysteria2, got count=%d:\n%s", clashRes.NodeCount, clashRes.Body)
	}
}

func TestHy2WithoutPortHoppingUnchanged(t *testing.T) {
	node := SubNode{
		Name:     "hy2-plain",
		Protocol: "hysteria2",
		Server:   "hy2.example.com",
		Port:     443,
		Password: "secretpw",
		Security: "tls",
		SNI:      "hy2.example.com",
	}
	wantURI := "hysteria2://secretpw@hy2.example.com:443?sni=hy2.example.com#hy2-plain"
	if got := FormatNodeShareURI(node); got != wantURI {
		t.Fatalf("plain hy2 URI changed: want %q, got %q", wantURI, got)
	}

	forbidden := []string{
		"mport",
		"ports:",
		"server_ports",
		"port-hopping",
		"server-ports",
		"hop-interval",
		"hop_interval",
		"port-hopping-interval",
	}
	nodes := []SubNode{node}
	for _, tgt := range AllTargets {
		res := CompileTarget(tgt, nodes, "alice")
		hay := res.Body
		if tgt == TargetV2Ray {
			raw, err := base64.StdEncoding.DecodeString(res.Body)
			if err != nil {
				t.Fatalf("v2ray invalid base64: %v", err)
			}
			hay = string(raw)
		}
		for _, bad := range forbidden {
			if strings.Contains(hay, bad) {
				t.Fatalf("target %s emitted unexpected %q without port hopping:\n%s", tgt, bad, hay)
			}
		}
	}
}

func TestHy2PortHoppingKVSyncEndToEnd(t *testing.T) {
	ctx := context.Background()
	store, err := db.Open(ctx, filepath.Join(t.TempDir(), "hy2_kv.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer store.Close()

	kr, _ := crypto.NewKeyRing(bytes.Repeat([]byte{0x77}, crypto.MasterKeyLen))
	kvMock := newHy2MockCFAPI()
	cfSvc := cf.NewService(store.DB, kr, kvMock)
	nodeSvc := nodemgt.NewService(store.DB, kr, nil, cfSvc)
	subSvc := NewService(store.DB, kr, cfSvc)

	mode := "cf_kv"
	base := "https://sub.example.com"
	pathSeg := "s"
	acc, ns, tok := "acc1", "ns1", "pub-kv-token-123456"
	if _, err := cfSvc.UpdateEdgeConfig(ctx, cf.EdgeConfigInput{
		SubMode: &mode, SubBaseURL: &base, SubPath: &pathSeg,
		PublicKVAccountID: &acc, PublicKVNamespaceID: &ns, PublicKVToken: &tok,
	}); err != nil {
		t.Fatalf("edge config: %v", err)
	}

	now := db.NowUTC()
	nowStr := db.FormatUTC(now)
	_, err = store.DB.Exec(`INSERT INTO servers(uuid, name, token_hash, ipv4, created_at, updated_at) VALUES('n1','HK-1','h1','1.2.3.4',?,?)`, nowStr, nowStr)
	if err != nil {
		t.Fatalf("insert server: %v", err)
	}

	cert, _, err := nodeSvc.CreateCert(ctx, nodemgt.CertInput{
		Mode:     "file",
		Domain:   "hk.example.com",
		NodeUUID: "n1",
		CertPath: "/opt/lite-plus-agent/certs/hk.example.com.crt",
		KeyPath:  "/opt/lite-plus-agent/certs/hk.example.com.key",
	})
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}

	inb, _, err := nodeSvc.CreateInbound(ctx, nodemgt.InboundInput{
		NodeUUID: "n1",
		Name:     "HK-Hy2",
		Protocol: "hysteria2",
		Core:     "sing-box",
		Port:     443,
		Security: "tls",
		CertID:   cert.ID,
		Settings: nodemgt.InboundSettings{
			TLSDomain: "hk.example.com",
		},
	})
	if err != nil {
		t.Fatalf("create hy2 inbound: %v", err)
	}

	expFuture := db.FormatUTC(now.Add(30 * 24 * time.Hour))
	user, _, err := nodeSvc.CreateUser(ctx, nodemgt.ProxyUserInput{
		Username:  "dave",
		ExpiresAt: &expFuture,
		Grants:    &[]nodemgt.GrantRef{{InboundID: inb.ID}},
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	rawToken := user.Subscriptions[0].Token

	readPayload := func() KVSubPayload {
		t.Helper()
		raw, ok, err := kvMock.GetKV(ctx, "", "", "", "sub:"+rawToken)
		if err != nil || !ok {
			t.Fatalf("GetKV sub:%s failed: ok=%v err=%v", rawToken, ok, err)
		}
		var p KVSubPayload
		if err := json.Unmarshal(raw, &p); err != nil {
			t.Fatalf("unmarshal KVSubPayload: %v", err)
		}
		return p
	}

	// 1. Initial push without port hopping
	pushed, err := subSvc.SyncUserToKV(ctx, user.ID, false)
	if err != nil || !pushed {
		t.Fatalf("initial sync failed: pushed=%v err=%v", pushed, err)
	}
	p0 := readPayload()
	if strings.Contains(p0.NodesPreview[0].URI, "mport=") {
		t.Fatalf("initial URI should not contain mport=: %s", p0.NodesPreview[0].URI)
	}
	if strings.Contains(p0.Targets[TargetMihomo], "ports:") {
		t.Fatalf("initial mihomo should not contain ports:")
	}

	// 2. Enable port hopping -> ContentHash changes and re-pushes
	if _, _, err := nodeSvc.UpdateInbound(ctx, inb.ID, nodemgt.InboundInput{
		NodeUUID: "n1",
		Name:     "HK-Hy2",
		Protocol: "hysteria2",
		Core:     "sing-box",
		Port:     443,
		Security: "tls",
		CertID:   cert.ID,
		Settings: nodemgt.InboundSettings{
			TLSDomain:           "hk.example.com",
			PortHoppingPorts:    "20000-30000,5001",
			HasPortHoppingPorts: true,
			HopIntervalSec:      20,
			HasHopIntervalSec:   true,
		},
	}); err != nil {
		t.Fatalf("enable port hopping: %v", err)
	}
	pushed, err = subSvc.SyncUserToKV(ctx, user.ID, false)
	if err != nil || !pushed {
		t.Fatalf("sync after enabling hopping failed: pushed=%v err=%v", pushed, err)
	}
	p1 := readPayload()
	if p1.ContentHash == p0.ContentHash {
		t.Fatalf("expected ContentHash to change when enabling port hopping")
	}
	if !strings.Contains(p1.NodesPreview[0].URI, "mport=5001,20000-30000&hop-interval=20") {
		t.Fatalf("nodes_preview[0].URI missing mport: %s", p1.NodesPreview[0].URI)
	}
	if !strings.Contains(p1.Targets[TargetMihomo], `ports: "5001,20000-30000"`) ||
		!strings.Contains(p1.Targets[TargetMihomo], "hop-interval: 20") {
		t.Fatalf("mihomo target missing hopping fields:\n%s", p1.Targets[TargetMihomo])
	}
	if !strings.Contains(p1.Targets[TargetSurge], `port-hopping="5001;20000-30000"`) {
		t.Fatalf("surge target missing port-hopping:\n%s", p1.Targets[TargetSurge])
	}
	if !strings.Contains(p1.Targets[TargetLoon], `server-ports="5001,20000:30000"`) {
		t.Fatalf("loon target missing server-ports:\n%s", p1.Targets[TargetLoon])
	}
	if !strings.Contains(p1.Targets[TargetSingBox], `"20000:30000"`) ||
		!strings.Contains(p1.Targets[TargetSingBox], `"5001:5001"`) ||
		!strings.Contains(p1.Targets[TargetSingBox], `"20s"`) {
		t.Fatalf("sing-box target missing server_ports/hop_interval:\n%s", p1.Targets[TargetSingBox])
	}

	// 3. Update range and interval -> ContentHash changes and re-pushes
	if _, _, err := nodeSvc.UpdateInbound(ctx, inb.ID, nodemgt.InboundInput{
		NodeUUID: "n1",
		Name:     "HK-Hy2",
		Protocol: "hysteria2",
		Core:     "sing-box",
		Port:     443,
		Security: "tls",
		CertID:   cert.ID,
		Settings: nodemgt.InboundSettings{
			TLSDomain:           "hk.example.com",
			PortHoppingPorts:    "30000-40000",
			HasPortHoppingPorts: true,
			HopIntervalSec:      45,
			HasHopIntervalSec:   true,
		},
	}); err != nil {
		t.Fatalf("update port hopping: %v", err)
	}
	pushed, err = subSvc.SyncUserToKV(ctx, user.ID, false)
	if err != nil || !pushed {
		t.Fatalf("sync after updating hopping failed: pushed=%v err=%v", pushed, err)
	}
	p2 := readPayload()
	if p2.ContentHash == p1.ContentHash {
		t.Fatalf("expected ContentHash to change when updating port hopping")
	}
	if !strings.Contains(p2.NodesPreview[0].URI, "mport=30000-40000&hop-interval=45") {
		t.Fatalf("updated nodes_preview[0].URI unexpected: %s", p2.NodesPreview[0].URI)
	}

	// 4. Clear port hopping -> ContentHash changes and re-pushes without hopping fields
	if _, _, err := nodeSvc.UpdateInbound(ctx, inb.ID, nodemgt.InboundInput{
		NodeUUID: "n1",
		Name:     "HK-Hy2",
		Protocol: "hysteria2",
		Core:     "sing-box",
		Port:     443,
		Security: "tls",
		CertID:   cert.ID,
		Settings: nodemgt.InboundSettings{
			TLSDomain:           "hk.example.com",
			PortHoppingPorts:    "",
			HasPortHoppingPorts: true,
		},
	}); err != nil {
		t.Fatalf("clear port hopping: %v", err)
	}
	pushed, err = subSvc.SyncUserToKV(ctx, user.ID, false)
	if err != nil || !pushed {
		t.Fatalf("sync after clearing hopping failed: pushed=%v err=%v", pushed, err)
	}
	p3 := readPayload()
	if p3.ContentHash == p2.ContentHash {
		t.Fatalf("expected ContentHash to change when clearing port hopping")
	}
	if strings.Contains(p3.NodesPreview[0].URI, "mport=") || strings.Contains(p3.NodesPreview[0].URI, "hop-interval=") {
		t.Fatalf("cleared URI still contains hopping fields: %s", p3.NodesPreview[0].URI)
	}
	if strings.Contains(p3.Targets[TargetMihomo], "ports:") ||
		strings.Contains(p3.Targets[TargetSingBox], "server_ports") ||
		strings.Contains(p3.Targets[TargetSurge], "port-hopping") ||
		strings.Contains(p3.Targets[TargetLoon], "server-ports") {
		t.Fatalf("cleared targets still contain hopping fields")
	}
	if kvMock.putCount() != 4 {
		t.Fatalf("expected 4 KV pushes across lifecycle, got %d", kvMock.putCount())
	}
}

func TestParseExtraURIHy2PortHopping(t *testing.T) {
	n1, ok := parseExtraURI("hysteria2://pw@example.com:20000-50000?sni=example.com&hop-interval=25#ext1", "", "")
	if !ok {
		t.Fatalf("expected ext1 to parse")
	}
	if n1.Protocol != "hysteria2" || n1.Server != "example.com" || n1.Port != 20000 ||
		n1.SNI != "example.com" || n1.PortHoppingPorts != "20000-50000" || n1.HopIntervalSec != 25 || n1.Name != "ext1" {
		t.Fatalf("unexpected ext1 node: %+v", n1)
	}

	n2, ok := parseExtraURI("hysteria2://pw@example.com:443?mport=20000-30000,40000-45000&hop_interval=15#ext2", "", "")
	if !ok {
		t.Fatalf("expected ext2 to parse")
	}
	if n2.Protocol != "hysteria2" || n2.Server != "example.com" || n2.Port != 443 ||
		n2.PortHoppingPorts != "20000-30000,40000-45000" || n2.HopIntervalSec != 15 || n2.Name != "ext2" {
		t.Fatalf("unexpected ext2 node: %+v", n2)
	}

	// hy2:// scheme, mport takes precedence over authority range, trailing "s" stripped
	n3, ok := parseExtraURI("hy2://pw@example.com:10000-15000?mport=30000-40000,5001&hop-interval=20s#ext3", "", "")
	if !ok {
		t.Fatalf("expected ext3 to parse")
	}
	if n3.Protocol != "hysteria2" || n3.Port != 10000 ||
		n3.PortHoppingPorts != "5001,30000-40000" || n3.HopIntervalSec != 20 {
		t.Fatalf("unexpected ext3 node: %+v", n3)
	}
}
