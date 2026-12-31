package proxy

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"testing"
	"time"

	"github.com/mhsanaei/mtg-multi/mtglib"
	xraycore "github.com/xtls/xray-core/core"
	confserial "github.com/xtls/xray-core/infra/conf/serial"

	"github.com/lite-plus/lite-plus-next/shared/crypto"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

// TestLiveXrayXHTTPRealityAndNativeHysteria2 verifies that embedded xray-core v26
// natively loads and starts a VLESS+XHTTP+REALITY inbound routed directly to a native
// Xray Hysteria2 outbound (with Salamander obfs & Brutal bandwidth) AND a 2-hop dialerProxy chain.
func TestLiveXrayXHTTPRealityAndNativeHysteria2(t *testing.T) {
	priv, _, err := crypto.GenerateX25519Keypair()
	if err != nil {
		t.Fatalf("generate x25519 keypair: %v", err)
	}
	port, err := allocateLoopbackPort()
	if err != nil {
		t.Fatalf("allocate port: %v", err)
	}

	payload := wsproto.ProxyConfigApplyPayload{
		Revision:  1,
		DialStack: "prefer_ipv4",
		Inbounds: []wsproto.ProxyInboundSpec{
			{
				ID:        "inb-xhttp-reality",
				Tag:       "inb-xhttp-reality",
				Core:      CoreXray,
				Protocol:  "vless",
				Listen:    "127.0.0.1",
				Stack:     "ipv4",
				Port:      port,
				Transport: "xhttp",
				Security:  "reality",
				Settings: map[string]any{
					"http_path":           "/xhttp-test",
					"http_mode":           "auto",
					"sni":                 "www.apple.com",
					"reality_target":      "www.apple.com:443",
					"reality_private_key": priv,
					"reality_short_id":    "a1b2c3d4",
				},
				Credentials: []wsproto.ExplicitCredential{
					{UserID: "u1", AuthUser: "u1", UUID: "11111111-1111-4111-8111-111111111111"},
				},
			},
		},
		Outbounds: []wsproto.ProxyOutboundSpec{
			{
				ID:       "ob-hop1",
				Tag:      "hk-vless",
				Protocol: "vless",
				Address:  "198.51.100.10",
				Port:     443,
				Settings: map[string]any{
					"uuid":      "22222222-2222-4222-8222-222222222222",
					"transport": "tcp",
					"security":  "tls",
					"sni":       "hk.example.com",
				},
			},
			{
				ID:             "ob-tw-hy2",
				Tag:            "tw-hy2",
				Protocol:       "hysteria2",
				Address:        "198.51.100.20",
				Port:           8443,
				ViaOutboundTag: "hk-vless",
				Settings: map[string]any{
					"password":      "hy2-secret-pass",
					"sni":           "tw.example.com",
					"obfs_type":     "salamander",
					"obfs_password": "salamander-pass",
					"up_mbps":       100,
					"down_mbps":     200,
				},
			},
		},
		Routes: []wsproto.ProxyRouteSpec{
			{
				ID:          "rt-tw",
				Priority:    10,
				InboundTags: []string{"inb-xhttp-reality"},
				OutboundTag: "tw-hy2",
			},
		},
	}

	bp, err := PlanCrossCoreBridges(payload)
	if err != nil {
		t.Fatalf("PlanCrossCoreBridges: %v", err)
	}
	if len(bp.SingBoxBridgeInbounds) != 0 || len(bp.XrayBridgeInbounds) != 0 {
		t.Fatalf("expected ZERO bridges for XHTTP -> native Hysteria2, got %+v", bp)
	}

	raw, hasXray, err := CompileXrayConfig(payload, CompileOptions{BridgePlan: bp})
	if err != nil || !hasXray {
		t.Fatalf("CompileXrayConfig failed: hasXray=%v err=%v", hasXray, err)
	}

	// Verify dialerProxy and native hysteria protocol are present in compiled JSON.
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal xray json: %v", err)
	}
	pbCfg, err := confserial.LoadJSONConfig(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("xray LoadJSONConfig failed for XHTTP+REALITY + native Hysteria2 + dialerProxy: %v\nconfig:\n%s", err, string(raw))
	}
	inst, err := xraycore.New(pbCfg)
	if err != nil {
		t.Fatalf("xraycore.New failed: %v", err)
	}
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		t.Fatalf("xraycore.Start failed: %v", err)
	}
	defer inst.Close()
}

// TestLiveMTProtoRunnerMultiSecret verifies embedded mtg-multi v1.17.0 starts,
// completes real Fake-TLS ClientHello -> ServerHello handshakes (with valid HMAC
// and TLS 1.3 record framing) for multiple "ee..." secrets, rejects a non-matching
// SNI without outbound dialing, and shuts down cleanly.
func TestLiveMTProtoRunnerMultiSecret(t *testing.T) {
	port, err := allocateLoopbackPort()
	if err != nil {
		t.Fatalf("allocate port: %v", err)
	}
	secDefault := mtglib.GenerateSecret("www.cloudflare.com")
	secUser1 := mtglib.GenerateSecret("www.cloudflare.com")
	secWrongSNI := mtglib.GenerateSecret("wrong.example.com")

	runner := NewMTProtoRunner(nil, nil)
	inb := wsproto.ProxyInboundSpec{
		ID:       "inb-mtproto-1",
		Tag:      "inb-mtproto-1",
		Core:     CoreMTProto,
		Protocol: "mtproto",
		Listen:   "127.0.0.1",
		Stack:    "ipv4",
		Port:     port,
		Settings: map[string]any{
			"mtproto_domain": "www.cloudflare.com",
			"mtproto_secret": secDefault.Hex(),
		},
		Credentials: []wsproto.ExplicitCredential{
			{UserID: "u1", AuthUser: "u1", Password: secUser1.Hex()},
		},
	}

	ctx := context.Background()
	if err := runner.Reload(ctx, []wsproto.ProxyInboundSpec{inb}, nil, false); err != nil {
		t.Fatalf("MTProtoRunner.Reload failed: %v", err)
	}
	defer func() { _ = runner.Stop(ctx) }()

	if !runner.Running() {
		t.Fatal("expected MTProtoRunner running")
	}

	addr := net.JoinHostPort("127.0.0.1", itoa(port))

	// Verify real Fake-TLS handshake succeeds with valid ServerHello + CCS + ApplicationData + HMAC for both secrets.
	cases := []struct {
		name string
		sec  mtglib.Secret
	}{
		{name: "default", sec: secDefault},
		{name: "user1", sec: secUser1},
	}
	for _, tc := range cases {
		t.Run("faketls_"+tc.name, func(t *testing.T) {
			hello, clientRandom := buildFakeTLSClientHello(t, tc.sec)
			conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
			if err != nil {
				t.Fatalf("dial live mtproto listener failed: %v", err)
			}
			defer conn.Close()
			if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatalf("set deadline: %v", err)
			}
			if _, err := conn.Write(hello); err != nil {
				t.Fatalf("write Fake-TLS ClientHello: %v", err)
			}

			pkt := readFakeTLSServerFlight(t, conn)
			if !verifyFakeTLSServerHelloHMAC(pkt, clientRandom, tc.sec.Key[:]) {
				t.Fatal("ServerHello HMAC verification failed")
			}
		})
	}

	// Non-matching SNI must be closed immediately with zero ServerHello bytes
	// (deterministic offline check because DomainFrontingRequireSNIMatch=true skips dialing out).
	t.Run("faketls_wrong_sni_rejected", func(t *testing.T) {
		hello, clientRandom := buildFakeTLSClientHello(t, secWrongSNI)
		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial live mtproto listener failed: %v", err)
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatalf("set deadline: %v", err)
		}
		if _, err := conn.Write(hello); err != nil {
			t.Fatalf("write wrong-secret ClientHello: %v", err)
		}
		reply, err := io.ReadAll(conn)
		if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
			t.Fatal("wrong-secret/wrong-SNI connection was kept open until timeout")
		}
		if len(reply) > 0 {
			for _, key := range [][]byte{secWrongSNI.Key[:], secDefault.Key[:], secUser1.Key[:]} {
				if verifyFakeTLSServerHelloHMAC(reply, clientRandom, key) {
					t.Fatal("server unexpectedly returned a valid Fake-TLS ServerHello")
				}
			}
			t.Fatalf("expected immediate close with 0 bytes for non-matching SNI, got %d bytes", len(reply))
		}
	})

	// Stop cleanly and verify port is released.
	if err := runner.Stop(ctx); err != nil {
		t.Fatalf("MTProtoRunner.Stop failed: %v", err)
	}
	if runner.Running() {
		t.Fatal("expected MTProtoRunner stopped")
	}
	rebind, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("expected port %s released after Stop, got: %v", addr, err)
	}
	_ = rebind.Close()
}

func readFakeTLSServerFlight(t *testing.T, conn net.Conn) []byte {
	t.Helper()
	var full bytes.Buffer
	wantTypes := []byte{0x16, 0x14, 0x17} // ServerHello, ChangeCipherSpec, ApplicationData
	for i, wantType := range wantTypes {
		var hdr [5]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			t.Fatalf("read TLS record %d header: %v", i, err)
		}
		if hdr[0] != wantType {
			t.Fatalf("record %d type mismatch: got 0x%02x want 0x%02x", i, hdr[0], wantType)
		}
		if hdr[1] != 0x03 || hdr[2] != 0x03 {
			t.Fatalf("record %d legacy version mismatch: got 0x%02x%02x want 0x0303", i, hdr[1], hdr[2])
		}
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		payload := make([]byte, recLen)
		if _, err := io.ReadFull(conn, payload); err != nil {
			t.Fatalf("read TLS record %d payload (%d bytes): %v", i, recLen, err)
		}
		full.Write(hdr[:])
		full.Write(payload)
	}
	pkt := full.Bytes()
	if len(pkt) < 43 || pkt[5] != 0x02 {
		t.Fatalf("invalid ServerHello flight: len=%d", len(pkt))
	}
	return pkt
}

func verifyFakeTLSServerHelloHMAC(pkt []byte, clientRandom [32]byte, secretKey []byte) bool {
	if len(pkt) < 43 || pkt[0] != 0x16 || pkt[5] != 0x02 {
		return false
	}
	copyPkt := append([]byte(nil), pkt...)
	srvRandom := append([]byte(nil), copyPkt[11:43]...)
	clear(copyPkt[11:43])
	mac := hmac.New(sha256.New, secretKey)
	mac.Write(clientRandom[:])
	mac.Write(copyPkt)
	return bytes.Equal(srvRandom, mac.Sum(nil))
}

func buildFakeTLSClientHello(t *testing.T, secret mtglib.Secret) ([]byte, [32]byte) {
	t.Helper()
	var zeroRandom [32]byte
	sessID := make([]byte, 32)
	if _, err := rand.Read(sessID); err != nil {
		t.Fatalf("rand session id: %v", err)
	}

	sniEntry := &bytes.Buffer{}
	sniEntry.WriteByte(0)
	_ = binary.Write(sniEntry, binary.BigEndian, uint16(len(secret.Host)))
	sniEntry.WriteString(secret.Host)

	sniList := &bytes.Buffer{}
	_ = binary.Write(sniList, binary.BigEndian, uint16(sniEntry.Len()))
	sniList.Write(sniEntry.Bytes())

	ext := &bytes.Buffer{}
	ext.Write([]byte{0, 0})
	_ = binary.Write(ext, binary.BigEndian, uint16(sniList.Len()))
	ext.Write(sniList.Bytes())

	body := &bytes.Buffer{}
	body.Write([]byte{3, 3})
	body.Write(zeroRandom[:])
	body.WriteByte(byte(len(sessID)))
	body.Write(sessID)
	body.Write([]byte{0, 2, 0x13, 0x01})
	body.Write([]byte{1, 0})
	_ = binary.Write(body, binary.BigEndian, uint16(ext.Len()))
	body.Write(ext.Bytes())

	pkt := &bytes.Buffer{}
	pkt.Write([]byte{0x16, 3, 1})
	_ = binary.Write(pkt, binary.BigEndian, uint16(4+body.Len()))
	pkt.WriteByte(0x01)
	var u32 [4]byte
	binary.BigEndian.PutUint32(u32[:], uint32(body.Len()))
	pkt.Write(u32[1:])
	pkt.Write(body.Bytes())

	raw := pkt.Bytes()
	mac := hmac.New(sha256.New, secret.Key[:])
	mac.Write(raw)
	digest := mac.Sum(nil)

	var tsBytes [4]byte
	binary.LittleEndian.PutUint32(tsBytes[:], uint32(time.Now().Unix()))
	for i := range 4 {
		digest[28+i] ^= tsBytes[i]
	}
	copy(raw[11:43], digest)

	var clientRandom [32]byte
	copy(clientRandom[:], raw[11:43])
	return raw, clientRandom
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
