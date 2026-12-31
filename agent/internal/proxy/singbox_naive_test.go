package proxy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/option"
	sbJSON "github.com/sagernet/sing/common/json"

	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

func writeSelfSignedCertPair(t *testing.T, dir, host string) (certPath, keyPath string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{host},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certPath = filepath.Join(dir, "cert.pem")
	keyPath = filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return certPath, keyPath
}

func TestCompileNaiveInboundTCPAndQUICWithMasquerade(t *testing.T) {
	payload := wsproto.ProxyConfigApplyPayload{
		Inbounds: []wsproto.ProxyInboundSpec{
			{
				Tag:       "in-naive-h2",
				Protocol:  "naive",
				Core:      CoreSingBox,
				Listen:    "0.0.0.0",
				Port:      8443,
				Transport: "tcp",
				Security:  "tls",
				Settings: map[string]any{
					"sni":        "naive.example.com",
					"masquerade": "http://127.0.0.1:8080",
				},
				Credentials: []wsproto.ExplicitCredential{
					{AuthUser: "alice", Password: "secret-password"},
				},
			},
			{
				Tag:       "in-naive-h3",
				Protocol:  "naive",
				Core:      CoreSingBox,
				Listen:    "0.0.0.0",
				Port:      8444,
				Transport: "quic",
				Security:  "tls",
				Settings: map[string]any{
					"sni":                "naive-h3.example.com",
					"congestion_control": "cubic",
					"masquerade":         "http://127.0.0.1:8080",
				},
				Credentials: []wsproto.ExplicitCredential{
					{AuthUser: "bob", Password: "secret-password-2"},
				},
			},
		},
	}

	raw, hasSB, err := CompileSingBoxConfig(payload, CompileOptions{})
	if err != nil || !hasSB {
		t.Fatalf("CompileSingBoxConfig failed: hasSB=%v err=%v", hasSB, err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal sing-box json: %v", err)
	}
	inbounds, _ := doc["inbounds"].([]any)
	if len(inbounds) != 2 {
		t.Fatalf("expected 2 sing-box inbounds, got %d", len(inbounds))
	}
	h2 := inbounds[0].(map[string]any)
	if h2["type"] != "naive" || h2["network"] != "tcp" || h2["masquerade"] != "http://127.0.0.1:8080" {
		t.Fatalf("unexpected h2 naive inbound: %#v", h2)
	}
	h3 := inbounds[1].(map[string]any)
	if h3["type"] != "naive" || h3["network"] != nil || h3["quic_congestion_control"] != "cubic" || h3["masquerade"] != "http://127.0.0.1:8080" {
		t.Fatalf("unexpected h3 naive inbound: %#v", h3)
	}

	if got := inboundL4Protos("naive", "tcp", nil); len(got) != 1 || got[0] != "tcp" {
		t.Fatalf("expected tcp only for naive+tcp, got %v", got)
	}
	if got := inboundL4Protos("naive", "quic", nil); len(got) != 2 || got[0] != "tcp" || got[1] != "udp" {
		t.Fatalf("expected tcp+udp for naive+quic, got %v", got)
	}
}

func TestEmbeddedSingBoxNaiveInboundMasqueradesToDecoyAndNegotiatesPadding(t *testing.T) {
	decoyHostSeen := ""
	decoySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		decoyHostSeen = r.Host
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<html><body>Fake Decoy Site</body></html>"))
	}))
	defer decoySrv.Close()

	// Pick a free TCP port for the embedded naive inbound.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("pick free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	dir := t.TempDir()
	certPath, keyPath := writeSelfSignedCertPair(t, dir, "naive.local")

	cfgJSON := fmt.Sprintf(`{
		"log": {"level": "error"},
		"inbounds": [{
			"type": "naive",
			"tag": "naive-in",
			"listen": "127.0.0.1",
			"listen_port": %d,
			"network": "tcp",
			"users": [{"username": "alice", "password": "secret"}],
			"masquerade": %q,
			"tls": {
				"enabled": true,
				"server_name": "naive.local",
				"certificate_path": %q,
				"key_path": %q
			}
		}],
		"outbounds": [{"type": "direct", "tag": "direct"}]
	}`, port, decoySrv.URL, certPath, keyPath)

	sbCtx := NewSingBoxContext(context.Background())
	opts, err := sbJSON.UnmarshalExtendedContext[option.Options](sbCtx, []byte(cfgJSON))
	if err != nil {
		t.Fatalf("unmarshal sing-box options: %v", err)
	}
	inst, err := box.New(box.Options{Context: sbCtx, Options: opts})
	if err != nil {
		t.Fatalf("box.New: %v", err)
	}
	if err := inst.Start(); err != nil {
		t.Fatalf("inst.Start: %v", err)
	}
	defer func() { _ = inst.Close() }()

	// 1. Plain HTTPS GET should seamlessly serve the decoy website preserving Host.
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true, ServerName: "naive.local"},
			ForceAttemptHTTP2: true,
		},
	}
	req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("https://127.0.0.1:%d/", port), nil)
	if err != nil {
		t.Fatalf("new GET request: %v", err)
	}
	req.Host = "naive.local"
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET decoy via naive inbound: %v", err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(bodyBytes), "Fake Decoy Site") {
		t.Fatalf("expected 200 Fake Decoy Site, got status=%d body=%q", resp.StatusCode, string(bodyBytes))
	}
	if decoyHostSeen != "naive.local" {
		t.Fatalf("expected decoy Host=naive.local, got %q", decoyHostSeen)
	}

	// 2. Unauthenticated CONNECT must NOT return 407 Proxy Authentication Required when masquerade is active.
	badConnReq, _ := http.NewRequest(http.MethodConnect, fmt.Sprintf("https://127.0.0.1:%d", port), nil)
	badConnReq.Host = "example.com:443"
	badConnReq.Header.Set("Padding", "0123456789abcdef~~~~~~~~~~~~~~~~")
	badConnReq.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("alice:wrong")))
	badResp, err := client.Do(badConnReq)
	if err == nil {
		_ = badResp.Body.Close()
		if badResp.StatusCode == http.StatusProxyAuthRequired {
			t.Fatalf("unauthenticated CONNECT leaked 407 Proxy Authentication Required")
		}
	}
}
