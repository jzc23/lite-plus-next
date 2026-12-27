package proxy

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"sync/atomic"
	"testing"
	"time"

	xraycore "github.com/xtls/xray-core/core"
	confserial "github.com/xtls/xray-core/infra/conf/serial"

	"github.com/lite-plus/lite-plus-next/shared/crypto"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

const (
	realityTestSNI      = "reality-large-cert.example.test"
	realityTestShortID  = "a1b2c3d4"
	realityTestUUID     = "11111111-1111-4111-8111-111111111111"
	realityClientSent   = "REALITY-AUTH-CLIENT-SENTINEL-2026\n"
	realityEchoServerAck = "REALITY-AUTH-ECHO-ACK-2026\n"
	realityDecoyPayload = "DECOY-TARGET-NEVER-AUTHENTICATED\n"
)

// makeLargeTLSCertificate builds a self-signed TLS 1.3 certificate whose DER
// encoding is strictly larger than 9000 bytes (and safely under the 16 KiB TLS
// record limit) so that the decoy server's Certificate handshake record exceeds
// the legacy 8192-byte xtls/reality buffer (e.g. www.microsoft.com:443 at 8273 bytes).
func makeLargeTLSCertificate(t *testing.T, serverName string) (tls.Certificate, int) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	dnsNames := make([]string, 0, 360)
	dnsNames = append(dnsNames, serverName)
	for i := 0; i < 350; i++ {
		dnsNames = append(dnsNames, fmt.Sprintf("san-%03d.padding.example.test", i))
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: serverName},
		DNSNames:     dnsNames,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create large certificate: %v", err)
	}
	if len(der) <= 9000 || len(der) >= 15000 {
		t.Fatalf("expected large cert DER in (9000, 15000) bytes, got %d", len(der))
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}, len(der)
}

// startRecordInspectingDecoyTLS starts a local TLS 1.3 decoy server behind a
// transparent TCP forwarder that measures the largest TLS ApplicationData record
// sent from the server to the client.
func startRecordInspectingDecoyTLS(t *testing.T, cert tls.Certificate) (addr string, maxAppDataRecordLen *atomic.Int64) {
	t.Helper()
	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
	}
	tlsLn, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatalf("listen decoy tls: %v", err)
	}
	t.Cleanup(func() { _ = tlsLn.Close() })

	go func() {
		for {
			c, err := tlsLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
				_, _ = io.WriteString(conn, realityDecoyPayload)
			}(c)
		}
	}()

	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen decoy record inspector: %v", err)
	}
	t.Cleanup(func() { _ = proxyLn.Close() })

	maxAppDataRecordLen = &atomic.Int64{}
	go func() {
		for {
			clientConn, err := proxyLn.Accept()
			if err != nil {
				return
			}
			go func(cc net.Conn) {
				defer cc.Close()
				upstream, err := net.DialTimeout("tcp", tlsLn.Addr().String(), 2*time.Second)
				if err != nil {
					return
				}
				defer upstream.Close()
				go func() {
					_, _ = io.Copy(upstream, cc)
				}()
				// Parse TLS record headers on the server -> client stream.
				hdr := make([]byte, 5)
				for {
					if _, err := io.ReadFull(upstream, hdr); err != nil {
						return
					}
					recType := hdr[0]
					recPayloadLen := int(binary.BigEndian.Uint16(hdr[3:5]))
					totalLen := int64(5 + recPayloadLen)
					if recType == 23 { // ApplicationData (encrypted TLS 1.3 handshake/Certificate)
						for {
							cur := maxAppDataRecordLen.Load()
							if totalLen <= cur || maxAppDataRecordLen.CompareAndSwap(cur, totalLen) {
								break
							}
						}
					}
					if _, err := cc.Write(hdr); err != nil {
						return
					}
					if _, err := io.CopyN(cc, upstream, int64(recPayloadLen)); err != nil {
						return
					}
				}
			}(clientConn)
		}
	}()

	return proxyLn.Addr().String(), maxAppDataRecordLen
}

// startEchoSentinelServer accepts authenticated tunnel connections, asserts they
// deliver realityClientSent, and replies with realityEchoServerAck.
func startEchoSentinelServer(t *testing.T) (addr string, gotSentinel *atomic.Bool) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo sentinel server: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	gotSentinel = &atomic.Bool{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
				line, err := bufio.NewReader(conn).ReadString('\n')
				if err != nil {
					return
				}
				if line == realityClientSent {
					gotSentinel.Store(true)
					_, _ = io.WriteString(conn, realityEchoServerAck)
				}
			}(c)
		}
	}()

	return ln.Addr().String(), gotSentinel
}

func startXrayInstance(t *testing.T, rawCfg []byte, label string) *xraycore.Instance {
	t.Helper()
	pbCfg, err := confserial.LoadJSONConfig(bytes.NewReader(rawCfg))
	if err != nil {
		t.Fatalf("%s LoadJSONConfig: %v\nconfig:\n%s", label, err, string(rawCfg))
	}
	inst, err := xraycore.New(pbCfg)
	if err != nil {
		t.Fatalf("%s xraycore.New: %v", label, err)
	}
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		t.Fatalf("%s xraycore.Start: %v", label, err)
	}
	t.Cleanup(func() { _ = inst.Close() })
	return inst
}

func TestRealityLargeCertificateRecord(t *testing.T) {
	cert, certDERLen := makeLargeTLSCertificate(t, realityTestSNI)
	decoyAddr, maxAppDataRecLen := startRecordInspectingDecoyTLS(t, cert)
	echoAddr, gotSentinel := startEchoSentinelServer(t)

	priv, pub, err := crypto.GenerateX25519Keypair()
	if err != nil {
		t.Fatalf("generate x25519 keypair: %v", err)
	}

	serverPort := reserveFreeTCPPort(t)
	clientPort := reserveFreeTCPPort(t)

	echoHost, echoPortStr, err := net.SplitHostPort(echoAddr)
	if err != nil {
		t.Fatalf("split echo addr: %v", err)
	}
	var echoPort int
	if _, err := fmt.Sscanf(echoPortStr, "%d", &echoPort); err != nil {
		t.Fatalf("parse echo port: %v", err)
	}

	// Build server config via production CompileXrayConfig path.
	serverPayload := wsproto.ProxyConfigApplyPayload{
		Revision:  1,
		DialStack: "ipv4",
		Inbounds: []wsproto.ProxyInboundSpec{
			{
				ID:        "inb-reality-large-cert",
				Tag:       "inb-reality-large-cert",
				Core:      CoreXray,
				Protocol:  "vless",
				Listen:    "127.0.0.1",
				Stack:     "ipv4",
				Port:      serverPort,
				Transport: "tcp",
				Security:  "reality",
				Settings: map[string]any{
					"sni":                 realityTestSNI,
					"reality_target":      decoyAddr,
					"reality_private_key": priv,
					"reality_short_id":    realityTestShortID,
				},
				Credentials: []wsproto.ExplicitCredential{
					{UserID: "u1", AuthUser: "u1", UUID: realityTestUUID},
				},
			},
		},
	}
	serverRaw, hasXray, err := CompileXrayConfig(serverPayload, CompileOptions{})
	if err != nil || !hasXray {
		t.Fatalf("CompileXrayConfig: hasXray=%v err=%v", hasXray, err)
	}
	startXrayInstance(t, serverRaw, "reality-server")

	// Build matching authenticated Xray VLESS+REALITY client config.
	clientCfg := map[string]any{
		"log": map[string]any{"loglevel": "warning"},
		"inbounds": []map[string]any{
			{
				"listen":   "127.0.0.1",
				"port":     clientPort,
				"protocol": "dokodemo-door",
				"settings": map[string]any{
					"address": echoHost,
					"port":    echoPort,
					"network": "tcp",
				},
			},
		},
		"outbounds": []map[string]any{
			{
				"protocol": "vless",
				"settings": map[string]any{
					"vnext": []map[string]any{
						{
							"address": "127.0.0.1",
							"port":    serverPort,
							"users": []map[string]any{
								{
									"id":         realityTestUUID,
									"encryption": "none",
								},
							},
						},
					},
				},
				"streamSettings": map[string]any{
					"network":  "tcp",
					"security": "reality",
					"realitySettings": map[string]any{
						"serverName":  realityTestSNI,
						"fingerprint": "chrome",
						"publicKey":   pub,
						"shortId":     realityTestShortID,
					},
				},
			},
		},
	}
	clientRaw, err := json.Marshal(clientCfg)
	if err != nil {
		t.Fatalf("marshal client config: %v", err)
	}
	startXrayInstance(t, clientRaw, "reality-client")

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", clientPort), 3*time.Second)
	if err != nil {
		t.Fatalf("dial client dokodemo-door: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

	if _, err := io.WriteString(conn, realityClientSent); err != nil {
		t.Fatalf("write client sentinel: %v", err)
	}
	resp, readErr := bufio.NewReader(conn).ReadString('\n')

	maxRec := maxAppDataRecLen.Load()
	if maxRec <= 8273 {
		t.Fatalf("expected decoy TLS 1.3 Certificate record > 8273 bytes on wire, got %d (certDER=%d, readErr=%v)", maxRec, certDERLen, readErr)
	}
	if readErr != nil {
		t.Fatalf("authenticated REALITY handshake/read failed for %d-byte TLS record (certDER=%d): %v (resp=%q)", maxRec, certDERLen, readErr, resp)
	}
	if resp == realityDecoyPayload {
		t.Fatalf("connection fell back to decoy target instead of authenticating REALITY (maxRec=%d, certDER=%d)", maxRec, certDERLen)
	}
	if resp != realityEchoServerAck || !gotSentinel.Load() {
		t.Fatalf("authenticated REALITY round-trip mismatch: resp=%q gotSentinel=%v maxRec=%d certDER=%d", resp, gotSentinel.Load(), maxRec, certDERLen)
	}
}
