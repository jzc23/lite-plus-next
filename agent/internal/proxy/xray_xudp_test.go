package proxy

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	xbuf "github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/mux"
	xnet "github.com/xtls/xray-core/common/net"

	agentrt "github.com/lite-plus/lite-plus-next/agent/internal/runtime"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

func dialVLESSXUDP(t *testing.T, vlessAddr, userUUID string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", vlessAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial vless server %s: %v", vlessAddr, err)
	}
	uuidBytes, err := hex.DecodeString(strings.ReplaceAll(userUUID, "-", ""))
	if err != nil || len(uuidBytes) != 16 {
		_ = conn.Close()
		t.Fatalf("decode uuid %q: len=%d err=%v", userUUID, len(uuidBytes), err)
	}

	hdr := make([]byte, 0, 1+16+1+1)
	hdr = append(hdr, 0x00) // VLESS version
	hdr = append(hdr, uuidBytes...)
	hdr = append(hdr, 0x00) // addons length
	hdr = append(hdr, 0x03) // RequestCommandMux (no port/addr on wire)
	if _, err := conn.Write(hdr); err != nil {
		_ = conn.Close()
		t.Fatalf("write vless mux header: %v", err)
	}
	return conn
}

func writeXUDPNewFrame(t *testing.T, w io.Writer, sessionID uint16, globalID [8]byte, target *net.UDPAddr, payload []byte) {
	t.Helper()
	meta := mux.FrameMetadata{
		SessionID:     sessionID,
		SessionStatus: mux.SessionStatusNew,
		Option:        mux.OptionData,
		Target:        xnet.UDPDestination(xnet.IPAddress(target.IP.To4()), xnet.Port(target.Port)),
		GlobalID:      globalID,
	}
	mb := xbuf.New()
	defer mb.Release()
	dest := meta.Target
	mb.UDP = &dest
	if err := meta.WriteTo(mb); err != nil {
		t.Fatalf("encode XUDP FrameMetadata: %v", err)
	}
	if _, err := w.Write(mb.Bytes()); err != nil {
		t.Fatalf("write XUDP FrameMetadata: %v", err)
	}
	var pktLen [2]byte
	binary.BigEndian.PutUint16(pktLen[:], uint16(len(payload)))
	if _, err := w.Write(pktLen[:]); err != nil {
		t.Fatalf("write XUDP payload length: %v", err)
	}
	if _, err := w.Write(payload); err != nil {
		t.Fatalf("write XUDP payload: %v", err)
	}
}

func writeXUDPEndFrame(t *testing.T, w io.Writer, sessionID uint16) {
	t.Helper()
	meta := mux.FrameMetadata{
		SessionID:     sessionID,
		SessionStatus: mux.SessionStatusEnd,
	}
	mb := xbuf.New()
	defer mb.Release()
	if err := meta.WriteTo(mb); err != nil {
		t.Fatalf("encode XUDP End FrameMetadata: %v", err)
	}
	if _, err := w.Write(mb.Bytes()); err != nil {
		t.Fatalf("write XUDP End FrameMetadata: %v", err)
	}
}

func readVLESSResponseHeaderAndXUDPReply(t *testing.T, conn net.Conn, readVLESSResp bool) []byte {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if readVLESSResp {
		var respHdr [2]byte
		if _, err := io.ReadFull(conn, respHdr[:]); err != nil {
			t.Fatalf("read vless response header: %v", err)
		}
		if addonsLen := int(respHdr[1]); addonsLen > 0 {
			addons := make([]byte, addonsLen)
			if _, err := io.ReadFull(conn, addons); err != nil {
				t.Fatalf("read vless response addons: %v", err)
			}
		}
	}
	br := &xbuf.BufferedReader{Reader: xbuf.NewReader(conn)}
	for {
		var meta mux.FrameMetadata
		if err := meta.Unmarshal(br, false); err != nil {
			t.Fatalf("unmarshal mux response frame: %v", err)
		}
		if meta.Option.Has(mux.OptionData) {
			var pktLen uint16
			if err := binary.Read(br, binary.BigEndian, &pktLen); err != nil {
				t.Fatalf("read XUDP reply length: %v", err)
			}
			out := make([]byte, pktLen)
			if _, err := io.ReadFull(br, out); err != nil {
				t.Fatalf("read XUDP reply payload: %v", err)
			}
			return out
		}
		if meta.SessionStatus == mux.SessionStatusEnd || meta.Option.Has(mux.OptionError) {
			t.Fatalf("unexpected mux end/error frame before reply: %+v", meta)
		}
	}
}

// TestXrayXUDPCloseNoPanicAndMetersBothDirections verifies that real VLESS Mux XUDP
// sessions (with a non-zero 8-byte GlobalID) dispatched through interceptingXrayDispatcher:
//  1. keep inbound.Reader as a raw *pipe.Reader so xray-core's common/mux.(*Session).Close
//     does not panic on s.input.(*pipe.Reader) on End frame, GlobalID takeover, or disconnect,
//  2. relay UDP payloads cleanly in both directions, and
//  3. accurately meter both upload and download bytes in the Interceptor.
func TestXrayXUDPCloseNoPanicAndMetersBothDirections(t *testing.T) {
	echoConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp echo server: %v", err)
	}
	defer echoConn.Close()
	echoAddr := echoConn.LocalAddr().(*net.UDPAddr)

	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, rerr := echoConn.ReadFrom(buf)
			if rerr != nil {
				return
			}
			_, _ = echoConn.WriteTo(buf[:n], addr)
		}
	}()

	vlessPort := reserveFreeTCPPort(t)
	vlessAddr := net.JoinHostPort("127.0.0.1", itoa(vlessPort))
	const userUUID = "22222222-2222-4222-8222-222222222222"

	layout := agentrt.NewLayout(t.TempDir())
	if err := layout.EnsureDirs(); err != nil {
		t.Fatalf("ensure dirs: %v", err)
	}
	mgr := NewManager(ManagerConfig{Layout: layout})
	defer mgr.Stop(context.Background())

	payload := wsproto.ProxyConfigApplyPayload{
		Revision:  1,
		DialStack: "ipv4",
		StatsOn:   true,
		Inbounds: []wsproto.ProxyInboundSpec{
			{
				ID:        "xudp-inb",
				Tag:       "inb-xudp",
				Core:      CoreXray,
				Protocol:  "vless",
				Listen:    "127.0.0.1",
				Stack:     "ipv4",
				Port:      vlessPort,
				Transport: "tcp",
				Security:  "none",
				Credentials: []wsproto.ExplicitCredential{
					{UserID: "u-xudp", AuthUser: "u-xudp@v1", UUID: userUUID},
				},
			},
		},
	}
	if _, err := mgr.ApplyConfig(context.Background(), payload); err != nil {
		t.Fatalf("ApplyConfig failed: %v", err)
	}

	globalID := [8]byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}
	msg1 := bytes.Repeat([]byte("xudp-r1-"), 15) // 120 bytes
	msg2 := bytes.Repeat([]byte("xudp-r2-"), 15) // 120 bytes

	// Round 1: XUDP New with non-zero GlobalID -> echo -> explicit End frame (Session.Close),
	// then close conn1 completely so ctx1 is canceled while the XUDP session is in Expiring state.
	conn1 := dialVLESSXUDP(t, vlessAddr, userUUID)
	writeXUDPNewFrame(t, conn1, 1, globalID, echoAddr, msg1)
	if reply := readVLESSResponseHeaderAndXUDPReply(t, conn1, true); !bytes.Equal(reply, msg1) {
		_ = conn1.Close()
		t.Fatalf("round 1 echo mismatch: got %q want %q", reply, msg1)
	}
	writeXUDPEndFrame(t, conn1, 1)
	_ = conn1.Close()

	// Wait deterministically until Round 1's Session.Close(false) finishes its
	// ReturnAnError(io.EOF) -> Gosched -> Recover -> Status=Expiring transition,
	// avoiding races with Round 2 reusing the same GlobalID under CI load.
	expireDeadline := time.Now().Add(3 * time.Second)
	for {
		mux.XUDPManager.Lock()
		x := mux.XUDPManager.Map[globalID]
		expiring := x != nil && x.Status == mux.Expiring
		mux.XUDPManager.Unlock()
		if expiring {
			break
		}
		if time.Now().After(expireDeadline) {
			t.Fatal("timed out waiting for round 1 XUDP session to enter Expiring state")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Round 2: Second mux connection reuses the SAME GlobalID after conn1 is already dead.
	// This exercises x.Mux.Close(false) detach AND verifies conn1's ctx cancellation did NOT
	// kill the migrated XUDP pipe or prematurely release its Interceptor session.
	conn2 := dialVLESSXUDP(t, vlessAddr, userUUID)
	writeXUDPNewFrame(t, conn2, 2, globalID, echoAddr, msg2)
	if reply := readVLESSResponseHeaderAndXUDPReply(t, conn2, true); !bytes.Equal(reply, msg2) {
		_ = conn2.Close()
		t.Fatalf("round 2 echo mismatch: got %q want %q", reply, msg2)
	}
	// Verify the Interceptor session is still active after conn1 died and KickUser can still terminate it.
	if kicked := mgr.Interceptor().KickUser("u-xudp"); kicked != 1 {
		_ = conn2.Close()
		t.Fatalf("expected 1 active migrated XUDP session to be kicked, got %d", kicked)
	}
	_ = conn2.Close()

	// Poll until server-side XUDP session close flush lands.
	wantMin := int64(len(msg1) + len(msg2))
	var totalUp, totalDown int64
	flushDeadline := time.Now().Add(2 * time.Second)
	for {
		batch := mgr.Interceptor().FlushUsageBatch()
		for _, rec := range batch.Records {
			if rec.UserID == "u-xudp" && rec.InboundID == "xudp-inb" {
				totalUp += rec.UploadBytes
				totalDown += rec.DownloadBytes
			}
		}
		if (totalUp >= wantMin && totalDown >= wantMin) || time.Now().After(flushDeadline) {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if totalUp < wantMin || totalDown < wantMin {
		t.Fatalf("expected XUDP upload & download >= %d bytes, got up=%d down=%d",
			wantMin, totalUp, totalDown)
	}
}
