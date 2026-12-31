package proxy

import (
	"net"
	"testing"

	agentrt "github.com/lite-plus/lite-plus-next/agent/internal/runtime"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

func TestInterceptorKickUserDisconnectsWithoutBlacklisting(t *testing.T) {
	layout := agentrt.NewLayout(t.TempDir())
	_ = layout.EnsureDirs()
	in := NewInterceptor(layout)
	in.ApplyCredentials([]wsproto.ProxyInboundSpec{
		{
			ID:       "inb-1",
			Tag:      "inb-1",
			Protocol: "vless",
			Credentials: []wsproto.ExplicitCredential{
				{UserID: "u-active", AuthUser: "u-active", QuotaBytes: 1024 * 1024},
			},
		},
	})

	c1, c2 := net.Pipe()
	defer c2.Close()

	wrapped, err := in.InterceptConn(c1, ConnMeta{
		UserID:    "u-active",
		InboundID: "inb-1",
		ClientIP:  "203.0.113.10",
	})
	if err != nil {
		t.Fatalf("InterceptConn active user before kick failed: %v", err)
	}

	// KickUser must close active session WITHOUT blacklisting user in denied.json.
	kicked := in.KickUser("u-active")
	if kicked != 1 {
		t.Fatalf("expected 1 kicked session, got %d", kicked)
	}
	_ = wrapped.Close()

	// Immediate reconnect MUST succeed (NOT denied!).
	c3, c4 := net.Pipe()
	defer c3.Close()
	defer c4.Close()
	wrapped2, err := in.InterceptConn(c3, ConnMeta{
		UserID:    "u-active",
		InboundID: "inb-1",
		ClientIP:  "203.0.113.10",
	})
	if err != nil {
		t.Fatalf("expected active user to reconnect immediately after KickUser, got err=%v", err)
	}
	_ = wrapped2.Close()

	// By contrast, RevokeUser MUST deny subsequent connections.
	in.RevokeUser("u-active")
	c5, c6 := net.Pipe()
	defer c5.Close()
	defer c6.Close()
	if _, err := in.InterceptConn(c5, ConnMeta{UserID: "u-active", InboundID: "inb-1", ClientIP: "203.0.113.10"}); err == nil {
		t.Fatalf("expected RevokeUser to reject subsequent connections")
	}
}

type closeDuringIOCallConn struct {
	net.Conn
	onRead  func()
	onWrite func()
}

func (c *closeDuringIOCallConn) Read(p []byte) (int, error) {
	n := copy(p, make([]byte, 17))
	if c.onRead != nil {
		c.onRead()
	}
	return n, nil
}

func (c *closeDuringIOCallConn) Write(p []byte) (int, error) {
	if c.onWrite != nil {
		c.onWrite()
	}
	return len(p), nil
}

func TestInterceptedConnPostCloseFlush(t *testing.T) {
	t.Run("write_races_with_close", func(t *testing.T) {
		layout := agentrt.NewLayout(t.TempDir())
		_ = layout.EnsureDirs()
		in := NewInterceptor(layout)

		c1, c2 := net.Pipe()
		defer c2.Close()

		var wrapped *InterceptedConn
		stub := &closeDuringIOCallConn{
			Conn: c1,
			onWrite: func() {
				_ = wrapped.Close()
			},
		}
		var err error
		wrapped, err = in.InterceptConn(stub, ConnMeta{UserID: "u-down", InboundID: "inb-anytls"})
		if err != nil {
			t.Fatalf("InterceptConn: %v", err)
		}

		// Simulate Close() running between c.Conn.Write returning and downPending.Add.
		if _, err := wrapped.Write(make([]byte, 42)); err != nil {
			t.Fatalf("Write: %v", err)
		}

		batch := in.FlushUsageBatch()
		if len(batch.Records) != 1 || batch.Records[0].UploadBytes != 0 || batch.Records[0].DownloadBytes != 42 {
			t.Fatalf("expected post-close Write bytes to flush immediately, got %+v", batch.Records)
		}
	})

	t.Run("read_races_with_close", func(t *testing.T) {
		layout := agentrt.NewLayout(t.TempDir())
		_ = layout.EnsureDirs()
		in := NewInterceptor(layout)

		c1, c2 := net.Pipe()
		defer c2.Close()

		var wrapped *InterceptedConn
		stub := &closeDuringIOCallConn{
			Conn: c1,
			onRead: func() {
				_ = wrapped.Close()
			},
		}
		var err error
		wrapped, err = in.InterceptConn(stub, ConnMeta{UserID: "u-up", InboundID: "inb-anytls"})
		if err != nil {
			t.Fatalf("InterceptConn: %v", err)
		}

		// Simulate Close() running between c.Conn.Read returning and upPending.Add.
		if _, err := wrapped.Read(make([]byte, 64)); err != nil {
			t.Fatalf("Read: %v", err)
		}

		batch := in.FlushUsageBatch()
		if len(batch.Records) != 1 || batch.Records[0].UploadBytes != 17 || batch.Records[0].DownloadBytes != 0 {
			t.Fatalf("expected post-close Read bytes to flush immediately, got %+v", batch.Records)
		}
	})
}
