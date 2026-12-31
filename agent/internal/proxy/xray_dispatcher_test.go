package proxy

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/transport"

	agentrt "github.com/lite-plus/lite-plus-next/agent/internal/runtime"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

type stubOutboundManager struct {
	outbound.Manager
	handler outbound.Handler
}

func (m *stubOutboundManager) GetDefaultHandler() outbound.Handler { return m.handler }
func (m *stubOutboundManager) GetHandler(_ string) outbound.Handler { return m.handler }

type noopStatsManager struct{ stats.Manager }

func (noopStatsManager) GetOrRegisterCounter(_ string) (stats.Counter, error) { return nil, nil }
func (noopStatsManager) GetCounter(_ string) stats.Counter                    { return nil }

type trackedCloseConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *trackedCloseConn) Close() error {
	c.closed.Store(true)
	if c.Conn != nil {
		return c.Conn.Close()
	}
	return nil
}

type stalledWriteOutboundHandler struct {
	outbound.Handler
	started      chan struct{}
	writeBlocked chan struct{}
	release      chan struct{}
}

func (h *stalledWriteOutboundHandler) Tag() string  { return "direct" }
func (h *stalledWriteOutboundHandler) Start() error { return nil }
func (h *stalledWriteOutboundHandler) Close() error { return nil }
func (h *stalledWriteOutboundHandler) Dispatch(_ context.Context, link *transport.Link) {
	close(h.started)
	b := buf.New()
	_, _ = b.Write([]byte("blocked-write-data"))
	close(h.writeBlocked)
	// Blocks on net.Pipe write while holding BufferedWriter.Mutex until conn.Close() unblocks it.
	_ = link.Writer.WriteMultiBuffer(buf.MultiBuffer{b})
	<-h.release
}

type echoOutboundHandler struct {
	outbound.Handler
	tag string
}

func (h *echoOutboundHandler) Tag() string  { return h.tag }
func (h *echoOutboundHandler) Start() error { return nil }
func (h *echoOutboundHandler) Close() error { return nil }
func (h *echoOutboundHandler) Dispatch(_ context.Context, link *transport.Link) {
	defer common.Close(link.Writer)
	defer common.Interrupt(link.Reader)
	for {
		mb, err := link.Reader.ReadMultiBuffer()
		if !mb.IsEmpty() {
			if werr := link.Writer.WriteMultiBuffer(mb); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func TestXrayDispatcherDispatchLinkKickClosesConn(t *testing.T) {
	layout := agentrt.NewLayout(t.TempDir())
	_ = layout.EnsureDirs()
	in := NewInterceptor(layout)
	in.ApplyCredentials([]wsproto.ProxyInboundSpec{
		{
			ID:       "inb-dl",
			Tag:      "inb-dl",
			Protocol: "vless",
			Credentials: []wsproto.ExplicitCredential{
				{UserID: "u-dl", AuthUser: "u-dl", QuotaBytes: 10 * 1024 * 1024},
			},
		},
	})

	started := make(chan struct{})
	writeBlocked := make(chan struct{})
	release := make(chan struct{})
	inner := new(dispatcher.DefaultDispatcher)
	om := &stubOutboundManager{handler: &stalledWriteOutboundHandler{started: started, writeBlocked: writeBlocked, release: release}}
	var router routing.Router
	if err := inner.Init(&dispatcher.Config{}, om, router, policy.DefaultManager{}, noopStatsManager{}); err != nil {
		t.Fatalf("DefaultDispatcher.Init: %v", err)
	}
	d := &interceptingXrayDispatcher{DefaultDispatcher: inner, interceptor: in}

	c1, c2 := net.Pipe()
	defer c2.Close()
	conn := &trackedCloseConn{Conn: c1}

	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{
		Source: xnet.TCPDestination(xnet.ParseAddress("203.0.113.9"), 23456),
		Tag:    "inb-dl",
		User:   &protocol.MemoryUser{Email: "u-dl"},
		Conn:   conn,
	})
	bw := buf.NewBufferedWriter(buf.NewWriter(conn))
	if err := bw.SetBuffered(false); err != nil {
		t.Fatalf("SetBuffered(false): %v", err)
	}
	link := &transport.Link{
		Reader: buf.NewReader(conn),
		Writer: bw,
	}
	dest := xnet.TCPDestination(xnet.ParseAddress("198.51.100.9"), 443)

	done := make(chan error, 1)
	go func() {
		done <- d.DispatchLink(ctx, dest, link)
	}()
	<-started
	<-writeBlocked
	time.Sleep(15 * time.Millisecond)

	kickDone := make(chan int, 1)
	go func() {
		kickDone <- in.KickUser("u-dl")
	}()
	select {
	case kicked := <-kickDone:
		if kicked != 1 {
			t.Fatalf("expected KickUser to kick 1 DispatchLink session, got %d", kicked)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("KickUser stalled waiting for blocked BufferedWriter.Close()")
	}
	if !conn.closed.Load() {
		t.Fatal("KickUser on DispatchLink must close in.Conn because net.Conn wrappers do not implement Interruptible")
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("DispatchLink returned unexpected error: %v", err)
	}
}

func TestXrayDispatcherSubSessionKickPreservesOuterConn(t *testing.T) {
	layout := agentrt.NewLayout(t.TempDir())
	_ = layout.EnsureDirs()
	in := NewInterceptor(layout)
	in.ApplyCredentials([]wsproto.ProxyInboundSpec{
		{
			ID:       "inb-mux",
			Tag:      "inb-mux",
			Protocol: "vless",
			Credentials: []wsproto.ExplicitCredential{
				{UserID: "u-mux", AuthUser: "u-mux", QuotaBytes: 10 * 1024 * 1024},
			},
		},
	})

	inner := new(dispatcher.DefaultDispatcher)
	om := &stubOutboundManager{handler: &echoOutboundHandler{tag: "direct"}}
	var router routing.Router
	if err := inner.Init(&dispatcher.Config{}, om, router, policy.DefaultManager{}, noopStatsManager{}); err != nil {
		t.Fatalf("DefaultDispatcher.Init: %v", err)
	}
	d := &interceptingXrayDispatcher{DefaultDispatcher: inner, interceptor: in}

	outerConn := &trackedCloseConn{}
	parentCtx, parentCancel := context.WithCancel(context.Background())
	defer parentCancel()
	ctx := session.ContextWithInbound(parentCtx, &session.Inbound{
		Source: xnet.TCPDestination(xnet.ParseAddress("203.0.113.5"), 12345),
		Tag:    "inb-mux",
		User:   &protocol.MemoryUser{Email: "u-mux"},
		Conn:   outerConn,
	})
	ctx = session.SubContextFromMuxInbound(ctx)

	dest := xnet.TCPDestination(xnet.ParseAddress("198.51.100.1"), 443)
	link, err := d.Dispatch(ctx, dest)
	if err != nil {
		t.Fatalf("Dispatch failed: %v", err)
	}
	if kicked := in.KickUser("u-mux"); kicked != 1 {
		t.Fatalf("expected KickUser to kick 1 mux sub-session, got %d", kicked)
	}
	if outerConn.closed.Load() {
		t.Fatal("KickUser on a Dispatch mux sub-session must not close shared outer mux connection")
	}
	common.Close(link.Writer)
	common.Interrupt(link.Reader)
}

func TestInterceptedSessionPostCloseFlush(t *testing.T) {
	layout := agentrt.NewLayout(t.TempDir())
	_ = layout.EnsureDirs()
	in := NewInterceptor(layout)
	sess, err := in.InterceptSession(nil, ConnMeta{UserID: "u-pc", InboundID: "inb-pc"})
	if err != nil {
		t.Fatalf("InterceptSession: %v", err)
	}
	_ = sess.Close()
	sess.AddUpload(17)
	sess.AddDownload(42)

	batch := in.FlushUsageBatch()
	if len(batch.Records) != 1 || batch.Records[0].UploadBytes != 17 || batch.Records[0].DownloadBytes != 42 {
		t.Fatalf("expected post-close AddUpload/AddDownload to flush immediately, got %+v", batch.Records)
	}
}
