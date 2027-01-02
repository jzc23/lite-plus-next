package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/common/listener"
	sbTLS "github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/common/uot"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/naive"
	"github.com/sagernet/sing-box/transport/v2rayhttp"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/baderror"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/rw"
	aTLS "github.com/sagernet/sing/common/tls"
	sHttp "github.com/sagernet/sing/protocol/http"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c" //nolint:staticcheck
)

const naivePaddingCount = 8

type naiveInboundOptions struct {
	option.NaiveInboundOptions
	Masquerade string `json:"masquerade,omitempty"`
}

func registerMasqueradeNaiveInbound(registry *inbound.Registry) {
	inbound.Register[naiveInboundOptions](registry, C.TypeNaive, newMasqueradeNaiveInbound)
}

type masqueradeNaiveInbound struct {
	inbound.Adapter
	ctx             context.Context
	router          adapter.ConnectionRouterEx
	logger          logger.ContextLogger
	options         naiveInboundOptions
	listener        *listener.Listener
	network         []string
	authenticator   *auth.Authenticator
	tlsConfig       sbTLS.ServerConfig
	httpServer      *http.Server
	masqueradeProxy http.Handler
}

func newMasqueradeNaiveInbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options naiveInboundOptions) (adapter.Inbound, error) {
	inb := &masqueradeNaiveInbound{
		Adapter: inbound.NewAdapter(C.TypeNaive, tag),
		ctx:     ctx,
		router:  uot.NewRouter(router, logger),
		logger:  logger,
		options: options,
		listener: listener.New(listener.Options{
			Context: ctx,
			Logger:  logger,
			Listen:  options.ListenOptions,
		}),
		network:       options.Network.Build(),
		authenticator: auth.NewAuthenticator(options.Users),
	}
	if common.Contains(inb.network, N.NetworkUDP) {
		if options.TLS == nil || !options.TLS.Enabled {
			return nil, E.New("TLS is required for QUIC server")
		}
	}
	if len(options.Users) == 0 {
		return nil, E.New("missing users")
	}
	if options.TLS != nil {
		tlsConfig, err := sbTLS.NewServer(ctx, logger, common.PtrValueOrDefault(options.TLS))
		if err != nil {
			return nil, err
		}
		inb.tlsConfig = tlsConfig
	}
	if masq := strings.TrimSpace(options.Masquerade); masq != "" {
		u, err := url.Parse(masq)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, E.New("invalid naive masquerade URL: ", masq)
		}
		rp := httputil.NewSingleHostReverseProxy(u)
		origDirector := rp.Director
		rp.Director = func(req *http.Request) {
			origHost := req.Host
			origDirector(req)
			// Preserve incoming Host header so the built-in decoy server routes by domain.
			if origHost != "" {
				req.Host = origHost
			}
		}
		rp.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
			inb.logger.Warn("naive masquerade reverse proxy error: ", err)
			w.WriteHeader(http.StatusBadGateway)
		}
		inb.masqueradeProxy = rp
	}
	return inb, nil
}

func (n *masqueradeNaiveInbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	if n.tlsConfig != nil {
		if err := n.tlsConfig.Start(); err != nil {
			return E.Cause(err, "create TLS config")
		}
		scope.Add(n.tlsConfig.Close)
	}
	scope.Add(n.listener.Close)
	if common.Contains(n.network, N.NetworkTCP) {
		tcpListener, err := n.listener.ListenTCP()
		if err != nil {
			return err
		}
		n.httpServer = &http.Server{
			//nolint:staticcheck
			Handler:           h2c.NewHandler(n, &http2.Server{}),
			ReadHeaderTimeout: 5 * time.Second,
			MaxHeaderBytes:    8192,
			BaseContext: func(net.Listener) context.Context {
				return n.ctx
			},
		}
		ln := net.Listener(tcpListener)
		if n.tlsConfig != nil {
			if len(n.tlsConfig.NextProtos()) == 0 {
				n.tlsConfig.SetNextProtos([]string{http2.NextProtoTLS, "http/1.1"})
			} else if !common.Contains(n.tlsConfig.NextProtos(), http2.NextProtoTLS) {
				n.tlsConfig.SetNextProtos(append([]string{http2.NextProtoTLS}, n.tlsConfig.NextProtos()...))
			}
			ln = aTLS.NewListener(tcpListener, n.tlsConfig)
		}
		go func() {
			sErr := n.httpServer.Serve(ln)
			if sErr != nil && !errors.Is(sErr, http.ErrServerClosed) {
				n.logger.Error("naive http server serve error: ", sErr)
			}
		}()
		scope.Add(n.httpServer.Close)
	}

	if common.Contains(n.network, N.NetworkUDP) && naive.ConfigureHTTP3ListenerFunc != nil {
		http3Server, err := naive.ConfigureHTTP3ListenerFunc(n.ctx, n.logger, n.listener, n, n.tlsConfig, n.options.NaiveInboundOptions)
		if err == nil {
			scope.Add(http3Server.Close)
		} else if len(n.network) > 1 {
			n.logger.Warn(E.Cause(err, "naive http3 disabled"))
		} else {
			return err
		}
	}

	return nil
}

func (n *masqueradeNaiveInbound) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	ctx := log.ContextWithNewID(request.Context())
	if request.Method != http.MethodConnect {
		if n.masqueradeProxy != nil {
			n.masqueradeProxy.ServeHTTP(writer, request)
			return
		}
		rejectNaiveHTTP(writer, http.StatusBadRequest)
		n.badRequest(ctx, request, E.New("not CONNECT request"))
		return
	}
	if request.Header.Get("Padding") == "" {
		rejectNaiveHTTP(writer, http.StatusBadRequest)
		n.badRequest(ctx, request, E.New("missing naive padding"))
		return
	}
	userName, password, authOk := sHttp.ParseBasicAuth(request.Header.Get("Proxy-Authorization"))
	if authOk {
		authOk = n.authenticator.Verify(userName, password)
	}
	if !authOk {
		// When masquerade is enabled, avoid returning 407 Proxy Authentication Required
		// which would reveal the proxy's existence to active probers.
		if n.masqueradeProxy != nil {
			rejectNaiveHTTP(writer, http.StatusBadRequest)
		} else {
			rejectNaiveHTTP(writer, http.StatusProxyAuthRequired)
		}
		n.badRequest(ctx, request, E.New("authorization failed"))
		return
	}

	writer.Header().Set("Padding", generateNaivePaddingHeader())
	if reqTypes := request.Header.Get("Padding-Type-Request"); strings.Contains(reqTypes, "1") {
		writer.Header().Set("Padding-Type-Reply", "1")
	}
	writer.WriteHeader(http.StatusOK)
	if flusher, ok := writer.(http.Flusher); ok {
		flusher.Flush()
	}

	hostPort := request.Header.Get("-connect-authority")
	if hostPort == "" {
		hostPort = request.URL.Host
		if hostPort == "" {
			hostPort = request.Host
		}
	}
	source := sHttp.SourceAddress(request)
	destination := M.ParseSocksaddr(hostPort).Unwrap()

	if hijacker, isHijacker := writer.(http.Hijacker); isHijacker {
		conn, reader, err := hijacker.Hijack()
		if err != nil {
			n.badRequest(ctx, request, E.New("hijack failed"))
			return
		}
		if cacheLen := reader.Reader.Buffered(); cacheLen > 0 {
			cache := buf.NewSize(cacheLen)
			_, err = cache.ReadFullFrom(reader.Reader, cacheLen)
			if err != nil {
				cache.Release()
				conn.Close()
				n.badRequest(ctx, request, E.Cause(err, "read cache"))
				return
			}
			conn = bufio.NewCachedConn(conn, cache)
		}
		n.newConnection(ctx, false, &naiveProxyConn{Conn: conn}, userName, source, destination)
	} else {
		n.newConnection(ctx, true, &naiveProxyH2Conn{
			reader:        request.Body,
			writer:        writer,
			flusher:       writer.(http.Flusher),
			remoteAddress: source,
		}, userName, source, destination)
	}
}

func (n *masqueradeNaiveInbound) newConnection(ctx context.Context, waitForClose bool, conn net.Conn, userName string, source M.Socksaddr, destination M.Socksaddr) {
	if userName != "" {
		n.logger.InfoContext(ctx, "[", userName, "] inbound connection from ", source)
		n.logger.InfoContext(ctx, "[", userName, "] inbound connection to ", destination)
	} else {
		n.logger.InfoContext(ctx, "inbound connection from ", source)
		n.logger.InfoContext(ctx, "inbound connection to ", destination)
	}
	var metadata adapter.InboundContext
	metadata.Inbound = n.Tag()
	metadata.InboundType = n.Type()
	//nolint:staticcheck
	metadata.InboundDetour = n.listener.ListenOptions().Detour
	//nolint:staticcheck
	metadata.Source = source
	metadata.Destination = destination
	metadata.OriginDestination = M.SocksaddrFromNet(conn.LocalAddr()).Unwrap()
	metadata.User = userName
	if !waitForClose {
		n.router.RouteConnectionEx(ctx, conn, metadata, nil)
	} else {
		done := make(chan struct{})
		wrapper := v2rayhttp.NewHTTP2Wrapper(conn)
		n.router.RouteConnectionEx(ctx, wrapper, metadata, N.OnceClose(func(error) {
			close(done)
		}))
		<-done
		wrapper.CloseWrapper()
	}
}

func (n *masqueradeNaiveInbound) badRequest(ctx context.Context, request *http.Request, err error) {
	n.logger.ErrorContext(ctx, E.Cause(err, "process connection from ", request.RemoteAddr))
}

func rejectNaiveHTTP(writer http.ResponseWriter, statusCode int) {
	hijacker, ok := writer.(http.Hijacker)
	if !ok {
		writer.WriteHeader(statusCode)
		return
	}
	conn, _, err := hijacker.Hijack()
	if err != nil {
		writer.WriteHeader(statusCode)
		return
	}
	if tcpConn, isTCP := common.Cast[*net.TCPConn](conn); isTCP {
		_ = tcpConn.SetLinger(0)
	}
	_ = conn.Close()
}

func generateNaivePaddingHeader() string {
	paddingLen := rand.Intn(32) + 30
	padding := make([]byte, paddingLen)
	bits := rand.Uint64()
	for i := range 16 {
		padding[i] = "!#$()+<>?@[]^`{}"[bits&15]
		bits >>= 4
	}
	for i := 16; i < paddingLen; i++ {
		padding[i] = '~'
	}
	return string(padding)
}

type naivePaddingConn struct {
	readPadding      int
	writePadding     int
	readRemaining    int
	paddingRemaining int
}

func (p *naivePaddingConn) readWithPadding(reader io.Reader, buffer []byte) (n int, err error) {
	if p.readRemaining > 0 {
		if len(buffer) > p.readRemaining {
			buffer = buffer[:p.readRemaining]
		}
		n, err = reader.Read(buffer)
		if err != nil {
			return
		}
		p.readRemaining -= n
		return
	}
	if p.paddingRemaining > 0 {
		err = rw.SkipN(reader, p.paddingRemaining)
		if err != nil {
			return
		}
		p.paddingRemaining = 0
	}
	if p.readPadding < naivePaddingCount {
		var paddingHeader []byte
		if len(buffer) >= 3 {
			paddingHeader = buffer[:3]
		} else {
			paddingHeader = make([]byte, 3)
		}
		_, err = io.ReadFull(reader, paddingHeader)
		if err != nil {
			return
		}
		originalDataSize := int(binary.BigEndian.Uint16(paddingHeader[:2]))
		paddingSize := int(paddingHeader[2])
		if len(buffer) > originalDataSize {
			buffer = buffer[:originalDataSize]
		}
		n, err = reader.Read(buffer)
		if err != nil {
			return
		}
		p.readPadding++
		p.readRemaining = originalDataSize - n
		p.paddingRemaining = paddingSize
		return
	}
	return reader.Read(buffer)
}

func (p *naivePaddingConn) writeWithPadding(writer io.Writer, data []byte) (n int, err error) {
	if p.writePadding < naivePaddingCount {
		paddingSize := rand.Intn(256)
		buffer := buf.NewSize(3 + len(data) + paddingSize)
		defer buffer.Release()
		header := buffer.Extend(3)
		binary.BigEndian.PutUint16(header, uint16(len(data)))
		header[2] = byte(paddingSize)
		common.Must1(buffer.Write(data))
		common.Must(buffer.WriteZeroN(paddingSize))
		_, err = writer.Write(buffer.Bytes())
		if err == nil {
			n = len(data)
		}
		p.writePadding++
		return
	}
	return writer.Write(data)
}

func (p *naivePaddingConn) writeBufferWithPadding(writer io.Writer, buffer *buf.Buffer) error {
	if p.writePadding < naivePaddingCount {
		bufferLen := buffer.Len()
		if bufferLen > 65535 {
			_, err := p.writeChunked(writer, buffer.Bytes())
			return err
		}
		paddingSize := rand.Intn(256)
		header := buffer.ExtendHeader(3)
		binary.BigEndian.PutUint16(header, uint16(bufferLen))
		header[2] = byte(paddingSize)
		common.Must(buffer.WriteZeroN(paddingSize))
		p.writePadding++
	}
	return common.Error(writer.Write(buffer.Bytes()))
}

func (p *naivePaddingConn) writeChunked(writer io.Writer, data []byte) (n int, err error) {
	for len(data) > 0 {
		var chunk []byte
		if len(data) > 65535 {
			chunk = data[:65535]
			data = data[65535:]
		} else {
			chunk = data
			data = nil
		}
		var written int
		written, err = p.writeWithPadding(writer, chunk)
		n += written
		if err != nil {
			return
		}
	}
	return
}

func (p *naivePaddingConn) frontHeadroom() int {
	if p.writePadding < naivePaddingCount {
		return 3
	}
	return 0
}

func (p *naivePaddingConn) rearHeadroom() int {
	if p.writePadding < naivePaddingCount {
		return 255
	}
	return 0
}

func (p *naivePaddingConn) writerMTU() int {
	if p.writePadding < naivePaddingCount {
		return 65535
	}
	return 0
}

func (p *naivePaddingConn) readerReplaceable() bool { return p.readPadding == naivePaddingCount }
func (p *naivePaddingConn) writerReplaceable() bool { return p.writePadding == naivePaddingCount }

func wrapNaiveError(err error) error {
	err = baderror.WrapH2(err)
	if naive.WrapError != nil {
		err = naive.WrapError(err)
	}
	return err
}

type naiveProxyConn struct {
	net.Conn
	naivePaddingConn
}

func (c *naiveProxyConn) Read(p []byte) (n int, err error) {
	n, err = c.readWithPadding(c.Conn, p)
	return n, wrapNaiveError(err)
}

func (c *naiveProxyConn) Write(p []byte) (n int, err error) {
	n, err = c.writeChunked(c.Conn, p)
	return n, wrapNaiveError(err)
}

func (c *naiveProxyConn) WriteBuffer(buffer *buf.Buffer) error {
	defer buffer.Release()
	return wrapNaiveError(c.writeBufferWithPadding(c.Conn, buffer))
}

func (c *naiveProxyConn) FrontHeadroom() int      { return c.frontHeadroom() }
func (c *naiveProxyConn) RearHeadroom() int       { return c.rearHeadroom() }
func (c *naiveProxyConn) WriterMTU() int          { return c.writerMTU() }
func (c *naiveProxyConn) Upstream() any           { return c.Conn }
func (c *naiveProxyConn) ReaderReplaceable() bool { return c.readerReplaceable() }
func (c *naiveProxyConn) WriterReplaceable() bool { return c.writerReplaceable() }

type naiveProxyH2Conn struct {
	reader        io.Reader
	writer        io.Writer
	flusher       http.Flusher
	remoteAddress net.Addr
	naivePaddingConn
}

func (c *naiveProxyH2Conn) Read(p []byte) (n int, err error) {
	n, err = c.readWithPadding(c.reader, p)
	return n, wrapNaiveError(err)
}

func (c *naiveProxyH2Conn) Write(p []byte) (n int, err error) {
	n, err = c.writeChunked(c.writer, p)
	if err == nil {
		c.flusher.Flush()
	}
	return n, wrapNaiveError(err)
}

func (c *naiveProxyH2Conn) WriteBuffer(buffer *buf.Buffer) error {
	defer buffer.Release()
	err := c.writeBufferWithPadding(c.writer, buffer)
	if err == nil {
		c.flusher.Flush()
	}
	return wrapNaiveError(err)
}

func (c *naiveProxyH2Conn) Close() error                    { return common.Close(c.reader, c.writer) }
func (c *naiveProxyH2Conn) LocalAddr() net.Addr             { return M.Socksaddr{} }
func (c *naiveProxyH2Conn) RemoteAddr() net.Addr            { return c.remoteAddress }
func (c *naiveProxyH2Conn) SetDeadline(time.Time) error     { return os.ErrInvalid }
func (c *naiveProxyH2Conn) SetReadDeadline(time.Time) error { return os.ErrInvalid }
func (c *naiveProxyH2Conn) SetWriteDeadline(time.Time) error {
	return os.ErrInvalid
}
func (c *naiveProxyH2Conn) NeedAdditionalReadDeadline() bool { return true }
func (c *naiveProxyH2Conn) UpstreamReader() any              { return c.reader }
func (c *naiveProxyH2Conn) UpstreamWriter() any              { return c.writer }
func (c *naiveProxyH2Conn) FrontHeadroom() int               { return c.frontHeadroom() }
func (c *naiveProxyH2Conn) RearHeadroom() int                { return c.rearHeadroom() }
func (c *naiveProxyH2Conn) WriterMTU() int                   { return c.writerMTU() }
func (c *naiveProxyH2Conn) ReaderReplaceable() bool          { return c.readerReplaceable() }
func (c *naiveProxyH2Conn) WriterReplaceable() bool          { return c.writerReplaceable() }
