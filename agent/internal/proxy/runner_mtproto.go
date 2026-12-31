package proxy

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/mhsanaei/mtg-multi/antireplay"
	"github.com/mhsanaei/mtg-multi/essentials"
	"github.com/mhsanaei/mtg-multi/events"
	"github.com/mhsanaei/mtg-multi/ipblocklist"
	"github.com/mhsanaei/mtg-multi/mtglib"
	"github.com/mhsanaei/mtg-multi/network"

	"github.com/lite-plus/lite-plus-next/shared/georule"
	"github.com/lite-plus/lite-plus-next/shared/netguard"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

type activeMTProtoInstance struct {
	proxy     *mtglib.Proxy
	listeners []net.Listener
}

// MTProtoRunner embeds github.com/mhsanaei/mtg-multi/mtglib directly inside lite-agent
// (single binary, zero external sidecar process) with native multi-secret Fake-TLS ("ee..."),
// anti-replay cache, optional ad-tag, optional proxy outbound forwarding via local bridge,
// and automatic rollback on reload failure.
type MTProtoRunner struct {
	interceptor *Interceptor
	log         *slog.Logger

	mu          sync.Mutex
	instances   []*activeMTProtoInstance
	lastSpecs   []wsproto.ProxyInboundSpec
	lastBridges map[string]*CrossCoreBridge
}

// NewMTProtoRunner constructs an embedded mtg-multi runner.
func NewMTProtoRunner(interceptor *Interceptor, log *slog.Logger) *MTProtoRunner {
	if log == nil {
		log = slog.Default()
	}
	return &MTProtoRunner{
		interceptor: interceptor,
		log:         log,
	}
}

func (r *MTProtoRunner) Running() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.instances) > 0
}

func (r *MTProtoRunner) Stop(_ context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopLocked()
	r.lastSpecs = nil
	r.lastBridges = nil
	return nil
}

// Reload starts all MTProto inbounds with their configured secrets and optional outbound bridge.
// Rolls back to previous working MTProto instances if any listener or config fails.
func (r *MTProtoRunner) Reload(ctx context.Context, inbounds []wsproto.ProxyInboundSpec, bridges map[string]*CrossCoreBridge, canOverlap bool) error {
	var mtSpecs []wsproto.ProxyInboundSpec
	for _, inb := range inbounds {
		if effectiveCore(inb) == CoreMTProto {
			mtSpecs = append(mtSpecs, inb)
		}
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if len(mtSpecs) == 0 {
		r.stopLocked()
		r.lastSpecs = nil
		r.lastBridges = nil
		return nil
	}

	prevSpecs := append([]wsproto.ProxyInboundSpec(nil), r.lastSpecs...)
	prevBridges := r.lastBridges

	r.stopLocked()

	started, err := r.startLocked(mtSpecs, bridges, canOverlap)
	if err != nil {
		if len(prevSpecs) > 0 {
			if rb, rbErr := r.startLocked(prevSpecs, prevBridges, canOverlap); rbErr == nil {
				r.instances = rb
				r.lastSpecs = prevSpecs
				r.lastBridges = prevBridges
			}
		}
		return err
	}

	r.instances = started
	r.lastSpecs = mtSpecs
	r.lastBridges = bridges
	_ = ctx
	return nil
}

func (r *MTProtoRunner) stopLocked() {
	for _, inst := range r.instances {
		for _, ln := range inst.listeners {
			_ = ln.Close()
		}
		if inst.proxy != nil {
			inst.proxy.Shutdown()
		}
	}
	r.instances = nil
}

func (r *MTProtoRunner) startLocked(specs []wsproto.ProxyInboundSpec, bridges map[string]*CrossCoreBridge, canOverlap bool) ([]*activeMTProtoInstance, error) {
	started := make([]*activeMTProtoInstance, 0, len(specs))
	cleanupStarted := func() {
		for _, inst := range started {
			for _, ln := range inst.listeners {
				_ = ln.Close()
			}
			if inst.proxy != nil {
				inst.proxy.Shutdown()
			}
		}
	}

	for _, inb := range specs {
		inst, err := r.startOneInbound(inb, bridges, canOverlap)
		if err != nil {
			cleanupStarted()
			return nil, err
		}
		started = append(started, inst)
	}
	return started, nil
}

func (r *MTProtoRunner) startOneInbound(inb wsproto.ProxyInboundSpec, bridges map[string]*CrossCoreBridge, canOverlap bool) (*activeMTProtoInstance, error) {
	secretsMap := make(map[string]mtglib.Secret)
	limitsMap := make(map[string]mtglib.SecretLimits)

	// 1. Default inbound-level Fake-TLS secret (allows zero-user standalone migration from 3x-ui).
	if defSec := strings.TrimSpace(strSetting(inb.Settings, "mtproto_secret")); defSec != "" {
		parsed, err := mtglib.ParseSecret(defSec)
		if err != nil {
			// Do not wrap raw ParseSecret error because mtg-multi embeds raw secret text on empty-host errors.
			return nil, fmt.Errorf("mtproto inbound %q has invalid default Fake-TLS secret format", inb.Tag)
		}
		if err := georule.ValidateFakeTLSDomain(parsed.Host); err != nil {
			return nil, fmt.Errorf("mtproto inbound %q default secret has invalid camouflage domain: %w", inb.Tag, err)
		}
		secretsMap["default"] = parsed
	}

	// 2. Per-user granted Fake-TLS secrets (single-port multi-user via mtg-multi).
	for _, cred := range inb.Credentials {
		rawSec := strings.TrimSpace(cred.Password)
		if rawSec == "" {
			continue
		}
		parsed, err := mtglib.ParseSecret(rawSec)
		if err != nil {
			r.log.Warn("skip invalid per-user mtproto secret (redacted)", "inbound", inb.Tag, "user", cred.AuthUser)
			continue
		}
		if err := georule.ValidateFakeTLSDomain(parsed.Host); err != nil {
			r.log.Warn("skip per-user mtproto secret with disallowed camouflage domain", "inbound", inb.Tag, "user", cred.AuthUser, "err", err)
			continue
		}
		name := cred.AuthUser
		if name == "" {
			name = cred.UserID
		}
		secretsMap[name] = parsed

		var lim mtglib.SecretLimits
		if cred.QuotaBytes > 0 {
			remaining := cred.QuotaBytes - cred.UsedBytes
			if remaining <= 0 {
				lim.Disabled = true
			} else {
				lim.QuotaBytes = remaining
			}
		}
		if cred.ExpiresAt > 0 {
			lim.ExpiresAt = time.Unix(cred.ExpiresAt, 0).UTC()
		}
		if !lim.IsZero() {
			limitsMap[name] = lim
		}
	}

	if len(secretsMap) == 0 {
		dom := strings.TrimSpace(strSetting(inb.Settings, "mtproto_domain"))
		if dom == "" {
			dom = "www.cloudflare.com"
		}
		if err := georule.ValidateFakeTLSDomain(dom); err != nil {
			return nil, fmt.Errorf("mtproto inbound %q invalid camouflage domain: %w", inb.Tag, err)
		}
		secretsMap["default"] = mtglib.GenerateSecret(dom)
	}

	baseDialer, err := network.NewDefaultDialer(network.DefaultTimeout, 0)
	if err != nil {
		return nil, fmt.Errorf("mtproto dialer init: %w", err)
	}
	var dialer network.Dialer = baseDialer
	outTag := strings.TrimSpace(strSetting(inb.Settings, "mtproto_outbound_tag"))
	restrictNativeFronting := false
	switch outTag {
	case "", "direct":
		// Direct egress allowed; domain fronting NativeDialer is still restricted to public IPs only.
	case "block":
		// Fail closed: block all outbound connections instead of falling back to direct egress.
		dialer = rejectMTProtoDialer{}
		restrictNativeFronting = true
	default:
		if bridges == nil {
			return nil, fmt.Errorf("mtproto inbound %q outbound bridge %q is unavailable", inb.Tag, outTag)
		}
		b, ok := bridges[outTag]
		if !ok || b == nil || b.Port <= 0 {
			return nil, fmt.Errorf("mtproto inbound %q outbound bridge %q is unavailable", inb.Tag, outTag)
		}
		proxyURL := &url.URL{
			Scheme: "socks5",
			User:   url.UserPassword(b.Username, b.Password),
			Host:   fmt.Sprintf("127.0.0.1:%d", b.Port),
		}
		sd, serr := network.NewSocks5Dialer(baseDialer, proxyURL)
		if serr != nil {
			return nil, fmt.Errorf("mtproto socks5 bridge dialer for %q: %w", outTag, serr)
		}
		dialer = sd
		restrictNativeFronting = true
	}

	mtgNet, err := network.NewNetwork(dialer, "lite-agent", "1.1.1.1", network.DefaultTimeout)
	if err != nil {
		return nil, fmt.Errorf("mtproto network init: %w", err)
	}
	guardedNet := &guardedMTProtoNetwork{
		Network:  mtgNet,
		blockAll: restrictNativeFronting,
	}

	opts := mtglib.ProxyOpts{
		Secrets:         secretsMap,
		Network:         guardedNet,
		AntiReplayCache: antireplay.NewStableBloomFilter(antireplay.DefaultStableBloomFilterMaxSize, antireplay.DefaultStableBloomFilterErrorRate),
		// Opposite polarity for the same mtglib.IPBlocklist interface:
		// - IPBlocklist rejects when Contains(ip) == true  -> NewNoop() (false) allows all.
		// - IPAllowlist rejects when Contains(ip) == false -> MUST return true to allow all.
		IPBlocklist:                   ipblocklist.NewNoop(),
		IPAllowlist:                   allowAllMTProtoIPs{},
		EventStream:                   events.NewNoopStream(),
		Logger:                        newSlogMTProtoLogger(r.log.With("inbound", inb.Tag)),
		DomainFrontingRequireSNIMatch: true,
	}

	var globalAdTag *[mtglib.AdTagLength]byte
	if adTagHex := strings.TrimSpace(strSetting(inb.Settings, "mtproto_ad_tag")); adTagHex != "" {
		if rawTag, decErr := hex.DecodeString(adTagHex); decErr == nil && len(rawTag) == mtglib.AdTagLength {
			var tagArr [mtglib.AdTagLength]byte
			copy(tagArr[:], rawTag)
			globalAdTag = &tagArr
		}
	}

	px, err := mtglib.NewProxy(opts)
	if err != nil {
		return nil, fmt.Errorf("mtproto create proxy %q: %w", inb.Tag, err)
	}
	if len(limitsMap) > 0 || globalAdTag != nil {
		if err := px.ReplaceSecrets(mtglib.SecretConfig{
			Secrets:     secretsMap,
			GlobalAdTag: globalAdTag,
			Limits:      limitsMap,
		}); err != nil {
			px.Shutdown()
			return nil, fmt.Errorf("mtproto apply secret config %q: %w", inb.Tag, err)
		}
	}

	addrs := FoldListenAddresses(inb.Listen, inb.Stack, canOverlap)
	listeners := make([]net.Listener, 0, len(addrs))
	for _, addr := range addrs {
		netKind := "tcp"
		if addr == "0.0.0.0" {
			netKind = "tcp4"
		} else if addr == "::" && !canOverlap {
			netKind = "tcp6"
		}
		ln, lerr := net.Listen(netKind, net.JoinHostPort(addr, fmt.Sprintf("%d", inb.Port)))
		if lerr != nil {
			for _, prev := range listeners {
				_ = prev.Close()
			}
			px.Shutdown()
			return nil, fmt.Errorf("mtproto listen %s:%d: %w", addr, inb.Port, lerr)
		}
		listeners = append(listeners, ln)
	}

	for _, ln := range listeners {
		l := ln
		tag := inb.Tag
		go func() {
			if err := px.Serve(l); err != nil && !errors.Is(err, net.ErrClosed) {
				r.log.Warn("mtproto listener exited with error", "inbound", tag, "addr", l.Addr().String(), "err", err)
			}
		}()
	}

	return &activeMTProtoInstance{
		proxy:     px,
		listeners: listeners,
	}, nil
}

type allowAllMTProtoIPs struct{}

func (allowAllMTProtoIPs) Contains(net.IP) bool { return true }
func (allowAllMTProtoIPs) Run(time.Duration)    {}
func (allowAllMTProtoIPs) Shutdown()            {}

type slogMTProtoLogger struct {
	log   *slog.Logger
	scope string
	attrs []any
}

func newSlogMTProtoLogger(log *slog.Logger) mtglib.Logger {
	if log == nil {
		log = slog.Default()
	}
	return &slogMTProtoLogger{log: log}
}

func (l *slogMTProtoLogger) Named(name string) mtglib.Logger {
	scope := name
	if l.scope != "" {
		scope = l.scope + "." + name
	}
	return &slogMTProtoLogger{log: l.log, scope: scope, attrs: append([]any(nil), l.attrs...)}
}

func (l *slogMTProtoLogger) withAttr(name string, value any) mtglib.Logger {
	attrs := make([]any, len(l.attrs), len(l.attrs)+2)
	copy(attrs, l.attrs)
	attrs = append(attrs, name, value)
	return &slogMTProtoLogger{log: l.log, scope: l.scope, attrs: attrs}
}

func (l *slogMTProtoLogger) BindInt(name string, value int) mtglib.Logger {
	return l.withAttr(name, value)
}

func (l *slogMTProtoLogger) BindStr(name, value string) mtglib.Logger {
	return l.withAttr(name, value)
}

func (l *slogMTProtoLogger) BindJSON(name, value string) mtglib.Logger {
	return l.withAttr(name, value)
}

func (l *slogMTProtoLogger) args(err error) []any {
	out := make([]any, 0, len(l.attrs)+4)
	if l.scope != "" {
		out = append(out, "component", l.scope)
	}
	out = append(out, l.attrs...)
	if err != nil {
		out = append(out, "err", err)
	}
	return out
}

func (l *slogMTProtoLogger) Printf(format string, args ...any) {
	if !l.log.Enabled(context.Background(), slog.LevelDebug) {
		return
	}
	l.log.Debug(fmt.Sprintf(format, args...), l.args(nil)...)
}

func (l *slogMTProtoLogger) Info(msg string) {
	if !l.log.Enabled(context.Background(), slog.LevelDebug) {
		return
	}
	l.log.Debug(msg, l.args(nil)...)
}

func (l *slogMTProtoLogger) InfoError(msg string, err error) {
	if !l.log.Enabled(context.Background(), slog.LevelDebug) {
		return
	}
	l.log.Debug(msg, l.args(err)...)
}

func (l *slogMTProtoLogger) Warning(msg string) {
	if !l.log.Enabled(context.Background(), slog.LevelWarn) {
		return
	}
	l.log.Warn(msg, l.args(nil)...)
}

func (l *slogMTProtoLogger) WarningError(msg string, err error) {
	if !l.log.Enabled(context.Background(), slog.LevelWarn) {
		return
	}
	l.log.Warn(msg, l.args(err)...)
}

func (l *slogMTProtoLogger) Debug(msg string) {
	if !l.log.Enabled(context.Background(), slog.LevelDebug) {
		return
	}
	l.log.Debug(msg, l.args(nil)...)
}

func (l *slogMTProtoLogger) DebugError(msg string, err error) {
	if !l.log.Enabled(context.Background(), slog.LevelDebug) {
		return
	}
	l.log.Debug(msg, l.args(err)...)
}

type rejectMTProtoDialer struct{}

func (rejectMTProtoDialer) Dial(_, _ string) (essentials.Conn, error) {
	return nil, errors.New("mtproto outbound blocked by policy")
}

func (rejectMTProtoDialer) DialContext(_ context.Context, _, _ string) (essentials.Conn, error) {
	return nil, errors.New("mtproto outbound blocked by policy")
}

// guardedMTProtoNetwork wraps mtglib.Network so Fake-TLS domain fronting's NativeDialer()
// either fails closed when an outbound proxy/block policy is set, or blocks all non-public IPs
// at connect(2) time when direct egress is allowed.
type guardedMTProtoNetwork struct {
	mtglib.Network
	blockAll bool
}

func (g *guardedMTProtoNetwork) NativeDialer() *net.Dialer {
	var d net.Dialer
	if base := g.Network.NativeDialer(); base != nil {
		d = *base
	}
	if g.blockAll {
		d.Control = netguard.RejectDialerControl("domain fronting disabled when mtproto outbound policy is set")
		return &d
	}
	d.Control = netguard.PublicOnlyDialerControl()
	return &d
}
