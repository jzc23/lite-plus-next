package upgrade

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	agentrt "github.com/lite-plus/lite-plus-next/agent/internal/runtime"
	"github.com/lite-plus/lite-plus-next/shared/buildinfo"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

const (
	StateIdle        = "idle"
	StateStaging     = "staging"
	StateStaged      = "staged"
	StateWaitingIdle = "waiting_idle"
	StateApplying    = "applying"
	StateVerifying   = "verifying"
	StateRolledBack  = "rolled_back"
	StateFailed      = "failed"

	StateSchemaVersion = 1

	DefaultVerifyTimeout = 45 * time.Second
	DefaultWatchInterval = 5 * time.Second
	MaxDownloadBytes     = 200 * 1024 * 1024
	maxDownloadRedirects = 5
)

// StateFile is persisted to /opt/lite-plus-agent/upgrade/state.json.
// Both the Agent Go process and the non-root systemd ExecStartPre guard read/update this file.
type StateFile struct {
	SchemaVersion int    `json:"schema_version,omitempty"`
	Status        string `json:"status"` // staged | verifying | rolled_back | failed
	FromVersion   string `json:"from_version,omitempty"`
	ToVersion     string `json:"to_version,omitempty"`
	StagedSHA256  string `json:"staged_sha256,omitempty"`
	Attempts      int    `json:"attempts,omitempty"`
	MaxAttempts   int    `json:"max_attempts,omitempty"`
	Error         string `json:"error,omitempty"`
	UpdatedAtUnix int64  `json:"updated_at_unix,omitempty"`
}

// ResultEvent reports a terminal upgrade outcome (succeeded, rolled_back, or failed) back to Panel.
type ResultEvent struct {
	Outcome     string // "succeeded" | "rolled_back" | "failed"
	FromVersion string
	ToVersion   string
	Detail      string
}

// StatusSnapshot is exposed to the metrics collector and RPC replies.
type StatusSnapshot struct {
	State            string
	CurrentVersion   string
	StagedVersion    string
	LastError        string
	ActiveProxyConns int
	IdleSeconds      int
	CanSelfUpgrade   bool
	HasBackup        bool
}

// Config configures the non-root self-upgrade Manager.
type Config struct {
	Layout              *agentrt.Layout
	CurrentVersion      string
	AgentToken          string
	PanelEndpointURL    string // e.g. https://panel.example.com:27902
	HTTPClient          *http.Client
	PanelHTTPClient     *http.Client // Optional dedicated client for Panel (may carry --ca-cert/--insecure-tls)
	ExternalHTTPClient  *http.Client // Optional dedicated client for external URLs (NEVER uses --insecure-tls)
	ReleasePublicKeyHex string       // Optional 64-hex Ed25519 public key; env LITE_AGENT_RELEASE_PUBKEY fallback
	Logger              *slog.Logger
	ActiveConnsFn       func() int
	IdleSecondsFn       func() int
	HealthCheckFn       func() error // Optional post-boot proxy health check before confirming succeeded
	NowFn               func() time.Time
	VerifyTimeout       time.Duration
	WatchInterval       time.Duration
	ExitFn              func(code int)
	OnResult            func(ev ResultEvent) error
	// Optional test hooks overriding os.Executable and --version execution.
	ExecutablePathFn func() (string, error)
	VerifyBinaryFn   func(ctx context.Context, binPath, expectedVersion string) error
}

// Manager implements zero-root two-phase Agent self-upgrade with 3-layer rollback:
//   Layer 1: Offline SHA256 + optional Ed25519 signature + `--version` pre-flight check before touching live binary.
//   Layer 2: 45s post-boot WSS + version + health watchdog inside new binary; auto-reverts .bak on failure.
//   Layer 3: Read-only root-owned systemd ExecStartPre guard restoring .bak if new binary crashes repeatedly.
type Manager struct {
	layout             *agentrt.Layout
	currentVersion     string
	agentToken         string
	panelScheme        string
	panelHost          string
	panelHTTPClient    *http.Client
	externalHTTPClient *http.Client
	releasePubKey      ed25519.PublicKey
	releasePubKeyErr   error
	logger             *slog.Logger
	activeConnsFn      func() int
	idleSecondsFn      func() int
	healthCheckFn      func() error
	nowFn              func() time.Time
	verifyTimeout      time.Duration
	watchInterval      time.Duration
	exitFn             func(code int)
	onResult           func(ev ResultEvent) error
	execPathFn         func() (string, error)
	verifyBinaryFn     func(ctx context.Context, binPath, expectedVersion string) error
	canSelfUpgrade     bool

	commitMu       sync.Mutex
	mu             sync.Mutex
	state          string
	stagedVersion  string
	stagedSHA256   string
	lastError      string
	armedCancel    context.CancelFunc
	verifyCancel   context.CancelFunc
	pendingEvent   *ResultEvent
	panelConnected bool
}

// NewManager creates an upgrade Manager and loads any persisted upgrade state.
func NewManager(cfg Config) *Manager {
	layout := cfg.Layout
	if layout == nil {
		layout = agentrt.NewLayout("")
	}
	curVer := strings.TrimSpace(cfg.CurrentVersion)
	if curVer == "" {
		curVer = buildinfo.Version
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	nowFn := cfg.NowFn
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	activeFn := cfg.ActiveConnsFn
	if activeFn == nil {
		activeFn = func() int { return 0 }
	}
	idleFn := cfg.IdleSecondsFn
	if idleFn == nil {
		idleFn = func() int { return 0 }
	}
	verifyTimeout := cfg.VerifyTimeout
	if verifyTimeout <= 0 {
		verifyTimeout = DefaultVerifyTimeout
	}
	watchInterval := cfg.WatchInterval
	if watchInterval <= 0 {
		watchInterval = DefaultWatchInterval
	}
	exitFn := cfg.ExitFn
	if exitFn == nil {
		exitFn = os.Exit
	}
	execPathFn := cfg.ExecutablePathFn
	if execPathFn == nil {
		execPathFn = func() (string, error) {
			p, err := os.Executable()
			if err != nil {
				return "", err
			}
			if resolved, rerr := filepath.EvalSymlinks(p); rerr == nil {
				return resolved, nil
			}
			return p, nil
		}
	}
	verifyBinaryFn := cfg.VerifyBinaryFn
	if verifyBinaryFn == nil {
		verifyBinaryFn = defaultVerifyBinary
	}

	var panelScheme, panelHost string
	if raw := strings.TrimSpace(cfg.PanelEndpointURL); raw != "" {
		normalized := raw
		if strings.HasPrefix(strings.ToLower(normalized), "wss://") {
			normalized = "https://" + normalized[6:]
		} else if strings.HasPrefix(strings.ToLower(normalized), "ws://") {
			normalized = "http://" + normalized[5:]
		}
		if u, err := url.Parse(normalized); err == nil && u.Host != "" {
			panelScheme = strings.ToLower(u.Scheme)
			panelHost = strings.ToLower(u.Host)
		}
	}

	panelClient := cfg.PanelHTTPClient
	if panelClient == nil {
		panelClient = cfg.HTTPClient
	}
	if panelClient == nil {
		panelClient = &http.Client{Timeout: 120 * time.Second}
	}
	extClient := cfg.ExternalHTTPClient
	if extClient == nil {
		if cfg.PanelHTTPClient == nil && cfg.HTTPClient != nil {
			// Preserve unit-test custom RoundTripper injection when only HTTPClient was supplied.
			extClient = cfg.HTTPClient
		} else {
			extClient = &http.Client{Timeout: 120 * time.Second}
		}
	}

	// Clone client structs so we attach safe CheckRedirect without mutating caller's client.
	safePanelClient := cloneClientWithSafeRedirect(panelClient, panelScheme, panelHost, true)
	safeExtClient := cloneClientWithSafeRedirect(extClient, "", "", false)

	var pubKey ed25519.PublicKey
	var pubKeyErr error
	pubHex := strings.TrimSpace(cfg.ReleasePublicKeyHex)
	if pubHex == "" {
		pubHex = strings.TrimSpace(os.Getenv("LITE_AGENT_RELEASE_PUBKEY"))
	}
	if pubHex != "" {
		if rawKey, err := hex.DecodeString(pubHex); err == nil && len(rawKey) == ed25519.PublicKeySize {
			pubKey = ed25519.PublicKey(rawKey)
		} else {
			pubKeyErr = errors.New("invalid LITE_AGENT_RELEASE_PUBKEY (expected 64 hex chars for Ed25519 public key)")
			logger.Error("invalid LITE_AGENT_RELEASE_PUBKEY configured; Stage will fail closed", "err", pubKeyErr)
		}
	}

	m := &Manager{
		layout:             layout,
		currentVersion:     curVer,
		agentToken:         strings.TrimSpace(cfg.AgentToken),
		panelScheme:        panelScheme,
		panelHost:          panelHost,
		panelHTTPClient:    safePanelClient,
		externalHTTPClient: safeExtClient,
		releasePubKey:      pubKey,
		releasePubKeyErr:   pubKeyErr,
		logger:             logger,
		activeConnsFn:      activeFn,
		idleSecondsFn:      idleFn,
		healthCheckFn:      cfg.HealthCheckFn,
		nowFn:              nowFn,
		verifyTimeout:      verifyTimeout,
		watchInterval:      watchInterval,
		exitFn:             exitFn,
		onResult:           cfg.OnResult,
		execPathFn:         execPathFn,
		verifyBinaryFn:     verifyBinaryFn,
		state:              StateIdle,
	}
	m.canSelfUpgrade = m.probeCanSelfUpgrade()
	m.loadPersistedState()
	return m
}

func cloneClientWithSafeRedirect(base *http.Client, panelScheme, panelHost string, allowPanelHTTP bool) *http.Client {
	cp := *base
	cp.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= maxDownloadRedirects {
			return fmt.Errorf("stopped after %d redirects", maxDownloadRedirects)
		}
		targetScheme := strings.ToLower(req.URL.Scheme)
		targetHost := strings.ToLower(req.URL.Host)
		samePanel := panelHost != "" && targetHost == panelHost && targetScheme == panelScheme
		if !samePanel {
			// Always strip Authorization when crossing origin boundaries.
			req.Header.Del("Authorization")
			if targetScheme != "https" && !(allowPanelHTTP && targetScheme == "http" && targetHost == panelHost) {
				return fmt.Errorf("redirect to non-https URL %q blocked", req.URL.Scheme)
			}
		}
		return nil
	}
	return &cp
}

func (m *Manager) loadPersistedState() {
	sf, err := ReadStateFile(m.layout.UpgradeStatePath())
	if err != nil {
		m.logger.Error("corrupted upgrade state file detected on boot", "err", err)
		m.state = StateFailed
		m.lastError = "升级状态文件损坏，请检查或在面板重置升级状态"
		return
	}
	if sf == nil {
		return
	}
	switch sf.Status {
	case StateStaged:
		if _, statErr := os.Stat(m.layout.AgentNewBinaryPath()); statErr == nil && sf.ToVersion != "" {
			m.state = StateStaged
			m.stagedVersion = sf.ToVersion
			m.stagedSHA256 = sf.StagedSHA256
		} else {
			_ = os.Remove(m.layout.UpgradeStatePath())
		}
	case StateVerifying:
		m.state = StateVerifying
		m.stagedVersion = sf.ToVersion
	case StateRolledBack:
		m.state = StateRolledBack
		m.lastError = sf.Error
		m.pendingEvent = &ResultEvent{
			Outcome:     "rolled_back",
			FromVersion: sf.FromVersion,
			ToVersion:   sf.ToVersion,
			Detail:      sf.Error,
		}
	case StateFailed:
		m.state = StateFailed
		m.lastError = sf.Error
	}
}

// CanSelfUpgrade reports whether the currently running binary resides in the writable
// agent bin directory (e.g. /opt/lite-plus-agent/bin/lite-agent) so non-root atomic rename works.
func (m *Manager) CanSelfUpgrade() bool {
	return m.canSelfUpgrade
}

func (m *Manager) probeCanSelfUpgrade() bool {
	execPath, err := m.execPathFn()
	if err != nil || strings.TrimSpace(execPath) == "" {
		return false
	}
	targetDir := filepath.Clean(m.layout.BinDir())
	execDir := filepath.Clean(filepath.Dir(execPath))
	if execDir != targetDir {
		return false
	}
	if err := os.MkdirAll(targetDir, 0o750); err != nil {
		return false
	}
	f, err := os.CreateTemp(targetDir, ".write-probe-*")
	if err != nil {
		return false
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return true
}

// HasBackup reports whether a non-empty lite-agent.bak file is present for rollback.
func (m *Manager) HasBackup() bool {
	info, err := os.Stat(m.layout.AgentBackupBinaryPath())
	return err == nil && !info.IsDir() && info.Size() > 0
}

// Status returns the current upgrade state and live business idle metrics (no disk write I/O under lock).
func (m *Manager) Status() StatusSnapshot {
	hasBak := m.HasBackup()
	active := m.activeConnsFn()
	idle := m.idleSecondsFn()

	m.mu.Lock()
	defer m.mu.Unlock()
	return StatusSnapshot{
		State:            m.state,
		CurrentVersion:   m.currentVersion,
		StagedVersion:    m.stagedVersion,
		LastError:        m.lastError,
		ActiveProxyConns: active,
		IdleSeconds:      idle,
		CanSelfUpgrade:   m.canSelfUpgrade,
		HasBackup:        hasBak,
	}
}

// StartBootVerifier starts the Layer-2 post-upgrade health watchdog when booting in "verifying" state.
// If the new binary does not connect to Panel (and pass HealthCheckFn) within VerifyTimeout,
// it atomically restores lite-agent.bak and exits so systemd restarts the previous known-good version.
func (m *Manager) StartBootVerifier(ctx context.Context) {
	m.mu.Lock()
	if m.state != StateVerifying {
		m.mu.Unlock()
		return
	}
	sf, _ := ReadStateFile(m.layout.UpgradeStatePath())
	vCtx, cancel := context.WithCancel(ctx)
	m.verifyCancel = cancel
	m.mu.Unlock()

	go func() {
		timer := time.NewTimer(m.verifyTimeout)
		defer timer.Stop()
		select {
		case <-vCtx.Done():
			return
		case <-timer.C:
			m.mu.Lock()
			if m.panelConnected || m.state != StateVerifying {
				m.mu.Unlock()
				return
			}
			m.mu.Unlock()

			reason := fmt.Sprintf("new agent version %s failed health verification within %s", m.currentVersion, m.verifyTimeout)
			m.logger.Error("post-upgrade health check timed out, rolling back to previous version", "reason", reason)
			fromVer := ""
			toVer := m.currentVersion
			if sf != nil {
				fromVer = sf.FromVersion
				if sf.ToVersion != "" {
					toVer = sf.ToVersion
				}
			}
			if err := m.rollbackToBackup(fromVer, toVer, reason); err != nil {
				// Prevent permanent verifying deadlock if .bak is missing or unreadable.
				m.logger.Error("rollback to backup binary failed", "err", err)
				errDetail := fmt.Sprintf("%s; auto-rollback failed: %v", reason, err)
				_ = WriteStateFile(m.layout.UpgradeStatePath(), StateFile{
					SchemaVersion: StateSchemaVersion,
					Status:        StateFailed,
					FromVersion:   fromVer,
					ToVersion:     toVer,
					Error:         errDetail,
					UpdatedAtUnix: m.nowFn().Unix(),
				})
				m.mu.Lock()
				m.state = StateFailed
				m.lastError = errDetail
				m.pendingEvent = &ResultEvent{
					Outcome:     "failed",
					FromVersion: fromVer,
					ToVersion:   toVer,
					Detail:      errDetail,
				}
				m.mu.Unlock()
				return
			}
			m.exitFn(1)
		}
	}()
}

// NotifyPanelConnected must be called when the WSS connection to Panel is established.
// It verifies target version + optional proxy health before confirming a pending "verifying" upgrade,
// and only removes state.json after OnResult succeeds (at-least-once event delivery).
func (m *Manager) NotifyPanelConnected() {
	m.mu.Lock()
	if m.state == StateVerifying {
		sf, _ := ReadStateFile(m.layout.UpgradeStatePath())
		fromVer := ""
		toVer := m.currentVersion
		if sf != nil {
			fromVer = sf.FromVersion
			if sf.ToVersion != "" {
				toVer = sf.ToVersion
			}
		}
		// Verify running version matches expected target version (prevent false success).
		if sf != nil && sf.ToVersion != "" && buildinfo.CompareVersions(m.currentVersion, sf.ToVersion) != 0 {
			reason := fmt.Sprintf("booted version %s does not match target version %s", m.currentVersion, sf.ToVersion)
			m.mu.Unlock()
			m.logger.Error("post-upgrade version mismatch detected", "reason", reason)
			if err := m.rollbackToBackup(fromVer, toVer, reason); err == nil {
				m.exitFn(1)
				return
			}
			m.setFailed(reason)
			return
		}
		// Verify optional local proxy health check before confirming success.
		if m.healthCheckFn != nil {
			if herr := m.healthCheckFn(); herr != nil {
				m.mu.Unlock()
				m.logger.Warn("post-upgrade local health check not ready yet; scheduling retry while boot watchdog stays armed", "err", herr)
				time.AfterFunc(2*time.Second, m.NotifyPanelConnected)
				return
			}
		}

		ev := ResultEvent{
			Outcome:     "succeeded",
			FromVersion: fromVer,
			ToVersion:   toVer,
			Detail:      fmt.Sprintf("节点已成功升级并稳定上线 (%s -> %s)", fromVer, toVer),
		}
		m.panelConnected = true
		if m.verifyCancel != nil {
			m.verifyCancel()
			m.verifyCancel = nil
		}
		m.mu.Unlock()

		if m.onResult != nil {
			if err := m.onResult(ev); err != nil {
				m.logger.Warn("failed emitting upgrade succeeded event, will retry on reconnect", "err", err)
				m.mu.Lock()
				m.pendingEvent = &ev
				m.mu.Unlock()
				return
			}
		}
		_ = os.Remove(m.layout.UpgradeStatePath())
		_ = syncDir(m.layout.UpgradeDir())
		m.mu.Lock()
		m.state = StateIdle
		m.stagedVersion = ""
		m.stagedSHA256 = ""
		m.lastError = ""
		m.pendingEvent = nil
		m.mu.Unlock()
		return
	}

	m.panelConnected = true
	if m.pendingEvent == nil {
		m.mu.Unlock()
		return
	}
	evCopy := *m.pendingEvent
	m.mu.Unlock()

	if m.onResult != nil {
		if err := m.onResult(evCopy); err != nil {
			m.logger.Warn("failed flushing pending upgrade event, keeping state.json for retry", "err", err)
			return
		}
	}
	_ = os.Remove(m.layout.UpgradeStatePath())
	_ = syncDir(m.layout.UpgradeDir())
	m.mu.Lock()
	m.pendingEvent = nil
	if evCopy.Outcome == "succeeded" {
		m.state = StateIdle
		m.lastError = ""
	}
	m.mu.Unlock()
}

// Stage executes Phase 1: downloads the new binary to a unique temp file inside bin/,
// verifies SHA256 (+ optional Ed25519 signature + expected size), checks anti-downgrade,
// and executes `--version` pre-flight check without interrupting running proxy connections.
func (m *Manager) Stage(ctx context.Context, req wsproto.AgentUpgradeStagePayload) (wsproto.AgentUpgradeAckResponse, error) {
	if !m.CanSelfUpgrade() {
		return m.ackLockedFalse("SELF_UPGRADE_UNSUPPORTED", "当前节点二进制位于只读系统目录，请先执行一次 install-agent.sh --upgrade 迁移至非 root 可升级目录"), errors.New("self-upgrade unsupported on current binary path")
	}
	targetVer := strings.TrimSpace(req.TargetVersion)
	wantSHA := strings.ToLower(strings.TrimSpace(req.SHA256))
	dlURL := strings.TrimSpace(req.DownloadURL)
	if targetVer == "" || dlURL == "" || !isValidSHA256Hex(wantSHA) {
		return m.ackLockedFalse("INVALID_ARGUMENT", "升级参数不完整（缺少目标版本、下载地址或 64 位十六进制 SHA256）"), errors.New("invalid stage payload")
	}

	// Anti-downgrade guard unless explicitly opted-in.
	if !req.AllowDowngrade && buildinfo.IsValidSemVer(m.currentVersion) && buildinfo.IsValidSemVer(targetVer) {
		if buildinfo.CompareVersions(targetVer, m.currentVersion) < 0 {
			return m.ackLockedFalse("DOWNGRADE_BLOCKED", fmt.Sprintf("拒绝降级（当前 %s > 目标 %s），如需降级请显式允许", m.currentVersion, targetVer)), errors.New("downgrade blocked")
		}
	}

	// Fail-closed if an invalid release public key was configured.
	if m.releasePubKeyErr != nil {
		return m.ackLockedFalse("INVALID_PUBKEY_CONFIG", "发布包签名公钥配置无效，已拒绝升级: "+m.releasePubKeyErr.Error()), m.releasePubKeyErr
	}
	// Mandatory Ed25519 signature check when release public key is configured.
	if len(m.releasePubKey) == ed25519.PublicKeySize {
		if err := m.verifyReleaseSignature(wantSHA, targetVer, req.Signature); err != nil {
			return m.ackLockedFalse("INVALID_SIGNATURE", "发布包数字签名校验失败: "+err.Error()), err
		}
	}

	// Short-circuit if already running this exact version.
	if buildinfo.CompareVersions(m.currentVersion, targetVer) == 0 {
		m.mu.Lock()
		if m.state != StateVerifying {
			m.state = StateIdle
			m.stagedVersion = ""
			m.stagedSHA256 = ""
			m.lastError = ""
		}
		ack := m.buildAckLocked(true, "", "节点已是目标版本，无需升级")
		m.mu.Unlock()
		return ack, nil
	}

	// Short-circuit if exact version & SHA256 already staged and verified on disk.
	m.mu.Lock()
	if m.state == StateStaging || m.state == StateApplying || m.state == StateVerifying {
		ack := m.buildAckLocked(false, "UPGRADE_BUSY", "节点正在执行或验证升级任务，请稍后")
		m.mu.Unlock()
		return ack, errors.New("upgrade already in progress")
	}
	if (m.state == StateStaged || m.state == StateWaitingIdle) &&
		buildinfo.CompareVersions(m.stagedVersion, targetVer) == 0 &&
		m.stagedSHA256 == wantSHA {
		if ok, _ := verifyFileSHA256(m.layout.AgentNewBinaryPath(), wantSHA); ok {
			ack := m.buildAckLocked(true, "", fmt.Sprintf("版本 %s 已完成预下载校验，等待切换生效", targetVer))
			m.mu.Unlock()
			return ack, nil
		}
	}
	m.state = StateStaging
	m.lastError = ""
	m.mu.Unlock()

	if err := m.layout.EnsureDirs(); err != nil {
		return m.failStage("FS_ERROR", "初始化升级目录失败: "+err.Error())
	}

	// Download to unique temp file inside bin/ so final rename is atomic on same filesystem.
	tmpFile, err := os.CreateTemp(m.layout.BinDir(), ".lite-agent-dl-*")
	if err != nil {
		return m.failStage("FS_ERROR", "创建下载临时文件失败: "+err.Error())
	}
	tmpPath := tmpFile.Name()
	_ = tmpFile.Close()
	defer func() { _ = os.Remove(tmpPath) }()

	urls := []string{dlURL}
	if fb := strings.TrimSpace(req.FallbackURL); fb != "" && fb != dlURL {
		urls = append(urls, fb)
	}
	var dlErr error
	for _, u := range urls {
		if err := m.downloadAndVerifySHA(ctx, u, tmpPath, wantSHA, req.ExpectedSize); err != nil {
			dlErr = err
			m.logger.Warn("agent upgrade download attempt failed", "url", u, "err", err)
			continue
		}
		dlErr = nil
		break
	}
	if dlErr != nil {
		return m.failStage("DOWNLOAD_FAILED", "下载或校验新版失败: "+dlErr.Error())
	}

	if err := os.Chmod(tmpPath, 0o755); err != nil {
		return m.failStage("FS_ERROR", "设置新版执行权限失败: "+err.Error())
	}

	// Layer 1 Pre-flight: run `<new_binary> --version` before touching live binary!
	preCtx, preCancel := context.WithTimeout(ctx, 10*time.Second)
	verErr := m.verifyBinaryFn(preCtx, tmpPath, targetVer)
	preCancel()
	if verErr != nil {
		return m.failStage("PREFLIGHT_FAILED", "新版离线预检失败（已拦截，不影响当前业务）: "+verErr.Error())
	}

	if err := os.Rename(tmpPath, m.layout.AgentNewBinaryPath()); err != nil {
		return m.failStage("FS_ERROR", "暂存新版二进制失败: "+err.Error())
	}
	_ = syncDir(m.layout.BinDir())

	sf := StateFile{
		SchemaVersion: StateSchemaVersion,
		Status:        StateStaged,
		FromVersion:   m.currentVersion,
		ToVersion:     targetVer,
		StagedSHA256:  wantSHA,
		UpdatedAtUnix: m.nowFn().Unix(),
	}
	if err := WriteStateFile(m.layout.UpgradeStatePath(), sf); err != nil {
		return m.failStage("FS_ERROR", "写入预下载状态失败: "+err.Error())
	}

	m.mu.Lock()
	m.state = StateStaged
	m.stagedVersion = targetVer
	m.stagedSHA256 = wantSHA
	m.lastError = ""
	ack := m.buildAckLocked(true, "", fmt.Sprintf("版本 %s 已完成静默预下载与校验，随时可切换生效", targetVer))
	m.mu.Unlock()
	return ack, nil
}

// Apply executes Phase 2: switches to the already-staged binary immediately or arms an
// idle/maintenance-window watcher so running user/relay connections are never disrupted.
func (m *Manager) Apply(ctx context.Context, req wsproto.AgentUpgradeApplyPayload) (wsproto.AgentUpgradeAckResponse, error) {
	if !m.CanSelfUpgrade() {
		return m.ackLockedFalse("SELF_UPGRADE_UNSUPPORTED", "当前节点二进制位于只读系统目录，无法在线自升级"), errors.New("self-upgrade unsupported")
	}
	m.mu.Lock()
	if m.state == StateApplying || m.state == StateVerifying || m.state == StateStaging {
		ack := m.buildAckLocked(false, "UPGRADE_BUSY", "节点正在执行或验证升级任务，请稍后")
		m.mu.Unlock()
		return ack, errors.New("upgrade busy")
	}
	if m.stagedVersion == "" || (req.TargetVersion != "" && buildinfo.CompareVersions(m.stagedVersion, req.TargetVersion) != 0) {
		ack := m.buildAckLocked(false, "NOT_STAGED", "尚未预下载对应目标版本，请先执行预下载")
		m.mu.Unlock()
		return ack, errors.New("target version not staged")
	}
	if ok, err := verifyFileSHA256(m.layout.AgentNewBinaryPath(), m.stagedSHA256); err != nil || !ok {
		m.state = StateFailed
		m.lastError = "暂存二进制校验失败或文件已丢失"
		ack := m.buildAckLocked(false, "CHECKSUM_MISMATCH", m.lastError)
		m.mu.Unlock()
		return ack, errors.New("staged binary integrity check failed")
	}
	if m.armedCancel != nil {
		m.armedCancel()
		m.armedCancel = nil
	}

	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = "immediate"
	}
	if req.Force || mode == "immediate" {
		applyCtx, cancel := context.WithCancel(context.Background())
		m.armedCancel = cancel
		m.state = StateApplying
		ack := m.buildAckLocked(true, "", fmt.Sprintf("正在切换至 %s 并重启服务（约 1~3 秒）", m.stagedVersion))
		m.mu.Unlock()
		go func() {
			timer := time.NewTimer(200 * time.Millisecond)
			defer timer.Stop()
			select {
			case <-applyCtx.Done():
				return
			case <-timer.C:
				if err := m.commitAndRestart(); err != nil {
					m.logger.Error("immediate upgrade commit failed", "err", err)
				}
			}
		}()
		return ack, nil
	}

	// Validate maintenance window syntax/timezone up front (fail closed).
	if mode == "window" || mode == "window_idle" {
		if _, err := validateMaintenanceWindowConfig(req.WindowStart, req.WindowEnd, req.Timezone); err != nil {
			ack := m.buildAckLocked(false, "INVALID_WINDOW", "维护窗口配置无效: "+err.Error())
			m.mu.Unlock()
			return ack, err
		}
	}

	idleNeed := req.IdleSeconds
	if idleNeed < 30 {
		idleNeed = 180
	}
	if idleNeed > 3600 {
		idleNeed = 3600
	}
	wCtx, cancel := context.WithCancel(context.Background())
	m.armedCancel = cancel
	m.state = StateWaitingIdle
	m.lastError = ""
	ack := m.buildAckLocked(true, "", fmt.Sprintf("已挂载自动切换（模式=%s，要求空闲≥%ds）", mode, idleNeed))
	m.mu.Unlock()

	go m.runSwitchWatcher(wCtx, mode, idleNeed, req.WindowStart, req.WindowEnd, req.Timezone)
	return ack, nil
}

// Rollback triggers an explicit manual rollback to lite-agent.bak (e.g. if a new binary
// connected to Panel but exhibited proxy/business issues).
func (m *Manager) Rollback(ctx context.Context, req wsproto.AgentUpgradeRollbackPayload) (wsproto.AgentUpgradeAckResponse, error) {
	if !m.CanSelfUpgrade() {
		return m.ackLockedFalse("SELF_UPGRADE_UNSUPPORTED", "当前节点不支持非 root 自回滚"), errors.New("self-upgrade unsupported")
	}
	bakPath := m.layout.AgentBackupBinaryPath()
	if !m.HasBackup() {
		return m.ackLockedFalse("BACKUP_MISSING", "节点不存在可恢复的上一版本备份 (lite-agent.bak)"), errors.New("backup binary missing")
	}
	// Pre-flight check on backup binary before restoring it.
	preCtx, preCancel := context.WithTimeout(ctx, 10*time.Second)
	verErr := m.verifyBinaryFn(preCtx, bakPath, "")
	preCancel()
	if verErr != nil {
		return m.ackLockedFalse("BACKUP_INVALID", "备份二进制预检失败，拒绝恢复: "+verErr.Error()), verErr
	}

	m.mu.Lock()
	if m.state == StateApplying {
		ack := m.buildAckLocked(false, "UPGRADE_BUSY", "节点正在切换二进制，请稍后重试")
		m.mu.Unlock()
		return ack, errors.New("upgrade busy")
	}
	if m.armedCancel != nil {
		m.armedCancel()
		m.armedCancel = nil
	}
	if m.verifyCancel != nil {
		m.verifyCancel()
		m.verifyCancel = nil
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = "管理员手动触发回滚至上一版本备份"
	}
	m.state = StateApplying
	ack := m.buildAckLocked(true, "", "正在恢复上一版本备份并重启服务（约 1~3 秒）")
	m.mu.Unlock()

	go func() {
		time.Sleep(200 * time.Millisecond)
		m.commitMu.Lock()
		defer m.commitMu.Unlock()
		if err := m.rollbackToBackup("backup", m.currentVersion, reason); err != nil {
			m.setFailed("手动回滚失败: " + err.Error())
			return
		}
		m.exitFn(0)
	}()
	return ack, nil
}

// Cancel disarms any pending idle/window watcher (or pending 200ms immediate apply) and deletes staged artifacts.
func (m *Manager) Cancel(reason string) wsproto.AgentUpgradeAckResponse {
	m.mu.Lock()
	if m.armedCancel != nil {
		m.armedCancel()
		m.armedCancel = nil
	}
	_ = os.Remove(m.layout.AgentNewBinaryPath())
	_ = syncDir(m.layout.BinDir())
	if m.state != StateVerifying {
		_ = os.Remove(m.layout.UpgradeStatePath())
		_ = syncDir(m.layout.UpgradeDir())
		m.state = StateIdle
		m.stagedVersion = ""
		m.stagedSHA256 = ""
		m.lastError = ""
		m.pendingEvent = nil
	}
	detail := "已取消待生效升级"
	if strings.TrimSpace(reason) != "" {
		detail += ": " + strings.TrimSpace(reason)
	}
	ack := m.buildAckLocked(true, "", detail)
	m.mu.Unlock()
	return ack
}

func (m *Manager) runSwitchWatcher(ctx context.Context, mode string, idleNeed int, winStart, winEnd, tzName string) {
	ticker := time.NewTicker(m.watchInterval)
	defer ticker.Stop()

	check := func() bool {
		now := m.nowFn()
		if mode == "window" || mode == "window_idle" {
			if !IsWithinMaintenanceWindow(now, winStart, winEnd, tzName) {
				return false
			}
		}
		if mode == "idle" || mode == "window_idle" {
			if m.activeConnsFn() > 0 || m.idleSecondsFn() < idleNeed {
				return false
			}
		}
		return true
	}

	if check() {
		if err := m.commitAndRestart(); err != nil {
			m.logger.Error("watcher upgrade commit failed", "err", err)
		}
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if check() {
				if err := m.commitAndRestart(); err != nil {
					m.logger.Error("watcher upgrade commit failed", "err", err)
				}
				return
			}
		}
	}
}

func (m *Manager) commitAndRestart() error {
	m.commitMu.Lock()
	defer m.commitMu.Unlock()

	m.mu.Lock()
	if m.state != StateApplying && m.state != StateWaitingIdle && m.state != StateStaged {
		m.mu.Unlock()
		return errors.New("upgrade cancelled or invalid state")
	}
	targetVer := m.stagedVersion
	wantSHA := m.stagedSHA256
	m.state = StateApplying
	m.mu.Unlock()

	livePath := m.layout.AgentBinaryPath()
	newPath := m.layout.AgentNewBinaryPath()
	bakPath := m.layout.AgentBackupBinaryPath()

	if ok, err := verifyFileSHA256(newPath, wantSHA); err != nil || !ok {
		m.setFailed("切换前最终校验失败: " + fmt.Sprint(err))
		return errors.New("final sha256 verification failed")
	}

	// Stream-copy current running binary atomically to .bak (O(1) memory, never OOM on low-RAM VPS).
	if err := copyFileAtomic(livePath, bakPath, 0o755); err != nil {
		m.setFailed("备份当前旧版本失败: " + err.Error())
		return err
	}

	// Persist verifying state BEFORE rename so ExecStartPre & new process both see it.
	sf := StateFile{
		SchemaVersion: StateSchemaVersion,
		Status:        StateVerifying,
		FromVersion:   m.currentVersion,
		ToVersion:     targetVer,
		StagedSHA256:  wantSHA,
		Attempts:      0,
		MaxAttempts:   2,
		UpdatedAtUnix: m.nowFn().Unix(),
	}
	if err := WriteStateFile(m.layout.UpgradeStatePath(), sf); err != nil {
		m.setFailed("写入升级验证状态失败: " + err.Error())
		return err
	}

	if err := os.Rename(newPath, livePath); err != nil {
		_ = os.Remove(m.layout.UpgradeStatePath())
		m.setFailed("原子替换二进制失败: " + err.Error())
		return err
	}
	_ = syncDir(m.layout.BinDir())

	m.logger.Info("agent binary atomically replaced, exiting for systemd restart", "from", m.currentVersion, "to", targetVer)
	m.exitFn(0)
	return nil
}

func (m *Manager) rollbackToBackup(fromVer, toVer, reason string) error {
	livePath := m.layout.AgentBinaryPath()
	bakPath := m.layout.AgentBackupBinaryPath()
	if _, err := os.Stat(bakPath); err != nil {
		return fmt.Errorf("backup binary missing: %w", err)
	}
	if err := os.Rename(bakPath, livePath); err != nil {
		return fmt.Errorf("restore backup binary: %w", err)
	}
	_ = syncDir(m.layout.BinDir())
	sf := StateFile{
		SchemaVersion: StateSchemaVersion,
		Status:        StateRolledBack,
		FromVersion:   fromVer,
		ToVersion:     toVer,
		Error:         reason,
		UpdatedAtUnix: m.nowFn().Unix(),
	}
	return WriteStateFile(m.layout.UpgradeStatePath(), sf)
}

func (m *Manager) failStage(code, msg string) (wsproto.AgentUpgradeAckResponse, error) {
	m.setFailed(msg)
	m.mu.Lock()
	ack := m.buildAckLocked(false, code, msg)
	m.mu.Unlock()
	return ack, errors.New(msg)
}

func (m *Manager) setFailed(msg string) {
	m.mu.Lock()
	m.state = StateFailed
	m.lastError = msg
	m.mu.Unlock()
}

func (m *Manager) ackLockedFalse(code, detail string) wsproto.AgentUpgradeAckResponse {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.buildAckLocked(false, code, detail)
}

func (m *Manager) buildAckLocked(ok bool, errCode, detail string) wsproto.AgentUpgradeAckResponse {
	return wsproto.AgentUpgradeAckResponse{
		OK:               ok,
		ErrorCode:        errCode,
		State:            m.state,
		CurrentVersion:   m.currentVersion,
		StagedVersion:    m.stagedVersion,
		HasBackup:        m.HasBackup(),
		ActiveProxyConns: m.activeConnsFn(),
		IdleSeconds:      m.idleSecondsFn(),
		Detail:           detail,
	}
}

func (m *Manager) isTrustedPanelURL(rawURL string) bool {
	if m.panelHost == "" {
		return false
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != m.panelScheme {
		return false
	}
	if scheme != "https" && scheme != "http" {
		return false
	}
	return strings.EqualFold(u.Host, m.panelHost)
}

func (m *Manager) downloadAndVerifySHA(ctx context.Context, rawURL, dstPath, wantSHA string, expectedSize int64) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid download URL")
	}
	scheme := strings.ToLower(u.Scheme)
	isPanel := m.isTrustedPanelURL(rawURL)
	if !isPanel && scheme != "https" {
		return fmt.Errorf("external download URL must use https (got %q)", u.Scheme)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	client := m.externalHTTPClient
	if isPanel {
		client = m.panelHTTPClient
		// Attach Agent Bearer token ONLY for exact Panel scheme + host match.
		if m.agentToken != "" {
			req.Header.Set("Authorization", "Bearer "+m.agentToken)
		}
	}

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	f, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	h := sha256.New()
	limited := io.LimitReader(resp.Body, MaxDownloadBytes+1)
	written, copyErr := io.Copy(io.MultiWriter(f, h), limited)
	syncErr := f.Sync()
	closeErr := f.Close()
	if copyErr != nil {
		return copyErr
	}
	if syncErr != nil {
		return syncErr
	}
	if closeErr != nil {
		return closeErr
	}
	if written == 0 || written > MaxDownloadBytes {
		return fmt.Errorf("unexpected binary size %d bytes", written)
	}
	if expectedSize > 0 && written != expectedSize {
		return fmt.Errorf("binary size mismatch: got %d want %d", written, expectedSize)
	}
	gotSHA := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(gotSHA, wantSHA) {
		return fmt.Errorf("sha256 mismatch: got %s want %s", gotSHA, wantSHA)
	}
	return nil
}

func (m *Manager) verifyReleaseSignature(shaHex, targetVersion, sigHex string) error {
	sigBytes, err := hex.DecodeString(strings.TrimSpace(sigHex))
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return errors.New("missing or malformed Ed25519 signature")
	}
	msg := []byte(strings.ToLower(strings.TrimSpace(shaHex)) + " " + buildinfo.NormalizeVersion(targetVersion))
	if !ed25519.Verify(m.releasePubKey, msg, sigBytes) {
		return errors.New("Ed25519 signature verification failed")
	}
	return nil
}

func defaultVerifyBinary(ctx context.Context, binPath, expectedVersion string) error {
	cmd := exec.CommandContext(ctx, binPath, "--version")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("exec --version failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	fields := strings.Fields(strings.TrimSpace(string(out)))
	if len(fields) < 2 || !strings.EqualFold(fields[0], "lite-agent") {
		return fmt.Errorf("unexpected --version output %q", strings.TrimSpace(string(out)))
	}
	reportedVer := fields[1]
	wantNorm := buildinfo.NormalizeVersion(expectedVersion)
	if wantNorm != "" && buildinfo.CompareVersions(reportedVer, wantNorm) != 0 {
		return fmt.Errorf("version mismatch in --version output %q (expected %s)", strings.TrimSpace(string(out)), wantNorm)
	}
	return nil
}

func validateMaintenanceWindowConfig(startHHMM, endHHMM, tzName string) (*time.Location, error) {
	sMin, ok1 := parseHHMM(startHHMM)
	eMin, ok2 := parseHHMM(endHHMM)
	if !ok1 || !ok2 {
		return nil, errors.New("window start/end must be HH:MM")
	}
	if sMin == eMin {
		return nil, errors.New("window start and end must not be identical")
	}
	tz := strings.TrimSpace(tzName)
	if tz == "" {
		tz = "Asia/Shanghai"
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return nil, fmt.Errorf("unknown timezone %q", tz)
	}
	return loc, nil
}

// IsWithinMaintenanceWindow checks whether now (converted to tzName) falls inside [startHHMM, endHHMM).
// Fails CLOSED (returns false) on invalid times, empty/equal windows, or unknown timezone.
func IsWithinMaintenanceWindow(now time.Time, startHHMM, endHHMM, tzName string) bool {
	loc, err := validateMaintenanceWindowConfig(startHHMM, endHHMM, tzName)
	if err != nil {
		return false
	}
	sMin, _ := parseHHMM(startHHMM)
	eMin, _ := parseHHMM(endHHMM)
	local := now.In(loc)
	curMin := local.Hour()*60 + local.Minute()
	if sMin < eMin {
		return curMin >= sMin && curMin < eMin
	}
	// Overnight window (e.g. 23:00 -> 05:00)
	return curMin >= sMin || curMin < eMin
}

func parseHHMM(raw string) (int, bool) {
	parts := strings.Split(strings.TrimSpace(raw), ":")
	if len(parts) != 2 {
		return 0, false
	}
	h, err1 := strconv.Atoi(parts[0])
	m, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || h < 0 || h > 23 || m < 0 || m > 59 {
		return 0, false
	}
	return h*60 + m, true
}

func isValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// ReadStateFile reads upgrade/state.json. Returns (nil, nil) if not found.
func ReadStateFile(path string) (*StateFile, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var sf StateFile
	if err := json.Unmarshal(raw, &sf); err != nil {
		return nil, err
	}
	return &sf, nil
}

// WriteStateFile atomically writes upgrade/state.json with 0600 permissions + dir fsync.
func WriteStateFile(path string, sf StateFile) error {
	if sf.SchemaVersion == 0 {
		sf.SchemaVersion = StateSchemaVersion
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	raw, err := json.Marshal(sf)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".state-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	_ = syncDir(dir)
	return nil
}

func verifyFileSHA256(path, wantHex string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return false, err
	}
	return strings.EqualFold(hex.EncodeToString(h.Sum(nil)), strings.TrimSpace(wantHex)), nil
}

// copyFileAtomic stream-copies src into a unique temp file in dst's directory (O(1) RAM),
// syncs file + directory, and atomically renames it into place.
func copyFileAtomic(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	dir := filepath.Dir(dst)
	out, err := os.CreateTemp(dir, ".bak-*")
	if err != nil {
		return err
	}
	tmp := out.Name()
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Chmod(mode); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	_ = syncDir(dir)
	return nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
