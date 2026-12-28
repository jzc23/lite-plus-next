package upgrade

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/lite-plus/lite-plus-next/shared/netguard"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

const (
	PendingDirName  = "pending-upgrade"
	TriggerFileName = "trigger.json"
	AgentBinaryName = "lite-agent.new"
	maxBinaryBytes  = 200 * 1024 * 1024 // 200 MiB safety cap
)

var (
	sha256HexRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
	versionRe   = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
)

// TriggerPayload is written to <data_dir>/pending-upgrade/trigger.json and watched
// by the minimal-privilege systemd.path updater unit.
type TriggerPayload struct {
	Target   string `json:"target"`
	Version  string `json:"version"`
	SHA256   string `json:"sha256"`
	StagedAt string `json:"staged_at"`
}

// IsUpdaterReady reports whether the host has the systemd.path agent updater installed.
func IsUpdaterReady(dataDir string) bool {
	if runtime.GOOS != "linux" {
		return false
	}
	serviceName := strings.TrimSpace(os.Getenv("LITE_SERVICE_NAME"))
	if serviceName == "" {
		serviceName = "lite-plus-agent"
	}
	if _, err := os.Stat(filepath.Join("/etc/systemd/system", serviceName+"-updater.path")); err == nil {
		return true
	}
	if dataDir != "" {
		if _, err := os.Stat(filepath.Join(dataDir, ".updater-enabled")); err == nil {
			return true
		}
	}
	return false
}

// StageAgentUpgrade downloads, SHA256-verifies, and atomically stages a new lite-agent binary
// inside <dataDir>/pending-upgrade/ and writes trigger.json for the systemd.path updater.
func StageAgentUpgrade(ctx context.Context, dataDir, currentVersion string, req wsproto.AgentUpgradeRequest) (wsproto.AgentUpgradeResponse, error) {
	return stageAgentUpgradeWithClient(ctx, dataDir, currentVersion, req, nil, false)
}

func stageAgentUpgradeWithClient(
	ctx context.Context,
	dataDir, currentVersion string,
	req wsproto.AgentUpgradeRequest,
	client *http.Client,
	allowLocalTestURL bool,
) (wsproto.AgentUpgradeResponse, error) {
	version := strings.TrimSpace(req.Version)
	if !versionRe.MatchString(version) {
		return wsproto.AgentUpgradeResponse{}, fmt.Errorf("invalid target version %q", req.Version)
	}
	expectedSHA := strings.ToLower(strings.TrimSpace(req.SHA256))
	if !sha256HexRe.MatchString(expectedSHA) {
		return wsproto.AgentUpgradeResponse{}, fmt.Errorf("invalid expected sha256 %q", req.SHA256)
	}
	dlURL := strings.TrimSpace(req.DownloadURL)
	if dlURL == "" {
		return wsproto.AgentUpgradeResponse{}, fmt.Errorf("download_url is required")
	}
	if !allowLocalTestURL {
		if _, err := netguard.ValidateHTTPSURL(ctx, dlURL, nil); err != nil {
			return wsproto.AgentUpgradeResponse{}, fmt.Errorf("download_url rejected: %w", err)
		}
	}
	if strings.TrimSpace(dataDir) == "" {
		return wsproto.AgentUpgradeResponse{}, fmt.Errorf("agent data_dir is empty")
	}

	pendingDir := filepath.Join(dataDir, PendingDirName)
	if err := os.MkdirAll(pendingDir, 0o750); err != nil {
		return wsproto.AgentUpgradeResponse{}, fmt.Errorf("create pending-upgrade dir: %w", err)
	}

	if client == nil {
		client = netguard.NewSafeHTTPSClient(180*time.Second, nil)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, dlURL, nil)
	if err != nil {
		return wsproto.AgentUpgradeResponse{}, fmt.Errorf("build download request: %w", err)
	}
	httpReq.Header.Set("User-Agent", "lite-agent/"+currentVersion)

	resp, err := client.Do(httpReq)
	if err != nil {
		return wsproto.AgentUpgradeResponse{}, fmt.Errorf("download agent binary: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return wsproto.AgentUpgradeResponse{}, fmt.Errorf("download agent binary: HTTP %d", resp.StatusCode)
	}

	tmpPath := filepath.Join(pendingDir, AgentBinaryName+".tmp")
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return wsproto.AgentUpgradeResponse{}, fmt.Errorf("create temp binary: %w", err)
	}
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, maxBinaryBytes+1))
	closeErr := f.Close()
	if copyErr != nil {
		_ = os.Remove(tmpPath)
		return wsproto.AgentUpgradeResponse{}, fmt.Errorf("write temp binary: %w", copyErr)
	}
	if closeErr != nil {
		_ = os.Remove(tmpPath)
		return wsproto.AgentUpgradeResponse{}, fmt.Errorf("close temp binary: %w", closeErr)
	}
	if n == 0 || n > maxBinaryBytes {
		_ = os.Remove(tmpPath)
		return wsproto.AgentUpgradeResponse{}, fmt.Errorf("downloaded binary size %d out of bounds", n)
	}

	actualSHA := hex.EncodeToString(h.Sum(nil))
	if actualSHA != expectedSHA {
		_ = os.Remove(tmpPath)
		return wsproto.AgentUpgradeResponse{}, fmt.Errorf("sha256 mismatch: expected %s got %s", expectedSHA, actualSHA)
	}

	finalBin := filepath.Join(pendingDir, AgentBinaryName)
	if err := os.Rename(tmpPath, finalBin); err != nil {
		_ = os.Remove(tmpPath)
		return wsproto.AgentUpgradeResponse{}, fmt.Errorf("stage agent binary: %w", err)
	}

	updaterReady := IsUpdaterReady(dataDir)
	trigger := TriggerPayload{
		Target:   "agent",
		Version:  version,
		SHA256:   actualSHA,
		StagedAt: time.Now().UTC().Format(time.RFC3339),
	}
	triggerBytes, _ := json.MarshalIndent(trigger, "", "  ")
	triggerTmp := filepath.Join(pendingDir, TriggerFileName+".tmp")
	if err := os.WriteFile(triggerTmp, triggerBytes, 0o600); err != nil {
		return wsproto.AgentUpgradeResponse{}, fmt.Errorf("write trigger temp: %w", err)
	}
	if err := os.Rename(triggerTmp, filepath.Join(pendingDir, TriggerFileName)); err != nil {
		_ = os.Remove(triggerTmp)
		return wsproto.AgentUpgradeResponse{}, fmt.Errorf("commit trigger.json: %w", err)
	}

	msg := "新版本已校验并交由 systemd 自动替换重启，约 5 秒后自动重连"
	if !updaterReady {
		msg = "新版本已下载校验并暂存，但未检测到宿主机 systemd.path 自动升级单元；请先在该节点执行一次命令行 --upgrade 安装自动升级器"
	}
	return wsproto.AgentUpgradeResponse{
		OK:             true,
		Version:        version,
		CurrentVersion: currentVersion,
		Staged:         true,
		UpdaterReady:   updaterReady,
		Message:        msg,
	}, nil
}
