package ops

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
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
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/api"
	"github.com/lite-plus/lite-plus-next/panel/internal/audit"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/netguard"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

const (
	defaultReleaseRepo   = "jzc23/lite-plus-next"
	pendingUpgradeDir    = "pending-upgrade"
	upgradeTriggerFile   = "trigger.json"
	maxUpgradeAssetBytes = 200 * 1024 * 1024 // 200 MiB
	maxWebDistBytes      = 50 * 1024 * 1024  // 50 MiB
	maxWebDistFiles      = 2000
	releaseCacheTTL      = 5 * time.Minute
)

type cachedReleaseEntry struct {
	result    *UpdateCheckResult
	fetchedAt time.Time
}

var (
	releaseRepoRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	releaseTagRe  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	sha256HexRe   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ReleaseAssetInfo holds the download URL and SHA256 digest of a single release asset.
type ReleaseAssetInfo struct {
	Name   string `json:"name"`
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
}

// UpdateCheckResult summarizes current vs latest GitHub Release information.
type UpdateCheckResult struct {
	Repo              string                      `json:"repo"`
	CurrentVersion    string                      `json:"current_version"`
	CurrentCommit     string                      `json:"current_commit"`
	LatestVersion     string                      `json:"latest_version"`
	HasUpdate         bool                        `json:"has_update"`
	ReleaseURL        string                      `json:"release_url"`
	PublishedAt       string                      `json:"published_at,omitempty"`
	ReleaseNotes      string                      `json:"release_notes,omitempty"`
	PanelOS           string                      `json:"panel_os"`
	PanelArch         string                      `json:"panel_arch"`
	PanelUpdaterReady bool                        `json:"panel_updater_ready"`
	Assets            map[string]ReleaseAssetInfo `json:"assets"`
}

// UpgradeRequest carries optional overrides for panel or agent upgrade triggers.
type UpgradeRequest struct {
	Version     string `json:"version,omitempty"`
	Repo        string `json:"repo,omitempty"`
	GitHubProxy string `json:"github_proxy,omitempty"`
}

// PanelUpgradeResult reports the outcome of staging a panel self-upgrade.
type PanelUpgradeResult struct {
	OK             bool   `json:"ok"`
	Version        string `json:"version"`
	CurrentVersion string `json:"current_version"`
	Staged         bool   `json:"staged"`
	UpdaterReady   bool   `json:"updater_ready"`
	Message        string `json:"message"`
}

// ServerAgentUpgradeItem reports the upgrade result for one managed server.
type ServerAgentUpgradeItem struct {
	ServerUUID     string `json:"server_uuid"`
	ServerName     string `json:"server_name"`
	OK             bool   `json:"ok"`
	Version        string `json:"version,omitempty"`
	CurrentVersion string `json:"current_version,omitempty"`
	UpdaterReady   bool   `json:"updater_ready"`
	Message        string `json:"message,omitempty"`
	Error          string `json:"error,omitempty"`
}

// BulkAgentUpgradeResult summarizes a batch upgrade across all online agents.
type BulkAgentUpgradeResult struct {
	Version   string                   `json:"version"`
	Total     int                      `json:"total"`
	Succeeded int                      `json:"succeeded"`
	Failed    int                      `json:"failed"`
	Results   []ServerAgentUpgradeItem `json:"results"`
}

type panelTriggerPayload struct {
	Target      string `json:"target"`
	Version     string `json:"version"`
	PanelSHA256 string `json:"panel_sha256"`
	CtlSHA256   string `json:"ctl_sha256,omitempty"`
	WebSHA256   string `json:"web_sha256,omitempty"`
	StagedAt    string `json:"staged_at"`
}

type githubReleaseResp struct {
	TagName     string `json:"tag_name"`
	HTMLURL     string `json:"html_url"`
	PublishedAt string `json:"published_at"`
	Body        string `json:"body"`
	Assets      []struct {
		Name               string `json:"name"`
		BrowserDownloadURL string `json:"browser_download_url"`
	} `json:"assets"`
}

func resolveReleaseRepo(reqRepo string) (string, error) {
	r := strings.TrimSpace(reqRepo)
	if r == "" {
		r = strings.TrimSpace(os.Getenv("LITE_RELEASE_REPO"))
	}
	if r == "" {
		r = defaultReleaseRepo
	}
	if !releaseRepoRe.MatchString(r) {
		return "", apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("invalid release repo %q", r))
	}
	return r, nil
}

func applyGitHubProxy(ctx context.Context, rawURL, proxyPrefix string) (string, error) {
	p := strings.TrimRight(strings.TrimSpace(proxyPrefix), "/")
	if p == "" {
		return rawURL, nil
	}
	if _, err := netguard.ValidateHTTPSURL(ctx, p, nil); err != nil {
		return "", apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("invalid github_proxy: %v", err))
	}
	return p + "/" + strings.TrimLeft(rawURL, "/"), nil
}

func isPanelUpdaterReady(dataDir string) bool {
	if runtime.GOOS != "linux" {
		return false
	}
	svcName := strings.TrimSpace(os.Getenv("LITE_SERVICE_NAME"))
	if svcName == "" {
		svcName = "lite-panel"
	}
	if _, err := os.Stat(filepath.Join("/etc/systemd/system", svcName+"-updater.path")); err == nil {
		return true
	}
	if dataDir != "" {
		if _, err := os.Stat(filepath.Join(dataDir, ".updater-enabled")); err == nil {
			return true
		}
	}
	return false
}

func parseChecksumsText(r io.Reader) map[string]string {
	out := make(map[string]string)
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		sum := strings.ToLower(strings.TrimSpace(fields[0]))
		name := strings.TrimPrefix(strings.TrimSpace(fields[1]), "*")
		if sha256HexRe.MatchString(sum) && name != "" {
			out[name] = sum
		}
	}
	return out
}

func normalizeVersionForCompare(v string) string {
	return strings.TrimPrefix(strings.ToLower(strings.TrimSpace(v)), "v")
}

func parseSemverCore(v string) ([3]int, string, bool) {
	norm := normalizeVersionForCompare(v)
	if norm == "" {
		return [3]int{}, "", false
	}
	if plus := strings.IndexByte(norm, '+'); plus >= 0 {
		norm = norm[:plus]
	}
	pre := ""
	if dash := strings.IndexByte(norm, '-'); dash >= 0 {
		pre = norm[dash+1:]
		norm = norm[:dash]
	}
	parts := strings.Split(norm, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return [3]int{}, "", false
	}
	var out [3]int
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return [3]int{}, "", false
		}
		out[i] = n
	}
	return out, pre, true
}

// isNewerVersion reports whether latest represents a newer release than current.
func isNewerVersion(current, latest string) bool {
	lat := strings.TrimSpace(latest)
	if lat == "" {
		return false
	}
	cur := strings.TrimSpace(current)
	if cur == "" || strings.EqualFold(cur, "dev") {
		return true
	}
	curCore, curPre, curOK := parseSemverCore(cur)
	latCore, latPre, latOK := parseSemverCore(lat)
	if curOK && latOK {
		for i := 0; i < 3; i++ {
			if latCore[i] != curCore[i] {
				return latCore[i] > curCore[i]
			}
		}
		if curPre != "" && latPre == "" {
			return true
		}
		if curPre == "" && latPre != "" {
			return false
		}
		return latPre > curPre
	}
	return normalizeVersionForCompare(cur) != normalizeVersionForCompare(lat)
}

func (s *Service) fetchReleaseInfo(ctx context.Context, repo, version, ghProxy string) (*UpdateCheckResult, error) {
	apiURL := fmt.Sprintf("https://api.github.com/repos/%s/releases/latest", repo)
	if v := strings.TrimSpace(version); v != "" && !strings.EqualFold(v, "latest") {
		if !releaseTagRe.MatchString(v) {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("invalid version tag %q", v))
		}
		apiURL = fmt.Sprintf("https://api.github.com/repos/%s/releases/tags/%s", repo, v)
	}

	client := netguard.NewSafeHTTPSClient(20*time.Second, nil)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "lite-panel/"+api.Version)

	resp, err := client.Do(req)
	if err != nil {
		return nil, apierr.Internal("fetch github release failed: " + err.Error())
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, apierr.Internal(fmt.Sprintf("github release API returned HTTP %d", resp.StatusCode))
	}

	var rel githubReleaseResp
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2*1024*1024)).Decode(&rel); err != nil {
		return nil, apierr.Internal("decode github release response failed: " + err.Error())
	}
	if strings.TrimSpace(rel.TagName) == "" {
		return nil, apierr.Internal("github release response missing tag_name")
	}

	var checksumsURL string
	rawURLs := make(map[string]string, len(rel.Assets))
	for _, a := range rel.Assets {
		rawURLs[a.Name] = a.BrowserDownloadURL
		if a.Name == "checksums.txt" {
			checksumsURL = a.BrowserDownloadURL
		}
	}
	if checksumsURL == "" {
		return nil, apierr.Internal("release " + rel.TagName + " is missing checksums.txt")
	}
	checksumsURL, err = applyGitHubProxy(ctx, checksumsURL, ghProxy)
	if err != nil {
		return nil, err
	}

	csReq, err := http.NewRequestWithContext(ctx, http.MethodGet, checksumsURL, nil)
	if err != nil {
		return nil, err
	}
	csReq.Header.Set("User-Agent", "lite-panel/"+api.Version)
	csResp, err := client.Do(csReq)
	if err != nil {
		return nil, apierr.Internal("download checksums.txt failed: " + err.Error())
	}
	defer csResp.Body.Close()
	if csResp.StatusCode != http.StatusOK {
		return nil, apierr.Internal(fmt.Sprintf("download checksums.txt returned HTTP %d", csResp.StatusCode))
	}
	checksums := parseChecksumsText(io.LimitReader(csResp.Body, 256*1024))

	assets := make(map[string]ReleaseAssetInfo, len(checksums))
	for name, sum := range checksums {
		dlURL := rawURLs[name]
		if dlURL == "" {
			dlURL = fmt.Sprintf("https://github.com/%s/releases/download/%s/%s", repo, rel.TagName, name)
		}
		proxied, perr := applyGitHubProxy(ctx, dlURL, ghProxy)
		if perr != nil {
			return nil, perr
		}
		assets[name] = ReleaseAssetInfo{
			Name:   name,
			URL:    proxied,
			SHA256: sum,
		}
	}

	curVer := strings.TrimSpace(api.Version)
	hasUpdate := isNewerVersion(curVer, rel.TagName)
	notes := strings.TrimSpace(rel.Body)
	if len(notes) > 2000 {
		notes = notes[:2000] + "..."
	}

	return &UpdateCheckResult{
		Repo:              repo,
		CurrentVersion:    curVer,
		CurrentCommit:     strings.TrimSpace(api.Commit),
		LatestVersion:     rel.TagName,
		HasUpdate:         hasUpdate,
		ReleaseURL:        rel.HTMLURL,
		PublishedAt:       rel.PublishedAt,
		ReleaseNotes:      notes,
		PanelOS:           runtime.GOOS,
		PanelArch:         runtime.GOARCH,
		PanelUpdaterReady: isPanelUpdaterReady(s.dataDir),
		Assets:            assets,
	}, nil
}

func downloadAndVerifyFile(ctx context.Context, client *http.Client, url, dest, expectedSHA string, maxBytes int64, mode os.FileMode) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "lite-panel/"+api.Version)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d downloading %s", resp.StatusCode, filepath.Base(dest))
	}

	tmp := dest + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, maxBytes+1))
	closeErr := f.Close()
	if copyErr != nil {
		_ = os.Remove(tmp)
		return copyErr
	}
	if closeErr != nil {
		_ = os.Remove(tmp)
		return closeErr
	}
	if n == 0 || n > maxBytes {
		_ = os.Remove(tmp)
		return fmt.Errorf("downloaded file size %d out of bounds", n)
	}
	actual := hex.EncodeToString(h.Sum(nil))
	if actual != strings.ToLower(strings.TrimSpace(expectedSHA)) {
		_ = os.Remove(tmp)
		return fmt.Errorf("sha256 mismatch for %s: expected %s got %s", filepath.Base(dest), expectedSHA, actual)
	}
	return os.Rename(tmp, dest)
}

func extractTarGzSafely(tarGzPath, destDir string) error {
	f, err := os.Open(tarGzPath)
	if err != nil {
		return err
	}
	defer f.Close()

	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()

	if err := os.RemoveAll(destDir); err != nil {
		return err
	}
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return err
	}
	cleanDest := filepath.Clean(destDir) + string(os.PathSeparator)

	tr := tar.NewReader(gz)
	var totalBytes int64
	fileCount := 0
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		fileCount++
		if fileCount > maxWebDistFiles {
			return fmt.Errorf("web archive exceeds max file count (%d)", maxWebDistFiles)
		}
		cleanName := filepath.Clean(strings.TrimPrefix(hdr.Name, "./"))
		if cleanName == "." || cleanName == "" {
			continue
		}
		if strings.HasPrefix(cleanName, "..") || filepath.IsAbs(cleanName) {
			return fmt.Errorf("unsafe archive entry path %q", hdr.Name)
		}
		target := filepath.Join(destDir, cleanName)
		if !strings.HasPrefix(filepath.Clean(target)+string(os.PathSeparator), cleanDest) && filepath.Clean(target) != filepath.Clean(destDir) {
			return fmt.Errorf("archive path escape %q", hdr.Name)
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
			if err != nil {
				return err
			}
			n, copyErr := io.Copy(out, io.LimitReader(tr, maxWebDistBytes-totalBytes+1))
			closeErr := out.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
			totalBytes += n
			if totalBytes > maxWebDistBytes {
				return fmt.Errorf("web archive exceeds max extracted size (%d bytes)", maxWebDistBytes)
			}
		}
	}
	return nil
}

// StagePanelUpgrade downloads, verifies, and stages the panel binary, CLI, and web SPA
// into <dataDir>/pending-upgrade/ and writes trigger.json for the systemd.path updater.
func (s *Service) StagePanelUpgrade(ctx context.Context, req UpgradeRequest) (*PanelUpgradeResult, error) {
	if runtime.GOOS != "linux" {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "panel one-click upgrade is only supported on Linux systemd hosts")
	}
	if strings.TrimSpace(s.dataDir) == "" {
		return nil, apierr.Internal("panel data_dir is not configured")
	}
	repo, err := resolveReleaseRepo(req.Repo)
	if err != nil {
		return nil, err
	}
	rel, err := s.fetchReleaseInfo(ctx, repo, req.Version, req.GitHubProxy)
	if err != nil {
		return nil, err
	}

	panelAssetName := fmt.Sprintf("lite-panel-linux-%s", runtime.GOARCH)
	ctlAssetName := fmt.Sprintf("lite-ctl-linux-%s", runtime.GOARCH)
	webAssetName := "lite-web-dist.tar.gz"

	panelAsset, ok := rel.Assets[panelAssetName]
	if !ok {
		return nil, apierr.Internal("release missing asset " + panelAssetName)
	}
	webAsset, ok := rel.Assets[webAssetName]
	if !ok {
		return nil, apierr.Internal("release missing asset " + webAssetName)
	}

	pendingDir := filepath.Join(s.dataDir, pendingUpgradeDir)
	if err := os.MkdirAll(pendingDir, 0o750); err != nil {
		return nil, apierr.Internal("create pending-upgrade dir: " + err.Error())
	}

	client := netguard.NewSafeHTTPSClient(180*time.Second, nil)
	panelDest := filepath.Join(pendingDir, "lite-panel.new")
	if err := downloadAndVerifyFile(ctx, client, panelAsset.URL, panelDest, panelAsset.SHA256, maxUpgradeAssetBytes, 0o755); err != nil {
		return nil, apierr.Internal("download panel binary: " + err.Error())
	}

	var ctlSHA string
	if ctlAsset, hasCtl := rel.Assets[ctlAssetName]; hasCtl {
		ctlDest := filepath.Join(pendingDir, "lite-ctl.new")
		if err := downloadAndVerifyFile(ctx, client, ctlAsset.URL, ctlDest, ctlAsset.SHA256, maxUpgradeAssetBytes, 0o755); err != nil {
			return nil, apierr.Internal("download ctl binary: " + err.Error())
		}
		ctlSHA = ctlAsset.SHA256
	}

	webTarDest := filepath.Join(pendingDir, "lite-web-dist.tar.gz")
	if err := downloadAndVerifyFile(ctx, client, webAsset.URL, webTarDest, webAsset.SHA256, maxWebDistBytes, 0o644); err != nil {
		return nil, apierr.Internal("download web dist: " + err.Error())
	}
	if err := extractTarGzSafely(webTarDest, filepath.Join(pendingDir, "web")); err != nil {
		return nil, apierr.Internal("extract web dist: " + err.Error())
	}

	updaterReady := isPanelUpdaterReady(s.dataDir)
	trig := panelTriggerPayload{
		Target:      "panel",
		Version:     rel.LatestVersion,
		PanelSHA256: panelAsset.SHA256,
		CtlSHA256:   ctlSHA,
		WebSHA256:   webAsset.SHA256,
		StagedAt:    s.now().UTC().Format(time.RFC3339),
	}
	trigBytes, _ := json.MarshalIndent(trig, "", "  ")
	trigTmp := filepath.Join(pendingDir, upgradeTriggerFile+".tmp")
	if err := os.WriteFile(trigTmp, trigBytes, 0o600); err != nil {
		return nil, apierr.Internal("write trigger temp: " + err.Error())
	}
	if err := os.Rename(trigTmp, filepath.Join(pendingDir, upgradeTriggerFile)); err != nil {
		_ = os.Remove(trigTmp)
		return nil, apierr.Internal("commit trigger.json: " + err.Error())
	}

	msg := fmt.Sprintf("面板 %s 已校验并交由 systemd 自动替换重启，页面将在几秒后自动重连", rel.LatestVersion)
	if !updaterReady {
		msg = fmt.Sprintf("面板 %s 已下载校验并暂存，但未检测到 lite-panel-updater.path；请先在面板机执行一次命令行 --upgrade 安装自动升级器", rel.LatestVersion)
	}
	return &PanelUpgradeResult{
		OK:             true,
		Version:        rel.LatestVersion,
		CurrentVersion: api.Version,
		Staged:         true,
		UpdaterReady:   updaterReady,
		Message:        msg,
	}, nil
}

func normalizeAgentOSArch(osName, arch string) (string, string) {
	o := strings.ToLower(strings.TrimSpace(osName))
	switch {
	case strings.Contains(o, "darwin") || strings.Contains(o, "mac"):
		o = "darwin"
	case strings.Contains(o, "win"):
		o = "windows"
	default:
		o = "linux"
	}
	a := strings.ToLower(strings.TrimSpace(arch))
	switch a {
	case "arm64", "aarch64":
		a = "arm64"
	default:
		a = "amd64"
	}
	return o, a
}

func (s *Service) isNodeOnline(uuid string) bool {
	if s.hub == nil {
		return false
	}
	for _, id := range s.hub.OnlineNodes() {
		if id == uuid {
			return true
		}
	}
	return false
}

func (s *Service) upgradeSingleServerWithRelease(ctx context.Context, srv Server, rel *UpdateCheckResult) ServerAgentUpgradeItem {
	item := ServerAgentUpgradeItem{
		ServerUUID: srv.UUID,
		ServerName: srv.Name,
	}
	if !s.isNodeOnline(srv.UUID) {
		item.Error = "节点离线，无法下发升级指令"
		return item
	}

	osName, arch, curVer := srv.OS, srv.Arch, srv.AgentVersion
	item.CurrentVersion = curVer

	normOS, normArch := normalizeAgentOSArch(osName, arch)
	assetName := fmt.Sprintf("lite-agent-%s-%s", normOS, normArch)
	if normOS == "windows" {
		assetName += ".exe"
	}
	asset, ok := rel.Assets[assetName]
	if !ok {
		item.Error = fmt.Sprintf("Release %s 缺少对应架构文件 %s", rel.LatestVersion, assetName)
		return item
	}

	rpcCtx, cancel := context.WithTimeout(ctx, 180*time.Second)
	defer cancel()
	reply, err := s.hub.CallRPC(rpcCtx, srv.UUID, wsproto.TypeAgentUpgrade, wsproto.AgentUpgradeRequest{
		Version:     rel.LatestVersion,
		DownloadURL: asset.URL,
		SHA256:      asset.SHA256,
		Arch:        normArch,
	})
	if err != nil {
		item.Error = err.Error()
		return item
	}
	var resp wsproto.AgentUpgradeResponse
	if err := reply.DecodePayload(&resp); err != nil {
		item.Error = "解析节点升级回执失败: " + err.Error()
		return item
	}
	item.OK = resp.OK
	item.Version = resp.Version
	if resp.CurrentVersion != "" {
		item.CurrentVersion = resp.CurrentVersion
	}
	item.UpdaterReady = resp.UpdaterReady
	item.Message = resp.Message
	return item
}

// --- HTTP Handlers for System & Agent One-Click Upgrades ---

func (s *Service) handleCheckSystemUpdate(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	repo, err := resolveReleaseRepo(q.Get("repo"))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	version := strings.TrimSpace(q.Get("version"))
	ghProxy := strings.TrimSpace(q.Get("github_proxy"))
	refresh := q.Get("refresh") == "1" || strings.EqualFold(q.Get("refresh"), "true")
	cacheable := (version == "" || strings.EqualFold(version, "latest"))
	cacheKey := repo + "|" + ghProxy

	if cacheable && !refresh {
		s.mu.RLock()
		if entry, ok := s.releaseCache[cacheKey]; ok && entry.result != nil && time.Since(entry.fetchedAt) < releaseCacheTTL {
			cached := *entry.result
			s.mu.RUnlock()
			apierr.WriteJSON(w, http.StatusOK, &cached)
			return
		}
		s.mu.RUnlock()
	}

	res, err := s.fetchReleaseInfo(r.Context(), repo, version, ghProxy)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	if cacheable {
		s.mu.Lock()
		if s.releaseCache == nil {
			s.releaseCache = make(map[string]cachedReleaseEntry)
		}
		copied := *res
		s.releaseCache[cacheKey] = cachedReleaseEntry{result: &copied, fetchedAt: time.Now()}
		s.mu.Unlock()
	}
	apierr.WriteJSON(w, http.StatusOK, res)
}

func (s *Service) handleTriggerPanelUpgrade(w http.ResponseWriter, r *http.Request) {
	var req UpgradeRequest
	if r.Body != nil {
		_ = json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req)
	}
	res, err := s.StagePanelUpgrade(r.Context(), req)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	s.recordAudit(r, "system.upgrade.panel", "system", "panel", audit.StatusOK, map[string]any{
		"version":       res.Version,
		"updater_ready": res.UpdaterReady,
	})
	apierr.WriteJSON(w, http.StatusOK, res)
}

func (s *Service) handleUpgradeServerAgent(w http.ResponseWriter, r *http.Request) {
	uuid := r.PathValue("uuid")
	srv, err := s.GetServer(r.Context(), uuid)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	var req UpgradeRequest
	if r.Body != nil {
		_ = json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req)
	}
	repo, err := resolveReleaseRepo(req.Repo)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	rel, err := s.fetchReleaseInfo(r.Context(), repo, req.Version, req.GitHubProxy)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	item := s.upgradeSingleServerWithRelease(r.Context(), *srv, rel)
	status := audit.StatusOK
	if !item.OK {
		status = audit.StatusError
	}
	s.recordAudit(r, "servers.upgrade_agent", "server", uuid, status, map[string]any{
		"version":       rel.LatestVersion,
		"updater_ready": item.UpdaterReady,
		"error":         item.Error,
	})
	if !item.OK {
		apierr.WriteError(w, apierr.Internal(item.Error))
		return
	}
	apierr.WriteJSON(w, http.StatusOK, item)
}

func (s *Service) handleUpgradeAllServerAgents(w http.ResponseWriter, r *http.Request) {
	var req UpgradeRequest
	if r.Body != nil {
		_ = json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req)
	}
	repo, err := resolveReleaseRepo(req.Repo)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	rel, err := s.fetchReleaseInfo(r.Context(), repo, req.Version, req.GitHubProxy)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	servers, err := s.ListServers(r.Context(), "", "", "")
	if err != nil {
		apierr.WriteError(w, err)
		return
	}

	var online []Server
	for _, srv := range servers {
		if s.isNodeOnline(srv.UUID) {
			online = append(online, srv)
		}
	}

	results := make([]ServerAgentUpgradeItem, len(online))
	sem := make(chan struct{}, 5)
	var wg sync.WaitGroup
	for i, srv := range online {
		wg.Add(1)
		go func(idx int, target Server) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[idx] = s.upgradeSingleServerWithRelease(r.Context(), target, rel)
		}(i, srv)
	}
	wg.Wait()

	succeeded, failed := 0, 0
	for _, item := range results {
		if item.OK {
			succeeded++
		} else {
			failed++
		}
	}
	out := BulkAgentUpgradeResult{
		Version:   rel.LatestVersion,
		Total:     len(results),
		Succeeded: succeeded,
		Failed:    failed,
		Results:   results,
	}
	s.recordAudit(r, "servers.upgrade_all_agents", "server", "", audit.StatusOK, map[string]any{
		"version":   rel.LatestVersion,
		"total":     out.Total,
		"succeeded": out.Succeeded,
		"failed":    out.Failed,
	})
	apierr.WriteJSON(w, http.StatusOK, out)
}
