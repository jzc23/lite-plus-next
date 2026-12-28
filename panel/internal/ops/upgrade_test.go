package ops

import (
	"archive/tar"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseChecksumsTextAndNormalizeOSArch(t *testing.T) {
	sample := strings.NewReader(`
89878b73817fda1e2bbfe9f368105aa5bd16685b38d1e38c01b5a1a80baed267  lite-agent-linux-amd64
23cada6bac6f4b29bd394209d48d5e918f3e09ffb12634fb68fe9e9274056073 *lite-agent-linux-arm64
not-a-hash  ignored-file
`)
	got := parseChecksumsText(sample)
	if len(got) != 2 {
		t.Fatalf("expected 2 valid checksums, got %d: %+v", len(got), got)
	}
	if got["lite-agent-linux-arm64"] != "23cada6bac6f4b29bd394209d48d5e918f3e09ffb12634fb68fe9e9274056073" {
		t.Fatalf("unexpected arm64 hash: %+v", got)
	}

	osName, arch := normalizeAgentOSArch("Ubuntu 24.04 Linux", "aarch64")
	if osName != "linux" || arch != "arm64" {
		t.Fatalf("expected linux/arm64, got %s/%s", osName, arch)
	}
	osName, arch = normalizeAgentOSArch("", "x86_64")
	if osName != "linux" || arch != "amd64" {
		t.Fatalf("expected linux/amd64, got %s/%s", osName, arch)
	}
}

func TestExtractTarGzSafelyRejectsPathTraversal(t *testing.T) {
	dir := t.TempDir()
	goodTar := filepath.Join(dir, "good.tar.gz")
	f, err := os.Create(goodTar)
	if err != nil {
		t.Fatalf("create good tar: %v", err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	body := []byte("<html>ok</html>")
	_ = tw.WriteHeader(&tar.Header{Name: "index.html", Mode: 0o644, Size: int64(len(body))})
	_, _ = tw.Write(body)
	_ = tw.Close()
	_ = gz.Close()
	_ = f.Close()

	outDir := filepath.Join(dir, "web")
	if err := extractTarGzSafely(goodTar, outDir); err != nil {
		t.Fatalf("extract good tar failed: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(outDir, "index.html"))
	if err != nil || string(got) != string(body) {
		t.Fatalf("unexpected extracted index.html: %q err=%v", got, err)
	}

	badTar := filepath.Join(dir, "bad.tar.gz")
	bf, _ := os.Create(badTar)
	bgz := gzip.NewWriter(bf)
	btw := tar.NewWriter(bgz)
	_ = btw.WriteHeader(&tar.Header{Name: "../escape.txt", Mode: 0o644, Size: 2})
	_, _ = btw.Write([]byte("no"))
	_ = btw.Close()
	_ = bgz.Close()
	_ = bf.Close()

	if err := extractTarGzSafely(badTar, filepath.Join(dir, "web2")); err == nil {
		t.Fatal("expected path traversal tar entry to be rejected")
	}
}

func TestIsNewerVersion(t *testing.T) {
	cases := []struct {
		current string
		latest  string
		want    bool
	}{
		{"v3.3.2", "v3.4.0", true},
		{"3.3.2", "v3.3.10", true},
		{"v3.4.0", "v3.4.0", false},
		{"v3.4.1", "v3.4.0", false},
		{"v3.10.0", "v3.9.9", false},
		{"dev", "v3.4.0", true},
		{"", "v3.4.0", true},
		{"v3.4.0", "", false},
		{"v3.4.0-rc1", "v3.4.0", true},
		{"v3.4.0", "v3.4.0-rc1", false},
	}
	for _, tc := range cases {
		if got := isNewerVersion(tc.current, tc.latest); got != tc.want {
			t.Errorf("isNewerVersion(%q, %q) = %v, want %v", tc.current, tc.latest, got, tc.want)
		}
	}
}

