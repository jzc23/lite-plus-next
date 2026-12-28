package upgrade

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

func TestStageAgentUpgradeVerifiesSHA256AndWritesTrigger(t *testing.T) {
	payload := []byte("fake-lite-agent-elf-binary-v3.3.0")
	sum := sha256.Sum256(payload)
	sumHex := hex.EncodeToString(sum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	dataDir := t.TempDir()

	// 1. Wrong SHA256 must fail and leave no staged binary or trigger.
	_, err := stageAgentUpgradeWithClient(context.Background(), dataDir, "v3.2.0", wsproto.AgentUpgradeRequest{
		Version:     "v3.3.0",
		DownloadURL: srv.URL + "/lite-agent-linux-amd64",
		SHA256:      "0000000000000000000000000000000000000000000000000000000000000000",
	}, srv.Client(), true)
	if err == nil {
		t.Fatal("expected sha256 mismatch error")
	}
	if _, statErr := os.Stat(filepath.Join(dataDir, PendingDirName, TriggerFileName)); !os.IsNotExist(statErr) {
		t.Fatal("trigger.json must not exist after sha256 failure")
	}

	// 2. Matching SHA256 stages binary and writes trigger.json.
	res, err := stageAgentUpgradeWithClient(context.Background(), dataDir, "v3.2.0", wsproto.AgentUpgradeRequest{
		Version:     "v3.3.0",
		DownloadURL: srv.URL + "/lite-agent-linux-amd64",
		SHA256:      sumHex,
	}, srv.Client(), true)
	if err != nil {
		t.Fatalf("StageAgentUpgrade failed: %v", err)
	}
	if !res.OK || !res.Staged || res.Version != "v3.3.0" {
		t.Fatalf("unexpected upgrade response: %+v", res)
	}
	gotBin, err := os.ReadFile(filepath.Join(dataDir, PendingDirName, AgentBinaryName))
	if err != nil || string(gotBin) != string(payload) {
		t.Fatalf("staged binary mismatch: err=%v len=%d", err, len(gotBin))
	}
	rawTrig, err := os.ReadFile(filepath.Join(dataDir, PendingDirName, TriggerFileName))
	if err != nil {
		t.Fatalf("read trigger.json: %v", err)
	}
	var trig TriggerPayload
	if err := json.Unmarshal(rawTrig, &trig); err != nil {
		t.Fatalf("unmarshal trigger.json: %v", err)
	}
	if trig.Target != "agent" || trig.Version != "v3.3.0" || trig.SHA256 != sumHex {
		t.Fatalf("unexpected trigger payload: %+v", trig)
	}
}
