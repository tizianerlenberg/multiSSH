//go:build linux || darwin

package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"multissh/internal/release"
)

func TestTrialTimeoutKeepsKnownGoodBinary(t *testing.T) {
	dir := t.TempDir()
	oldPath, nextPath := filepath.Join(dir, "agent"), filepath.Join(dir, "candidate")
	oldData := "#!/bin/sh\nexec sleep 30\n"
	newData := oldData + "# never registers\n"
	for path, data := range map[string]string{oldPath: oldData, nextPath: newData} {
		if err := os.WriteFile(path, []byte(data), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	worker, err := startUpdateWorker(oldPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer worker.stop()
	u := updater{exe: oldPath}
	next, err := u.trial(t.Context(), worker, nextPath, 50*time.Millisecond)
	if next != nil || err == nil || !strings.Contains(err.Error(), "did not register") {
		t.Fatalf("trial outcome: %v, %v", next, err)
	}
	if data, err := os.ReadFile(oldPath); err != nil || string(data) != oldData {
		t.Fatalf("known-good executable changed: %v, %q", err, data)
	}
}

func TestReleaseFloor(t *testing.T) {
	path := filepath.Join(t.TempDir(), "floor")
	if floor, err := releaseFloor(path, 5); err != nil || floor != 5 {
		t.Fatalf("embedded version: %d, %v", floor, err)
	}
	if err := os.WriteFile(path, []byte("10\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if floor, err := releaseFloor(path, 5); err != nil || floor != 10 {
		t.Fatalf("persisted version after rollback: %d, %v", floor, err)
	}
	if err := os.WriteFile(path, []byte("broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := releaseFloor(path, 5); err == nil {
		t.Fatal("corrupt floor failed open")
	}
}

func TestUpdateRechecksSigningKeyAfterDownload(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen is required")
	}
	dir := t.TempDir()
	key := filepath.Join(dir, "signer")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key).CombinedOutput(); err != nil {
		t.Fatalf("keygen: %v: %s", err, out)
	}
	exe := filepath.Join(dir, "agent")
	if err := os.WriteFile(exe, []byte("#!/bin/sh\nexec sleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	old, err := startUpdateWorker(exe, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer old.stop()

	binary := "#!/bin/sh\nexit 1\n"
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(binary)))
	u := updater{exe: exe, channel: "stable", platform: "linux-amd64", keys: key + ".pub"}
	manifest, err := json.Marshal(release.Manifest{
		Channel: u.channel, Platform: u.platform, Version: 1, SHA256: digest,
	})
	if err != nil {
		t.Fatal(err)
	}
	sign := exec.Command("ssh-keygen", "-Y", "sign", "-f", key, "-n", "multissh-release")
	sign.Stdin = strings.NewReader(string(manifest))
	signature, err := sign.Output()
	if err != nil {
		t.Fatal(err)
	}

	root := "/releases/" + u.channel + "/" + u.platform + "/"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case root + "manifest.json":
			w.Write(manifest)
		case root + fmt.Sprintf("%x.sig", sha256.Sum256(manifest)):
			w.Write(signature)
		case root + digest:
			if err := os.WriteFile(u.keys, []byte("# signer removed\n"), 0o600); err != nil {
				t.Error(err)
				http.Error(w, "could not update authorized keys", http.StatusInternalServerError)
				return
			}
			fmt.Fprint(w, binary)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	next, err := u.check(t.Context(), old, strings.Replace(srv.URL, "http:", "ws:", 1)+"/agent")
	if next != nil && next != old {
		defer next.stop()
	}
	if next != old || err == nil || !strings.Contains(err.Error(), "release signing key is absent") {
		t.Errorf("update with removed signing key: kept worker = %t, error = %v", next == old, err)
	}
	if _, err := os.Stat(exe + ".release-floor"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("rejected release changed the version floor: %v", err)
	}
	select {
	case <-old.done:
		t.Error("the running worker was stopped")
	default:
	}
	if files, err := filepath.Glob(filepath.Join(dir, ".multissh-release-*")); err != nil || len(files) != 0 {
		t.Errorf("rejected release left a staged binary: %v, %v", files, err)
	}
}
