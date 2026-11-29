package main

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"multissh/internal/release"
	"multissh/internal/sshx"
)

func TestPublishAndServeRelease(t *testing.T) {
	for _, name := range []string{"sh", "ssh-keygen", "tar"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Skipf("%s is required", name)
		}
	}
	dir := t.TempDir()
	builds, dist := filepath.Join(dir, "builds"), filepath.Join(dir, "dist")
	if err := os.MkdirAll(filepath.Join(builds, "101"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, platform := range release.Platforms() {
		if err := os.WriteFile(filepath.Join(builds, "101", platform), []byte(platform), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	key := filepath.Join(dir, "key")
	if out, err := exec.Command("ssh-keygen", "-t", "ed25519", "-q", "-N", "", "-f", key).CombinedOutput(); err != nil {
		t.Fatalf("keygen: %v: %s", err, out)
	}
	// Simulate SSH locally. The actual script assembles and runs the same
	// publish command it would send over SSH, with the same archive on stdin.
	shim := "#!/bin/sh\n[ \"$1\" = -T ] && [ \"$2\" = local-shim ] && [ \"$#\" = 3 ] || exit 1\nexec sh -c \"$3\"\n"
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(shim), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("MULTISSH_RELEASE_BUILDS", builds)
	t.Setenv("MULTISSH_RELEASE_DIST", dist)
	allowed, _, err := sshx.LoadAuthorizedKeyOptions(key+".pub", sshx.ReleaseOptions)
	if err != nil {
		t.Fatal(err)
	}
	d := newDistributor(dist)
	request := func(path string) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		d.serveRelease(w, httptest.NewRequest(http.MethodGet, path, nil))
		return w
	}
	fetch := func(path string) []byte {
		t.Helper()
		w := request(path)
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s: %d", path, w.Code)
		}
		return w.Body.Bytes()
	}
	for _, channel := range []string{"beta", "stable"} {
		args := []string{"../../deploy/release.sh", channel, "101", key, "local-shim"}
		if channel == "stable" {
			args = append(args, "--promote")
		}
		if out, err := exec.Command("sh", args...).CombinedOutput(); err != nil {
			t.Fatalf("publish %s: %v: %s", channel, err, out)
		}
		for _, platform := range release.Platforms() {
			base := "/releases/" + channel + "/" + platform + "/"
			raw := fetch(base + "manifest.json")
			m, err := release.ParseManifest(raw)
			if err != nil || m.Channel != channel || m.Platform != platform || m.Version != 101 {
				t.Fatalf("unexpected manifest %+v: %v", m, err)
			}
			signature := fetch(base + fmt.Sprintf("%x.sig", sha256.Sum256(raw)))
			if err := release.Verify(raw, signature, allowed); err != nil {
				t.Fatal(err)
			}
			if got := fetch(base + m.SHA256); string(got) != platform || fmt.Sprintf("%x", sha256.Sum256(got)) != m.SHA256 {
				t.Fatal("release did not preserve the saved build")
			}
		}
	}
	for _, path := range []string{
		"/releases/stable/linux-amd64/",
		"/releases/stable/linux-amd64/../../../manifest.json",
		"/releases/stable/windows-arm64/manifest.json",
		"/releases/other/linux-amd64/manifest.json",
	} {
		if w := request(path); w.Code != http.StatusNotFound {
			t.Errorf("GET %s: %d, want 404", path, w.Code)
		}
	}
}
