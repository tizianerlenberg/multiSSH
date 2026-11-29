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

	"multissh/internal/release"
)

func TestReleaseCandidate(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen is required")
	}
	dir := t.TempDir()
	key := filepath.Join(dir, "operator")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key).CombinedOutput(); err != nil {
		t.Fatalf("keygen: %v: %s", err, out)
	}
	binary := "candidate"
	platform := "linux-amd64"
	base := release.Manifest{Channel: "stable", Version: 5, Platform: platform, SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(binary)))}
	for _, tc := range []struct {
		name    string
		edit    func(*release.Manifest)
		floor   uint64
		payload string
		want    string
	}{
		{name: "verified", payload: binary},
		{name: "downgrade", floor: 6, want: noRelease.Error()},
		{name: "already seen", floor: 5, want: noRelease.Error()},
		{name: "wrong platform", edit: func(m *release.Manifest) { m.Platform = "darwin-amd64" }, want: "release is for"},
		{name: "wrong channel", edit: func(m *release.Manifest) { m.Channel = "beta" }, want: "release is for"},
		{name: "hash mismatch", payload: "substitution", want: "SHA-256 mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := base
			if tc.edit != nil {
				tc.edit(&m)
			}
			manifest, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			sign := exec.Command("ssh-keygen", "-Y", "sign", "-f", key, "-n", "multissh-release")
			sign.Stdin = strings.NewReader(string(manifest))
			signature, err := sign.Output()
			if err != nil {
				t.Fatal(err)
			}
			digest := fmt.Sprintf("%x.sig", sha256.Sum256(manifest))
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Host != "updates.example.invalid" {
					t.Errorf("Host override was lost: %s", r.Host)
				}
				switch r.URL.Path {
				case "/releases/stable/" + platform + "/manifest.json":
					w.Write(manifest)
				case "/releases/stable/" + platform + "/" + digest:
					w.Write(signature)
				case "/releases/stable/" + platform + "/" + base.SHA256:
					if tc.floor >= m.Version || tc.edit != nil {
						t.Error("ineligible release triggered a download")
					}
					fmt.Fprint(w, tc.payload)
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			source, err := newReleaseSource(strings.Replace(srv.URL, "http:", "ws:", 1)+"/custom/agent?ignored=1", "updates.example.invalid", "stable", platform)
			if err != nil {
				t.Fatal(err)
			}
			stageDir := t.TempDir()
			_, file, err := source.candidate(t.Context(), "stable", platform, key+".pub", filepath.Join(stageDir, "agent"), tc.floor)
			if tc.want != "" {
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("candidate: %v, want %q", err, tc.want)
				}
				entries, err := os.ReadDir(stageDir)
				if err != nil || len(entries) != 0 {
					t.Fatalf("a failed download left a file behind: %v, %v", entries, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if data, err := os.ReadFile(file); err != nil || string(data) != binary {
				t.Fatalf("candidate bytes: %q, %v", data, err)
			}
		})
	}
}

func TestReleaseSourceDoesNotFollowRedirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/other" {
			t.Error("followed redirect")
		}
		http.Redirect(w, r, "/other", http.StatusFound)
	}))
	defer srv.Close()
	source := releaseSource{base: srv.URL + "/"}
	_, err := source.read(t.Context(), "manifest.json", release.MaxManifest)
	if err == nil || errors.Is(err, noRelease) {
		t.Fatalf("unexpected redirect response: %v", err)
	}
}
