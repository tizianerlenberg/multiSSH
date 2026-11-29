package main

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"multissh/internal/release"
	"multissh/internal/sshx"
)

// Signed releases are immutable by digest, except for the channel manifest.
// The proxy serves bytes verbatim and does not have release signing keys.
func (d *distributor) serveRelease(w http.ResponseWriter, r *http.Request) {
	channel, rest, found := strings.Cut(strings.TrimPrefix(r.URL.Path, "/releases/"), "/")
	platform, name, separated := strings.Cut(rest, "/")
	if !found || !separated || !release.IsChannel(channel) || !release.IsPlatform(platform) ||
		(name != "manifest.json" && !release.IsDigest(strings.TrimSuffix(name, ".sig"))) {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	file, err := os.Open(filepath.Join(d.dir, "releases", channel, platform, name))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		http.NotFound(w, r)
		return
	}
	// Avoid caches and second-resolution modtimes pinning an old manifest.
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeContent(w, r, name, info.ModTime(), file)
}

func (d *distributor) addReleaseBuilds(builds map[string]bool) {
	for _, channel := range []string{"stable", "beta"} {
		for _, platform := range release.Platforms() {
			path := filepath.Join(d.dir, "releases", channel, platform, "manifest.json")
			if manifest, ok := listedRelease(path); ok && manifest.Channel == channel && manifest.Platform == platform {
				builds[sshx.BuildIDOf(manifest.SHA256)] = true
			}
		}
	}
}

// Only used for the advisory build listing. Signing and verification happen
// on the workstation and agent, respectively.
func listedRelease(path string) (release.Manifest, bool) {
	f, err := os.Open(path)
	if err != nil {
		return release.Manifest{}, false
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, release.MaxManifest+1))
	if err != nil {
		return release.Manifest{}, false
	}
	m, err := release.ParseManifest(data)
	return m, err == nil
}
