package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"multissh/internal/release"
	"multissh/internal/sshx"
)

var noRelease = errors.New("no signed release available")

// Redirects are unnecessary for these endpoints. Keep requests on the
// configured origin, and apply the same Host override as the WebSocket.
var releaseHTTP = &http.Client{
	Timeout: 2 * time.Minute,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

type releaseSource struct {
	base, host string
}

func newReleaseSource(target, host, channel, platform string) (releaseSource, error) {
	u, err := url.Parse(target)
	if err != nil {
		return releaseSource{}, err
	}
	switch u.Scheme {
	case "ws":
		u.Scheme = "http"
	case "wss":
		u.Scheme = "https"
	default:
		return releaseSource{}, fmt.Errorf("invalid registration scheme")
	}
	u.User, u.RawPath, u.RawQuery, u.Fragment, u.RawFragment = nil, "", "", "", ""
	u.ForceQuery = false
	u.Path = "/releases/" + channel + "/" + platform + "/"
	return releaseSource{base: u.String(), host: host}, nil
}

func (s releaseSource) get(ctx context.Context, name string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.base+name, nil)
	if err != nil {
		return nil, err
	}
	req.Host = s.host
	req.Header.Set("Cache-Control", "no-cache")
	resp, err := releaseHTTP.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound && name == "manifest.json" {
			return nil, noRelease
		}
		return nil, fmt.Errorf("%s: %s", name, resp.Status)
	}
	return resp.Body, nil
}

func (s releaseSource) read(ctx context.Context, name string, limit int64) ([]byte, error) {
	body, err := s.get(ctx, name)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	data, err := io.ReadAll(io.LimitReader(body, limit+1))
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s exceeds %d bytes", name, limit)
	}
	return data, err
}

type signedRelease struct {
	release.Manifest
	raw       []byte
	signature []byte
}

func (s releaseSource) candidate(ctx context.Context, channel, platform, keys, exe string, floor uint64) (signedRelease, string, error) {
	raw, err := s.read(ctx, "manifest.json", release.MaxManifest)
	if err != nil {
		return signedRelease{}, "", err
	}
	m, err := release.ParseManifest(raw)
	if err != nil {
		return signedRelease{}, "", err
	}
	if m.Channel != channel || m.Platform != platform {
		return signedRelease{}, "", fmt.Errorf("release is for %s/%s, expected %s/%s", m.Channel, m.Platform, channel, platform)
	}
	if m.Version <= floor {
		return signedRelease{}, "", noRelease
	}
	signature, err := s.read(ctx, fmt.Sprintf("%x.sig", sha256.Sum256(raw)), release.MaxSignature)
	if err != nil {
		return signedRelease{}, "", err
	}
	signed := signedRelease{Manifest: m, raw: raw, signature: signature}
	if err := signed.verify(keys); err != nil {
		return signedRelease{}, "", err
	}
	staged, err := s.download(ctx, m.SHA256, filepath.Dir(exe), platform == "windows-amd64")
	return signed, staged, err
}

func (s signedRelease) verify(keys string) error {
	allowed, refused, err := sshx.LoadAuthorizedKeyOptions(keys, sshx.ReleaseOptions)
	if err != nil {
		return err
	}
	for _, r := range refused {
		log.Printf("update: release keys: %s: %s", keys, r)
	}
	return release.Verify(s.raw, s.signature, allowed)
}

func (s releaseSource) download(ctx context.Context, digest, dir string, windows bool) (path string, err error) {
	body, err := s.get(ctx, digest)
	if err != nil {
		return "", err
	}
	defer body.Close()

	pattern := ".multissh-release-*"
	if windows {
		pattern += ".exe"
	}
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", err
	}
	defer f.Close()
	defer func() {
		if err != nil {
			os.Remove(f.Name())
		}
	}()
	hash := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, hash), io.LimitReader(body, release.MaxBinary+1))
	if err != nil {
		return "", err
	}
	if n > release.MaxBinary || hex.EncodeToString(hash.Sum(nil)) != digest {
		return "", fmt.Errorf("release binary too large or SHA-256 mismatch")
	}
	if err := f.Chmod(0o755); err != nil {
		return "", err
	}
	if err := f.Sync(); err != nil {
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	return f.Name(), nil
}
