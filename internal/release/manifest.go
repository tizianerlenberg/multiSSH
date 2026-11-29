// Package release defines the signed agent release format.
package release

import (
	"encoding/json"
	"fmt"
	"regexp"
)

const (
	MaxManifest  = 1024
	MaxSignature = 16 << 10
	MaxBinary    = 64 << 20
)

var digest = regexp.MustCompile(`^[0-9a-f]{64}$`)

func IsDigest(s string) bool { return digest.MatchString(s) }

func IsChannel(s string) bool { return s == "stable" || s == "beta" }

var platforms = [...]string{"linux-amd64", "linux-arm64", "darwin-amd64", "darwin-arm64", "windows-amd64"}

func Platforms() []string { return platforms[:] }

func IsPlatform(s string) bool {
	for _, platform := range platforms {
		if s == platform {
			return true
		}
	}
	return false
}

type Manifest struct {
	Channel  string `json:"channel"`
	Version  uint64 `json:"version"`
	Platform string `json:"platform"`
	SHA256   string `json:"sha256"`
}

func ParseManifest(data []byte) (Manifest, error) {
	var m Manifest
	if len(data) > MaxManifest {
		return m, fmt.Errorf("release manifest exceeds %d bytes", MaxManifest)
	}
	if err := json.Unmarshal(data, &m); err != nil {
		return m, err
	}
	if !IsChannel(m.Channel) || m.Version == 0 || !IsPlatform(m.Platform) || !IsDigest(m.SHA256) {
		return m, fmt.Errorf("invalid release manifest")
	}
	return m, nil
}
