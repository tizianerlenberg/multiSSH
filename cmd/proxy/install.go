package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"

	_ "embed"

	"golang.org/x/crypto/ssh"
	"multissh/internal/sshx"
)

//go:embed scripts/install.sh
var installShTemplate string

//go:embed scripts/install.ps1
var installPs1Template string

// platformName is the only shape a build file may have: <os>-<arch>, lowercase
// letters and digits. The name becomes a key in the rendered installer, so a
// filename carrying a quote, space or semicolon would inject shell into a
// script served to every agent and run there as root. Anyone able to write the
// dist directory could otherwise turn one file into fleet-wide root execution.
// Constraining the name at the source is what makes the later substitution
// safe, whatever it does with the value.
var platformName = regexp.MustCompile(`^[a-z0-9]+-[a-z0-9]+$`)

// The proxy serves the installer and the agent binaries itself rather than
// pointing at a release host. It has to be reachable for the agent to work at
// all, so serving from here adds no failure mode -- and it can bake its own
// authority into the script, which removes the trust-on-first-use window for
// the agent's very first connect.

// distributor serves agent binaries from a directory and knows their hashes.
type distributor struct {
	dir     string
	mu      sync.RWMutex
	hashes  map[string]string // "linux-amd64" -> sha256
	version string
}

func newDistributor(dir string) *distributor {
	d := &distributor{dir: dir, hashes: map[string]string{}}
	d.scan()
	return d
}

// scan hashes whatever builds are present. Missing binaries are not fatal: the
// proxy still routes sessions, and the installer says plainly that there is no
// build for the platform asking.
func (d *distributor) scan() {
	entries, err := os.ReadDir(d.dir)
	if err != nil {
		return
	}
	h := map[string]string{}
	combined := sha256.New()
	var names []string
	for _, e := range entries {
		if e.IsDir() || !platformName.MatchString(e.Name()) {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)
	for _, name := range names {
		sum, err := hashFile(filepath.Join(d.dir, name))
		if err != nil {
			continue
		}
		h[name] = sum
		fmt.Fprintf(combined, "%s:%s\n", name, sum)
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	d.hashes = h
	d.version = "none"
	if len(h) > 0 {
		d.version = hex.EncodeToString(combined.Sum(nil))[:12]
	}
}

func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	sum := sha256.New()
	if _, err := io.Copy(sum, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

// builds is the set of short build IDs this proxy is currently serving.
//
// An agent reports the hash of its own executable, so membership answers
// exactly the question an upgrade sweep asks: is this machine running one of
// the binaries I am handing out? No per-platform bookkeeping is needed, because
// a build that matches any served binary is by definition current.
func (d *distributor) builds() map[string]bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make(map[string]bool, len(d.hashes))
	for _, sum := range d.hashes {
		out[sshx.BuildIDOf(sum)] = true
	}
	return out
}

// serving reports whether any build is on offer at all. With none, every agent
// would look outdated, which is worse than saying nothing.
func (d *distributor) serving() bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return len(d.hashes) > 0
}

func (d *distributor) snapshot() (map[string]string, string) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make(map[string]string, len(d.hashes))
	for k, v := range d.hashes {
		out[k] = v
	}
	return out, d.version
}

// serveBinary hands over one build. The path element is matched against known
// builds rather than joined onto the directory, so nothing a client sends
// reaches the filesystem.
func (d *distributor) serveBinary(w http.ResponseWriter, r *http.Request) {
	want := strings.TrimPrefix(r.URL.Path, "/dist/")
	hashes, _ := d.snapshot()
	if _, ok := hashes[want]; !ok {
		http.Error(w, "no build for that platform", http.StatusNotFound)
		return
	}
	http.ServeFile(w, r, filepath.Join(d.dir, want))
}

// installScript renders the installer for this proxy: its address, its
// authority, and the checksums of the builds it is currently serving.
//
// enrol says whether /enroll is on. Off, the script still updates, rolls back
// and uninstalls, but refuses a fresh install before asking for anything.
func installScript(d *distributor, caPub ssh.PublicKey, baseURL string, proxies []string, enrol bool) string {
	return renderScript(installShTemplate, d, caPub, baseURL, proxies, enrol)
}

// installPowerShell is the same for Windows.
func installPowerShell(d *distributor, caPub ssh.PublicKey, baseURL string, proxies []string, enrol bool) string {
	return renderScript(installPs1Template, d, caPub, baseURL, proxies, enrol)
}

func renderScript(tmpl string, d *distributor, caPub ssh.PublicKey, baseURL string, proxies []string, enrol bool) string {
	hashes, version := d.snapshot()

	pairs := make([]string, 0, len(hashes))
	for platform, sum := range hashes {
		pairs = append(pairs, platform+":"+sum)
	}
	sort.Strings(pairs)
	enrolState := "on"
	if !enrol {
		enrolState = "off"
	}

	r := strings.NewReplacer(
		"__BASE_URL__", baseURL,
		"__PROXIES__", strings.Join(proxies, ","),
		"__CA__", strings.TrimSpace(string(ssh.MarshalAuthorizedKey(caPub))),
		"__VERSION__", version,
		"__HASHES__", strings.Join(pairs, " "),
		"__ENROL__", enrolState,
	)
	return r.Replace(tmpl)
}
