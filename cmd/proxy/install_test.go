package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func testCA(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return caPub
}

func renderedInstaller(t *testing.T, builds map[string]string) string {
	t.Helper()

	dir := t.TempDir()
	for name, body := range builds {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	return installScript(newDistributor(dir), testCA(t),
		"https://multissh.example.com", []string{"wss://multissh.example.com/agent"}, true)
}

// The generated script must at least parse. A syntax error would only surface
// on the target machine, halfway through an install, with no way back.
func TestGeneratedScriptsParse(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	script := renderedInstaller(t, map[string]string{
		"linux-amd64": "binary", "darwin-arm64": "binary",
	})
	path := filepath.Join(t.TempDir(), "install.sh")
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("sh", "-n", path).CombinedOutput(); err != nil {
		t.Fatalf("install.sh does not parse: %v\n%s", err, out)
	}
}

func TestNoPlaceholdersSurviveRendering(t *testing.T) {
	script := renderedInstaller(t, map[string]string{"linux-amd64": "binary"})
	if m := regexp.MustCompile(`__[A-Z_]+__`).FindString(script); m != "" {
		t.Errorf("unsubstituted placeholder %s left in the rendered script", m)
	}
	if !strings.Contains(script, "https://multissh.example.com") {
		t.Error("the proxy's address did not make it into the script")
	}
	if !strings.Contains(script, "ssh-ed25519 ") {
		t.Error("the certificate authority did not make it into the script")
	}
}

// expected_hash is extracted and run on its own, because the bug it regresses
// against was in its *exit status*, not its output -- and that only bit when
// the script ran under `set -e`, several lines later, at the point of use.
func runExpectedHash(t *testing.T, script, platform string) (out string, ok bool) {
	t.Helper()

	// The function body, lifted from the generated script.
	fn := regexp.MustCompile(`(?ms)^expected_hash\(\) \{.*?^\}`).FindString(script)
	if fn == "" {
		t.Fatal("could not find expected_hash in the generated script; if it was renamed or reformatted, update this test rather than deleting it")
	}
	hashes := regexp.MustCompile(`(?m)^HASHES='([^']*)'`).FindStringSubmatch(script)
	if hashes == nil {
		t.Fatal("could not find HASHES in the generated script")
	}

	// Reproduces the call site: an assignment from a command substitution,
	// under `set -e`. If the function exits non-zero the shell dies here and
	// the marker never prints.
	prog := "set -eu\nHASHES='" + hashes[1] + "'\nPLATFORM='" + platform + "'\n" +
		fn + "\nWANT=$(expected_hash)\nprintf 'SURVIVED:%s' \"$WANT\"\n"

	res, err := exec.Command("sh", "-c", prog).CombinedOutput()
	if err != nil {
		return string(res), false
	}
	got, found := strings.CutPrefix(strings.TrimSpace(string(res)), "SURVIVED:")
	return got, found
}

// Regression. The loop's exit status leaked out of expected_hash: when the
// platform being installed was not the last entry in HASHES, the final `case`
// fell through with a non-zero status, and under `set -eu` the installer died
// silently right after printing its summary. It stayed hidden for as long as
// the proxy served exactly one build and the match therefore came last.
func TestExpectedHashSurvivesEveryPosition(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}

	// Five builds, so the platform under test is first, middle and last in
	// turn -- the shapes that differ are "match, then more entries" and
	// "no match at all".
	script := renderedInstaller(t, map[string]string{
		"darwin-amd64": "a", "darwin-arm64": "b",
		"linux-amd64": "c", "linux-arm64": "d", "windows-amd64": "e",
	})

	for _, platform := range []string{
		"darwin-amd64", "darwin-arm64", "linux-amd64", "linux-arm64", "windows-amd64",
	} {
		got, ok := runExpectedHash(t, script, platform)
		if !ok {
			t.Errorf("the script aborted looking up %s: %s", platform, got)
			continue
		}
		if len(got) != 64 {
			t.Errorf("expected_hash for %s returned %q, want a sha256", platform, got)
		}
	}

	// A platform with no build must come back empty *and* zero, so the caller
	// can report "no build for this platform" rather than the shell exiting
	// without explanation.
	got, ok := runExpectedHash(t, script, "plan9-arm64")
	if !ok {
		t.Errorf("the script aborted on an unknown platform instead of reporting it: %s", got)
	}
	if got != "" {
		t.Errorf("expected_hash invented %q for a platform with no build", got)
	}
}

// A proxy serving no builds at all must still produce a runnable script that
// says so, rather than one that fails obscurely.
func TestScriptWithNoBuilds(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	script := renderedInstaller(t, nil)
	got, ok := runExpectedHash(t, script, "linux-amd64")
	if !ok {
		t.Errorf("the script aborted when the proxy had no builds: %s", got)
	}
	if got != "" {
		t.Errorf("expected_hash returned %q with no builds present", got)
	}
}

// The distributor must not join a client-supplied path onto its directory.
func TestDistributorServesOnlyKnownBuilds(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "linux-amd64"), []byte("binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	d := newDistributor(dir)

	hashes, version := d.snapshot()
	if len(hashes) != 1 {
		t.Fatalf("found %d builds, want 1", len(hashes))
	}
	if version == "none" || version == "" {
		t.Error("a directory with a build reported no version")
	}
	if _, ok := hashes["../../etc/passwd"]; ok {
		t.Error("a traversal path is a known build")
	}
}

// M9. A build file's name becomes a key in the rendered installer. A name
// carrying shell metacharacters would inject into a script served to every
// agent and run there as root, so write access to the dist directory would be
// fleet-wide root execution. Names not of the form <os>-<arch> must be ignored
// entirely, never reaching the script.
func TestMaliciousBuildNameNeverReachesTheScript(t *testing.T) {
	script := renderedInstaller(t, map[string]string{
		"linux-amd64":      "a real build",
		`x";touchpwned;"y`: "shell injection via the filename",
		"has space":        "space breaks word splitting in the HASHES loop",
		"UPPERCASE":        "not the documented lowercase form",
		"three-part-name":  "arch field must not contain a dash",
	})

	// The one legitimate build is present.
	if !strings.Contains(script, "linux-amd64:") {
		t.Fatal("the valid build is missing from the rendered installer")
	}
	// None of the hostile names appear anywhere in the output.
	for _, bad := range []string{"touchpwned", "has space", "UPPERCASE", "three-part-name"} {
		if strings.Contains(script, bad) {
			t.Errorf("a rejected build name reached the script: %q", bad)
		}
	}
}

// The trusted update path: a binary pushed over the authenticated ssh session
// is installed without the proxy serving anything. This runs the rendered
// installer's --update mode with MULTISSH_UPDATE_FROM set, against a stub
// systemctl, and proves two things: the pushed bytes land as the new binary
// with the old one kept for rollback, and nothing is fetched -- the baked
// BASE_URL is unreachable (example.com), so any download attempt would fail the
// update, and it succeeds.
func TestPushedUpdateInstallsWithoutTheProxy(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	if _, err := exec.LookPath("systemctl"); err == nil {
		// A real systemctl would try to act; the stub must win. Prepending the
		// stub dir to PATH handles that, so this is only a note, not a skip.
	}
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	bindir := filepath.Join(dir, "bin")
	stub := filepath.Join(dir, "stub")
	for _, d := range []string{state, bindir, stub} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Stub systemctl (svc_restart on linux-system) so the update can complete
	// off a real init system.
	if err := os.WriteFile(filepath.Join(stub, "systemctl"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	binPath := filepath.Join(bindir, "multissh-agent")
	if err := os.WriteFile(binPath, []byte("OLD-BINARY"), 0o755); err != nil {
		t.Fatal(err)
	}
	pushed := filepath.Join(dir, "pushed-agent")
	if err := os.WriteFile(pushed, []byte("NEW-PUSHED-BINARY"), 0o755); err != nil {
		t.Fatal(err)
	}

	manifest := "M_VERSION='oldver'\nM_BIN='" + binPath + "'\nM_STATE='" + state +
		"'\nM_SCOPE='system'\nM_PLATFORM='linux-amd64'\nM_PROXY='wss://x/agent'\n" +
		"M_CA='ssh-ed25519 AAAA'\nM_CANONICAL='x.aaaaaaaaaaaa'\nM_INSTALLED='now'\n"
	if err := os.WriteFile(filepath.Join(state, "manifest"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}

	script := filepath.Join(dir, "manage.sh")
	if err := os.WriteFile(script, []byte(renderedInstaller(t, map[string]string{"linux-amd64": "served"})), 0o755); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command("sh", script, "--update", "-y")
	cmd.Dir = state
	cmd.Env = append(os.Environ(),
		"PATH="+stub+":"+os.Getenv("PATH"),
		"MULTISSH_UPDATE_FROM="+pushed,
		"MULTISSH_NO_REFETCH=1",
		"MULTISSH_STATE_DIR="+state,
		"MULTISSH_PREFIX="+bindir,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("pushed update failed: %v\n%s", err, out)
	}

	got, _ := os.ReadFile(binPath)
	if string(got) != "NEW-PUSHED-BINARY" {
		t.Errorf("the binary was not replaced with the pushed bytes: %q", got)
	}
	prev, _ := os.ReadFile(binPath + ".prev")
	if string(prev) != "OLD-BINARY" {
		t.Errorf("the previous binary was not kept for rollback: %q", prev)
	}
	if !strings.Contains(string(out), "pushed binary") {
		t.Errorf("did not report a pushed update:\n%s", out)
	}
}

func TestSystemInstallerRefusesStateWithoutManifest(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	binDir := filepath.Join(dir, "bin")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(state, "agent_host_key")
	const key = "pre-existing file"
	if err := os.WriteFile(keyPath, []byte(key), 0o600); err != nil {
		t.Fatal(err)
	}
	// Simulate scope selection without root. Any attempt to download fails
	// locally, so a regression cannot reach enrolment or service registration.
	script := `id() { echo 0; }
curl() { echo "unexpected download" >&2; exit 99; }
` + renderedInstaller(t, map[string]string{"linux-amd64": "unused"})
	for _, args := range [][]string{{"-y"}, {"-y", "--reenroll"}} {
		cmd := exec.Command("sh", append([]string{"-s", "--"}, args...)...)
		cmd.Stdin = strings.NewReader(script)
		cmd.Env = append(os.Environ(), "MULTISSH_SCOPE=system", "MULTISSH_STATE_DIR="+state,
			"MULTISSH_PREFIX="+binDir, "MULTISSH_NAME=fixture", "MULTISSH_PASSWORD=fixture")
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "refusing existing system state") || strings.Contains(string(out), "unexpected download") {
			t.Fatalf("%v: wanted a state refusal before download, got %v\n%s", args, err, out)
		}
	}
	got, err := os.ReadFile(keyPath)
	if err != nil || string(got) != key {
		t.Fatalf("pre-existing file changed: %q, %v", got, err)
	}
}
