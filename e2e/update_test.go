//go:build linux || darwin

package e2e

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"multissh/internal/release"
)

func TestSignedUpdateKeepsAgentReachable(t *testing.T) {
	f := setup(t)
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen is required")
	}
	path := func(name string) string { return filepath.Join(f.dir, name) }
	key := path("release-key")
	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", args[0], err, out)
		}
	}
	run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key)
	// The release key is local to the agent and absent from the proxy key file.
	public, err := os.ReadFile(key + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	auth := path("agent_authorized_keys")
	file, err := os.OpenFile(auth, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, err = file.Write(public)
	file.Close()
	if err != nil {
		t.Fatal(err)
	}

	write := func(name string, data []byte, perm os.FileMode) {
		t.Helper()
		if err := os.WriteFile(name, data, perm); err != nil {
			t.Fatal(err)
		}
	}
	read := func(name string) []byte {
		t.Helper()
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	installed := path("installed-agent")
	original := read(agentBin)
	write(installed, original, 0o755)
	build := path("release-build")
	run("go", "build", "-ldflags", "-X main.releaseVersion=10", "-o", build, "../cmd/agent")
	platform := runtime.GOOS + "-" + runtime.GOARCH

	publish := func(channel string, version uint64, binary []byte) {
		t.Helper()
		dir := path(filepath.Join("dist", "releases", channel, platform))
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		digest := fmt.Sprintf("%x", sha256.Sum256(binary))
		m := release.Manifest{Channel: channel, Version: version, Platform: platform, SHA256: digest}
		manifest, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		// The signing tool publishes the digest-addressed objects first.
		input := path("to-sign")
		write(input, manifest, 0o600)
		run("ssh-keygen", "-Y", "sign", "-f", key, "-n", "multissh-release", input)
		sig := filepath.Join(dir, fmt.Sprintf("%x.sig", sha256.Sum256(manifest)))
		if err := os.Rename(input+".sig", sig); err != nil {
			t.Fatal(err)
		}
		write(filepath.Join(dir, digest), binary, 0o600)
		if err := os.Rename(input, filepath.Join(dir, "manifest.json")); err != nil {
			t.Fatal(err)
		}
	}
	waitLog := func(want string) {
		t.Helper()
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			if strings.Contains(f.agentLog.String(), want) {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("agent did not log %q", want)
	}
	start := func(opts ...string) *exec.Cmd {
		return f.start(installed, append([]string{"-proxy", "ws://" + f.wsAddr + "/agent"}, opts...), f.agentLog)
	}

	publish("beta", 50, []byte("beta is ignored by default"))
	publish("stable", 10, read(build))
	f.startProxy()
	agent := start()
	waitLog("version 10 registered and is installed")
	if got := sha256.Sum256(read(installed)); got != sha256.Sum256(read(build)) {
		t.Fatal("registered candidate was not installed")
	}
	if got := sha256.Sum256(read(installed + ".prev")); got != sha256.Sum256(original) {
		t.Fatal("previous binary was not preserved for operator rollback")
	}

	publish("stable", 11, []byte("signed bytes that cannot start"))
	f.stopProxy()
	f.startProxy()
	waitLog("rolling back version 11")
	f.waitForTarget(f.friendly)
	if got := sha256.Sum256(read(installed)); got != sha256.Sum256(read(build)) {
		t.Fatal("failed release replaced the known-good binary")
	}
	if got := string(read(installed + ".release-floor")); got != "11\n" {
		t.Fatalf("failed version was not recorded: %q", got)
	}

	agent.Process.Kill()
	agent.Wait()
	start("-update-channel=beta")
	waitLog("rolling back version 50")
	if got := string(read(installed + ".release-floor")); got != "50\n" {
		t.Fatalf("beta opt-in did not check the beta channel: %q", got)
	}
}
