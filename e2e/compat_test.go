package e2e

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// before is the last commit of main whose agents and proxies know nothing of
// the source revision: protocol 2, the side that is already running out there.
const before = "aff8b8455dee59f57e0e7d864c1485eb2fdcced6"

const testRevision = "0123456789abcdef0123456789abcdef01234567"

// oldBinaries builds the proxy and the agent of that commit. CI checks out the
// whole history for this; a shallow clone or a source archive skips it.
func oldBinaries(t *testing.T) (proxy, agent string) {
	t.Helper()
	if testing.Short() {
		t.Skip("builds and runs binaries")
	}
	dir := t.TempDir()
	tree := exec.Command("git", "-C", "..", "archive", "--format=tar", before)
	archive, err := tree.Output()
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("commit %s is not in this checkout; CI must fetch the history: %v", before, err)
		}
		t.Skipf("commit %s is not in this checkout: %v", before, err)
	}
	untar := exec.Command("tar", "-xf", "-", "-C", dir)
	untar.Stdin = bytes.NewReader(archive)
	if out, err := untar.CombinedOutput(); err != nil {
		t.Fatalf("tar: %v\n%s", err, out)
	}
	for _, name := range []string{"proxy", "agent"} {
		build := exec.Command("go", "build", "-o", filepath.Join(dir, "old-"+name), "./cmd/"+name)
		build.Dir = dir
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("building the old %s: %v\n%s", name, err, out)
		}
	}
	return filepath.Join(dir, "old-proxy"), filepath.Join(dir, "old-agent")
}

// stampedAgent builds today's agent the way build.sh stamps it.
func stampedAgent(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("builds and runs binaries")
	}
	path := filepath.Join(t.TempDir(), "agent")
	build := exec.Command("go", "build", "-trimpath", "-ldflags",
		"-s -w -X main.sourceStamp=multissh-source-revision:"+testRevision+":", "-o", path, "../cmd/agent")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	return path
}

// using makes the fixture run these binaries. The package's other tests do not
// run in parallel with this, so swapping them is safe.
func using(t *testing.T, proxy, agent string) {
	oldProxy, oldAgent := proxyBin, agentBin
	t.Cleanup(func() { proxyBin, agentBin = oldProxy, oldAgent })
	proxyBin, agentBin = proxy, agent
}

// serve runs the fixture with dist offering bin for this platform, plus suffix,
// which makes it another binary built from the same source. It returns the
// target's row and checks that the tunnel through both programs works.
func (f *fixture) serve(bin, suffix string) string {
	f.t.Helper()
	body, err := os.ReadFile(bin)
	if err != nil {
		f.t.Fatal(err)
	}
	dist := filepath.Join(f.dir, "dist")
	if err := os.MkdirAll(dist, 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dist, runtime.GOOS+"-"+runtime.GOARCH), append(body, suffix...), 0o755); err != nil {
		f.t.Fatal(err)
	}
	f.startProxy("-dist", dist)
	f.startAgent("-self-update=false")
	listing := f.waitForTarget(f.canonical)

	inner, _, err := f.jumpTo(f.dialProxy(), f.canonical)
	if err != nil {
		f.t.Fatalf("jumping to the target: %v", err)
	}
	sess, err := inner.NewSession()
	if err != nil {
		f.t.Fatal(err)
	}
	defer sess.Close()
	if out, err := sess.Output("echo reached"); err != nil || !strings.Contains(string(out), "reached") {
		f.t.Errorf("exec on the target: %v, %q", err, out)
	}
	for _, line := range strings.Split(listing, "\n") {
		if strings.Contains(line, f.canonical) && strings.Contains(line, runtime.GOOS) {
			return strings.Join(strings.Fields(line), " ")
		}
	}
	f.t.Fatalf("no row with the platform for %s:\n%s", f.canonical, listing)
	return ""
}

func wantRow(t *testing.T, f *fixture, row, state string) {
	t.Helper()
	if want := f.friendly + " " + f.canonical + " " + runtime.GOOS + " v2 " + state; row != want {
		t.Errorf("row %q, want %q", row, want)
	}
}

func TestNewAgentOnTheOldProxy(t *testing.T) {
	proxy, _ := oldBinaries(t)
	agent := stampedAgent(t)
	for suffix, state := range map[string]string{"": "current", "x": "OUTDATED"} {
		t.Run(state, func(t *testing.T) {
			using(t, proxy, agent)
			f := setup(t)
			wantRow(t, f, f.serve(agent, suffix), state)
		})
	}
}

func TestOldAgentOnTheNewProxy(t *testing.T) {
	_, agent := oldBinaries(t)
	stamped := stampedAgent(t)
	for bin, state := range map[string]string{agent: "current", stamped: "OUTDATED"} {
		t.Run(state, func(t *testing.T) {
			using(t, proxyBin, agent)
			f := setup(t)
			wantRow(t, f, f.serve(bin, ""), state)
		})
	}
}

func TestRevisionReachesTheListing(t *testing.T) {
	stamped := stampedAgent(t)
	unstamped := agentBin
	for _, c := range []struct {
		name, agent, dist, state string
		outdated                 int
	}{
		{"same binary", stamped, stamped, "current", 0},
		{"same source", stamped, stamped + "+", "current (nix, 0123456789ab)", 0},
		{"unstamped dist", stamped, unstamped, "OUTDATED", 1},
		{"unstamped agent", unstamped, stamped, "OUTDATED", 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			using(t, proxyBin, c.agent)
			f := setup(t)
			bin, suffix := c.dist, ""
			if s, ok := strings.CutSuffix(bin, "+"); ok {
				bin, suffix = s, "x"
			}
			wantRow(t, f, f.serve(bin, suffix), c.state)

			resp, err := http.Get("http://" + f.wsAddr + "/healthz")
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			var health struct{ Outdated int }
			if err := json.NewDecoder(resp.Body).Decode(&health); err != nil || health.Outdated != c.outdated {
				t.Errorf("healthz: %d outdated, want %d (%v)", health.Outdated, c.outdated, err)
			}
		})
	}
}
