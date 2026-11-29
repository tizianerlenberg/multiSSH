//go:build unix

package e2e

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/creack/pty"
)

// runAuthorizeOnTerminal runs authorize.sh on a pseudo-terminal, which becomes
// its /dev/tty, and answers each question in turn: the answer for the first
// prompt whose text contains a key of answers.
func runAuthorizeOnTerminal(t *testing.T, shim, keysFile string, answers map[string]string) string {
	t.Helper()
	cmd := exec.Command("sh", repoFile(t, "deploy/authorize.sh"), "proxy", keysFile)
	cmd.Env = append(os.Environ(), "MULTISSH_SSH="+shim, "MULTISSH_YES=")
	tty, err := pty.Start(cmd)
	if err != nil {
		t.Fatal(err)
	}
	defer tty.Close()

	done := make(chan error, 1)
	var out bytes.Buffer
	go func() {
		buf := make([]byte, 4096)
		asked := 0
		for {
			n, err := tty.Read(buf)
			out.Write(buf[:n])
			// Answer every prompt that has appeared and not been answered yet.
			parts := strings.Split(out.String(), "[y/N]: ")
			for ; asked < len(parts)-1; asked++ {
				// The question is the last line before its marker.
				q := parts[asked][strings.LastIndex(parts[asked], "\n")+1:]
				answer := "n"
				for k, v := range answers {
					if strings.Contains(q, k) {
						answer = v
					}
				}
				if _, werr := io.WriteString(tty, answer+"\n"); werr != nil {
					done <- werr
					return
				}
			}
			if err != nil { // EIO once the script exits
				done <- nil
				return
			}
		}
	}()

	waitErr := make(chan error, 1)
	go func() { waitErr <- cmd.Wait() }()
	select {
	case err := <-waitErr:
		<-done
		if err != nil {
			t.Fatalf("authorize.sh failed: %v\n%s", err, out.String())
		}
	case <-time.After(30 * time.Second):
		_ = cmd.Process.Kill()
		<-done
		t.Fatalf("authorize.sh did not finish:\n%s", out.String())
	}
	return out.String()
}

// Approving an addition while declining a removal must keep the key whose
// removal was declined. The kept key is on the target but not in KEYSFILE, and
// rendering it used to look only in KEYSFILE, find nothing and push the new set
// without it: a "no" that removed the key anyway, which can lock its owner out.
func TestAuthorizeKeepsAKeyWhoseRemovalWasDeclined(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	dir := t.TempDir()
	agentDir := filepath.Join(dir, "state")
	if err := os.MkdirAll(agentDir, 0o755); err != nil {
		t.Fatal(err)
	}
	keyA := "ssh-ed25519 AAAAonekeyAAAA alice@laptop"
	keyB := "ssh-ed25519 AAAAtwokeyBBBB bob@desktop"
	authFile := filepath.Join(agentDir, "agent_authorized_keys")
	if err := os.WriteFile(authFile, []byte(keyA+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// KEYSFILE wants only keyB: add keyB, remove keyA.
	keysFile := filepath.Join(dir, "want")
	if err := os.WriteFile(keysFile, []byte(keyB+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	shim := filepath.Join(dir, "ssh")
	writeSSHShim(t, shim, agentDir)

	out := runAuthorizeOnTerminal(t, shim, keysFile, map[string]string{
		"add ":   "y",
		"remove": "n",
	})
	if !strings.Contains(out, "updated (2 key(s)") {
		t.Errorf("expected an update with both keys, got:\n%s", out)
	}
	got, err := os.ReadFile(authFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != keyA+"\n"+keyB+"\n" {
		t.Errorf("want both keys, with the kept one's line as the target had it; got:\n%s\noutput:\n%s", got, out)
	}
}
