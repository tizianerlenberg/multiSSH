package e2e

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"
	"multissh/internal/sshx"
)

// An agent from before protocol v2 signs in with a separate identity key, and
// the proxy can no longer serve it. Refused by version, before
// authentication, it must be told why and what to do -- in the banner its own
// log prints -- rather than seeing a bare authentication failure on a machine
// nobody is standing next to. Also with -min-agent-protocol 0.
func TestOldAgentIsToldToReenrol(t *testing.T) {
	f := setup(t)
	f.startProxy("-min-agent-protocol", "0")

	// The shape every pre-v2 agent had: a genuine certificate from this
	// authority, naming the machine, on an identity key apart from the host
	// key.
	identity, err := sshx.LoadOrCreateHostKey(filepath.Join(f.dir, "agent_identity"))
	if err != nil {
		t.Fatal(err)
	}
	// Issued with the proxy's own authority key, as the old -sign and
	// /enroll did: -sign today derives the name from the key it certifies.
	caPEM, err := os.ReadFile(filepath.Join(f.dir, "proxy_ca_key"))
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ssh.ParsePrivateKey(caPEM)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := sshx.SignCert(ca, identity.PublicKey(), ssh.UserCert, f.canonical,
		[]string{f.canonical, f.friendly}, 0, map[string]string{sshx.ExtSignedOffline: ""})
	if err != nil {
		t.Fatal(err)
	}
	certSigner, err := ssh.NewCertSigner(cert, identity)
	if err != nil {
		t.Fatal(err)
	}

	try := func(version string) (banner string, err error) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		ws, _, err := websocket.Dial(ctx, "ws://"+f.wsAddr+"/agent", nil)
		if err != nil {
			t.Fatalf("dialling the agent endpoint: %v", err)
		}
		raw := websocket.NetConn(context.Background(), ws, websocket.MessageBinary)
		defer raw.Close()
		conn, _, _, err := ssh.NewClientConn(raw, f.wsAddr, &ssh.ClientConfig{
			// The name derived from the host key, as an old certificate
			// carried it beside the identity key.
			User:            f.canonical,
			Auth:            []ssh.AuthMethod{ssh.PublicKeys(certSigner)},
			ClientVersion:   version,
			HostKeyCallback: ssh.InsecureIgnoreHostKey(),
			BannerCallback:  func(m string) error { banner += m; return nil },
			Timeout:         10 * time.Second,
		})
		if err == nil {
			conn.Close()
		}
		return banner, err
	}

	banner, err := try("SSH-2.0-multissh_agent_1_0123456789ab_linux")
	if err == nil {
		t.Fatal("a v1 agent was admitted")
	}
	for _, w := range []string{"host key", "--reenroll", "agent_host_key"} {
		if !strings.Contains(banner, w) {
			t.Errorf("the banner a v1 agent logs lacks %q: %q", w, banner)
		}
	}

	// Speaking v2 with the old certificate fails too, at the check that the
	// name commits to the key the agent signed in with.
	if _, err := try(sshx.AgentVersion("0123456789ab", "linux", "", "")); err == nil {
		t.Fatal("a certificate on a key other than the host key was admitted")
	}
	// The log arrives from another process, so give it a moment.
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(f.proxyLog.String(), "is not derived from the key it signed in with") {
		if time.Now().After(deadline) {
			t.Fatalf("the proxy did not say why:\n%s", f.proxyLog.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// A service installed before v2 starts the new binary with -identity and
// -identity-cert. It must stop with a reason and the fix, not a usage dump.
func TestAgentStartedWithTheOldFlagsSaysWhy(t *testing.T) {
	f := setup(t)
	cmd := exec.Command(agentBin, "-proxy", "ws://"+f.wsAddr+"/agent",
		"-identity", "agent_identity", "-host-key", "agent_host_key",
		"-identity-cert", "agent_identity-cert.pub", "-ca", "proxy_ca.pub")
	cmd.Dir = f.dir
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatal("the agent ran with the removed flags")
	}
	for _, w := range []string{"host key", "--reenroll", "agent_host_key"} {
		if !strings.Contains(string(out), w) {
			t.Errorf("the agent's refusal lacks %q:\n%s", w, out)
		}
	}
	// It must not have created a key or certificate on its way out.
	if _, err := os.Stat(filepath.Join(f.dir, "agent_identity")); !os.IsNotExist(err) {
		t.Error("the refusing agent created an identity key")
	}
}
