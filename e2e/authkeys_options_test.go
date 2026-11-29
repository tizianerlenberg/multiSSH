package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// A login key whose authorized_keys line carries an option that is not
// implemented must not work at all, on the proxy or on the agent, and the
// refusal must be logged. Honouring only the key would hand a full shell to a
// line written as command="..." and accept a from="..." line from anywhere.
func TestLoginKeysWithUnsupportedOptionsAreRefused(t *testing.T) {
	t.Run("proxy", func(t *testing.T) {
		f := setup(t)
		writeOptions(t, filepath.Join(f.dir, "users_authorized_keys"), `from="192.0.2.1"`, f.userKey.PublicKey())
		f.startProxy()
		if c, err := ssh.Dial("tcp", f.userAddr, &ssh.ClientConfig{
			User:            "me",
			Auth:            []ssh.AuthMethod{ssh.PublicKeys(f.userKey)},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(),
			Timeout:         10 * time.Second,
		}); err == nil {
			c.Close()
			t.Fatal("the proxy accepted a key whose from= option it does not implement")
		}
		want := "key " + ssh.FingerprintSHA256(f.userKey.PublicKey()) + " refused: unsupported option from"
		if !strings.Contains(f.proxyLog.String(), want) {
			t.Errorf("proxy log missing %q:\n%s", want, f.proxyLog.String())
		}
	})

	t.Run("agent", func(t *testing.T) {
		f := setup(t)
		writeOptions(t, filepath.Join(f.dir, "agent_authorized_keys"), `command="/bin/true"`, f.userKey.PublicKey())
		f.startProxy()
		f.startAgent()
		f.waitForTarget(f.friendly)

		proxy := f.dialProxy()
		defer proxy.Close()
		agent, _, err := f.jumpTo(proxy, f.friendly)
		if err == nil {
			agent.Close()
			t.Fatal("the agent accepted a key whose command= option it does not implement")
		}
		if !strings.Contains(err.Error(), "unable to authenticate") {
			t.Fatalf("agent handshake returned %v, want authentication failure", err)
		}
		want := "key " + ssh.FingerprintSHA256(f.userKey.PublicKey()) + " refused: unsupported option command"
		deadline := time.Now().Add(5 * time.Second)
		for !strings.Contains(f.agentLog.String(), want) {
			if time.Now().After(deadline) {
				t.Fatalf("agent log missing %q:\n%s", want, f.agentLog.String())
			}
			time.Sleep(10 * time.Millisecond)
		}
		if strings.Contains(f.agentLog.String(), "/bin/true") {
			t.Error("the agent logged the option's value; it should name the option only")
		}
	})
}

func writeOptions(t *testing.T, path, options string, key ssh.PublicKey) {
	t.Helper()
	line := options + " " + string(ssh.MarshalAuthorizedKey(key))
	if err := os.WriteFile(path, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
}
