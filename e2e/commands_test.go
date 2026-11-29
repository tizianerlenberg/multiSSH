package e2e

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// execOnProxy runs `ssh proxy <cmd>` and returns stdout, stderr and the exit
// status.
func (f *fixture) execOnProxy(c *ssh.Client, cmd string) (string, string, int) {
	f.t.Helper()
	sess, err := c.NewSession()
	if err != nil {
		f.t.Fatal(err)
	}
	defer sess.Close()
	var out, errOut strings.Builder
	sess.Stdout, sess.Stderr = &out, &errOut
	err = sess.Run(cmd)
	var exit *ssh.ExitError
	switch {
	case err == nil:
		return out.String(), errOut.String(), 0
	case errors.As(err, &exit):
		return out.String(), errOut.String(), exit.ExitStatus()
	}
	f.t.Fatalf("exec %q on the proxy: %v", cmd, err)
	return "", "", -1
}

// The commands, through the real binary. The address comes from -ssh-host and
// the user from the connection; neither is guessed.
func TestFindAndConfigCommands(t *testing.T) {
	f := setup(t)
	f.startProxy("-ssh-host", "proxy.example.net -p 2022")
	f.startAgent()
	f.waitForTarget(f.canonical)
	c := f.dialProxy()

	out, errOut, status := f.execOnProxy(c, "find lap")
	if status != 0 || errOut != "" {
		t.Fatalf("find: status %d, stderr %q", status, errOut)
	}
	if !strings.Contains(out, "ssh -J me@proxy.example.net:2022 "+f.friendly+"\n") {
		t.Errorf("find does not offer the connect command:\n%s", out)
	}
	if strings.Contains(out, "\r") {
		t.Errorf("output without a terminal carries carriage returns: %q", out)
	}

	if _, _, status := f.execOnProxy(c, "find nosuchthing"); status != 1 {
		t.Errorf("find without a match exited %d, want 1", status)
	}

	out, errOut, status = f.execOnProxy(c, "id")
	if status != 2 || out != "" || !strings.HasPrefix(errOut, "usage:") {
		t.Errorf("unknown command: status %d, stdout %q, stderr %q", status, out, errOut)
	}

	conf, _, status := f.execOnProxy(c, "config")
	if status != 0 {
		t.Fatalf("config exited %d", status)
	}
	if !strings.Contains(conf, "Host "+f.friendly+" "+f.canonical+"\n") {
		t.Errorf("config lacks the target block:\n%s", conf)
	}

	// The plain listing is untouched.
	if listing := f.shellListing(c); !strings.Contains(listing, "ONLINE (1)") {
		t.Errorf("the listing changed:\n%s", listing)
	}

	// And OpenSSH reads the generated file the way it is meant to: the target
	// alias jumps through the proxy alias, which resolves to -ssh-host.
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Log("no ssh client here; not checking that OpenSSH parses the config")
		return
	}
	path := filepath.Join(f.dir, "generated_config")
	if err := os.WriteFile(path, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	for alias, want := range map[string][]string{
		f.friendly:  {"hostname " + f.canonical, "proxyjump multissh"},
		f.canonical: {"hostname " + f.canonical, "proxyjump multissh"},
		"multissh":  {"hostname proxy.example.net", "port 2022", "user me"},
	} {
		got, err := exec.Command("ssh", "-G", "-F", path, alias).Output()
		if err != nil {
			t.Fatalf("ssh -G %s: %v", alias, err)
		}
		for _, w := range want {
			if !strings.Contains(string(got), "\n"+w+"\n") {
				t.Errorf("ssh -G %s lacks %q", alias, w)
			}
		}
	}
}

// Without -ssh-host the proxy says it does not know its address.
func TestCommandsWithoutTheAddressSaySo(t *testing.T) {
	f := setup(t)
	f.startProxy()
	f.startAgent()
	f.waitForTarget(f.canonical)
	c := f.dialProxy()

	out, _, _ := f.execOnProxy(c, "find lap")
	if !strings.Contains(out, "ssh -J <this proxy> "+f.friendly) || !strings.Contains(out, "-ssh-host is not set") {
		t.Errorf("find with an unknown address:\n%s", out)
	}
	conf, _, _ := f.execOnProxy(c, "config")
	if !strings.Contains(conf, "# HostName unknown") || strings.Contains(conf, "HostName 127.0.0.1") {
		t.Errorf("config with an unknown address:\n%s", conf)
	}
}
