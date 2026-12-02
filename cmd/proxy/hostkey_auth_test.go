package main

import (
	"bytes"
	"encoding/json"
	"log"
	"net"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"multissh/internal/sshx"
)

// fakeMeta is the connection an agent opens, as far as the auth callback can
// see it.
type fakeMeta struct {
	user, version string
}

func (m fakeMeta) User() string          { return m.user }
func (m fakeMeta) SessionID() []byte     { return []byte("session") }
func (m fakeMeta) ClientVersion() []byte { return []byte(m.version) }
func (m fakeMeta) ServerVersion() []byte { return []byte(sshx.ProxyVersion()) }
func (m fakeMeta) RemoteAddr() net.Addr  { return &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1} }
func (m fakeMeta) LocalAddr() net.Addr   { return &net.TCPAddr{IP: net.IPv4(192, 0, 2, 2), Port: 2} }

// authFixture is an authority, a machine's host key and the canonical name
// derived from it.
type authFixture struct {
	t         *testing.T
	ca        ssh.Signer
	host      ssh.Signer
	canonical string
	revoked   *revocations
	revPath   string
}

func newAuthFixture(t *testing.T) *authFixture {
	f := &authFixture{t: t, ca: newTestKey(t), host: newTestKey(t)}
	var err error
	if f.canonical, err = sshx.CanonicalName("laptop", f.host.PublicKey()); err != nil {
		t.Fatal(err)
	}
	f.revPath = filepath.Join(t.TempDir(), "revoked_keys")
	if f.revoked, err = openRevocations(f.revPath); err != nil {
		t.Fatal(err)
	}
	return f
}

// cert issues a user certificate from the fixture's authority, the way -sign
// and /enroll do.
func (f *authFixture) cert(on ssh.PublicKey, principals ...string) *ssh.Certificate {
	f.t.Helper()
	c, err := sshx.SignCert(f.ca, on, ssh.UserCert, principals[0], principals, 0,
		map[string]string{sshx.ExtSignedOffline: ""})
	if err != nil {
		f.t.Fatal(err)
	}
	return c
}

func (f *authFixture) auth(user string, key ssh.PublicKey) (*ssh.Permissions, error) {
	cb := agentAuth(f.ca.PublicKey(), f.revoked, sshx.HostKeyAuthProtocol)
	return cb(fakeMeta{user: user, version: sshx.AgentVersion("0123456789ab", "linux", "", "")}, key)
}

func TestAgentSignsInWithItsHostKey(t *testing.T) {
	f := newAuthFixture(t)
	perms, err := f.auth(f.canonical, f.cert(f.host.PublicKey(), f.canonical, "laptop"))
	if err != nil {
		t.Fatalf("a certificate on the host key the name is derived from was refused: %v", err)
	}
	// The fingerprint the listing shows and -revoke takes is the host key's,
	// read from the authentication itself.
	if got, want := perms.Extensions["fp"], ssh.FingerprintSHA256(f.host.PublicKey()); got != want {
		t.Errorf("fp %q, want the host key's %q", got, want)
	}
	if perms.Extensions["canonical"] != f.canonical || perms.Extensions["friendly"] != "laptop" {
		t.Errorf("names %v", perms.Extensions)
	}
}

// The certificate is genuine and names this machine, but it is on another
// key -- the shape of every certificate issued before protocol v2, which sat
// on a separate identity key. Holding that other key proves nothing about the
// host key the name commits to, so it must not register.
func TestCertificateOnAnotherKeyIsRefused(t *testing.T) {
	f := newAuthFixture(t)
	other := newTestKey(t)
	_, err := f.auth(f.canonical, f.cert(other.PublicKey(), f.canonical, "laptop"))
	if err == nil || !strings.Contains(err.Error(), "does not match the key") {
		t.Fatalf("a certificate on another key was accepted for a name it does not commit to: %v", err)
	}
}

// A name derived from some other host key, certified on this one -- what an
// authority that signed carelessly could issue. The name would then promise a
// key ssh is never going to be offered.
func TestNameNotDerivedFromTheKeyIsRefused(t *testing.T) {
	f := newAuthFixture(t)
	elsewhere, err := sshx.CanonicalName("laptop", newTestKey(t).PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.auth(elsewhere, f.cert(f.host.PublicKey(), elsewhere, "laptop")); err == nil {
		t.Fatal("a name derived from another host key was accepted")
	}
	// And connecting under a name the certificate does not carry is refused
	// by the certificate check itself, before any of that.
	if _, err := f.auth(elsewhere, f.cert(f.host.PublicKey(), f.canonical, "laptop")); err == nil ||
		!strings.Contains(err.Error(), "certificate rejected") {
		t.Fatalf("a name outside the certificate was accepted: %v", err)
	}
}

func TestRevokedHostKeyIsRefused(t *testing.T) {
	f := newAuthFixture(t)
	fp := ssh.FingerprintSHA256(f.host.PublicKey())
	if err := os.WriteFile(f.revPath, []byte(fp+" test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := f.revoked.reload(); err != nil {
		t.Fatal(err)
	}
	// A freshly issued certificate does not undo it: the key is what is barred.
	_, err := f.auth(f.canonical, f.cert(f.host.PublicKey(), f.canonical, "laptop"))
	if err == nil || !strings.Contains(err.Error(), "host key is revoked") {
		t.Fatalf("a revoked host key signed in: %v", err)
	}
}

func TestForeignAuthorityIsRefused(t *testing.T) {
	f := newAuthFixture(t)
	mine := f.ca
	f.ca = newTestKey(t)
	c := f.cert(f.host.PublicKey(), f.canonical, "laptop")
	f.ca = mine
	if _, err := f.auth(f.canonical, c); err == nil {
		t.Fatal("a certificate from another authority was accepted")
	}
}

// An agent from before host key authentication cannot be served at all, and
// is told so by version, before authentication, in words naming the fix --
// however low -min-agent-protocol was set.
func TestOldAgentIsRefusedByVersionWithAReason(t *testing.T) {
	f := newAuthFixture(t)
	floor := max(sshx.LegacyProtocol, sshx.HostKeyAuthProtocol)
	cb := agentAuth(f.ca.PublicKey(), f.revoked, floor)
	old := fakeMeta{user: f.canonical, version: "SSH-2.0-multissh_agent_1_0123456789ab_linux"}
	if _, err := cb(old, f.cert(f.host.PublicKey(), f.canonical, "laptop")); err == nil {
		t.Fatal("a v1 agent was admitted")
	}
	for _, v := range []int{sshx.LegacyProtocol, 1} {
		msg := agentBanner(v, floor)
		for _, w := range []string{"host key", "--reenroll", "agent_host_key"} {
			if !strings.Contains(msg, w) {
				t.Errorf("banner for %s lacks %q: %s", sshx.DescribeProtocol(v), w, msg)
			}
		}
	}
	if msg := agentBanner(sshx.ProtocolVersion, floor); msg != "" {
		t.Errorf("a current agent is sent a refusal: %s", msg)
	}
	if msg := agentBanner(sshx.ProtocolVersion, sshx.ProtocolVersion+1); !strings.Contains(msg, "Re-run the installer to update") {
		t.Errorf("a raised floor gives the wrong advice: %s", msg)
	}
}

// -sign takes one key, the host key, and certifies that key itself: the
// certificate it writes is what the agent signs in with.
func TestSignCertifiesTheHostKey(t *testing.T) {
	dir := t.TempDir()
	host := newTestKey(t)
	path := filepath.Join(dir, "agent_host_key.pub")
	if err := os.WriteFile(path, ssh.MarshalAuthorizedKey(host.PublicKey()), 0o644); err != nil {
		t.Fatal(err)
	}
	ca := newTestKey(t)
	if err := issueCert(ca, path, "laptop", 0); err != nil {
		t.Fatal(err)
	}
	cert, err := sshx.LoadCert(filepath.Join(dir, "agent_host_key-cert.pub"))
	if err != nil {
		t.Fatal(err)
	}
	if !sshx.SameKey(cert.Key, host.PublicKey()) {
		t.Error("the certificate is not on the host key")
	}
	if cert.CertType != ssh.UserCert {
		t.Error("the host key was certified as something other than a user certificate; " +
			"a host certificate would put the proxy in the users' trust chain")
	}
	if len(cert.ValidPrincipals) != 2 || cert.ValidPrincipals[1] != "laptop" ||
		!sshx.VerifyCanonicalName(cert.ValidPrincipals[0], host.PublicKey()) {
		t.Errorf("principals %v", cert.ValidPrincipals)
	}
	// What it wrote signs in.
	f := &authFixture{t: t, ca: ca, host: host, canonical: cert.ValidPrincipals[0]}
	if f.revoked, err = openRevocations(filepath.Join(dir, "revoked_keys")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.auth(f.canonical, cert); err != nil {
		t.Errorf("a certificate from -sign does not sign in: %v", err)
	}

	// Handed the certificate instead of the key, it says so rather than
	// certifying a certificate.
	if err := issueCert(ca, filepath.Join(dir, "agent_host_key-cert.pub"), "laptop", 0); err == nil ||
		!strings.Contains(err.Error(), "is a certificate") {
		t.Errorf("signing a certificate: %v", err)
	}
	if err := issueCert(ca, path, "", 0); err == nil {
		t.Error("signing without a label succeeded")
	}
}

// /enroll takes the host key alone and certifies that key, refuses it when it
// is revoked, and refuses an installer from before host key authentication by
// name rather than handing it a certificate its agent cannot use.
func TestEnrolCertifiesTheHostKey(t *testing.T) {
	f := newAuthFixture(t)
	users := filepath.Join(t.TempDir(), "users")
	if err := os.WriteFile(users, ssh.MarshalAuthorizedKey(newTestKey(t).PublicKey()), 0o644); err != nil {
		t.Fatal(err)
	}
	pw, err := newPassword("office", "correct horse battery", 0)
	if err != nil {
		t.Fatal(err)
	}
	e := &enroller{ca: f.ca, usersFile: users, limit: newLimiter(time.Minute, 50), revoked: f.revoked}
	e.passwords.Store(&[]password{pw})
	enrol := func(req enrolRequest) *httptest.ResponseRecorder {
		req.Password, req.Name = "correct horse battery", "laptop"
		body, _ := json.Marshal(req)
		rec := httptest.NewRecorder()
		e.handle(rec, httptest.NewRequest("POST", "/enroll", bytes.NewReader(body)))
		return rec
	}
	hostLine := string(ssh.MarshalAuthorizedKey(f.host.PublicKey()))

	rec := enrol(enrolRequest{HostKey: hostLine})
	if rec.Code != 200 {
		t.Fatalf("enrol: %d %s", rec.Code, rec.Body)
	}
	var resp enrolResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	pub, err := parseAuthorizedKey(resp.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	cert := pub.(*ssh.Certificate)
	if !sshx.SameKey(cert.Key, f.host.PublicKey()) || cert.CertType != ssh.UserCert || resp.Canonical != f.canonical {
		t.Errorf("certificate on %s, type %d, name %s", ssh.FingerprintSHA256(cert.Key), cert.CertType, resp.Canonical)
	}
	if _, err := f.auth(f.canonical, cert); err != nil {
		t.Errorf("the enrolled certificate does not sign in: %v", err)
	}

	t.Run("platform validation and logging", func(t *testing.T) {
		var logs bytes.Buffer
		previous := log.Writer()
		log.SetOutput(&logs)
		t.Cleanup(func() { log.SetOutput(previous) })

		platform := "linux-amd64"
		if rec := enrol(enrolRequest{HostKey: hostLine, Platform: platform}); rec.Code != 200 {
			t.Fatalf("enrol supported platform: %d %s", rec.Code, rec.Body)
		}
		if !strings.Contains(logs.String(), `("linux-amd64")`) {
			t.Errorf("expected the quoted platform in the log, got %q", logs.String())
		}
		logs.Reset()
		for _, platform := range []string{"unsupported-amd64", "linux-amd64\n\x1b"} {
			rec := enrol(enrolRequest{HostKey: hostLine, Platform: platform})
			if rec.Code != 400 || !strings.Contains(rec.Body.String(), "unsupported platform") {
				t.Errorf("invalid platform %q: %d %s", platform, rec.Code, rec.Body)
			}
			if strings.Contains(logs.String(), platform) {
				t.Errorf("invalid platform appeared unescaped in the log: %q", logs.String())
			}
		}
	})

	if rec := enrol(enrolRequest{HostKey: hostLine, IdentKey: hostLine}); rec.Code != 400 ||
		!strings.Contains(rec.Body.String(), "predates host key authentication") {
		t.Errorf("an old installer's request: %d %s", rec.Code, rec.Body)
	}
	if rec := enrol(enrolRequest{HostKey: resp.Certificate}); rec.Code != 400 {
		t.Errorf("a certificate offered as the host key: %d %s", rec.Code, rec.Body)
	}

	fp := ssh.FingerprintSHA256(f.host.PublicKey())
	if err := os.WriteFile(f.revPath, []byte(fp+" test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := f.revoked.reload(); err != nil {
		t.Fatal(err)
	}
	if rec := enrol(enrolRequest{HostKey: hostLine}); rec.Code != 403 {
		t.Errorf("a revoked host key enrolled: %d %s", rec.Code, rec.Body)
	}
}

// An install from before protocol v2 runs its agent with -identity and
// -identity-cert. Swapping the binary under those arguments would leave a
// machine that never connects again, so an update refuses before it touches
// anything and names the fix instead.
func TestUpdateRefusesAnInstallFromBeforeHostKeyAuth(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("the POSIX installer")
	}
	dir := t.TempDir()
	state, bin := filepath.Join(dir, "state"), filepath.Join(dir, "bin")
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	manifest := "M_VERSION='old'\nM_BIN='" + bin + "/multissh-agent'\nM_STATE='" + state + "'\n" +
		"M_SCOPE='user'\nM_PLATFORM='linux-amd64'\nM_PROXY='wss://proxy.example.com/agent'\n" +
		"M_CA='__CA__'\nM_CANONICAL='laptop.aaaaaaaaaaaa'\n"
	for name, body := range map[string]string{"manifest": manifest, "agent_identity-cert.pub": "old\n", "agent_host_key": "key\n"} {
		if err := os.WriteFile(filepath.Join(state, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("sh", "scripts/install.sh", "--update")
	cmd.Env = append(os.Environ(), "HOME="+dir, "MULTISSH_STATE_DIR="+state, "MULTISSH_PREFIX="+bin,
		"MULTISSH_NO_REFETCH=1", "MULTISSH_YES=1", "MULTISSH_UPDATE_FROM="+filepath.Join(dir, "pushed"))
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "--reenroll") || !strings.Contains(string(out), "keeps agent_host_key") {
		t.Fatalf("update of a pre-v2 install: %v\n%s", err, out)
	}
	if _, err := os.Stat(bin); !os.IsNotExist(err) {
		t.Error("the refused update installed something")
	}

	ps := withoutComments(powershellInstaller(t))
	update := section(t, ps, `^if \(\$Update -or \(`, `^\}`)
	guard := strings.Index(update, "if ($existing.args -like '*-identity-cert*')")
	request := strings.Index(update, "Invoke-Agent '-check-update'")
	if guard < 0 || request < 0 || guard > request || !strings.Contains(update[guard:request], "Die 'this machine was enrolled") {
		t.Error("the PowerShell update does not refuse a pre-v2 install before requesting an update")
	}
}

// One key: the installers generate and send only the host key, and start the
// agent with the certificate on it.
func TestInstallersUseOneKey(t *testing.T) {
	sh := withoutComments(installerSource(t))
	ps := withoutComments(powershellInstaller(t))
	for name, script := range map[string]string{"install.sh": sh, "install.ps1": ps} {
		// The flags as passed to the agent, and the enrolment field. The
		// PowerShell update still looks for -identity-cert, to refuse it.
		for _, gone := range []string{`-identity "`, "-identity `", `-identity-cert "`, "-identity-cert `", "identity_key"} {
			if strings.Contains(script, gone) {
				t.Errorf("%s still uses %q", name, gone)
			}
		}
		if !strings.Contains(script, "agent_host_key-cert.pub") {
			t.Errorf("%s does not use the certificate on the host key", name)
		}
	}
	if !strings.Contains(sh, `-cert "$STATE/agent_host_key-cert.pub"`) {
		t.Error("install.sh does not pass -cert")
	}
	if !strings.Contains(ps, "-cert `\"$certPath`\"") {
		t.Error("install.ps1 does not pass -cert")
	}
}
