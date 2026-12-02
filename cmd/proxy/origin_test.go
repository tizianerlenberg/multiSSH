package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"multissh/internal/sshx"
)

func newTestKey(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// /enroll marks what it issues with the password that let the machine in, the
// name sanitised on the way, and never with the offline marker.
func TestEnrolledCertificateNamesItsPassword(t *testing.T) {
	dir := t.TempDir()
	ca := newTestKey(t)
	users := filepath.Join(dir, "users")
	if err := os.WriteFile(users, ssh.MarshalAuthorizedKey(newTestKey(t).PublicKey()), 0o644); err != nil {
		t.Fatal(err)
	}
	revoked, err := openRevocations(filepath.Join(dir, "revoked_keys"))
	if err != nil {
		t.Fatal(err)
	}
	// Operator-chosen names were never validated, so one carrying a space and
	// a newline still has to enrol, and must not reach the certificate raw.
	pw, err := newPassword("office laptops\n", "correct horse battery", 0)
	if err != nil {
		t.Fatal(err)
	}
	e := &enroller{ca: ca, usersFile: users, limit: newLimiter(time.Minute, 5), revoked: revoked}
	e.passwords.Store(&[]password{pw})

	body, _ := json.Marshal(enrolRequest{
		Password: "correct horse battery",
		Name:     "laptop",
		HostKey:  string(ssh.MarshalAuthorizedKey(newTestKey(t).PublicKey())),
	})
	rec := httptest.NewRecorder()
	e.handle(rec, httptest.NewRequest("POST", "/enroll", bytes.NewReader(body)))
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

	if got := cert.Extensions[sshx.ExtEnrolledBy]; got != "password:office_laptops_" {
		t.Errorf("%s = %q", sshx.ExtEnrolledBy, got)
	}
	if _, ok := cert.Extensions[sshx.ExtSignedOffline]; ok {
		t.Error("an enrolled certificate carries the offline marker")
	}
	if got := certOrigin(cert); got != "password:office_laptops_" {
		t.Errorf("certOrigin = %q", got)
	}
}

// -sign marks its certificates positively. Without that, a new offline
// certificate would look exactly like one enrolled before marking existed.
func TestSignedCertificateIsMarkedOffline(t *testing.T) {
	dir := t.TempDir()
	host := filepath.Join(dir, "host.pub")
	if err := os.WriteFile(host, ssh.MarshalAuthorizedKey(newTestKey(t).PublicKey()), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := issueCert(newTestKey(t), host, "laptop", 0); err != nil {
		t.Fatal(err)
	}
	cert, err := sshx.LoadCert(filepath.Join(dir, "host-cert.pub"))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := cert.Extensions[sshx.ExtSignedOffline]; !ok {
		t.Error("an offline-signed certificate lacks the offline marker")
	}
	if _, ok := cert.Extensions[sshx.ExtEnrolledBy]; ok {
		t.Error("an offline-signed certificate claims a password")
	}
	if got := certOrigin(cert); got != originOffline {
		t.Errorf("certOrigin = %q", got)
	}
}

func TestCertOriginReadsEveryShape(t *testing.T) {
	for _, c := range []struct {
		ext  map[string]string
		want string
	}{
		{nil, ""}, // issued before marking: neither class
		{map[string]string{sshx.ExtSignedOffline: ""}, "offline"},
		{map[string]string{sshx.ExtEnrolledBy: "password:office"}, "password:office"},
		// Malformed, but still a claim of enrolment: the less trusted class.
		{map[string]string{sshx.ExtEnrolledBy: "password:a b\r\n"}, "password"},
		{map[string]string{sshx.ExtEnrolledBy: "token:x"}, "password"},
		{map[string]string{sshx.ExtEnrolledBy: "password:x", sshx.ExtSignedOffline: ""}, "password:x"},
	} {
		cert := &ssh.Certificate{Permissions: ssh.Permissions{Extensions: c.ext}}
		if got := certOrigin(cert); got != c.want {
			t.Errorf("certOrigin(%v) = %q, want %q", c.ext, got, c.want)
		}
	}
	for in, want := range map[string]string{
		"office":                "office",
		"a b":                   "a_b",
		"\x1b[31m":              "__31m",
		"":                      "_",
		strings.Repeat("x", 80): strings.Repeat("x", 64),
	} {
		if got := sanitisePasswordName(in); got != want {
			t.Errorf("sanitisePasswordName(%q) = %q, want %q", in, got, want)
		}
	}
}

// The registry orders by trust class before name, so every consumer -- the
// listing, find, config, the CONNECT example -- puts offline-signed first.
func TestRegistryListsOfflineSignedFirst(t *testing.T) {
	reg := newRegistry()
	a, b, c, d := &fakeConn{}, &fakeConn{}, &fakeConn{}, &fakeConn{}
	reg.add("aaa.aaaa", &registration{conn: a, fp: "SHA256:a", proto: 1, origin: "password:office"})
	reg.add("bbb.bbbb", &registration{conn: b, fp: "SHA256:b", proto: 1})
	reg.add("zzz.zzzz", &registration{conn: c, fp: "SHA256:c", proto: 1, origin: "offline"})
	reg.add("ccc.cccc", &registration{conn: d, fp: "SHA256:d", proto: 1, origin: "offline"})

	var got []string
	for _, t := range reg.listing() {
		got = append(got, t.Canonical)
	}
	want := "ccc.cccc zzz.zzzz aaa.aaaa bbb.bbbb"
	if strings.Join(got, " ") != want {
		t.Errorf("order %v, want %s", got, want)
	}
}

var originList = []target{
	{Friendly: "nas", Canonical: "nas.aaaaaaaaaaaa", Platform: "linux", Proto: 1, FP: "SHA256:one", Origin: "offline"},
	{Friendly: "laptop", Canonical: "laptop.bbbbbbbbbbbb", Platform: "linux", Proto: 1, FP: "SHA256:two", Origin: "password:office.2026"},
	{Canonical: "old.cccccccccccc", Platform: "windows", Proto: 1, FP: "SHA256:three"},
}

var originMissing = []sighting{
	{Name: "gone.dddddddddddd", When: time.Now().Add(-72 * time.Hour), Origin: "offline"},
	{Name: "lost.eeeeeeeeeeee", When: time.Now().Add(-1 * time.Hour), Origin: "password:office.2026"},
}

func TestListingHasASectionPerOrigin(t *testing.T) {
	out := strings.ReplaceAll(renderListing(originList, originMissing, served{}, "me", knownAddr, time.Now().Add(-48*time.Hour), 48*time.Hour), "\r\n", "\n")

	online, offline, ok := strings.Cut(out, " NOT CONNECTED (2)")
	if !ok {
		t.Fatalf("no NOT CONNECTED section:\n%s", out)
	}
	order := func(part string, want ...string) {
		t.Helper()
		at := -1
		for _, w := range want {
			i := strings.Index(part, w)
			if i < 0 {
				t.Errorf("%q missing from:\n%s", w, part)
				return
			}
			if i < at {
				t.Errorf("%q is out of order in:\n%s", w, part)
			}
			at = i
		}
	}
	order(online,
		"-- signed by the operator (1)", "nas.aaaaaaaaaaaa",
		"-- enrolled with a password (1)", "laptop.bbbbbbbbbbbb",
		"-- origin not recorded (1)", "old.cccccccccccc")
	order(offline,
		"-- signed by the operator (1)", "gone.dddddddddddd",
		"-- enrolled with a password (1)", "lost.eeeeeeeeeeee")
	if !strings.Contains(online, `password "office.2026"`) {
		t.Errorf("the enrolled row does not name its password:\n%s", online)
	}
	if strings.Count(out, "password \"office.2026\"") != 2 {
		t.Errorf("want the password tag on both enrolled rows:\n%s", out)
	}
	// Legacy certificates are explained rather than silently filed.
	if !strings.Contains(out, "may have been signed by the operator or enrolled with a password") {
		t.Errorf("unmarked machines are not explained:\n%s", out)
	}
	// The CONNECT example picks an offline-signed machine.
	if !strings.Contains(out, "ssh -J me@proxy.example.net:2022 nas\n") {
		t.Errorf("the example does not use the first, offline-signed machine:\n%s", out)
	}
}

// awkProgram pulls the awk program that follows anchor out of a deploy script.
// The programs hold no single quote, so the next one ends it.
func awkProgram(t *testing.T, path, anchor string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("no %s: %v", path, err)
	}
	s := string(b)
	i := strings.Index(s, anchor)
	if i < 0 {
		t.Fatalf("%s: no %q", path, anchor)
	}
	j := strings.Index(s[i:], "awk '")
	if j < 0 {
		t.Fatalf("%s: no awk after %q", path, anchor)
	}
	prog := s[i+j+len("awk '"):]
	return prog[:strings.Index(prog, "'")]
}

// The deploy scripts read the listing with awk. Group headings, the origin
// tag and the note on unmarked machines must not change what they extract.
func TestDeployScriptsStillReadTheGroupedListing(t *testing.T) {
	if _, err := exec.LookPath("awk"); err != nil {
		t.Skip("no awk")
	}
	listing := strings.ReplaceAll(renderListing(originList, originMissing, served{}, "me", knownAddr, time.Now().Add(-48*time.Hour), 48*time.Hour), "\r\n", "\n")
	run := func(prog string) string {
		t.Helper()
		cmd := exec.Command("awk", prog)
		cmd.Stdin = strings.NewReader(listing)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("awk: %v", err)
		}
		return strings.TrimSpace(string(out))
	}

	want := "nas.aaaaaaaaaaaa linux \nlaptop.bbbbbbbbbbbb linux \nold.cccccccccccc windows"
	if got := run(awkProgram(t, "../../deploy/update-agents.sh", "targets() {")); got != want {
		t.Errorf("update-agents.sh reads\n%s\nwant\n%s", got, want)
	}
	want = "nas.aaaaaaaaaaaa linux\nlaptop.bbbbbbbbbbbb linux\nold.cccccccccccc windows"
	if got := run(awkProgram(t, "../../deploy/authorize.sh", "targets() {")); got != want {
		t.Errorf("authorize.sh reads\n%s\nwant\n%s", got, want)
	}
	got := run(awkProgram(t, "../../deploy/forget.sh", "missing=$("))
	lines := strings.Split(got, "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "! gone.dddddddddddd 3d ago") ||
		!strings.HasPrefix(lines[1], "- lost.eeeeeeeeeeee 1h ago") {
		t.Errorf("forget.sh reads\n%s", got)
	}
}

func TestFindAndConfigMarkEachEntry(t *testing.T) {
	res := runCommand("find .", "me", knownAddr, originList, originMissing)
	for _, w := range []string{
		"nas.aaaaaaaaaaaa  (nas)  linux\n  signed by the operator\n",
		"laptop.bbbbbbbbbbbb  (laptop)  linux\n  enrolled with password \"office.2026\"\n",
		"old.cccccccccccc  windows\n  origin not recorded",
	} {
		if !strings.Contains(res.stdout, w) {
			t.Errorf("find lacks %q:\n%s", w, res.stdout)
		}
	}
	if strings.Index(res.stdout, "nas.") > strings.Index(res.stdout, "laptop.") {
		t.Errorf("find does not put offline-signed first:\n%s", res.stdout)
	}

	conf := runCommand("config", "me", knownAddr, originList, originMissing).stdout
	for _, w := range []string{
		"# signed by the operator\nHost nas nas.aaaaaaaaaaaa\n",
		"# enrolled with password \"office.2026\"\nHost laptop laptop.bbbbbbbbbbbb\n",
		"# signed by the operator\n# not connected, last seen 3d ago\nHost gone.dddddddddddd\n",
	} {
		if !strings.Contains(conf, w) {
			t.Errorf("config lacks %q:\n%s", w, conf)
		}
	}
	// Both offline-signed machines, connected or not, before any enrolled one.
	if strings.Index(conf, "Host gone.") > strings.Index(conf, "Host laptop ") {
		t.Errorf("config does not put offline-signed first:\n%s", conf)
	}

	// A token that is not one origin.go writes never reaches the config.
	bad := []target{{Canonical: "x.aaaaaaaaaaaa", Origin: "password:a\nProxyCommand evil"}}
	if conf := runCommand("config", "me", knownAddr, bad, nil).stdout; strings.Contains(conf, "ProxyCommand") ||
		!strings.Contains(conf, "# enrolled with a password\n") {
		t.Errorf("an unsafe origin reached the config:\n%s", conf)
	}
}

func TestSightingsKeepTheOrigin(t *testing.T) {
	path := filepath.Join(t.TempDir(), "last_seen")
	// A file from before origins: two fields per line, still read.
	if err := os.WriteFile(path, []byte("old.aaaa 2026-01-02T03:04:05Z\n"+
		"bad.bbbb 2026-01-02T03:04:05Z password:a\x1bb\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := openSightings(path)
	if err != nil {
		t.Fatal(err)
	}
	s.seen("new.cccc", "password:office")

	again, err := openSightings(path)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, k := range again.known() {
		got[k.Name] = k.Origin
	}
	want := map[string]string{"old.aaaa": "", "bad.bbbb": "", "new.cccc": "password:office"}
	for n, o := range want {
		if g, ok := got[n]; !ok || g != o {
			t.Errorf("%s: origin %q (present %v), want %q", n, g, ok, o)
		}
	}
}

// Switched off, /enroll checks nothing and says so, without a word about a
// password.
func TestEnrolSwitchedOff(t *testing.T) {
	rec := httptest.NewRecorder()
	enrolSwitchedOff(rec, httptest.NewRequest("POST", "/enroll", strings.NewReader(`{"password":"x"}`)))
	if rec.Code != 403 || !strings.Contains(rec.Body.String(), "switched off") ||
		strings.Contains(strings.ToLower(rec.Body.String()), "password") {
		t.Errorf("/enroll off: %d %q", rec.Code, rec.Body)
	}

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "linux-amd64"), []byte("b"), 0o755); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	serveLanding(newDistributor(dir), "https://multissh.example.com", "", false)(rec, httptest.NewRequest("GET", "/", nil))
	page := strings.ToLower(rec.Body.String())
	if !strings.Contains(page, "enrolment is switched off") {
		t.Errorf("the page does not say enrolment is off:\n%s", page)
	}
	for _, never := range []string{"password", "install.sh", "install.ps1"} {
		if strings.Contains(page, never) {
			t.Errorf("the page with enrolment off mentions %q", never)
		}
	}
}

// The installer from a proxy with enrolment off refuses a fresh install
// before it asks for a name or a password or writes anything.
func TestInstallerRefusesAFreshInstallWhenEnrolmentIsOff(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "linux-amd64"), []byte("b"), 0o755); err != nil {
		t.Fatal(err)
	}
	caPub := newTestKey(t).PublicKey()
	script := installScript(newDistributor(dir), caPub, "https://multissh.example.com",
		[]string{"wss://multissh.example.com/agent"}, false)
	if !strings.Contains(script, "ENROL='off'") {
		t.Fatal("the rendered script does not know enrolment is off")
	}
	if on := installScript(newDistributor(dir), caPub, "https://x", nil, true); !strings.Contains(on, "ENROL='on'") {
		t.Fatal("the rendered script does not know enrolment is on")
	}

	path := filepath.Join(dir, "install.sh")
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(dir, "state")
	cmd := exec.Command("sh", path, "-y")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"MULTISSH_STATE_DIR="+state,
		"MULTISSH_PREFIX="+filepath.Join(dir, "bin"),
		"MULTISSH_SCOPE=user",
		"MULTISSH_PASSWORD=",
	)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("a fresh install succeeded with enrolment off:\n%s", out)
	}
	if !strings.Contains(string(out), "enrolment is switched off") || strings.Contains(string(out), "password") {
		t.Errorf("unclear refusal:\n%s", out)
	}
	if _, err := os.Stat(state); err == nil {
		t.Error("the refused install created its state directory")
	}

	ps := withoutComments(installPowerShell(newDistributor(dir), caPub, "https://x", nil, false))
	off, prompt := strings.Index(ps, "if ($Enrol -eq 'off')"), strings.Index(ps, "Read-Host 'enrollment password'")
	if !strings.Contains(ps, "$Enrol    = 'off'") || off < 0 || prompt < 0 || off > prompt {
		t.Error("install.ps1 does not refuse before asking for a password")
	}
}
