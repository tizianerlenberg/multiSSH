package e2e

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// enrolOverHTTP replaces the fixture's offline-signed certificate with one
// issued by /enroll, as the installer would obtain it.
func (f *fixture) enrolOverHTTP(password string) {
	f.t.Helper()
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(f.dir, name))
		if err != nil {
			f.t.Fatal(err)
		}
		return string(b)
	}
	body, _ := json.Marshal(map[string]string{
		"password":     password,
		"name":         f.friendly,
		"identity_key": read("agent_identity.pub"),
		"host_key":     read("agent_host_key.pub"),
	})
	resp, err := http.Post("http://"+f.wsAddr+"/enroll", "application/json", bytes.NewReader(body))
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		f.t.Fatalf("enrol: %d %s", resp.StatusCode, raw)
	}
	var out struct {
		Certificate string `json:"certificate"`
		Canonical   string `json:"canonical"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		f.t.Fatal(err)
	}
	if out.Canonical != f.canonical {
		f.t.Fatalf("enrolled as %q, want %q", out.Canonical, f.canonical)
	}
	if err := os.WriteFile(filepath.Join(f.dir, "agent_identity-cert.pub"), []byte(out.Certificate), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

func get(t *testing.T, url string) (int, string) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// A machine that enrolled itself with a password is listed in its own group,
// tagged with the password, and find and config say so -- through the real
// binaries, from a real /enroll.
func TestEnrolledMachineIsListedApart(t *testing.T) {
	f := setup(t)
	cmd := exec.Command(proxyBin, "-add-password", "e2e-pw")
	cmd.Dir = f.dir
	cmd.Env = append(os.Environ(), "MULTISSH_NEW_PASSWORD=correct horse battery")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("add-password: %v\n%s", err, out)
	}
	f.startProxy("-public-url", "http://"+f.wsAddr)
	f.waitForListener(f.wsAddr)
	f.enrolOverHTTP("correct horse battery")
	f.startAgent()
	listing := f.waitForTarget(f.canonical)

	if !strings.Contains(listing, "-- enrolled with a password (1)") ||
		!strings.Contains(listing, `password "e2e-pw"`) {
		t.Errorf("the enrolled machine is not listed apart:\n%s", listing)
	}
	if strings.Contains(listing, "-- signed offline") {
		t.Errorf("an enrolled machine was filed as signed offline:\n%s", listing)
	}

	c := f.dialProxy()
	if out, _, _ := f.execOnProxy(c, "find lap"); !strings.Contains(out, `enrolled with password "e2e-pw"`) {
		t.Errorf("find does not mark the enrolled machine:\n%s", out)
	}
	if conf, _, _ := f.execOnProxy(c, "config"); !strings.Contains(conf, "# enrolled with password \"e2e-pw\"\nHost "+f.friendly) {
		t.Errorf("config does not mark the enrolled machine:\n%s", conf)
	}
}

// The fixture's own certificate comes from -sign, and is listed as such.
func TestOfflineSignedMachineIsListedAsSuch(t *testing.T) {
	f := setup(t)
	f.startProxy()
	f.startAgent()
	listing := f.waitForTarget(f.canonical)
	if !strings.Contains(listing, "-- signed offline (1)") || strings.Contains(listing, "enrolled with") {
		t.Errorf("an offline-signed machine is not listed as such:\n%s", listing)
	}
}

// -disable-enrol: /enroll answers that enrolment is off without checking or
// mentioning a password, the page offers no install command, and the
// installer knows to refuse a fresh install. Machines signed offline still
// connect.
func TestEnrolmentCanBeSwitchedOff(t *testing.T) {
	f := setup(t)
	f.startProxy("-public-url", "http://"+f.wsAddr, "-disable-enrol")
	f.waitForListener(f.wsAddr)
	base := "http://" + f.wsAddr

	resp, err := http.Post(base+"/enroll", "application/json", strings.NewReader(`{"password":"anything"}`))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 403 || !strings.Contains(string(raw), "switched off") ||
		strings.Contains(strings.ToLower(string(raw)), "password") {
		t.Errorf("/enroll with enrolment off: %d %q", resp.StatusCode, raw)
	}

	if code, page := get(t, base+"/"); code != 200 || !strings.Contains(page, "Enrolment is switched off") ||
		strings.Contains(strings.ToLower(page), "password") || strings.Contains(page, "install.sh") {
		t.Errorf("landing page with enrolment off (%d):\n%s", code, page)
	}
	if _, script := get(t, base+"/install.sh"); !strings.Contains(script, "ENROL='off'") {
		t.Error("the installer does not know enrolment is off")
	}
	if !strings.Contains(f.proxyLog.String(), "enrolment is switched off") {
		t.Errorf("the proxy does not log that enrolment is off:\n%s", f.proxyLog.String())
	}

	f.startAgent()
	f.waitForTarget(f.canonical)
}
