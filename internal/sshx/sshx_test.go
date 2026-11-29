package sshx

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// WriteFileAtomic must leave either the whole old file or the whole new one,
// never a truncated mix, and must apply the mode. The security-relevant files
// -- the revocation list, the enrolment passwords, a host key -- are silently
// wrong when half-written, not merely absent.
func TestWriteFileAtomic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secret")

	if err := WriteFileAtomic(path, []byte("first"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(path, []byte("second"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "second" {
		t.Errorf("content = %q, want the fully-replaced value", got)
	}

	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode = %o, want 600", fi.Mode().Perm())
	}

	// No temp files must be left behind in the directory.
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Errorf("directory holds %v, want just the target; a temp file leaked", names)
	}
}

// An option this code does not implement must make its key unusable, never be
// dropped in silence: a key written as command="..." or from="..." would
// otherwise grant a full shell from anywhere.
func TestLoadAuthorizedKeysRefusesUnsupportedOptions(t *testing.T) {
	line := func() string {
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pk, err := ssh.NewPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk))) + " label"
	}
	plain, touch, verify, command, from, restricted, mixed, dup := line(), line(), line(), line(), line(), line(), line(), line()
	content := strings.Join([]string{
		"# comment",
		plain,
		"no-touch-required " + touch,
		"verify-required " + verify,
		`command="/bin/true" ` + command,
		`FROM="192.0.2.0/24" ` + from,
		"restrict,pty " + restricted,
		`no-touch-required,environment="A=b",Restrict ` + mixed,
		dup,
		"no-pty " + dup,
		"",
	}, "\n")
	path := filepath.Join(t.TempDir(), "authorized_keys")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	key := func(l string) string {
		pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(l))
		if err != nil {
			t.Fatal(err)
		}
		return string(pk.Marshal())
	}
	fp := func(l string) string {
		pk, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(l))
		return ssh.FingerprintSHA256(pk)
	}

	login, refused, err := LoadAuthorizedKeys(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range []string{plain, touch} {
		if !login[key(l)] {
			t.Errorf("login refused %q", l)
		}
	}
	if len(login) != 2 {
		t.Errorf("login accepts %d keys, want 2", len(login))
	}
	want := []KeyRefusal{
		{4, fp(verify), []string{"verify-required"}},
		{5, fp(command), []string{"command"}},
		{6, fp(from), []string{"from"}},
		{7, fp(restricted), []string{"restrict", "pty"}},
		{8, fp(mixed), []string{"environment", "restrict"}},
		{10, fp(dup), []string{"no-pty"}},
	}
	if len(refused) != len(want) {
		t.Fatalf("refused = %v, want %v", refused, want)
	}
	for i := range want {
		if refused[i].String() != want[i].String() {
			t.Errorf("refusal %d = %q, want %q", i, refused[i], want[i])
		}
	}
	if s := refused[1].String(); strings.Contains(s, "/bin/true") || !strings.Contains(s, "command") {
		t.Errorf("refusal %q must name the option without its value", s)
	}

	rel, refused, err := LoadAuthorizedKeyOptions(path, ReleaseOptions)
	if err != nil {
		t.Fatal(err)
	}
	if len(rel) != 3 || rel[key(verify)] == nil || rel[key(touch)] == nil {
		t.Errorf("release keys = %d with options %v / %v, want plain, touch and verify", len(rel), rel[key(touch)], rel[key(verify)])
	}
	if len(refused) != 5 {
		t.Errorf("release refusals = %v, want 5", refused)
	}
}

// Every supported option is a flag. A supported name with a value must count
// as unsupported: the release check matches the whole option string, so a
// key written as verify-required=yes would otherwise be accepted and lose user
// verification in silence.
func TestUnsupportedOptionsRefusesValuesOnFlags(t *testing.T) {
	for _, tc := range []struct {
		set       string
		supported []string
		options   []string
		want      []string
	}{
		{"login", LoginOptions, []string{"no-touch-required"}, nil},
		{"login", LoginOptions, []string{"No-Touch-Required"}, nil},
		{"login", LoginOptions, []string{"no-touch-required=x"}, []string{"no-touch-required="}},
		{"login", LoginOptions, []string{"no-touch-required="}, []string{"no-touch-required="}},
		{"login", LoginOptions, []string{"verify-required"}, []string{"verify-required"}},
		{"login", LoginOptions, []string{"verify-required=x"}, []string{"verify-required"}},
		{"release", ReleaseOptions, []string{"no-touch-required", "verify-required"}, nil},
		{"release", ReleaseOptions, []string{"VERIFY-REQUIRED"}, nil},
		{"release", ReleaseOptions, []string{"verify-required=yes"}, []string{"verify-required="}},
		{"release", ReleaseOptions, []string{"no-touch-required=x", "verify-required"}, []string{"no-touch-required="}},
		{"release", ReleaseOptions, []string{`command="/bin/true"`}, []string{"command"}},
	} {
		got := unsupportedOptions(tc.options, tc.supported)
		if strings.Join(got, ",") != strings.Join(tc.want, ",") {
			t.Errorf("%s set, options %q: unsupported = %q, want %q", tc.set, tc.options, got, tc.want)
		}
	}
}
