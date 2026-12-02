package sshx

import (
	"regexp"
	"strconv"
	"strings"
	"testing"
)

var testRevision = strings.Repeat("0123456789", 4)

// frozenParse is parseVersion and its patterns as they were on main at
// aff8b8455dee, before the revision existed: what running proxies do with an
// agent's identification string. It must never be brought up to date.
// e2e/compat_test.go runs the real binaries of that commit.
func frozenParse(id, prefix string) (proto int, build, platform string) {
	buildIDRe := regexp.MustCompile(`^[0-9a-f]{1,32}$`)
	platformRe := regexp.MustCompile(`^[a-z0-9]{1,32}$`)
	rest, ok := strings.CutPrefix(id, prefix)
	if !ok {
		return 0, "", ""
	}
	rest, _, _ = strings.Cut(rest, " ")
	num, rest, _ := strings.Cut(rest, "_")
	n, err := strconv.Atoi(num)
	if err != nil || n < 0 {
		return 0, "", ""
	}
	build, platform, _ = strings.Cut(rest, "_")
	if !buildIDRe.MatchString(build) {
		build = ""
	}
	if !platformRe.MatchString(platform) {
		platform = ""
	}
	return n, build, platform
}

func TestRevisionRoundTrips(t *testing.T) {
	id := AgentVersion("deadbeefcafe", "linux", "amd64", testRevision)
	rev, arch := ParseAgentRevision([]byte(id))
	if rev != testRevision || arch != "amd64" {
		t.Errorf("%q parsed as %q, %q", id, rev, arch)
	}
	// RFC 4253 allows 255 characters with CR LF, all printable in a comment.
	if len(id) > 253 {
		t.Errorf("the identification string has %d characters", len(id))
	}
	for _, c := range id {
		if c < 0x20 || c > 0x7e {
			t.Errorf("%q contains %q", id, c)
		}
	}
}

// A running proxy reads the new string exactly as it reads the old one.
func TestRevisionIsInvisibleToARunningProxy(t *testing.T) {
	for _, platform := range []string{"linux", "darwin", "windows"} {
		id := AgentVersion("deadbeefcafe", platform, "arm64", testRevision)
		proto, build, got := frozenParse(id, "SSH-2.0-multissh_agent_")
		if proto != 2 || build != "deadbeefcafe" || got != platform {
			t.Errorf("%q: the old parser reads %d, %q, %q", id, proto, build, got)
		}
		// Why it is a comment: as a further field it would cost the platform.
		if _, _, got := frozenParse("SSH-2.0-multissh_agent_2_deadbeefcafe_"+platform+"_"+testRevision, "SSH-2.0-multissh_agent_"); got != "" {
			t.Errorf("the old parser kept the platform %q; the comment may no longer be needed", got)
		}
	}
}

// And what running agents send reads as before, with no revision. Literal
// strings, so this keeps testing them whatever AgentVersion turns into.
func TestAgentsWithoutARevision(t *testing.T) {
	for id, want := range map[string][2]string{
		"SSH-2.0-multissh_agent_2_deadbeefcafe_linux": {"deadbeefcafe", "linux"},
		"SSH-2.0-multissh_agent_2_deadbeefcafe":       {"deadbeefcafe", ""},
		"SSH-2.0-multissh_agent_2":                    {"", ""},
	} {
		if rev, arch := ParseAgentRevision([]byte(id)); rev != "" || arch != "" {
			t.Errorf("%q: revision %q, arch %q", id, rev, arch)
		}
		if p, b, o := ParseAgentVersion([]byte(id)), ParseAgentBuild([]byte(id)), ParseAgentPlatform([]byte(id)); p != 2 || b != want[0] || o != want[1] {
			t.Errorf("%q: %d, %q, %q", id, p, b, o)
		}
	}
	// A build without a revision sends what it always sent.
	if got := AgentVersion("deadbeefcafe", "linux", "amd64", ""); got != "SSH-2.0-multissh_agent_2_deadbeefcafe_linux" {
		t.Errorf("unstamped: %q", got)
	}
	// So does one that cannot say which binary it is.
	if got := AgentVersion("", "", "amd64", testRevision); got != "SSH-2.0-multissh_agent_2" {
		t.Errorf("without a build: %q", got)
	}
}

func TestHostileRevisionsAreDropped(t *testing.T) {
	base := "SSH-2.0-multissh_agent_2_deadbeefcafe_linux "
	for _, comment := range []string{
		"rev=" + testRevision[:39] + " arch=amd64",
		"rev=" + testRevision + "0 arch=amd64",
		"rev=" + strings.Repeat("A", 40) + " arch=amd64",
		"rev=" + testRevision[:36] + "\x1b[2J arch=amd64",
		"rev=" + testRevision + "\x1b[2J arch=amd64",
		"rev=" + testRevision + " arch=amd64\x1b[2J",
		"rev=" + testRevision + " arch=amd64 x\x1b[2J",
		"rev=" + testRevision + " arch=amd64\n",
		"rev=" + testRevision + " arch=" + strings.Repeat("a", 17),
		"rev=" + testRevision + " arch=",
		"rev=" + testRevision + " arch=../x",
		"rev=" + testRevision + " arch=linux-amd64",
		"rev=" + testRevision,
		" rev=" + testRevision + " arch=amd64",
		"x rev=" + testRevision + " arch=amd64",
		"arch=amd64 rev=" + testRevision,
		"current",
		"",
	} {
		if rev, arch := ParseAgentRevision([]byte(base + comment)); rev != "" || arch != "" {
			t.Errorf("comment %q gave %q, %q", comment, rev, arch)
		}
		// Whatever the comment, it changes nothing that decides anything.
		id := []byte(base + comment)
		if ParseAgentVersion(id) != 2 || ParseAgentBuild(id) != "deadbeefcafe" || ParseAgentPlatform(id) != "linux" {
			t.Errorf("comment %q changed the other fields", comment)
		}
	}
	// Another peer's string carries none, and a later field is room to grow.
	if rev, _ := ParseAgentRevision([]byte("SSH-2.0-other rev=" + testRevision + " arch=amd64")); rev != "" {
		t.Errorf("revision %q from a foreign peer", rev)
	}
	if rev, arch := ParseAgentRevision([]byte(base + "rev=" + testRevision + " arch=amd64 later=1")); rev != testRevision || arch != "amd64" {
		t.Errorf("with a later field: %q, %q", rev, arch)
	}
}

func TestStamp(t *testing.T) {
	stamp := "multissh-source-revision:" + testRevision + ":"
	if got := RevisionFromStamp(stamp); got != testRevision {
		t.Errorf("stamp read as %q", got)
	}
	for _, bad := range []string{"", testRevision, stamp + "x", "x" + stamp, stamp[:len(stamp)-1], "multissh-source-revision::",
		"multissh-source-revision:" + testRevision + "-dirty:"} {
		if got := RevisionFromStamp(bad); got != "" {
			t.Errorf("RevisionFromStamp(%q) = %q", bad, got)
		}
	}

	scan := func(data string, piece int) string {
		var s StampScanner
		for len(data) > 0 {
			n := min(piece, len(data))
			s.Write([]byte(data[:n]))
			data = data[n:]
		}
		return s.Revision()
	}
	pad := strings.Repeat("\x00multissh-source-revision:", 9)
	other := strings.Replace(stamp, "0123", "ffff", 1)
	for _, piece := range []int{1, 7, 64, 1 << 20} {
		for data, want := range map[string]string{
			pad + stamp + pad:         testRevision,
			stamp:                     testRevision,
			pad + stamp + pad + stamp: testRevision,
			pad + stamp + pad + other: "",
			pad:                       "",
			stamp[:len(stamp)-1]:      "",
		} {
			if got := scan(data, piece); got != want {
				t.Errorf("in pieces of %d: found %q, want %q", piece, got, want)
			}
		}
	}
}
