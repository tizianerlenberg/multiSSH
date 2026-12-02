package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"multissh/internal/sshx"
)

var (
	revA = strings.Repeat("a1", 20)
	revB = strings.Repeat("b2", 20)
)

func stampOf(rev string) string { return "multissh-source-revision:" + rev + ":" }

// The revision compared with is read from the dist builds, per platform, and
// follows them on a rescan. A signed release contributes none.
func TestDistributorReadsTheRevisionOfEachBuild(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("linux-amd64", "\x7fELF"+stampOf(revA)+"rest")
	write("windows-amd64", "MZ"+stampOf(revB)+"rest")
	write("darwin-arm64", "unstamped")
	d := newDistributor(dir)
	s := d.served()
	if len(s.revisions) != 2 || s.revisions["linux-amd64"] != revA || s.revisions["windows-amd64"] != revB {
		t.Errorf("revisions %v", s.revisions)
	}
	if len(s.builds) != 3 {
		t.Errorf("builds %v", s.builds)
	}
	write("linux-amd64", stampOf(revB))
	d.scan()
	if s := d.served(); s.revisions["linux-amd64"] != revB {
		t.Errorf("after a rescan: %v", s.revisions)
	}
}

// The revision comes out of the authentication for display and decides nothing
// in it: an agent without one, or with a wrong or hostile one, is admitted or
// refused exactly as any other, and only a well-formed value is kept.
func TestRevisionDecidesNothingAtSignIn(t *testing.T) {
	f := newAuthFixture(t)
	cb := agentAuth(f.ca.PublicKey(), f.revoked, sshx.HostKeyAuthProtocol)
	good := f.cert(f.host.PublicKey(), f.canonical, "laptop")
	stranger := newAuthFixture(t).cert(f.host.PublicKey(), f.canonical, "laptop")

	for comment, want := range map[string]string{
		"":                             "",
		" rev=" + revA + " arch=amd64": revA,
		" rev=" + revA[:36] + "\x1b[2J arch=amd64": "",
		" rev=" + revA + revB + " arch=amd64":      "",
		" " + strings.Repeat("x", 180):             "",
	} {
		meta := fakeMeta{user: f.canonical, version: "SSH-2.0-multissh_agent_2_0123456789ab_linux" + comment}
		perms, err := cb(meta, good)
		if err != nil {
			t.Errorf("comment %q: refused: %v", comment, err)
			continue
		}
		if got := perms.Extensions["revision"]; got != want {
			t.Errorf("comment %q: revision %q, want %q", comment, got, want)
		}
		if e := perms.Extensions; e["proto"] != "2" || e["build"] != "0123456789ab" || e["platform"] != "linux" {
			t.Errorf("comment %q changed another field: %v", comment, e)
		}
		if _, err := cb(meta, stranger); err == nil {
			t.Errorf("comment %q: a foreign certificate was accepted", comment)
		}
		meta.version = strings.Replace(meta.version, "agent_2", "agent_1", 1)
		if _, err := cb(meta, good); err == nil {
			t.Errorf("comment %q: an agent below the floor was accepted", comment)
		}
	}
}

var (
	revOffer = served{
		builds:    map[string]bool{"aaaaaaaaaaaa": true},
		revisions: map[string]string{"linux-amd64": revA},
	}
	revList = []target{
		{Friendly: "hash", Canonical: "hash.aaaaaaaaaaaa", Platform: "linux", Arch: "amd64", Build: "aaaaaaaaaaaa", Revision: revA, Proto: 2, Origin: "offline"},
		{Friendly: "nixbuild", Canonical: "nixbuild.bbbbbbbbbbbb", Platform: "linux", Arch: "amd64", Build: "bbbbbbbbbbbb", Revision: revA, Proto: 2, Origin: "offline"},
		{Friendly: "nixpw", Canonical: "nixpw.cccccccccccc", Platform: "linux", Arch: "amd64", Build: "bbbbbbbbbbbb", Revision: revA, Proto: 2, Origin: "password:a.b"},
		{Friendly: "old", Canonical: "old.dddddddddddd", Platform: "linux", Arch: "amd64", Build: "bbbbbbbbbbbb", Revision: revB, Proto: 2},
		{Friendly: "norev", Canonical: "norev.eeeeeeeeeeee", Platform: "linux", Build: "bbbbbbbbbbbb", Proto: 2},
		{Friendly: "nohash", Canonical: "nohash.ffffffffffff", Platform: "linux", Proto: 2},
	}
	revMissing = []sighting{{Name: "gone.gggggggggggg", When: time.Now().Add(-72 * time.Hour), Origin: "offline"}}
)

func revListing() string {
	out := renderListing(revList, revMissing, revOffer, "me", knownAddr, time.Now().Add(-48*time.Hour), 48*time.Hour)
	return strings.ReplaceAll(out, "\r\n", "\n")
}

func TestListingShowsAMatchByRevision(t *testing.T) {
	out := revListing()
	for _, want := range []string{
		"hash.aaaaaaaaaaaa      linux  v2 current\n",
		"nixbuild.bbbbbbbbbbbb  linux  v2 current(nix, a1a1a1a1a1a1)\n",
		"nixpw.cccccccccccc     linux  v2 current(nix, a1a1a1a1a1a1)  password \"a.b\"\n",
		"old.dddddddddddd       linux  v2 OUTDATED\n",
		"norev.eeeeeeeeeeee     linux  v2 OUTDATED\n",
		"nohash.ffffffffffff    linux  v2 \n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("listing lacks %q:\n%s", want, out)
		}
	}
}

// The scripts read what the proxy really prints. For update-agents.sh a match
// by revision must come out as any other hash that does not match.
func TestDeployScriptsDoNotTrustTheRevision(t *testing.T) {
	if _, err := exec.LookPath("awk"); err != nil {
		t.Skip("no awk")
	}
	run := func(path, anchor string) string {
		t.Helper()
		cmd := exec.Command("awk", awkProgram(t, path, anchor))
		cmd.Stdin = strings.NewReader(revListing())
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("awk: %v", err)
		}
		return strings.TrimSpace(string(out))
	}
	// A match by revision has no state the script knows: selected by the sweep,
	// and no proof of an update. The parser is the one on main before the
	// revision existed, so older copies of the script read it the same way.
	want := "hash.aaaaaaaaaaaa linux current\nnixbuild.bbbbbbbbbbbb linux \nnixpw.cccccccccccc linux \n" +
		"old.dddddddddddd linux OUTDATED\nnorev.eeeeeeeeeeee linux OUTDATED\nnohash.ffffffffffff linux"
	if got := run("../../deploy/update-agents.sh", "targets() {"); got != want {
		t.Errorf("update-agents.sh reads\n%s\nwant\n%s", got, want)
	}
	want = "hash.aaaaaaaaaaaa linux\nnixbuild.bbbbbbbbbbbb linux\nnixpw.cccccccccccc linux\n" +
		"old.dddddddddddd linux\nnorev.eeeeeeeeeeee linux\nnohash.ffffffffffff linux"
	if got := run("../../deploy/authorize.sh", "targets() {"); got != want {
		t.Errorf("authorize.sh reads\n%s\nwant\n%s", got, want)
	}
	if got := run("../../deploy/forget.sh", "missing=$("); got != "! gone.gggggggggggg 3d ago" {
		t.Errorf("forget.sh reads\n%s", got)
	}
}

// The whole sweep, with ssh and sftp stood in for: a target matched only by
// revision is selected, and its still being matched only by revision afterwards
// is not taken as proof that the update worked. A hash match is.
func TestUpdateSweepGoesByTheHash(t *testing.T) {
	for _, tool := range []string{"sh", "awk", "base64"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("no %s", tool)
		}
	}
	row := func(tg target) string {
		return renderListing([]target{tg}, nil, revOffer, "me", knownAddr, time.Now(), time.Hour)
	}
	byRevision, byHash := revList[1], revList[1]
	byHash.Build = "aaaaaaaaaaaa"

	sweep := func(before, after string) (string, error) {
		dir := t.TempDir()
		write := func(name, body string) string {
			t.Helper()
			p := filepath.Join(dir, name)
			if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
				t.Fatal(err)
			}
			return p
		}
		write("before", before)
		write("after", after)
		write("linux-amd64", "x")
		fake := write("ssh", `#!/bin/sh
cd "`+dir+`"
case "$*" in
    *"uname -sm"*) echo Linux x86_64 ;;
    *"base64 -d | sh"*) : > updated ;;
    *) if [ -e updated ]; then cat after; else cat before; fi ;;
esac
`)
		sftp := write("sftp", "#!/bin/sh\ncat >/dev/null\n")
		cmd := exec.Command("sh", "../../deploy/update-agents.sh", "proxy")
		cmd.Env = append(os.Environ(), "MULTISSH_SSH="+fake, "MULTISSH_SFTP="+sftp, "MULTISSH_DIST="+dir,
			"MULTISSH_WAIT=8", "MULTISSH_STALE_VERDICT=1", "MULTISSH_INSTALLER="+write("installer", ""))
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	out, err := sweep(row(byRevision), row(byRevision))
	// Not proof: the target is still waited for, and the sweep fails.
	if err == nil || !strings.Contains(out, "did not update: nixbuild") || strings.Contains(out, "now current") {
		t.Errorf("a match by revision passed for an update (%v):\n%s", err, out)
	}
	out, err = sweep(row(byRevision), row(byHash))
	if err != nil || !strings.Contains(out, "now current") {
		t.Errorf("a match by hash did not pass for an update (%v):\n%s", err, out)
	}
	out, err = sweep(row(byHash), row(byHash))
	if err != nil || !strings.Contains(out, "everything connected is already current") {
		t.Errorf("a match by hash was not skipped (%v):\n%s", err, out)
	}
}

func TestHealthCountsWhatTheListingShows(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "linux-amd64"), []byte(stampOf(revA)), 0o755); err != nil {
		t.Fatal(err)
	}
	reg := newRegistry()
	for _, tg := range revList[1:] {
		reg.add(tg.Canonical, &registration{conn: &fakeConn{}, fp: tg.Canonical, build: tg.Build,
			platform: tg.Platform, revision: tg.Revision, arch: tg.Arch})
	}
	seen, err := openSightings(filepath.Join(dir, "last_seen"))
	if err != nil {
		t.Fatal(err)
	}
	revoked, err := openRevocations(filepath.Join(dir, "revoked"))
	if err != nil {
		t.Fatal(err)
	}
	d := newDistributor(dir)
	rec := httptest.NewRecorder()
	serveHealth(reg, seen, revoked, d, time.Hour)(rec, httptest.NewRequest("GET", "/healthz", nil))
	var got struct{ Connected, Outdated int }
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	listing := renderListing(reg.listing(), nil, d.served(), "me", knownAddr, time.Now(), time.Hour)
	if shown := strings.Count(listing, "OUTDATED"); got.Connected != 5 || got.Outdated != 2 || shown != 2 {
		t.Errorf("healthz %+v, listing shows %d OUTDATED:\n%s", got, shown, listing)
	}
}

// The hint is the very line find prints, for a machine that can be named.
func TestConnectHint(t *testing.T) {
	hint := func(list []target, user string, addr proxyAddr) string {
		_, out, ok := strings.Cut(renderListing(list, nil, served{}, user, addr, time.Now(), time.Hour), " CONNECT\r\n")
		if !ok {
			t.Fatal("no CONNECT section")
		}
		return strings.ReplaceAll(out, "\r\n", "\n")
	}
	for _, c := range []struct {
		user string
		addr proxyAddr
		more string
	}{
		{"me", knownAddr, "ssh -p 2022 me@proxy.example.net find <term>"},
		{"me", proxyAddr{host: "192.0.2.7"}, "ssh me@192.0.2.7 find <term>"},
		{"me", proxyAddr{host: "2001:db8::1", port: 2022}, "ssh -p 2022 me@2001:db8::1 find <term>"},
		{"me", proxyAddr{}, "ssh <this proxy> find <term>"},
		{"-oProxyCommand=x", knownAddr, "ssh -p 2022 proxy.example.net find <term>"},
	} {
		out := hint(sampleList, c.user, c.addr)
		cmd := ""
		for _, line := range strings.Split(runCommand("find relay", c.user, c.addr, sampleList, nil).stdout, "\n") {
			if strings.HasPrefix(line, "  ssh ") {
				cmd = strings.TrimSpace(line)
			}
		}
		if cmd == "" || !strings.Contains(out, "\n   "+cmd+"\n") {
			t.Errorf("%+v: no %q in the hint:\n%s", c, cmd, out)
		}
		if !strings.Contains(out, c.more) || !strings.Contains(out, "config") {
			t.Errorf("%+v: no pointer to %q:\n%s", c, c.more, out)
		}
		if strings.Contains(out, "ProxyCommand") {
			t.Errorf("an unsafe user was printed:\n%s", out)
		}
		if notes := strings.Contains(out, "-ssh-host is not set"); notes != (c.addr.host == "") {
			t.Errorf("%+v: note on the address present: %v:\n%s", c, notes, out)
		}
	}

	// A name a shell would read something into is never offered, and neither
	// is a machine that has no other.
	evil := []target{
		{Friendly: "$(id)", Canonical: "x;id.aaaaaaaaaaaa"},
		{Friendly: "a;b", Canonical: "box.bbbbbbbbbbbb"},
	}
	if out := hint(evil, "me", knownAddr); !strings.Contains(out, "ssh -J me@proxy.example.net:2022 box.bbbbbbbbbbbb\n") ||
		strings.ContainsAny(out, "$;") {
		t.Errorf("hint:\n%s", out)
	}
	// Brackets are a pattern to zsh, or to bash with failglob.
	v6 := proxyAddr{host: "2001:db8::1", port: 2022}
	want := "ssh -J 'me@[2001:db8::1]:2022' box.bbbbbbbbbbbb"
	if out := hint(evil, "me", v6); !strings.Contains(out, "   "+want+"\n") {
		t.Errorf("IPv6 hint:\n%s", out)
	}
	if out := runCommand("find box", "me", v6, evil, nil).stdout; !strings.Contains(out, "  "+want+"\n") {
		t.Errorf("IPv6 find:\n%s", out)
	}
	if out := hint(evil[:1], "me", knownAddr); strings.Contains(out, "-J") || strings.ContainsAny(out, "$;") {
		t.Errorf("hint without a printable target:\n%s", out)
	}
}

// build.sh stamps only a checkout that is exactly a commit. go is stood in for,
// recording how it was called.
func TestBuildScriptStampsOnlyACleanCheckout(t *testing.T) {
	for _, tool := range []string{"sh", "git"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("no %s", tool)
		}
	}
	script, err := os.ReadFile("../../deploy/build.sh")
	if err != nil {
		t.Skip(err)
	}
	dir := t.TempDir()
	bin, calls := filepath.Join(dir, "bin"), filepath.Join(dir, "calls")
	write := func(path, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(bin, "go"), "#!/bin/sh\necho \"$*\" >> '"+calls+"'\n")
	// Without the variables a git hook sets, which would name another repository.
	var env []string
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, "GIT_") && !strings.HasPrefix(e, "PATH=") {
			env = append(env, e)
		}
	}
	env = append(env, "PATH="+bin+":"+os.Getenv("PATH"), "GIT_CONFIG_GLOBAL=/dev/null")
	run := func(in string, args ...string) string {
		t.Helper()
		cmd := exec.Command(args[0], args[1:]...)
		cmd.Dir, cmd.Env = in, env
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	// built runs build.sh of a tree and returns the go calls it made.
	built := func(tree string) string {
		t.Helper()
		os.Remove(calls)
		run(dir, "sh", filepath.Join(tree, "deploy", "build.sh"), filepath.Join(dir, "out"))
		b, err := os.ReadFile(calls)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	unstamped := func(what, tree string) {
		t.Helper()
		if got := built(tree); strings.Contains(got, "sourceStamp") || strings.Count(got, "./cmd/agent") != 5 {
			t.Errorf("%s:\n%s", what, got)
		}
	}

	repo := filepath.Join(dir, "repo")
	write(filepath.Join(repo, "deploy", "build.sh"), string(script))
	write(filepath.Join(repo, ".gitignore"), "/unpacked/\n")
	unstamped("no repository", repo)

	run(repo, "git", "init", "-q")
	run(repo, "git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "--allow-empty", "-m", "empty")
	unstamped("nothing committed yet", repo)
	run(repo, "git", "add", ".")
	run(repo, "git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "all")
	rev := run(repo, "git", "rev-parse", "HEAD")

	got := built(repo)
	if n := strings.Count(got, "-X main.sourceStamp="+stampOf(rev)); n != 5 {
		t.Errorf("a clean checkout stamped %d of 5 agents:\n%s", n, got)
	}

	// Whatever the user's git is set to show.
	run(repo, "git", "config", "status.showUntrackedFiles", "no")
	write(filepath.Join(repo, "cmd", "agent", "extra.go"), "package main\n")
	unstamped("an untracked file", repo)
	os.RemoveAll(filepath.Join(repo, "cmd"))

	// Ignored files that go compiles all the same, and build outputs that it
	// does not.
	write(filepath.Join(repo, ".git", "info", "exclude"), "*.go\ngo.work\nvendor/\ndist/\nmultissh-proxy\n")
	for _, f := range []string{filepath.Join("cmd", "agent", "ignored.go"), "go.work", filepath.Join("vendor", "modules.txt")} {
		write(filepath.Join(repo, f), "x\n")
		unstamped("an ignored "+f, repo)
		os.Remove(filepath.Join(repo, f))
	}
	write(filepath.Join(repo, "dist", "linux-amd64"), "x")
	write(filepath.Join(repo, "multissh-proxy"), "x")
	if n := strings.Count(built(repo), "-X main.sourceStamp="+stampOf(rev)); n != 5 {
		t.Errorf("build outputs kept %d of 5 agents from being stamped", 5-n)
	}

	// An archive unpacked inside a repository that ignores it looks clean.
	write(filepath.Join(repo, "unpacked", "deploy", "build.sh"), string(script))
	unstamped("inside another repository", filepath.Join(repo, "unpacked"))

	write(filepath.Join(repo, ".gitignore"), "/unpacked/\n/x\n")
	unstamped("a changed file", repo)
}
