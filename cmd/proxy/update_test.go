package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// Regressions in the agent update path.
//
// All three of these were live at once, and none was visible from reading the
// script: the first reported success while doing nothing, and the other two
// only appeared when the update was driven the way it has to be driven in
// practice -- over the agent's own tunnel, on a machine reachable no other way.
// Each left a machine either un-updatable or permanently unreachable.

func installerSource(t *testing.T) string {
	t.Helper()
	return renderedInstaller(t, map[string]string{"linux-amd64": "binary", "darwin-arm64": "binary"})
}

// section pulls one shell function or block out of the script, so an assertion
// is about the code that runs rather than about the whole file.
func section(t *testing.T, script, start, end string) string {
	t.Helper()
	re := regexp.MustCompile(`(?ms)` + start + `.*?` + end)
	got := re.FindString(script)
	if got == "" {
		t.Fatalf("could not find the block between %q and %q; if it was renamed or reformatted, update this test rather than deleting it", start, end)
	}
	return got
}

// Regression. download_binary used to stop the service before moving the new
// binary into place. Driven over the agent's own tunnel -- the only way to
// reach a machine behind NAT -- that stop killed the update script with it,
// because systemd tears down the whole cgroup. The binary was never replaced,
// the unit stayed stopped, and systemd would not restart it because it had been
// stopped deliberately. One update, machine gone for good.
//
// The fix is an ordering property, so that is what is asserted: nothing may
// stop the service before the binary is in place.
func TestDownloadBinaryNeverStopsTheServiceFirst(t *testing.T) {
	body := section(t, installerSource(t), `^download_binary\(\) \{`, `^\}`)

	if strings.Contains(body, "svc_stop") {
		t.Error("download_binary stops the service; an update driven over the tunnel would kill itself before replacing the binary")
	}
	if !strings.Contains(body, `mv "$NEW" "$BIN"`) {
		t.Error("download_binary no longer swaps the binary with a rename; ETXTBSY will force a stop back into this path")
	}
	// The temporary file has to sit beside the target. Across filesystems mv
	// degrades to copy-and-unlink, which cannot write a running executable.
	if !strings.Contains(body, `NEW="$BIN.new"`) {
		t.Error("the download target is not beside the binary; mv would fall back to a copy and hit ETXTBSY")
	}
	if !strings.Contains(body, `"$BIN.prev"`) {
		t.Error("the outgoing binary is not kept, so --rollback has nothing to go back to")
	}
}

// Exercise both manual paths with local service and network shims.
func TestUnixManageUpdate(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("test uses a systemctl shim")
	}
	dir := t.TempDir()
	write := func(name, data string, mode os.FileMode) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(data), mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	bin := write("multissh-agent", "old", 0o755)
	write("manifest", "M_BIN='"+bin+"'\nM_STATE='"+dir+"'\nM_SCOPE=user\nM_VERSION=old\n", 0o600)
	manage := write("manage.sh", "old proxy-trusting management script", 0o700)
	pushed := write("pushed.sh", installShTemplate, 0o700)
	write("systemctl", "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$LOG\"\n", 0o700)
	for _, name := range []string{"curl", "wget"} {
		write(name, "#!/bin/sh\necho network >> \"$LOG\"\nexit 1\n", 0o700)
	}
	log := filepath.Join(dir, "log")
	t.Setenv("LOG", log)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("MULTISSH_STATE_DIR", dir)
	t.Setenv("MULTISSH_UPDATE_FROM", write("next", "operator build", 0o700))
	run := func(script string) {
		t.Helper()
		if out, err := exec.Command("sh", script, "--update", "-y").CombinedOutput(); err != nil {
			t.Fatalf("update: %v\n%s", err, out)
		}
	}
	run(pushed)
	t.Setenv("MULTISSH_UPDATE_FROM", "")
	run(manage)
	for path, want := range map[string]string{
		manage: installShTemplate, bin: "operator build", bin + ".prev": "old",
		log: "--user restart multissh-agent\n--user restart multissh-agent\n",
	} {
		if data, err := os.ReadFile(path); err != nil || string(data) != want {
			t.Errorf("unexpected contents at %s: %v", path, err)
		}
	}
}

// Regression. The saved script recomputed its paths from scope defaults, so
// running it on an install that used custom directories reported "nothing
// installed here" -- while sitting in the very directory holding the manifest.
func TestScriptPrefersTheManifestBesideIt(t *testing.T) {
	script := installerSource(t)
	if !strings.Contains(script, "SELF_DIR=") {
		t.Fatal("the script does not locate itself, so the saved copy cannot find its own manifest")
	}
	if !strings.Contains(script, `[ -f "$SELF_DIR/manifest" ]`) {
		t.Error("a manifest beside the script is not preferred over the scope defaults")
	}
}

// H3. Piped from curl, $0 is "sh" with no slash, so dirname yields "." and
// SELF_DIR became the current directory. A local user who dropped a manifest in
// a directory an admin happened to be in before piping the installer to sudo
// had its M_STATE/M_BIN sourced as root -- and --uninstall would rm -rf that
// M_STATE. The self-location must therefore only run when $0 is a real path,
// and a root-owned check must guard the source itself.
func TestManifestIsNotAdoptedFromAPipedInstall(t *testing.T) {
	script := installerSource(t)

	// SELF_DIR is set only inside a `*/*)` branch: a path with a slash. A bare
	// shell name never reaches the dirname.
	if !strings.Contains(script, `*/*) SELF_DIR=`) {
		t.Error("SELF_DIR is computed unconditionally; a piped install resolves it to the caller's cwd")
	}
	if strings.Contains(script, `SELF_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" 2>/dev/null && pwd) || SELF_DIR=`) &&
		!strings.Contains(script, `case "$0" in`) {
		t.Error("the old unconditional SELF_DIR assignment is still present")
	}
	// Sourcing a manifest as root requires it to be root-owned.
	if !strings.Contains(script, `[ ! -O "$MANIFEST" ]`) {
		t.Error("a manifest is sourced as root without checking it is root-owned")
	}
}

// An uninstall run over the tunnel is killed the moment the service stops, so
// everything that can be done beforehand must be.
func TestUninstallRemovesBeforeStopping(t *testing.T) {
	body := section(t, installerSource(t), `^if \[ "\$MODE" = uninstall \]; then`, `^fi`)

	stop := strings.Index(body, "svc_stop")
	rmState := strings.Index(body, `rm -rf "$STATE"`)
	if stop < 0 || rmState < 0 {
		t.Fatal("uninstall no longer both stops the service and removes the state directory")
	}
	if stop < rmState {
		t.Error("uninstall stops the service before removing anything; over the tunnel that kills it half-finished")
	}
}

// The scripts shipped for deployment run against a live proxy, so a syntax
// error in one is discovered at the worst possible time.
func TestDeploymentScriptsParse(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	dir, err := filepath.Abs("../../deploy")
	if err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Skipf("no deploy directory: %v", err)
	}
	found := 0
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".sh") {
			continue
		}
		found++
		path := filepath.Join(dir, e.Name())
		if out, err := exec.Command("sh", "-n", path).CombinedOutput(); err != nil {
			t.Errorf("%s does not parse: %v\n%s", e.Name(), err, out)
		}
	}
	if found == 0 {
		t.Error("no deployment scripts found")
	}
}

// Regression. build.sh names its packages relative to the repository root, but
// push.sh calls it from wherever the developer happens to be standing. It used
// to say "Run from the repository root" and then fail with "go.mod file not
// found" the first time deployment tooling called it.
func TestBuildScriptResolvesItsOwnRoot(t *testing.T) {
	path, err := filepath.Abs("../../deploy/build.sh")
	if err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("no build.sh: %v", err)
	}
	if !strings.Contains(string(body), `cd "$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)"`) {
		t.Error("build.sh does not move to the repository root; calling it from anywhere else fails on go.mod")
	}
	// A relative output directory must still mean what the caller meant, which
	// requires resolving it before moving.
	if !strings.Contains(string(body), "OUT=$(pwd)/$OUT") {
		t.Error("build.sh does not resolve a relative output directory before changing directory")
	}
}

// Regression. install-proxy.sh started the service and then told you to create
// users_authorized_keys -- but the proxy treats that file as mandatory and
// exits without it, so a first install crash-looped and the script reported a
// proxy that would not run.
func TestProxyInstallerCreatesTheUsersFileBeforeStarting(t *testing.T) {
	path, err := filepath.Abs("../../deploy/install-proxy.sh")
	if err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("no install-proxy.sh: %v", err)
	}
	script := string(body)

	create := strings.Index(script, `> "$STATE/users_authorized_keys"`)
	start := strings.Index(script, "systemctl start multissh-proxy")
	if create < 0 {
		t.Fatal("install-proxy.sh never creates users_authorized_keys; a first install will crash-loop")
	}
	if start < 0 {
		t.Fatal("install-proxy.sh no longer starts the service")
	}
	if create > start {
		t.Error("install-proxy.sh starts the proxy before creating users_authorized_keys")
	}
}

// The build state shown in the listing drives every update decision, so its
// edge cases matter more than they look.
func TestBuildState(t *testing.T) {
	rev, other := strings.Repeat("a1", 20), strings.Repeat("b2", 20)
	offer := served{
		builds:    map[string]bool{"aaaaaaaaaaaa": true},
		revisions: map[string]string{"linux-amd64": rev, "linux-arm64": other},
	}
	for _, c := range []struct {
		name  string
		offer served
		t     target
		want  string
	}{
		{"a served build", offer, target{Build: "aaaaaaaaaaaa"}, "current"},
		{"an unserved build", offer, target{Build: "bbbbbbbbbbbb"}, "OUTDATED"},
		// An agent predating build reporting is not behind, it is silent. Calling
		// it outdated would send someone updating a machine that is already fine.
		{"no build", offer, target{}, ""},
		{"no build, whatever its revision", offer, target{Platform: "linux", Arch: "amd64", Revision: rev}, ""},
		// With no builds on offer there is nothing to compare against, and marking
		// every target outdated would be worse than saying nothing.
		{"nothing served", served{}, target{Build: "aaaaaaaaaaaa"}, ""},

		{"same source", offer, target{Build: "bbbbbbbbbbbb", Platform: "linux", Arch: "amd64", Revision: rev}, "current(nix, a1a1a1a1a1a1)"},
		{"both match", offer, target{Build: "aaaaaaaaaaaa", Platform: "linux", Arch: "amd64", Revision: rev}, "current"},
		// Compared per platform: the arm64 build is from other source.
		{"another platform's revision", offer, target{Build: "bbbbbbbbbbbb", Platform: "linux", Arch: "arm64", Revision: rev}, "OUTDATED"},
		{"a platform not served", offer, target{Build: "bbbbbbbbbbbb", Platform: "darwin", Arch: "arm64", Revision: rev}, "OUTDATED"},
		{"no platform", offer, target{Build: "bbbbbbbbbbbb", Revision: rev}, "OUTDATED"},
		{"unstamped on both sides", served{builds: offer.builds}, target{Build: "bbbbbbbbbbbb", Platform: "linux", Arch: "amd64"}, "OUTDATED"},
	} {
		if got := c.offer.state(c.t); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

func TestDistributorBuilds(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "linux-amd64"), []byte("one"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "darwin-arm64"), []byte("two"), 0o755); err != nil {
		t.Fatal(err)
	}
	d := newDistributor(dir)

	if len(d.builds()) == 0 {
		t.Fatal("a directory with builds reports as serving nothing")
	}
	builds := d.builds()
	if len(builds) != 2 {
		t.Fatalf("found %d build IDs, want 2", len(builds))
	}
	for id := range builds {
		if len(id) != 12 {
			t.Errorf("build ID %q is not the short form", id)
		}
	}

	// Publishing a build must be visible without recreating the distributor,
	// because SIGHUP calls scan on the running one.
	if err := os.WriteFile(filepath.Join(dir, "linux-arm64"), []byte("three"), 0o755); err != nil {
		t.Fatal(err)
	}
	d.scan()
	if len(d.builds()) != 3 {
		t.Error("scan did not pick up a newly published build")
	}

	empty := newDistributor(t.TempDir())
	if len(empty.builds()) != 0 {
		t.Error("an empty directory reports as serving builds")
	}
}

// The Windows installer had never been run by anyone, and two of its bugs were
// the kind that only appear at the last step of a real install -- after the
// machine has already enrolled and taken a name on the proxy.

// withoutComments strips PowerShell comment lines, so an assertion about what
// the script *does* is not satisfied or defeated by a comment explaining what
// it deliberately does not do.
func withoutComments(script string) string {
	var b strings.Builder
	for _, line := range strings.Split(script, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String()
}

func powershellInstaller(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "windows-amd64"), []byte("binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return installPowerShell(newDistributor(dir), caPub,
		"https://multissh.example.com", []string{"wss://multissh.example.com/agent"}, true)
}

// Regression. PowerShell runs a function definition as a statement, so calling
// one from a block placed above its definition fails at runtime with "the term
// is not recognized". -Rollback did exactly that.
func TestPowerShellDefinesEveryFunctionBeforeUse(t *testing.T) {
	script := powershellInstaller(t)

	lastDef := strings.LastIndex(script, "\nfunction ")
	firstCall := strings.Index(script, "\n$elevated = Test-Admin\n")
	if lastDef < 0 {
		t.Fatal("no function definitions found")
	}
	if firstCall < 0 {
		t.Fatal("could not find the first executable statement ($elevated = Test-Admin)")
	}
	if lastDef > firstCall {
		t.Error("a function is defined after the script starts executing; anything calling it earlier fails at runtime")
	}
}

// Regression. schtasks caps the whole /TR command line at 261 characters. The
// real argument list is over 300, so registering the task failed outright --
// at the very last step, on a machine that had already enrolled. It also could
// not express restart-on-failure and left the default three-day execution time
// limit in place, which would have killed the agent after three days.
func TestPowerShellUsesRegisterScheduledTask(t *testing.T) {
	script := powershellInstaller(t)

	if strings.Contains(withoutComments(script), "schtasks") {
		t.Error("install.ps1 still uses schtasks; its /TR argument is capped at 261 characters and the real one is longer")
	}
	for _, want := range []string{
		"Register-ScheduledTask",
		"New-ScheduledTaskAction",
		"-ExecutionTimeLimit ([TimeSpan]::Zero)", // or the agent dies after three days
		"-RestartCount",
		"-windows-task",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("install.ps1 does not use %s", want)
		}
	}
}

// A byte-order mark in front of an ssh-ed25519 line makes the agent fail to
// parse its own certificate, with a message pointing nowhere near the cause.
// Set-Content's default encoding differs between Windows PowerShell and 7.
func TestPowerShellWritesKeyFilesAsAscii(t *testing.T) {
	script := powershellInstaller(t)
	if !strings.Contains(script, "-Encoding ascii") {
		t.Error("key files are written without an explicit encoding")
	}
	for _, f := range []string{"proxy_ca.pub", "agent_authorized_keys"} {
		if !strings.Contains(script, "Write-KeyFile (Join-Path $StateDir '"+f+"')") {
			t.Errorf("%s is not written through Write-KeyFile", f)
		}
	}
	if !strings.Contains(script, "$certPath = Join-Path $StateDir 'agent_host_key-cert.pub'") ||
		!strings.Contains(script, "Write-KeyFile $certPath ") {
		t.Error("the certificate is not written through Write-KeyFile")
	}
}

// Windows gained the two scopes Linux already had. The SYSTEM install is the
// rescue path -- reachable before anyone logs in; the user install is the
// comfortable one, with a profile, a PATH and per-user tools such as winget.
// Both are meant to coexist on one machine, which is the constraint most of
// these assertions are really about.
func TestPowerShellSupportsBothScopes(t *testing.T) {
	script := withoutComments(powershellInstaller(t))

	if !strings.Contains(script, "[ValidateSet('system', 'user')]") {
		t.Fatal("install.ps1 takes no -Scope")
	}

	// Scope follows elevation, and nothing else. An earlier version also
	// consulted which manifests existed and produced a dead end: unelevated on
	// a machine with a system install resolved to system and then refused
	// itself.
	if !strings.Contains(script, "if ($elevated) { $Scope = 'system' } else { $Scope = 'user' }") {
		t.Error("scope no longer follows elevation directly; check it cannot resolve to a scope it then refuses")
	}
	if !strings.Contains(script, "-Scope user to install for yourself") {
		t.Error("a system install without elevation does not point at the user scope")
	}

	// Coexistence: separate directories and, crucially, separate task names.
	// Scheduled tasks share one namespace across the machine, so the same name
	// would mean the second install silently replaced the first.
	for _, want := range []string{
		"$UserInstallDir   = Join-Path $env:LOCALAPPDATA 'multiSSH'",
		`$TaskName   = "multiSSH agent ($env:USERNAME)"`,
		"$TaskName   = 'multiSSH agent'",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("install.ps1 is missing %q", want)
		}
	}

	// A user-scope task must run as the user, at logon, without demanding
	// rights the user does not have. The system scope is a service now and has
	// no task principal at all.
	for _, want := range []string{
		"-AtLogOn -User $me",
		"-LogonType Interactive -RunLevel Limited",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("install.ps1 is missing the task principal detail %q", want)
		}
	}
	// Start-Agent must not register a task for the system scope -- that is a
	// service now. Checked against that function alone: the one-shot restart
	// task legitimately runs as SYSTEM, and asserting over the whole script
	// made a correct change look like a regression.
	starter := section(t, script, `^function Set-AgentDefinition\(\$argline\) \{`, `^\}`) +
		section(t, script, `^function Start-Agent\(\$argline\) \{`, `^\}`)
	if strings.Contains(starter, "-LogonType ServiceAccount") {
		t.Error("Start-Agent still registers a scheduled task for the system scope; it installs a service now")
	}
	if !strings.Contains(starter, "New-Service -Name $ServiceName") {
		t.Error("Start-Agent does not create the service for the system scope")
	}

	// icacls hands the directory to SYSTEM and Administrators, which is wrong
	// for a user install and would fail without elevation anyway. Checked on
	// the script with its comments intact, and by looking for an enclosing
	// block that is still open at that point rather than merely one somewhere
	// above.
	full := powershellInstaller(t)
	at := strings.Index(full, "icacls $StateDir")
	if at < 0 {
		t.Fatal("icacls is gone; the system state directory is no longer locked down")
	}
	before := full[:at]
	guard := strings.LastIndex(before, "if ($Scope -eq 'system') {")
	if guard < 0 || strings.Contains(before[guard:], "\n}") {
		t.Error("icacls is not inside an `if ($Scope -eq 'system')` block")
	}

	// The manifest has to record which scope it belongs to, or update and
	// uninstall would work on the wrong paths.
	if !strings.Contains(script, "scope     = $Scope") {
		t.Error("the manifest records a hardcoded scope")
	}
}

// Two agents on one machine can both ask the proxy for a friendly name, but
// only one can hold it; the loser is reachable under its canonical name alone.
// That is correct behaviour and quietly baffling, so the second install steers
// its suggested name away from the first.
func TestPowerShellSuggestsANonCollidingName(t *testing.T) {
	script := withoutComments(powershellInstaller(t))

	if !strings.Contains(script, `$default = "$default-$Scope"`) {
		t.Error("the suggested name does not avoid the other scope's")
	}
	// The other scope's task, not its manifest: a system install's state
	// directory is locked to SYSTEM and Administrators, so an unelevated shell
	// cannot see it to know it is there.
	if !strings.Contains(script, "Get-ScheduledTask -TaskName $otherTask") {
		t.Error("the other scope is detected by something other than its scheduled task; a system state directory is unreadable to an unelevated user")
	}
	if strings.Contains(script, "Test-Path $systemManifest") {
		t.Error("the other scope is detected by its manifest, which an unelevated shell cannot read")
	}
}

// Regression. The updater matched any indented line containing a dot, which
// swept up prose from the CONNECT section and solemnly set about updating a
// machine called "you." -- the sentence had ended in a full stop.
func TestUpdateScriptParsesOnlyTheOnlineSection(t *testing.T) {
	if _, err := exec.LookPath("awk"); err != nil {
		t.Skip("no awk")
	}
	script, err := os.ReadFile("../../deploy/update-agents.sh")
	if err != nil {
		t.Skipf("no update-agents.sh: %v", err)
	}
	prog := section(t, string(script), `^    listing \| awk '`, `}'`)
	prog = strings.TrimPrefix(prog, "    listing | awk '")
	prog = strings.TrimSuffix(prog, "'")

	listing := `
 multiSSH proxy

 ONLINE (2)

   workstation      workstation.nth7qgghi7j7      linux    v2 OUTDATED
       host key  SHA256:/XmRlLQzuatMnjzd87t4qacwiU+MNBNBwdkce60vTz4
   laptop           laptop.eceqxx2be7uw           windows  v2 current
       host key  SHA256:5UuBiRDBot0w6K7hUdVKe+zL/OZXtJsuJFuXGvtpxLE
   nixbuild         nixbuild.abcdefghijkl         linux    v2 current(nix, 0123456789ab)  password "a.b"
       host key  SHA256:5UuBiRDBot0w6K7hUdVKe+zL/OZXtJsuJFuXGvtpxLE

 NOT CONNECTED (1)

     gone.5kfv27ccikum  last seen 27m ago

 CONNECT

   ssh -J me@proxy.example.net:2022 workstation
   to find others: ssh -p 2022 me@proxy.example.net find <term>, or config for ~/.ssh/config

   paste the host key above into it and ssh checks it for you.
   The same fingerprint is the handle for -revoke.
`
	cmd := exec.Command("awk", prog)
	cmd.Stdin = strings.NewReader(listing)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("awk: %v", err)
	}

	got := strings.Fields(strings.TrimSpace(string(out)))
	want := []string{
		"workstation.nth7qgghi7j7", "linux", "OUTDATED",
		"laptop.eceqxx2be7uw", "windows", "current",
		// Matched by revision only: no state the script knows, so it is
		// swept and its state proves nothing.
		"nixbuild.abcdefghijkl", "linux",
	}
	if len(got) != len(want) {
		t.Fatalf("parsed %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("field %d = %q, want %q", i, got[i], want[i])
		}
	}
	if strings.Contains(string(out), "you.") {
		t.Error("prose from the CONNECT section was parsed as a target")
	}
	if strings.Contains(string(out), "gone.") {
		t.Error("a disconnected target was listed for update; it cannot be reached")
	}
}

// The user-scope agent used to open a console window on the desktop, and
// closing it killed the agent. A GUI-subsystem binary allocates no console --
// which leaves nowhere for logs to go, so the installer must pass -log.
func TestWindowsAgentIsBuiltWithoutAConsole(t *testing.T) {
	body, err := os.ReadFile("../../deploy/build.sh")
	if err != nil {
		t.Skipf("no build.sh: %v", err)
	}
	if !strings.Contains(string(body), "-H windowsgui") {
		t.Error("the Windows agent is not linked as a GUI binary; it will open a console window a user can close")
	}
	if !strings.Contains(withoutComments(powershellInstaller(t)), "-log `\"$logPath`\"") {
		t.Error("install.ps1 does not pass -log; a GUI binary has no stderr and its logs would go nowhere")
	}
}

// A machine-wide install is a real service now. The scheduled task remains
// correct for a user install, which cannot create services at all.
func TestPowerShellInstallsAServiceForTheSystemScope(t *testing.T) {
	script := withoutComments(powershellInstaller(t))

	if !strings.Contains(script, "New-Service -Name $ServiceName") {
		t.Error("the system scope does not create a service")
	}
	if !strings.Contains(script, "sc.exe failure $ServiceName") {
		t.Error("the service has no restart-on-failure configured")
	}
	// Remove-Service is PowerShell 6+, and this may be Windows PowerShell 5.1.
	if strings.Contains(script, "Remove-Service") {
		t.Error("Remove-Service is used, which does not exist in Windows PowerShell 5.1")
	}
	// The user scope must still use a task.
	if !strings.Contains(script, "Register-ScheduledTask") {
		t.Error("the user scope no longer registers a scheduled task")
	}
}

// The landing page exists so a long, exact command can be copied rather than
// retyped onto a machine that has no convenient way to receive text.
func TestLandingPageOffersTheInstallCommands(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "linux-amd64"), []byte("b"), 0o755); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	serveLanding(newDistributor(dir), "https://multissh.example.com/", "px.example.com -p 2022", true)(
		rec, httptest.NewRequest("GET", "/", nil))

	body := rec.Body.String()
	for _, want := range []string{
		"curl -fsSL https://multissh.example.com/install.sh | sudo sh",
		"irm https://multissh.example.com/install.ps1",
		"ssh px.example.com -p 2022",
		"navigator.clipboard.writeText",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page does not offer %q", want)
		}
	}
	// The trailing slash on the base URL must not survive into the commands.
	if strings.Contains(body, "example.com//") {
		t.Error("a doubled slash reached the install command")
	}

	// Anything but / is not the landing page; /healthz and /install.sh share
	// this mux and must not be swallowed.
	rec404 := httptest.NewRecorder()
	serveLanding(newDistributor(dir), "https://x", "", true)(rec404, httptest.NewRequest("GET", "/nope", nil))
	if rec404.Code != 404 {
		t.Errorf("an unknown path returned %d, not 404", rec404.Code)
	}
}

// A machine installed before the system scope became a service is running a
// scheduled task. An uninstaller that only knew about services would remove
// the binary and leave the task behind, scheduled, pointing at a file that no
// longer exists.
func TestPowerShellUninstallAlsoRemovesALegacyTask(t *testing.T) {
	script := withoutComments(powershellInstaller(t))
	remove := section(t, script, `^function Remove-AgentTask \{`, `^\}`)

	if !strings.Contains(remove, "sc.exe delete $ServiceName") {
		t.Error("uninstall does not remove the service")
	}
	// Unconditional: outside the system-scope branch, so it runs either way.
	if !strings.Contains(remove, "Unregister-ScheduledTask") {
		t.Error("uninstall does not remove the scheduled task")
	}
	idx := strings.Index(remove, "Unregister-ScheduledTask")
	closing := strings.Index(remove, "\n    }")
	if closing >= 0 && idx < closing {
		t.Error("the task removal is inside the system-scope branch; a legacy task would survive an uninstall")
	}
}

// Regression. Unregistering a scheduled task removes the definition but does
// not stop an instance already running. Uninstall unregistered first and then
// asked Task Scheduler to stop a task it no longer knew about, so the agent
// kept running with its keys deleted underneath it -- absent from
// Get-ScheduledTask, still connected to the proxy, still listed online, and
// unable to serve a session.
func TestPowerShellUninstallKillsTheRunningAgent(t *testing.T) {
	script := withoutComments(powershellInstaller(t))
	body := section(t, script, `^if \(\$Uninstall\) \{`, `^\}`)

	if !strings.Contains(body, "$running = @(Find-AgentProcesses $m.binary)") {
		t.Fatal("uninstall does not locate the running agent process")
	}
	if !strings.Contains(body, "Stop-Process -Force") {
		t.Error("uninstall never kills the running agent")
	}
	// Captured before the binary is renamed, or it can no longer be matched.
	find := strings.Index(body, "Find-AgentProcesses")
	move := strings.Index(body, "Move-Item -Force $m.binary")
	kill := strings.Index(body, "Stop-Process -Force")
	if find > move {
		t.Error("the running process is looked up after the binary is renamed aside")
	}
	if kill < move {
		t.Error("the agent is killed before the files are removed; an uninstall over the tunnel would not finish")
	}

	// Matched by path so that uninstalling one scope leaves the other running.
	if !strings.Contains(script, "$_.Path -eq $binary") {
		t.Error("agent processes are matched by name alone; uninstalling one scope would kill the other")
	}
}

// Regression. Linking the Windows agent as a GUI binary -- so it never opens a
// console window a user could close -- broke reading its output: PowerShell
// only waits for and captures console applications, so `& $Binary -show-keys`
// returned immediately with nothing, and the install failed at enrolment with
// "the agent could not generate its keys".
func TestPowerShellRunsTheAgentThroughStartProcess(t *testing.T) {
	script := withoutComments(powershellInstaller(t))

	if strings.Contains(script, "& $Binary -show-keys") {
		t.Error("the agent is invoked with & , which neither waits for nor captures a GUI-subsystem binary")
	}
	if !strings.Contains(script, "Start-Process -FilePath $Binary") {
		t.Error("the agent is not run through Start-Process")
	}
	for _, want := range []string{"-Wait -PassThru", "-RedirectStandardOutput $out"} {
		if !strings.Contains(script, want) {
			t.Errorf("Invoke-Agent is missing %q", want)
		}
	}

	// Windows PowerShell does not quote array elements, and these paths live
	// under a user profile -- "C:\Users\Firstname Lastname\..." would arrive
	// as two arguments.
	if !strings.Contains(script, `'-show-keys -host-key "{0}"' -f $hostPath`) {
		t.Error("the agent's arguments are not explicitly quoted; a user profile path containing a space would be split")
	}
}

// Invoke-WebRequest draws a progress bar unless told not to, and over a
// pseudo-terminal that is thousands of lines of redrawn counters -- which is
// exactly what an update driven over the tunnel sees, burying whatever the
// installer had to say. It also makes the download much slower.
func TestPowerShellSilencesTheProgressBar(t *testing.T) {
	script := withoutComments(powershellInstaller(t))
	if !strings.Contains(script, "$ProgressPreference = 'SilentlyContinue'") {
		t.Error("install.ps1 does not silence the progress bar")
	}
	// Before the first download, or it does nothing.
	pref := strings.Index(script, "$ProgressPreference")
	dl := strings.Index(script, "Invoke-WebRequest")
	if pref < 0 || dl < 0 || pref > dl {
		t.Error("the progress preference is set after the first web request")
	}
}

// Regression. Run from a terminal, ssh with no command allocates a
// pseudo-terminal and puts the *local* terminal into raw mode. The sweep hung
// on its very first step, and Ctrl-C did not stop it -- in raw mode the
// interrupt goes to the far end as a byte rather than becoming a signal
// locally -- so the only way out was to close the window. It ran perfectly
// when invoked without a terminal, which is why it looked fine here and broken
// for the person using it.
func TestUpdateScriptNeverAllocatesATerminal(t *testing.T) {
	body, err := os.ReadFile("../../deploy/update-agents.sh")
	if err != nil {
		t.Skipf("no update-agents.sh: %v", err)
	}
	script := string(body)

	opts := section(t, script, `^SSHOPTS=`, `"$`)
	for _, want := range []string{"-T", "-n"} {
		if !strings.Contains(opts, want+" ") {
			t.Errorf("SSHOPTS lacks %s, so ssh will take over the terminal when run interactively", want)
		}
	}
	if !strings.Contains(opts, "BatchMode=yes") {
		t.Error("SSHOPTS lacks BatchMode; a prompt would hang the sweep")
	}
	// Every ssh must go through SSHOPTS rather than rolling its own options.
	for _, line := range strings.Split(script, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || !strings.Contains(trimmed, "$SSH ") {
			continue
		}
		if !strings.Contains(trimmed, "$SSHOPTS") {
			t.Errorf("an ssh call bypasses SSHOPTS: %s", trimmed)
		}
	}
}

// The agent is not code signed, and Windows blocks what it cannot attribute to
// a publisher. A fresh install survived that; every update wrote a new
// unrecognised file, downloaded from the internet and tagged as such, and the
// machine stopped coming back -- reported only as scheduled task result
// 0x800704C7, which says nothing about why.
func TestPowerShellUnblocksTheDownloadedBinary(t *testing.T) {
	script := withoutComments(powershellInstaller(t))

	if !strings.Contains(script, "Unblock-File -Path $Binary") {
		t.Error("the downloaded binary keeps its Mark of the Web, which is what turns 'unknown publisher' into 'blocked'")
	}
	// After the swap, not before: unblocking the temporary file would be undone
	// by the rename.
	unblock := strings.Index(script, "Unblock-File -Path $Binary")
	move := strings.Index(script, "Move-Item -Force $new $Binary")
	if move < 0 || unblock < move {
		t.Error("the binary is unblocked before it is moved into place")
	}

	if !strings.Contains(script, "VerifiedAndReputablePolicyState") {
		t.Error("Smart App Control is never checked, so being blocked by it looks like an unexplained failure")
	}
	if !strings.Contains(script, "0x800704C7") {
		t.Error("the warning does not name the error code the failure actually shows up as")
	}
}

// Regression. The restart could not be done from inside the update, because
// the update runs in a session hosted by the very process being restarted:
// stopping the agent destroys the pseudo-console the script is attached to and
// takes the script with it -- after the binary is swapped and before anything
// is started again. Both Windows machines ended up installed, registered and
// not running that way.
func TestPowerShellRestartsFromOutsideTheSession(t *testing.T) {
	script := withoutComments(powershellInstaller(t))
	restart := section(t, script, `^function Restart-Agent\(\$argline, \$running\) \{`, `^\}`)

	// Never a stop followed by a start in the same breath: the stop takes
	// this script with it and nothing performs the start.
	if strings.Contains(restart, "Stop-Agent") {
		t.Error("Restart-Agent stops the agent inline, which kills the script that would start it again")
	}
	// Scheduling is tried first...
	if !strings.Contains(restart, "Try-ScheduleRestart") {
		t.Error("Restart-Agent does not try to hand the restart to Task Scheduler")
	}
	// ...and cannot be relied on, because registering a task from inside the
	// agent's own session is refused with 0x80070005 on some machines.
	if !strings.Contains(restart, "Stop-Process -Force") {
		t.Error("there is no fallback for when the restart cannot be scheduled")
	}

	sched := section(t, script, `^function Try-ScheduleRestart \{`, `^\}`)
	command := section(t, script, `^function Get-RestartArguments \{`, `^\}`)
	if !strings.Contains(sched, "Get-RestartArguments") || !strings.Contains(command, "-EncodedCommand $enc") {
		t.Error("the scheduled command is not encoded, so quoting decides whether it runs")
	}
	if !strings.Contains(sched, "catch") {
		t.Error("a failure to register the task is not caught, so the fallback never runs")
	}

	// And the other half: a -StartOnly mode for the task to invoke, which does
	// the stop and start and then removes itself.
	if !strings.Contains(script, "if ($StartOnly) {") {
		t.Error("there is no -StartOnly mode for the scheduled task to call")
	}
	only := section(t, script, `^if \(\$StartOnly\) \{`, `^\}`)
	for _, want := range []string{"Stop-Agent", "Start-Agent $m.args", "Unregister-ScheduledTask"} {
		if !strings.Contains(only, want) {
			t.Errorf("-StartOnly is missing %q", want)
		}
	}
}

// Regression. An update whose restart did not take leaves the outgoing binary
// at .prev *and still running*, because it was renamed there and never
// replaced. Windows refuses to delete or overwrite a running image, so every
// later update failed at the swap -- and the failure was inside the step that
// is supposed to be the safe one.
func TestPowerShellSwapSurvivesALockedPreviousBinary(t *testing.T) {
	body := section(t, withoutComments(powershellInstaller(t)),
		`^function Download-Binary \{`, `^\}`)

	if strings.Contains(body, `Remove-Item -Force "$Binary.prev"`) {
		t.Error("the swap still tries to delete the previous binary, which fails when it is a running image")
	}
	if !strings.Contains(body, `Move-Item -Force "$Binary.prev" $parked`) {
		t.Error("a previous binary in the way is not moved aside; renaming is the only thing Windows allows on a running image")
	}
	// The parked copies have to be cleaned up eventually, or they accumulate.
	if !strings.Contains(body, "multissh-agent.exe.prev.*") {
		t.Error("parked binaries are never cleaned up")
	}
}

// An installed agent and the local login keys own the signed update.
func TestPowerShellRequestsSignedUpdate(t *testing.T) {
	script := withoutComments(powershellInstaller(t))
	body := section(t, script, `^if \(\$Update -or \(`, `^\}`)
	for _, want := range []string{"Invoke-Agent '-check-update'", "$result.Code -ne 0", "exit 0"} {
		if !strings.Contains(body, want) {
			t.Errorf("signed update path is missing %q", want)
		}
	}
	for _, unwanted := range []string{"Invoke-WebRequest", "Download-Binary", "Restart-Agent", "manage.ps1"} {
		if strings.Contains(body, unwanted) {
			t.Errorf("signed update path uses %q", unwanted)
		}
	}
	if strings.Contains(script, "MULTISSH_NO_REFETCH") {
		t.Error("installer still supports fetching and executing a proxy-provided update")
	}
}

// The macOS installer had never been run. Two of its faults would have stopped
// either install path dead, and both are the sort that produce a plist launchd
// accepts and an agent that does not work.
func TestMacInstallerHandlesBothDomainsAndSpaces(t *testing.T) {
	script := installerSource(t)

	// A system install is a LaunchDaemon in /Library and needs root; a user
	// install is a LaunchAgent in the user's own Library and needs nothing.
	// Everything darwin used the daemon path regardless of scope, so an
	// install without sudo tried to write to /Library/LaunchDaemons.
	for _, want := range []string{
		"PLIST=/Library/LaunchDaemons/net.multissh.agent.plist",
		`PLIST="$HOME/Library/LaunchAgents/net.multissh.agent.plist"`,
		`LAUNCH_DOMAIN="gui/$(id -u)"`,
		`launchctl bootstrap "$LAUNCH_DOMAIN" "$PLIST"`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("install.sh is missing %q", want)
		}
	}
	if strings.Contains(script, "launchctl bootout system/net.multissh.agent") {
		t.Error("the system launchd domain is still hardcoded; a user install would try to stop a daemon it does not own")
	}

	// Choosing PLIST by scope is worth nothing if something later overwrites
	// it, which is exactly what happened: the unit-writing branch reassigned it
	// to the daemon path, so a user install enrolled and then died writing to
	// /Library/LaunchDaemons. Assert the daemon path is named once, where the
	// scope is decided, and nowhere else.
	if n := strings.Count(script, "PLIST=/Library/LaunchDaemons"); n != 1 {
		t.Errorf("the LaunchDaemon path is assigned to PLIST %d times, want 1: a later assignment silently undoes the scope split", n)
	}

	// M8. PLIST/LAUNCH_DOMAIN follow SCOPE, and the manifest can change SCOPE.
	// If they are derived before the manifest is read and never again, an
	// uninstall run without sudo against a system install boots out the wrong
	// domain and deletes the wrong plist, leaving a root daemon running with
	// its keys gone. The derivation must be a function called after the
	// manifest has been sourced.
	setIdx := strings.Index(script, "set_launchd_paths\n") // the call, not the definition
	srcIdx := strings.Index(script, `. "$MANIFEST"`)
	if setIdx < 0 || srcIdx < 0 {
		t.Error("launchd paths are not (re)derived after the manifest is sourced")
	} else if setIdx < srcIdx {
		t.Error("set_launchd_paths runs before the manifest can change SCOPE; the paths would be stale on uninstall")
	}

	// A user-scope Linux agent is gone the moment the user logs out unless the
	// user manager lingers -- absent for precisely the state this tool exists
	// to reach.
	if !strings.Contains(script, "enable-linger") {
		t.Error("a user-scope Linux install neither enables lingering nor mentions it; the agent would not survive logout")
	}

	// The default macOS state directory contains a space. Splitting the
	// argument string on whitespace turned that path into two arguments.
	if strings.Contains(script, "for a in $ARGS") {
		t.Error("plist arguments are still word-split; the default macOS state path contains a space")
	}
	if !strings.Contains(script, "agent_args() {") {
		t.Error("there is no argument list; a single string cannot carry a path with a space")
	}
	if !strings.Contains(script, "xml_escape") {
		t.Error("plist values are not XML-escaped")
	}
	if !strings.Contains(script, "StandardErrorPath") {
		t.Error("the plist sends the agent's output nowhere, so a macOS failure would be silent")
	}
}

// M7. The new system state directory must be locked down before it gets any
// files. Preserve ownership and ACL replacement checks for that directory.
func TestPowerShellReplacesTheStateDirAcl(t *testing.T) {
	script := powershellInstaller(t)
	for _, want := range []string{
		"takeown /F $StateDir /A",
		"icacls $StateDir /reset",
		"/grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'",
		"/inheritance:r",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("install.ps1 state-dir lockdown is missing %q", want)
		}
	}
	// The old additive form must be gone: a bare /grant (no :r) reintroduces
	// the hole.
	if strings.Contains(script, "/grant ") {
		t.Error("install.ps1 still uses an additive /grant; a pre-creator keeps write access")
	}
}

// update-agents.sh pushes the binary over sftp for POSIX targets and installs
// it with MULTISSH_UPDATE_FROM. Windows requests a local signed check.
func TestUpdateAgentsPushesRatherThanFetches(t *testing.T) {
	data, err := os.ReadFile("../../deploy/update-agents.sh")
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	for _, want := range []string{"detect_osarch", "push_files", "MULTISSH_UPDATE_FROM=", "$SFTP"} {
		if !strings.Contains(s, want) {
			t.Errorf("update-agents.sh is missing %q; the trusted push path is incomplete", want)
		}
	}
	// The installer must be pushed and run alongside the binary. Delegating to
	// the target's saved manage.sh made the update only as capable as the copy
	// frozen there at install time: an agent installed before this path existed
	// ignores the pushed binary, falls back to a proxy download, and checks it
	// against its install-time hash -- which cannot match a later build.
	for _, want := range []string{"$INSTALLER", "MULTISSH_INSTALLER"} {
		if !strings.Contains(s, want) {
			t.Errorf("update-agents.sh is missing %q; the pushed update still depends on whatever the target already had", want)
		}
	}
	if strings.Contains(s, `sh "$d/manage.sh" --update`) {
		t.Error("the pushed update still runs the target's saved manage.sh, so it inherits that copy's age")
	}
	windows := section(t, s, "^WINDOWS_UPDATE=", "^exit 0'")
	if !strings.Contains(windows, `"-check-update"`) {
		t.Error("the Windows sweep does not request a signed check")
	}
	if strings.Contains(windows, "manage.ps1") || strings.Contains(windows, "Invoke-WebRequest") {
		t.Error("the Windows sweep can still execute a proxy-served installer")
	}
	// The binary must move over sftp (a raw channel), never through the exec
	// PTY, which would corrupt the bytes.
	if !strings.Contains(s, "no PTY to corrupt") {
		t.Error("the rationale for sftp over exec is gone; a refactor may have reintroduced PTY transfer")
	}
}
