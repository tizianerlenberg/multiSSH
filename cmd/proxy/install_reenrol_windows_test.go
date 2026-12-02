package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"
)

// These tests install the real agent for real: the service multissh-agent, the
// scheduled tasks, %ProgramFiles%\multiSSH and %ProgramData%\multiSSH. They are
// for a disposable machine with administrator rights, such as a CI runner, and
// refuse to start where any of that already exists.
type winHarness struct {
	t                          *testing.T
	scope, dir                 string
	install, state, bin        string
	dist, users                string
	taskName, restartTask      string
	server                     *httptest.Server
	enroller                   *enroller
	base                       []byte
	build, proxies             string
	env                        []string
	caKey                      ssh.PublicKey
	restartRecord, installPath string

	// The certificates agents signed in to the proxy with, the last one for each
	// address, and the one the previous agent had.
	mu        sync.Mutex
	presented map[string][]byte
	lastCert  []byte
}

// serveAgent is the proxy's end of an agent's connection, as far as signing in.
func (h *winHarness) serveAgent(cfg ssh.ServerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		cfg := cfg
		cfg.PublicKeyCallback = func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			return &ssh.Permissions{Extensions: map[string]string{"key": string(key.Marshal())}}, nil
		}
		conn, chans, reqs, err := ssh.NewServerConn(websocket.NetConn(context.Background(), c, websocket.MessageBinary), &cfg)
		if err != nil {
			return
		}
		// Only now has the agent proven that it holds the key, too.
		h.mu.Lock()
		h.presented[r.URL.Path] = []byte(conn.Permissions.Extensions["key"])
		h.mu.Unlock()
		go ssh.DiscardRequests(reqs)
		for nc := range chans {
			nc.Reject(ssh.Prohibited, "fixture")
		}
	}
}

// checkCertificate asserts that the agent signed in with the certificate on
// disk, and that this is not the one the agent before it had.
func (h *winHarness) checkCertificate(fresh bool) {
	h.t.Helper()
	data, err := os.ReadFile(filepath.Join(h.state, "agent_host_key-cert.pub"))
	if err != nil {
		h.t.Fatal(err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(data)
	if err != nil {
		h.t.Fatal(err)
	}
	cert, ok := pub.(*ssh.Certificate)
	if !ok {
		h.t.Fatalf("not a certificate: %s", data)
	}
	if fresh && bytes.Equal(h.lastCert, cert.Marshal()) {
		h.t.Error("the certificate on disk is still the old one")
	}
	h.lastCert = cert.Marshal()
	u, err := url.Parse(h.proxies)
	if err != nil {
		h.t.Fatal(err)
	}
	var got []byte
	for deadline := time.Now().Add(time.Minute); !bytes.Equal(got, h.lastCert); time.Sleep(200 * time.Millisecond) {
		h.mu.Lock()
		got = h.presented[u.Path]
		h.mu.Unlock()
		if time.Now().After(deadline) {
			h.t.Fatalf("the agent did not sign in at %s with the certificate on disk (signed in: %v)", u.Path, got != nil)
		}
	}
}

func waitFor(t *testing.T, what string, limit time.Duration, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(limit); !ok(); time.Sleep(200 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out: %s", what)
		}
	}
}

func powershell(t *testing.T, command string) string {
	t.Helper()
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command)
	cmd.Env = append(os.Environ(), "PSModulePath=")
	cmd.WaitDelay = 10 * time.Second
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Logf("%s: %v\n%s", command, err, out)
	}
	return strings.TrimSpace(string(out))
}

func newWinHarness(t *testing.T, scope string) *winHarness {
	t.Helper()
	if os.Getenv("MULTISSH_TEST_WINDOWS_INSTALL") != "1" {
		t.Skip("MULTISSH_TEST_WINDOWS_INSTALL is not set")
	}
	// The runner's %TEMP% has a short name in it; the worker is started under
	// the long one.
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := &winHarness{t: t, scope: scope, dir: dir, dist: filepath.Join(dir, "dist"),
		users: filepath.Join(dir, "users"), restartRecord: filepath.Join(dir, "record"),
		installPath: filepath.Join(dir, "install.ps1"), env: append(os.Environ(), "PSModulePath=")}
	if scope == "system" {
		h.install = filepath.Join(os.Getenv("ProgramFiles"), "multiSSH")
		h.state = filepath.Join(os.Getenv("ProgramData"), "multiSSH")
		h.taskName, h.restartTask = "multiSSH agent", "multiSSH agent restart"
	} else {
		h.install = filepath.Join(dir, "local", "multiSSH")
		h.state = filepath.Join(h.install, "state")
		h.env = append(h.env, "LOCALAPPDATA="+filepath.Join(dir, "local"))
		user := os.Getenv("USERNAME")
		h.taskName, h.restartTask = "multiSSH agent ("+user+")", "multiSSH agent restart ("+user+")"
	}
	h.bin = filepath.Join(h.install, "multissh-agent.exe")
	for _, path := range []string{h.install, h.state} {
		if _, err := os.Lstat(path); err == nil {
			t.Fatalf("refusing to touch an existing %s", path)
		}
	}
	if h.serviceArgs() != "" || h.hasTask(h.taskName) {
		t.Fatal("refusing to touch an existing agent")
	}
	if err := os.Mkdir(h.dist, 0o755); err != nil {
		t.Fatal(err)
	}

	agent := filepath.Join(dir, "agent.exe")
	if out, err := exec.Command("go", "build", "-ldflags", "-s -w -H windowsgui", "-o", agent, "../agent").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	if h.base, err = os.ReadFile(agent); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.users, ssh.MarshalAuthorizedKey(newTestKey(t).PublicKey()), 0o644); err != nil {
		t.Fatal(err)
	}
	revoked, err := openRevocations(filepath.Join(dir, "revoked_keys"))
	if err != nil {
		t.Fatal(err)
	}
	pw, err := newPassword("fixture", "fixture", 0)
	if err != nil {
		t.Fatal(err)
	}
	ca := newTestKey(t)
	h.caKey = ca.PublicKey()
	h.enroller = &enroller{ca: ca, usersFile: h.users, limit: newLimiter(time.Minute, 1000), revoked: revoked}
	h.enroller.passwords.Store(&[]password{pw})
	mux := http.NewServeMux()
	mux.HandleFunc("/enroll", h.enroller.handle)
	mux.HandleFunc("/dist/", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, filepath.Join(h.dist, "windows-amd64"))
	})
	mux.HandleFunc("/install.ps1", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, h.installPath)
	})
	hostKey := newTestKey(t)
	hostCert := &ssh.Certificate{Key: hostKey.PublicKey(), CertType: ssh.HostCert, ValidBefore: ssh.CertTimeInfinity}
	if err := hostCert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewCertSigner(hostCert, hostKey)
	if err != nil {
		t.Fatal(err)
	}
	var cfg ssh.ServerConfig
	cfg.AddHostKey(hostSigner)
	h.presented = make(map[string][]byte)
	mux.HandleFunc("/agent/", h.serveAgent(cfg))
	h.server = httptest.NewServer(mux)
	t.Cleanup(h.server.Close)
	t.Cleanup(h.cleanup)
	h.publish("first")
	return h
}

// cleanup does not rely on what is under test, and kills nothing but agents of
// this install.
func (h *winHarness) cleanup() {
	h.t.Helper()
	if h.t.Failed() {
		log, _ := os.ReadFile(filepath.Join(h.state, "agent.log"))
		h.t.Logf("service %q, tasks %s\nprocesses %+v\nagent.log:\n%s", h.serviceArgs(),
			powershell(h.t, "Get-ScheduledTask -TaskName 'multiSSH*' | Get-ScheduledTaskInfo | Out-String"), h.processes(), log)
	}
	powershell(h.t, fmt.Sprintf("foreach ($n in '%s', '%s') { Unregister-ScheduledTask -TaskName $n -Confirm:$false -ErrorAction SilentlyContinue }; exit 0", h.restartTask, h.taskName))
	if h.scope == "system" {
		exec.Command("sc.exe", "stop", "multissh-agent").Run()
		exec.Command("sc.exe", "delete", "multissh-agent").Run()
	}
	for deadline := time.Now().Add(30 * time.Second); len(h.processes()) > 0 && time.Now().Before(deadline); {
		for _, p := range h.processes() {
			exec.Command("taskkill.exe", "/F", "/PID", fmt.Sprint(p.ProcessId)).Run()
		}
		time.Sleep(200 * time.Millisecond)
	}
	exec.Command("cmd.exe", "/c", "rmdir", h.state).Run() // a junction, if it is one
	os.RemoveAll(h.state)
	os.RemoveAll(h.install)
}

// publish puts a build on the proxy, and with it new arguments for the agent.
func (h *winHarness) publish(build string) {
	h.t.Helper()
	h.build, h.proxies = build, "ws"+strings.TrimPrefix(h.server.URL, "http")+"/agent/"+build
	image := append(bytes.Clone(h.base), build...)
	if err := os.WriteFile(filepath.Join(h.dist, "windows-amd64"), image, 0o755); err != nil {
		h.t.Fatal(err)
	}
	h.render("")
}

// render writes the installer, with definitions replaced by those in override.
func (h *winHarness) render(override string) {
	h.t.Helper()
	script := installPowerShell(newDistributor(h.dist), h.caKey, h.server.URL, []string{h.proxies}, true)
	const scope = "# ------------------------------------------------------------- scope"
	functions, body, ok := strings.Cut(script, scope)
	if !ok {
		h.t.Fatal("installer scope section missing")
	}
	if err := os.WriteFile(h.installPath, []byte(functions+override+"\n"+scope+body), 0o644); err != nil {
		h.t.Fatal(err)
	}
}

func (h *winHarness) snapshotCommand() string {
	return fmt.Sprintf(`foreach ($f in '%s', '%s\manifest.json', '%s\agent_host_key', '%s\agent_host_key-cert.pub', '%s\proxy_ca.pub', '%s\agent_authorized_keys', '%s\manage.ps1') { (Get-FileHash -LiteralPath $f).Hash }
(Get-CimInstance Win32_Service -Filter "Name = 'multissh-agent'").PathName
Get-ScheduledTask -TaskName '%s' -ErrorAction SilentlyContinue | ForEach-Object { $_.Actions[0].Arguments }`,
		h.bin, h.state, h.state, h.state, h.state, h.state, h.state, h.taskName)
}

func (h *winHarness) checkOrder() {
	h.t.Helper()
	then, err := os.ReadFile(h.restartRecord)
	if err != nil {
		h.t.Fatalf("no restart was attempted: %v", err)
	}
	clean := func(s string) string { return strings.Join(strings.Fields(s), "\n") }
	if now := powershell(h.t, h.snapshotCommand()); clean(string(then)) != clean(now) {
		h.t.Errorf("something was written after the restart began\nthen: %s\nnow: %s", then, now)
	}
}

func (h *winHarness) run(args ...string) (string, error) {
	h.t.Helper()
	cmd := exec.Command("powershell.exe", append([]string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
		"-File", h.installPath, "-Scope", h.scope, "-Yes"}, args...)...)
	cmd.Env = h.env
	cmd.WaitDelay = 10 * time.Second
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (h *winHarness) mustRun(want string, args ...string) string {
	h.t.Helper()
	out, err := h.run(args...)
	// Host output is wrapped at the console's width.
	flat := strings.Join(strings.Fields(out), " ")
	if err != nil || !strings.Contains(flat, want) {
		h.t.Fatalf("%v: wanted %q, got %v\n%s", args, want, err, out)
	}
	return flat
}

func (h *winHarness) mustRefuse(want string, args ...string) string {
	h.t.Helper()
	out, err := h.run(args...)
	flat := strings.Join(strings.Fields(out), " ")
	if err == nil || !strings.Contains(flat, want) {
		h.t.Fatalf("%v: wanted a refusal with %q, got %v\n%s", args, want, err, out)
	}
	return flat
}

func (h *winHarness) freshInstall() {
	h.t.Helper()
	h.mustRun("installed and running", "-Name", "fixture", "-Password", "fixture")
	h.waitForAgent(nil)
	h.checkCertificate(true)
}

type winProcess struct {
	ProcessId, ParentProcessId  int
	CommandLine, ExecutablePath string
}

// processes lists the agents of this install, under any name of the binary.
func (h *winHarness) processes() []winProcess {
	h.t.Helper()
	out := powershell(h.t, "@(Get-CimInstance Win32_Process -Filter \"Name LIKE 'multissh-agent%'\" | Select-Object ProcessId, ParentProcessId, CommandLine, ExecutablePath) | ConvertTo-Json -Compress")
	if out == "" {
		return nil
	}
	if !strings.HasPrefix(out, "[") {
		out = "[" + out + "]"
	}
	var all, ours []winProcess
	if err := json.Unmarshal([]byte(out), &all); err != nil {
		h.t.Fatalf("%v: %s", err, out)
	}
	for _, p := range all {
		if strings.HasPrefix(strings.ToLower(p.ExecutablePath), strings.ToLower(h.install)) ||
			strings.Contains(strings.ToLower(p.CommandLine), strings.ToLower(h.state)) {
			ours = append(ours, p)
		}
	}
	return ours
}

func (h *winHarness) serviceArgs() string {
	return powershell(h.t, `(Get-CimInstance Win32_Service -Filter "Name = 'multissh-agent'").PathName`)
}

func (h *winHarness) hasTask(name string) bool {
	return powershell(h.t, "if (Get-ScheduledTask -TaskName '"+name+"' -ErrorAction SilentlyContinue) { 'yes' } else { 'no' }") == "yes"
}

// waitForAgent waits until the agent consists of one supervisor and its worker,
// none of them among old, and checks image and arguments of both.
func (h *winHarness) waitForAgent(old []winProcess) []winProcess {
	h.t.Helper()
	var now []winProcess
	ok := func() bool {
		now = h.processes()
		for _, p := range now {
			for _, o := range old {
				if p.ProcessId == o.ProcessId {
					return false
				}
			}
			if !strings.Contains(p.CommandLine, "-proxy "+h.proxies+" ") || !strings.EqualFold(p.ExecutablePath, h.bin) {
				return false
			}
		}
		return len(now) == 2 && (now[0].ParentProcessId == now[1].ProcessId || now[1].ParentProcessId == now[0].ProcessId)
	}
	for deadline := time.Now().Add(3 * time.Minute); !ok(); time.Sleep(time.Second) {
		if time.Now().After(deadline) {
			h.t.Fatalf("no single agent with -proxy %s; was %+v, is %+v", h.proxies, old, now)
		}
	}
	// Still there a while later: not about to be joined by a second one.
	time.Sleep(3 * time.Second)
	if !ok() {
		h.t.Fatalf("the agent did not last: %+v", now)
	}
	image, err := os.ReadFile(h.bin)
	if err != nil || !bytes.HasSuffix(image, []byte(h.build)) {
		h.t.Fatalf("%s is not build %q (%v)", h.bin, h.build, err)
	}
	return now
}

func (h *winHarness) key() string {
	data, err := os.ReadFile(filepath.Join(h.state, "agent_host_key"))
	if err != nil {
		h.t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (h *winHarness) waitForNoTask(name string) {
	h.t.Helper()
	for deadline := time.Now().Add(time.Minute); h.hasTask(name); time.Sleep(time.Second) {
		if time.Now().After(deadline) {
			h.t.Fatalf("leftover scheduled task %q", name)
		}
	}
}

// becomeOldTask turns the install into a system agent from before the service:
// a task as SYSTEM, and no service.
func (h *winHarness) becomeOldTask() []winProcess {
	h.t.Helper()
	args, ok := strings.CutPrefix(h.serviceArgs(), `"`+h.bin+`" `)
	if !ok {
		h.t.Fatalf("service command line %s", h.serviceArgs())
	}
	powershell(h.t, fmt.Sprintf(`Stop-Service multissh-agent; sc.exe delete multissh-agent | Out-Null
$a = New-ScheduledTaskAction -Execute '%s' -Argument '%s'
$p = New-ScheduledTaskPrincipal -UserId SYSTEM -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName '%s' -Action $a -Trigger (New-ScheduledTaskTrigger -AtStartup) -Principal $p | Out-Null
Start-ScheduledTask -TaskName '%s'`, h.bin, args, h.taskName, h.taskName))
	return h.waitForAgent(nil)
}

func mustCommand(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
	return string(out)
}

func junction(t *testing.T, link, target string) {
	t.Helper()
	mustCommand(t, "cmd.exe", "/c", "mklink", "/J", link, target)
}

// victim is a directory that must survive, contents and permissions alike.
type victim struct{ dir, file, acl string }

func newVictim(t *testing.T) victim {
	t.Helper()
	v := victim{dir: filepath.Join(t.TempDir(), "victim")}
	if err := os.MkdirAll(filepath.Join(v.dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	v.file = filepath.Join(v.dir, "sub", "file")
	if err := os.WriteFile(v.file, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	v.acl = mustCommand(t, "icacls.exe", v.dir, "/T")
	return v
}

func (v victim) check(t *testing.T) {
	t.Helper()
	if data, err := os.ReadFile(v.file); err != nil || string(data) != "keep" {
		t.Errorf("the target of a link did not survive: %q, %v", data, err)
	}
	if now := mustCommand(t, "icacls.exe", v.dir, "/T"); now != v.acl {
		t.Errorf("the permissions of a link's target changed from\n%s\nto\n%s", v.acl, now)
	}
}

func (h *winHarness) mustBeGone() {
	h.t.Helper()
	for _, path := range []string{h.state, h.install} {
		if _, err := os.Lstat(path); err == nil {
			h.t.Errorf("%s is still there", path)
		}
	}
	if s := h.serviceArgs(); s != "" {
		h.t.Errorf("the service is still there: %s", s)
	}
	if h.hasTask(h.taskName) || h.hasTask(h.restartTask) {
		h.t.Error("a scheduled task is still there")
	}
	if p := h.processes(); len(p) > 0 {
		h.t.Errorf("still running: %+v", p)
	}
}

// denyScheduling makes the one-shot task fail to register, as it does in some
// sessions, and records what every file and definition was at that moment.
// With detached too, the detached process cannot be created either.
func (h *winHarness) denyScheduling(detached bool) {
	override := fmt.Sprintf("function Try-ScheduleRestart { & { %s } | Set-Content -LiteralPath '%s'; return $false }", h.snapshotCommand(), h.restartRecord)
	if detached {
		override += "\nfunction Try-DetachedRestart { return $false }"
	}
	h.render(override)
}

const reenrolled = "installed; restarting the running agent"

func TestWindowsReenrolService(t *testing.T) {
	h := newWinHarness(t, "system")
	h.freshInstall()
	key := h.key()

	for _, mode := range []string{"scheduled", "detached", "killed"} {
		old := h.processes()
		h.publish("service-" + mode)
		h.render("")
		if mode != "scheduled" {
			h.denyScheduling(mode == "killed")
		}
		out := h.mustRun(reenrolled, "-Reenroll", "-Name", "fixture", "-Password", "fixture")
		if strings.Contains(out, "could not schedule") != (mode == "killed") {
			t.Errorf("%s: unexpected restart path\n%s", mode, out)
		}
		h.waitForAgent(old)
		h.checkCertificate(true)
		if !strings.Contains(h.serviceArgs(), h.proxies) {
			t.Errorf("%s: service command line is %s", mode, h.serviceArgs())
		}
		if mode != "scheduled" {
			h.checkOrder()
		}
		h.waitForNoTask(h.restartTask)
	}
	if h.key() != key {
		t.Error("the host key changed")
	}

	// An agent whose manifest is gone is covered by the state check in this
	// scope: it refuses, and leaves the agent alone.
	old := h.processes()
	if err := os.Remove(filepath.Join(h.state, "manifest.json")); err != nil {
		t.Fatal(err)
	}
	h.mustRefuse("without an install manifest", "-Name", "fixture", "-Password", "fixture")
	if now := h.processes(); len(now) != 2 || now[0] != old[0] || now[1] != old[1] {
		t.Errorf("the refused install touched the agent: %+v, was %+v", now, old)
	}
}

func TestWindowsReenrolMigratesOldTask(t *testing.T) {
	for _, mode := range []string{"scheduled", "detached", "unrestartable"} {
		t.Run(mode, func(t *testing.T) {
			h := newWinHarness(t, "system")
			h.freshInstall()
			old := h.becomeOldTask()

			h.publish("migrated")
			if mode == "unrestartable" {
				// The new service is not running, so nothing is ended. The old
				// task must be gone all the same, or the next boot starts two.
				h.denyScheduling(true)
				h.mustRefuse("could not be restarted and was left alone", "-Reenroll", "-Name", "fixture", "-Password", "fixture")
				if h.hasTask(h.taskName) {
					t.Error("the old task is still registered beside the service")
				}
				if !strings.Contains(h.serviceArgs(), h.proxies) {
					t.Errorf("service command line is %s", h.serviceArgs())
				}
				return
			}
			if mode == "detached" {
				h.denyScheduling(false)
			}
			h.mustRun(reenrolled, "-Reenroll", "-Name", "fixture", "-Password", "fixture")
			h.waitForAgent(old)
			h.checkCertificate(true)
			if h.hasTask(h.taskName) {
				t.Error("the old task is still registered")
			}
			if got := powershell(t, "(Get-Service multissh-agent).Status"); got != "Running" {
				t.Errorf("the service is %s", got)
			}
			h.waitForNoTask(h.restartTask)
		})
	}
}

func TestWindowsReenrolUserTask(t *testing.T) {
	h := newWinHarness(t, "user")
	// Needs the user to be logged on interactively, as they are on a CI runner.
	h.freshInstall()
	key := h.key()

	for _, mode := range []string{"scheduled", "detached", "no manifest"} {
		old := h.processes()
		h.publish("user-" + strings.ReplaceAll(mode, " ", "-"))
		args := []string{"-Reenroll", "-Name", "fixture", "-Password", "fixture"}
		switch mode {
		case "detached":
			h.denyScheduling(false)
		case "no manifest":
			if err := os.Remove(filepath.Join(h.state, "manifest.json")); err != nil {
				t.Fatal(err)
			}
			args = args[1:]
		}
		h.mustRun(reenrolled, args...)
		h.waitForAgent(old)
		h.checkCertificate(true)
		if mode == "detached" {
			h.checkOrder()
		}
		h.waitForNoTask(h.restartTask)
	}
	if h.key() != key {
		t.Error("the host key changed")
	}

	// Task Scheduler does not bring back a task whose process was killed, so
	// without a way to restart it the agent is left running, and that is said.
	old := h.processes()
	h.publish("user-unrestartable")
	h.denyScheduling(true)
	h.mustRefuse("could not be restarted and was left alone", "-Reenroll", "-Name", "fixture", "-Password", "fixture")
	time.Sleep(3 * time.Second)
	if now := h.processes(); len(now) != 2 || now[0] != old[0] || now[1] != old[1] {
		t.Errorf("the agent was touched: %+v, was %+v", now, old)
	}

	h.render("")
	h.mustRun("removed.", "-Uninstall")
	if h.hasTask(h.taskName) || len(h.processes()) > 0 {
		t.Error("the agent outlived its uninstall")
	}
	if _, err := os.Lstat(h.install); err == nil {
		t.Errorf("%s is still there", h.install)
	}
}

// The state of a system agent as an older installer left it: with the ACL
// inherited from %ProgramData%, and whatever a local user made of it since.
func TestWindowsUntrustedSystemState(t *testing.T) {
	h := newWinHarness(t, "system")
	h.freshInstall()
	key := h.key()
	mustCommand(t, "icacls.exe", h.state, "/reset", "/T", "/C", "/Q")
	inherited := mustCommand(t, "icacls.exe", h.state)
	if !strings.Contains(inherited, `BUILTIN\Users:`) || !strings.Contains(inherited, "(I)") {
		t.Fatalf("not the ACL of an old install:\n%s", inherited)
	}

	// A manifest that names things of somebody else's, and links.
	other := newVictim(t)
	manifest, err := json.Marshal(map[string]string{
		"scope": "system", "binary": other.file, "state": other.dir, "args": "-fixture", "version": "x",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.state, "manifest.json"), manifest, 0o600); err != nil {
		t.Fatal(err)
	}
	linked := newVictim(t)
	junction(t, filepath.Join(h.state, "junction"), linked.dir)
	mustCommand(t, "cmd.exe", "/c", "mklink", "/D", filepath.Join(h.state, "symlink"), linked.dir)

	running := h.processes()
	h.publish("second")
	for _, args := range [][]string{{"-Reenroll"}, {"-Update"}, {"-Rollback"}, {"-StartOnly"}, {}} {
		out := h.mustRefuse("refusing system state with an untrusted", append(args, "-Name", "fixture", "-Password", "fixture")...)
		for _, want := range []string{"Treat its host key as exposed", "do not run anything from"} {
			if !strings.Contains(out, want) {
				t.Errorf("%v: the refusal does not say %q\n%s", args, want, out)
			}
		}
	}
	if now := h.processes(); len(now) != 2 || now[0] != running[0] || now[1] != running[1] {
		t.Errorf("a refused run touched the agent: %+v, was %+v", now, running)
	}
	if now := mustCommand(t, "icacls.exe", h.state); now != inherited || h.key() != key {
		t.Error("a refused run changed the state")
	}

	// Uninstall removes the agent by its fixed names and reads nothing in the
	// state, which it leaves for the administrator.
	out := h.mustRun("removed, except for system state with an untrusted", "-Uninstall")
	if strings.Contains(out, other.dir) {
		t.Errorf("the uninstall read the manifest:\n%s", out)
	}
	if !strings.Contains(out, `rd /s /q "`+h.state+`"`) {
		t.Errorf("the uninstall does not say how to delete the state:\n%s", out)
	}
	if h.key() != key {
		t.Error("the uninstall changed the state")
	}
	if s := h.serviceArgs(); s != "" {
		t.Errorf("the service is still there: %s", s)
	}
	if p := h.processes(); len(p) > 0 {
		t.Errorf("still running: %+v", p)
	}
	if _, err := os.Lstat(h.bin); err == nil {
		t.Errorf("%s is still there", h.bin)
	}
	other.check(t)
	linked.check(t)

	// As the uninstall says.
	mustCommand(t, "cmd.exe", "/c", "rd", "/s", "/q", h.state)
	linked.check(t)
	h.freshInstall()
	if h.key() == key {
		t.Error("the fresh install has the exposed host key")
	}
	if acl := mustCommand(t, "icacls.exe", h.state); strings.Contains(acl, `BUILTIN\Users`) {
		t.Errorf("the fresh install's state:\n%s", acl)
	}
	h.mustRun("removed.", "-Uninstall")
	h.mustBeGone()
}
