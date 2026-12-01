package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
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
	manageBroken               bool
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

// helperPrefix puts commands before the restart helper's own text, which is
// used unchanged.
func helperPrefix(commands string) string {
	return "$realRestartCommand = ${function:Get-RestartCommand}\n" +
		"function Get-RestartCommand { @'\n" + commands + "\n'@ + \"`n\" + (& $realRestartCommand) }\n"
}

func (h *winHarness) lockDir() string {
	if h.scope == "system" {
		return filepath.Join(h.install, "restart")
	}
	return h.state
}

func (h *winHarness) restartLog() string {
	data, _ := os.ReadFile(filepath.Join(h.lockDir(), "restart.log"))
	return string(data)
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
		if h.manageBroken {
			http.Error(w, "gone", http.StatusNotFound)
			return
		}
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
		h.t.Logf("restart.log:\n%s", h.restartLog())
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

// denyScheduling makes the one-shot task fail to register, as it does in some
// sessions, and records what every file and definition was at that moment.
func (h *winHarness) denyScheduling() {
	h.render(fmt.Sprintf("function Try-ScheduleRestart { & { %s } | Set-Content -LiteralPath '%s'; return $false }", h.snapshotCommand(), h.restartRecord))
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

func TestWindowsReenrolService(t *testing.T) {
	h := newWinHarness(t, "system")
	h.freshInstall()
	key := h.key()

	for _, mode := range []string{"scheduled", "denied"} {
		old := h.processes()
		h.publish("service-" + mode)
		if mode == "scheduled" {
			// The restart must not depend on the saved copy: an old one that
			// does nothing useful, and no new one to be had.
			h.manageBroken = true
			if err := os.WriteFile(filepath.Join(h.state, "manage.ps1"), []byte("exit 1\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		} else {
			h.manageBroken = false
			h.denyScheduling()
		}
		out := h.mustRun("installed; restarting the running agent", "-Reenroll", "-Name", "fixture", "-Password", "fixture")
		if strings.Contains(out, "could not schedule") != (mode == "denied") {
			t.Errorf("%s: unexpected restart path\n%s", mode, out)
		}
		h.waitForAgent(old)
		h.checkCertificate(true)
		if !strings.Contains(h.serviceArgs(), h.proxies) {
			t.Errorf("%s: service command line is %s", mode, h.serviceArgs())
		}
		if mode == "denied" {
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

func TestWindowsReenrolMigratesOldTask(t *testing.T) {
	for _, mode := range []string{"scheduled", "denied"} {
		t.Run(mode, func(t *testing.T) {
			h := newWinHarness(t, "system")
			h.freshInstall()
			old := h.becomeOldTask()

			h.publish("migrated")
			if mode == "denied" {
				h.denyScheduling()
			}
			h.mustRun("installed; restarting the running agent", "-Reenroll", "-Name", "fixture", "-Password", "fixture")
			h.waitForAgent(old)
			h.checkCertificate(true)
			if h.hasTask(h.taskName) {
				t.Error("the old task is still registered")
			}
			if got := powershell(t, "(Get-Service multissh-agent).Status"); got != "Running" {
				t.Errorf("the service is %s", got)
			}
			if mode == "denied" {
				h.checkOrder()
			}
			h.waitForNoTask(h.restartTask)
		})
	}
}

func TestWindowsReenrolUserTask(t *testing.T) {
	h := newWinHarness(t, "user")
	// Needs the user to be logged on interactively, as they are on a CI runner.
	// Anywhere else this fails: it cannot be told from a broken task.
	h.freshInstall()
	key := h.key()

	for _, mode := range []string{"scheduled", "denied", "no manifest"} {
		old := h.processes()
		h.publish("user-" + strings.ReplaceAll(mode, " ", "-"))
		args := []string{"-Reenroll", "-Name", "fixture", "-Password", "fixture"}
		switch mode {
		case "denied":
			h.denyScheduling()
		case "no manifest":
			if err := os.Remove(filepath.Join(h.state, "manifest.json")); err != nil {
				t.Fatal(err)
			}
			args = args[1:]
		}
		h.mustRun("installed; restarting the running agent", args...)
		h.waitForAgent(old)
		h.checkCertificate(true)
		if mode == "denied" {
			h.checkOrder()
		}
		h.waitForNoTask(h.restartTask)
	}
	if h.key() != key {
		t.Error("the host key changed")
	}
	if log := h.restartLog(); log != "" {
		t.Errorf("a restart reported a failure: %s", log)
	}
	h.mustRun("removed.", "-Uninstall")
	if h.hasTask(h.taskName) || len(h.processes()) > 0 {
		t.Error("the agent outlived its uninstall")
	}
	if _, err := os.Lstat(h.install); err == nil {
		t.Errorf("%s is still there", h.install)
	}
}

// An agent that cannot be ended: nothing is started beside it, it is not taken
// for the new one, and the log says so.
func TestWindowsReenrolOldAgentSurvives(t *testing.T) {
	for _, kind := range []string{"service", "migration"} {
		t.Run(kind, func(t *testing.T) {
			h := newWinHarness(t, "system")
			h.freshInstall()
			old := h.processes()
			if kind == "migration" {
				old = h.becomeOldTask()
			}
			h.publish("survived")
			h.render(helperPrefix("function Stop-Process {}\nfunction Stop-Service {}\nfunction Stop-ScheduledTask {}"))
			h.mustRun("the agent will restart in a few seconds", "-Reenroll", "-Name", "fixture", "-Password", "fixture")
			waitFor(t, "a line in restart.log", 2*time.Minute, func() bool { return h.restartLog() != "" })
			if log := h.restartLog(); !strings.Contains(log, "could not be ended") || !strings.Contains(log, fmt.Sprint(old[0].ProcessId)) {
				t.Errorf("restart.log: %s", log)
			}
			time.Sleep(3 * time.Second)
			now := h.processes()
			for _, p := range now {
				if p.ProcessId != old[0].ProcessId && p.ProcessId != old[1].ProcessId {
					t.Errorf("a second agent was started: %+v, was %+v", now, old)
				}
			}
			if len(now) != 2 {
				t.Errorf("the old agent is %+v, was %+v", now, old)
			}
			h.waitForNoTask(h.restartTask)
			// The trace is not in the way of the next attempt, which can.
			h.publish("retried")
			h.mustRun("installed; restarting the running agent", "-Reenroll", "-Name", "fixture", "-Password", "fixture")
			h.waitForAgent(old)
			h.checkCertificate(true)
		})
	}
}

// The service does not start again: nothing is there to be taken for it, and
// the log has the reason.
func TestWindowsReenrolStartFails(t *testing.T) {
	h := newWinHarness(t, "system")
	h.freshInstall()
	h.publish("unstarted")
	h.render(helperPrefix("function Start-Service { Microsoft.PowerShell.Utility\\Write-Error 'fixture refusal' }\n" +
		"function Start-Sleep { Microsoft.PowerShell.Utility\\Start-Sleep -Milliseconds 100 }"))
	h.mustRun("the agent will restart in a few seconds", "-Reenroll", "-Name", "fixture", "-Password", "fixture")
	waitFor(t, "a line in restart.log", 2*time.Minute, func() bool { return h.restartLog() != "" })
	if log := h.restartLog(); !strings.Contains(log, "did not start again") || !strings.Contains(log, "fixture refusal") {
		t.Errorf("restart.log: %s", log)
	}
}

const reenrolArgs = "-Reenroll -Name fixture -Password fixture"

// hold is PowerShell that says it is there and waits for the gate.
func hold(held, gate string) string {
	return fmt.Sprintf(`[IO.File]::WriteAllText('%s', 'x')
for ($n = 0; $n -lt 1800 -and -not [IO.File]::Exists('%s'); $n++) { [Threading.Thread]::Sleep(100) }
`, held, gate)
}

func exists(path string) func() bool {
	return func() bool { _, err := os.Stat(path); return err == nil }
}

// start runs the installer as it is now and returns at once; the function
// returned waits for it.
func (h *winHarness) start(args ...string) (wait func() (string, error)) {
	h.t.Helper()
	data, err := os.ReadFile(h.installPath)
	if err != nil {
		h.t.Fatal(err)
	}
	copied, err := os.CreateTemp(h.dir, "install*.ps1")
	if err != nil {
		h.t.Fatal(err)
	}
	copied.Write(data)
	copied.Close()
	cmd := exec.Command("powershell.exe", append([]string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
		"-File", copied.Name(), "-Scope", h.scope, "-Yes"}, args...)...)
	var out bytes.Buffer
	cmd.Env, cmd.Stdout, cmd.Stderr, cmd.WaitDelay = h.env, &out, &out, 10*time.Second
	if err := cmd.Start(); err != nil {
		h.t.Fatal(err)
	}
	return func() (string, error) {
		err := cmd.Wait()
		return strings.Join(strings.Fields(out.String()), " "), err
	}
}

func (h *winHarness) sameAgent(when string, old []winProcess) {
	h.t.Helper()
	now := h.processes()
	if len(now) != len(old) {
		h.t.Fatalf("%s the agent is %+v, was %+v", when, now, old)
	}
	for i := range now {
		if now[i].ProcessId != old[i].ProcessId {
			h.t.Fatalf("%s the agent is %+v, was %+v", when, now, old)
		}
	}
}

// waitForHelpers waits until no restart is under way or still to come.
func (h *winHarness) waitForHelpers() {
	h.t.Helper()
	waitFor(h.t, "the restarts to finish", 4*time.Minute, func() bool {
		return powershell(h.t, "@(Get-CimInstance Win32_Process -Filter \"Name = 'powershell.exe' AND ProcessId <> $PID AND CommandLine LIKE '%-EncodedCommand%'\").Count") == "0" &&
			!h.hasTask(h.restartTask)
	})
}

// The restart of an earlier re-enrolment is still to come while a later one is
// between its first and its last write. It leaves the agent alone, and with it
// the session the later one may run in, for as long as that takes; and if that
// one then fails, which has no restart of its own, it has not given up.
func TestWindowsReenrolPendingRestartWaits(t *testing.T) {
	for _, c := range []struct {
		scope, how string
		fails      bool
	}{{"system", "scheduled", false}, {"system", "scheduled", true}, {"system", "detached", false}, {"user", "scheduled", false}} {
		t.Run(fmt.Sprintf("%s-%s-fails=%v", c.scope, c.how, c.fails), func(t *testing.T) {
			h := newWinHarness(t, c.scope)
			h.freshInstall()
			old := h.processes()
			path := func(name string) string { return filepath.Join(h.dir, name) }

			h.publish("pending-first")
			first := h.proxies
			override := helperPrefix(hold(path("helper"), path("helper-go")) +
				"function Start-Sleep($Seconds, $Milliseconds) { if ($Seconds) { $Milliseconds = 200 }; [Threading.Thread]::Sleep($Milliseconds) }")
			if c.how == "detached" {
				override += "function Try-ScheduleRestart { return $false }\nfunction Test-Supervised { return $false }\n"
			}
			h.render(override)
			h.mustRun("the agent will restart in a few seconds", strings.Fields(reenrolArgs)...)
			waitFor(t, "the first restart to be held", 2*time.Minute, exists(path("helper")))

			h.publish("pending-second")
			end := "& $realDownload"
			if c.fails {
				end = "throw 'fixture failure'"
			}
			h.render("$realDownload = ${function:Download-Binary}\nfunction Download-Binary {\n" +
				hold(path("install"), path("install-go")) + end + "\n}\n")
			wait := h.start(strings.Fields(reenrolArgs)...)
			waitFor(t, "the second installation to be held", 2*time.Minute, exists(path("install")))
			if err := os.WriteFile(path("helper-go"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			// Past the bound after which it says so.
			waitFor(t, "the restart to say that it waits", 2*time.Minute, func() bool {
				h.sameAgent("while the second installation runs", old)
				return strings.Contains(h.restartLog(), "still waiting")
			})
			h.sameAgent("while the second installation runs", old)
			if err := os.WriteFile(path("install-go"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			out, err := wait()
			if (err != nil) != c.fails {
				t.Fatalf("second installation: %v\n%s", err, out)
			}
			if c.fails {
				h.build, h.proxies = "pending-first", first
			}
			h.waitForHelpers()
			h.waitForAgent(old)
			h.checkCertificate(true)
			if log := h.restartLog(); strings.Count(log, "restart:") != 1 {
				t.Errorf("restart.log: %s", log)
			}
		})
	}
}

// A restart under way is waited for before anything is written.
func TestWindowsReenrolWaitsForRestart(t *testing.T) {
	h := newWinHarness(t, "system")
	h.freshInstall()
	path := func(name string) string { return filepath.Join(h.dir, name) }
	h.publish("under-way")
	h.render(helperPrefix("function Start-Service($Name) {\n" + hold(path("helper"), path("helper-go")) +
		"Microsoft.PowerShell.Management\\Start-Service -Name $Name }"))
	h.mustRun("the agent will restart in a few seconds", strings.Fields(reenrolArgs)...)
	waitFor(t, "the first restart to be held", 2*time.Minute, exists(path("helper")))

	h.publish("after")
	h.render("$realDownload = ${function:Download-Binary}\nfunction Download-Binary {\n" +
		"[IO.File]::WriteAllText('" + path("install") + "', 'x')\n& $realDownload }\n")
	wait := h.start(strings.Fields(reenrolArgs)...)
	time.Sleep(10 * time.Second)
	if exists(path("install"))() {
		t.Error("the installation did not wait for the restart")
	}
	if err := os.WriteFile(path("helper-go"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := wait(); err != nil || !strings.Contains(out, "waiting for another installation or restart") {
		t.Errorf("%v\n%s", err, out)
	}
	h.waitForHelpers()
	h.waitForAgent(nil)
	h.checkCertificate(true)
	if log := h.restartLog(); log != "" {
		t.Errorf("a restart reported a failure: %s", log)
	}
}

// Two installers at once, the first between the check of what it downloaded and
// its use. So do -Rollback and -StartOnly take turns with it.
func TestWindowsReenrolInstallersTakeTurns(t *testing.T) {
	for _, mode := range []string{"-Reenroll", "-Rollback", "-StartOnly"} {
		t.Run(mode, func(t *testing.T) {
			h := newWinHarness(t, "system")
			h.freshInstall()
			old := h.processes()
			path := func(name string) string { return filepath.Join(h.dir, name) }
			// Something for -Rollback to go back to.
			if err := os.WriteFile(h.bin+".prev", append(bytes.Clone(h.base), "older"...), 0o700); err != nil {
				t.Fatal(err)
			}
			h.publish("turn-first")
			// The first move comes right after the check. Not Get-FileHash: that is
			// a function in Windows PowerShell, and loading its module undoes this.
			h.render("function Move-Item {\n" + hold(path("install"), path("install-go")) +
				"Microsoft.PowerShell.Management\\Move-Item @args }\n")
			waitFirst := h.start(strings.Fields(reenrolArgs)...)
			waitFor(t, "the first installation to be held", 2*time.Minute, exists(path("install")))

			args := []string{mode}
			if mode == "-Reenroll" {
				h.publish("turn-second")
				args = strings.Fields(reenrolArgs)
			} else {
				h.render("")
			}
			waitSecond := h.start(args...)
			time.Sleep(15 * time.Second)
			h.sameAgent("while the first installation runs", old)
			if image, err := os.ReadFile(h.bin + ".new"); err != nil || !bytes.HasSuffix(image, []byte("turn-first")) {
				t.Errorf("the checked download was replaced (%v)", err)
			}
			if err := os.WriteFile(path("install-go"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if out, err := waitFirst(); err != nil {
				t.Errorf("first: %v\n%s", err, out)
			}
			if out, err := waitSecond(); err != nil || !strings.Contains(out, "waiting for another installation or restart") {
				t.Errorf("second: %v\n%s", err, out)
			}
			if mode == "-Rollback" {
				h.build = "first"
			}
			h.waitForHelpers()
			h.waitForAgent(old)
			h.checkCertificate(true)
		})
	}
}

// A restart that starts late finds the task of a later re-enrolment under the
// shared name. It leaves it, so when it cannot start the agent itself, the later
// one still does.
func TestWindowsReenrolLateRestartKeepsTask(t *testing.T) {
	h := newWinHarness(t, "system")
	h.freshInstall()
	path := func(name string) string { return filepath.Join(h.dir, name) }
	h.publish("late-first")
	h.render(helperPrefix(hold(path("helper"), path("helper-go")) +
		"function Start-Service { Microsoft.PowerShell.Utility\\Write-Error 'fixture refusal' }\n" +
		"function Start-Sleep { Microsoft.PowerShell.Utility\\Start-Sleep -Milliseconds 100 }"))
	h.mustRun("the agent will restart in a few seconds", strings.Fields(reenrolArgs)...)
	waitFor(t, "the first restart to be held", 2*time.Minute, exists(path("helper")))

	h.publish("late-second")
	h.render("function New-ScheduledTaskTrigger([switch]$Once, $At) { ScheduledTasks\\New-ScheduledTaskTrigger -Once -At $At.AddSeconds(90) }\n")
	h.mustRun("the agent will restart in a few seconds", strings.Fields(reenrolArgs)...)
	if err := os.WriteFile(path("helper-go"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the first restart to fail", 80*time.Second, func() bool { return strings.Contains(h.restartLog(), "fixture refusal") })
	if !h.hasTask(h.restartTask) {
		t.Error("the failed restart took the task of the later one with it")
	}
	waitFor(t, "the second restart", 3*time.Minute, func() bool { return !h.hasTask(h.restartTask) })
	h.waitForHelpers()
	h.waitForAgent(nil)
	h.checkCertificate(true)
}

// The name of the task is known, and somebody else may have registered it. A
// restart that did not register it does not touch it.
func TestWindowsReenrolForeignTask(t *testing.T) {
	h := newWinHarness(t, "system")
	h.freshInstall()
	old := h.processes()
	h.publish("foreign")
	// Registering under the name fails, as it does on one that may not be
	// removed, so the restart is a process that has no task.
	h.render(fmt.Sprintf(`function Try-ScheduleRestart {
Register-ScheduledTask -TaskName '%s' -Action (New-ScheduledTaskAction -Execute 'cmd.exe' -Argument '/c exit') -Description foreign | Out-Null
return $false }
function Test-Supervised { return $false }
`, h.restartTask))
	h.mustRun("the agent will restart in a few seconds", strings.Fields(reenrolArgs)...)
	h.waitForAgent(old)
	h.checkCertificate(true)
	if got := powershell(t, "(Get-ScheduledTask -TaskName '"+h.restartTask+"').Description"); got != "foreign" {
		t.Errorf("the task of somebody else is %q", got)
	}
}

// The restart opens nothing in a state directory, and nothing at all without one
// that passes the checks the installer made.
func TestWindowsReenrolRestartChecksState(t *testing.T) {
	for _, kind := range []string{"untrusted", "junction", "junction after the check"} {
		t.Run(kind, func(t *testing.T) {
			h := newWinHarness(t, "system")
			h.freshInstall()
			old := h.processes()
			path := func(name string) string { return filepath.Join(h.dir, name) }
			h.publish("checked")
			prefix := hold(path("helper"), path("helper-go"))
			if kind == "junction after the check" {
				// What is checked is the directory of the install.
				prefix = "function Get-Acl($LiteralPath) { $acl = Microsoft.PowerShell.Security\\Get-Acl -LiteralPath $LiteralPath\n" +
					prefix + "return $acl }\n"
			}
			h.render(helperPrefix(prefix))
			h.mustRun("the agent will restart in a few seconds", strings.Fields(reenrolArgs)...)
			waitFor(t, "the restart to be held", 2*time.Minute, exists(path("helper")))
			target := newVictim(t)
			if kind == "untrusted" {
				mustCommand(t, "icacls.exe", h.state, "/grant", "*S-1-5-32-545:(OI)(CI)M")
			} else {
				h.mustRun("removed.", "-Uninstall")
				junction(t, h.state, target.dir)
			}
			os.Remove(filepath.Join(h.lockDir(), "restart.lock"))
			if err := os.WriteFile(path("helper-go"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			waitFor(t, "the restart to end", 2*time.Minute, func() bool {
				return powershell(t, "@(Get-CimInstance Win32_Process -Filter \"Name = 'powershell.exe' AND ProcessId <> $PID AND CommandLine LIKE '%-EncodedCommand%'\").Count") == "0"
			})
			for _, name := range []string{"restart.lock", "restart.log"} {
				if exists(filepath.Join(h.state, name))() || exists(filepath.Join(h.lockDir(), name))() {
					t.Errorf("%s was created beside state that does not pass", name)
				}
			}
			target.check(t)
			if kind == "untrusted" {
				h.sameAgent("after the refused restart", old)
			}
		})
	}
}

// A re-enrolment that is refused after its download, with the restart of an
// earlier one still to come: that starts what the earlier one installed.
func TestWindowsReenrolRefusedKeepsBinary(t *testing.T) {
	for _, c := range []struct{ scope, how string }{{"system", "enrolment"}, {"user", "enrolment"}, {"user", "definition"}} {
		t.Run(c.scope+"-"+c.how, func(t *testing.T) {
			h := newWinHarness(t, c.scope)
			h.freshInstall()
			old := h.processes()
			path := func(name string) string { return filepath.Join(h.dir, name) }
			h.publish("kept")
			h.render(helperPrefix(hold(path("helper"), path("helper-go"))))
			h.mustRun("the agent will restart in a few seconds", strings.Fields(reenrolArgs)...)
			waitFor(t, "the restart to be held", 2*time.Minute, exists(path("helper")))
			kept := h.proxies
			image, err := os.ReadFile(h.bin)
			if err != nil || !bytes.HasSuffix(image, []byte("kept")) {
				t.Fatalf("not the first build (%v)", err)
			}
			prev, err := os.ReadFile(h.bin + ".prev")
			if err != nil {
				t.Fatal(err)
			}

			h.publish("refused")
			var out string
			if c.how == "enrolment" {
				out = h.mustRefuse("enrolment refused", "-Reenroll", "-Name", "fixture", "-Password", "wrong")
			} else {
				// An alias, which a module loaded later does not undo.
				h.render("function Refuse { throw 'fixture refusal' }\nSet-Alias Register-ScheduledTask Refuse\n")
				out = h.mustRefuse("could not update the scheduled task", strings.Fields(reenrolArgs)...)
			}
			if !strings.Contains(out, "downloading agent") || !strings.Contains(out, "enrolling...") {
				t.Errorf("refused before the download:\n%s", out)
			}
			for name, want := range map[string][]byte{h.bin: image, h.bin + ".prev": prev} {
				if now, err := os.ReadFile(name); err != nil || !bytes.Equal(now, want) {
					t.Errorf("the refused installation changed %s (%v)", name, err)
				}
			}
			if exists(h.bin + ".new")() {
				t.Error("the download was left behind")
			}
			h.build, h.proxies = "kept", kept
			if err := os.WriteFile(path("helper-go"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			h.waitForHelpers()
			h.waitForAgent(old)
			h.checkCertificate(true)
		})
	}
}

// Nobody but administrators can hold the lock of a system agent, or put anything
// where it is, and an installer does not use an install directory where they can,
// nor a lock that was left there for them to hold.
func TestWindowsReenrolLockDirectory(t *testing.T) {
	h := newWinHarness(t, "system")
	h.freshInstall()
	old, build, proxies := h.processes(), h.build, h.proxies
	for _, path := range []string{h.lockDir(), filepath.Join(h.lockDir(), "restart.lock")} {
		sids := powershell(t, "(Get-Acl -LiteralPath '"+path+"').GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]).IdentityReference.Value | Sort-Object -Unique")
		if got := strings.Join(strings.Fields(sids), " "); got != "S-1-5-18 S-1-5-32-544" {
			t.Errorf("%s is open to %q", path, got)
		}
	}
	image, err := os.ReadFile(h.bin)
	if err != nil {
		t.Fatal(err)
	}
	before := powershell(t, h.snapshotCommand())
	h.publish("writable")
	for _, c := range []struct{ path, right string }{
		// The second gives no access to the directory, only to what is created in it.
		{h.install, "(W)"}, {h.install, "(OI)(CI)(IO)(M)"},
		{h.lockDir(), "(W)"}, {filepath.Join(h.lockDir(), "restart.lock"), "(R)"},
	} {
		mustCommand(t, "icacls.exe", c.path, "/grant", "*S-1-5-32-545:"+c.right)
		h.mustRefuse("nothing was changed", strings.Fields(reenrolArgs)...)
		mustCommand(t, "icacls.exe", c.path, "/remove:g", "*S-1-5-32-545")
		if now, err := os.ReadFile(h.bin); err != nil || !bytes.Equal(now, image) {
			t.Errorf("the refused installation changed the binary (%v)", err)
		}
		if now := powershell(t, h.snapshotCommand()); now != before {
			t.Errorf("the refused installation changed something\nbefore: %s\nnow: %s", before, now)
		}
		if exists(h.bin + ".new")() {
			t.Error("the refused installation downloaded the binary")
		}
	}
	h.sameAgent("after the refusals", old)
	h.build, h.proxies = build, proxies
	h.waitForAgent(nil)
	h.mustRun("removed.", "-Uninstall")
	h.mustBeGone()
}

// A download left by an earlier run is not written over: whoever its ACL lets
// write to it would otherwise have that right to what is run and installed.
func TestWindowsReenrolLeftoverDownload(t *testing.T) {
	h := newWinHarness(t, "system")
	h.freshInstall()
	old := h.processes()
	if err := os.WriteFile(h.bin+".new", []byte("leftover"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustCommand(t, "icacls.exe", h.bin+".new", "/grant", "*S-1-5-32-545:(M)")
	h.publish("second")
	h.mustRun("the agent will restart in a few seconds", strings.Fields(reenrolArgs)...)
	// What is explicit came with the file, the directory's own is inherited.
	if rules := strings.TrimSpace(powershell(t, "(Get-Acl -LiteralPath '"+h.bin+"').GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier]).IdentityReference.Value")); rules != "" {
		t.Errorf("the binary has the ACL of the leftover: %s", rules)
	}
	h.waitForHelpers()
	h.waitForAgent(old)
}

// A swap that fails halfway is undone, so there is always a binary, and one that
// cannot park .prev does not begin.
func TestWindowsReenrolFailedSwap(t *testing.T) {
	h := newWinHarness(t, "user")
	h.freshInstall()
	old := h.processes()
	if err := os.WriteFile(h.bin+".prev", []byte("previous"), 0o600); err != nil {
		t.Fatal(err)
	}
	files := func() map[string]string {
		found := map[string]string{}
		names, err := filepath.Glob(h.bin + "*")
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range names {
			// A download still held cannot be removed.
			if name != h.bin+".new" && !strings.HasSuffix(name, ".update-lock") {
				data, _ := os.ReadFile(name)
				found[name] = string(data)
			}
		}
		return found
	}
	before, build, proxies := files(), h.build, h.proxies
	// Held without FILE_SHARE_DELETE between the last refusal there can be and
	// the swap.
	held := func(suffix string) string {
		return "$realDefinition = ${function:Set-AgentDefinition}\n" +
			"function Set-AgentDefinition($a) { & $realDefinition $a; $script:held = [IO.File]::Open(\"$Binary" + suffix + "\", 'Open', 'Read', 'Read') }\n"
	}
	for _, c := range []struct{ name, override, want string }{
		{"held download", held(".new"), "could not replace the binary"},
		{"held binary", held(""), "could not replace the binary"},
		{"held .prev", held(".prev"), "the binary was not replaced"},
		// Not parked, but free to be written over.
		{"parking fails", `function Move-Item {
    [CmdletBinding()]param([switch]$Force, [Parameter(Position = 0)]$Path, [Parameter(Position = 1)]$Destination, $LiteralPath)
    if ($Destination -like '*.prev.*') { $PSCmdlet.WriteError((New-Object Management.Automation.ErrorRecord ([IO.IOException]'fixture refusal'), 'x', 'WriteError', $null)); return }
    Microsoft.PowerShell.Management\Move-Item @PSBoundParameters
}
`, "the binary was not replaced"},
	} {
		h.publish("refused")
		h.render(c.override)
		out, err := h.run(strings.Fields(reenrolArgs)...)
		if err == nil || !strings.Contains(strings.Join(strings.Fields(out), " "), c.want) {
			t.Errorf("%s: wanted a failure with %q, got %v\n%s", c.name, c.want, err, out)
		}
		now := files()
		if !maps.Equal(now, before) {
			t.Fatalf("%s: the failed swap left %q, was %q", c.name, slices.Sorted(maps.Keys(now)), slices.Sorted(maps.Keys(before)))
		}
		if exists(h.bin + ".new")() {
			os.Remove(h.bin + ".new")
		}
		h.sameAgent("after the failed swap", old)
	}
	// Running the installer again repairs it.
	h.build, h.proxies = build, proxies
	h.publish("repaired")
	h.mustRun("the agent will restart in a few seconds", strings.Fields(reenrolArgs)...)
	h.waitForHelpers()
	h.waitForAgent(old)
	h.checkCertificate(true)
}

// Run in a shell that lives on, the lock ends with the script.
func TestWindowsReenrolLockInLivingShell(t *testing.T) {
	h := newWinHarness(t, "system")
	h.freshInstall()
	for _, mode := range []string{"fails", "succeeds"} {
		h.publish("shell-" + mode)
		if mode == "fails" {
			h.render("function Download-Binary { throw 'fixture failure' }\n")
		}
		cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", fmt.Sprintf(
			"try { & ([scriptblock]::Create((Get-Content -LiteralPath '%s' -Raw))) -Scope system -Yes %s } catch { \"caught: $_\" }\n"+
				"$ErrorActionPreference = 'Stop'; $l = [IO.File]::Open('%s\\restart.lock', 'Open', 'ReadWrite', 'Delete'); $l.Dispose(); 'lock ' + 'free'",
			h.installPath, reenrolArgs, h.lockDir()))
		cmd.Env = h.env
		out, err := cmd.CombinedOutput()
		text := string(out)
		if err != nil || !strings.Contains(text, "lock free") || strings.Contains(text, "caught: fixture failure") != (mode == "fails") {
			t.Errorf("%s: %v\n%s", mode, err, out)
		}
	}
	h.waitForHelpers()
	h.waitForAgent(nil)
	h.checkCertificate(true)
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

	// A manifest that names things of somebody else's.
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
	// Links of every kind, a directory nobody is let into, a read-only file.
	linked := newVictim(t)
	deep := filepath.Join(h.state, "deep", "er")
	if err := os.MkdirAll(deep, 0o700); err != nil {
		t.Fatal(err)
	}
	junction(t, filepath.Join(h.state, "junction"), linked.dir)
	junction(t, filepath.Join(deep, "junction"), linked.dir)
	junction(t, filepath.Join(h.state, "dangling"), filepath.Join(linked.dir, "nothing"))
	mustCommand(t, "cmd.exe", "/c", "mklink", filepath.Join(h.state, "symlink"), linked.file)
	mustCommand(t, "cmd.exe", "/c", "mklink", "/D", filepath.Join(deep, "symlink"), linked.dir)
	if err := os.Link(linked.file, filepath.Join(h.state, "hardlink")); err != nil {
		t.Fatal(err)
	}
	readonly := filepath.Join(deep, "readonly")
	if err := os.WriteFile(readonly, nil, 0o400); err != nil {
		t.Fatal(err)
	}
	locked := filepath.Join(h.state, "locked")
	if err := os.MkdirAll(filepath.Join(locked, "inside"), 0o700); err != nil {
		t.Fatal(err)
	}
	mustCommand(t, "icacls.exe", locked, "/deny", "*S-1-1-0:(OI)(CI)F")

	running := h.processes()
	h.publish("second")
	for _, args := range [][]string{{"-Reenroll"}, {"-Update"}, {"-Rollback"}, {"-StartOnly"}, {}} {
		out := h.mustRefuse("refusing system state with an untrusted", append(args, "-Name", "fixture", "-Password", "fixture")...)
		for _, want := range []string{"host key must be treated as exposed", "-Uninstall -Scope system",
			h.server.URL + "/install.ps1", "Do not run anything from"} {
			if !strings.Contains(out, want) {
				t.Errorf("%v: the refusal does not say %q\n%s", args, want, out)
			}
		}
		if regexp.MustCompile(`-File\s|Get-Content`).MatchString(out) {
			t.Errorf("%v: the refusal names a command that runs a file\n%s", args, out)
		}
	}
	if now := h.processes(); len(now) != 2 || now[0] != running[0] || now[1] != running[1] {
		t.Errorf("a refused run touched the agent: %+v, was %+v", now, running)
	}
	if now := mustCommand(t, "icacls.exe", h.state); now != inherited || h.key() != key {
		t.Error("a refused run changed the state")
	}

	// As the refusal names it: from memory, straight from the proxy.
	uninstall := exec.Command("powershell.exe", "-NoProfile", "-Command",
		"& ([scriptblock]::Create((irm "+h.server.URL+"/install.ps1 -UseBasicParsing))) -Uninstall -Scope system -Yes")
	uninstall.Env = h.env
	raw, err := uninstall.CombinedOutput()
	out := string(raw)
	if err != nil || !strings.Contains(out, "removed.") {
		t.Fatalf("uninstall: %v\n%s", err, out)
	}
	if strings.Contains(out, other.dir) {
		t.Errorf("the uninstall read the manifest:\n%s", out)
	}
	h.mustBeGone()
	other.check(t)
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
	h.mustRefuse("nothing installed here", "-Uninstall")
}

func TestWindowsUninstallStateIsJunction(t *testing.T) {
	h := newWinHarness(t, "system")
	target := newVictim(t)
	// Everything an install needs is there, behind the junction.
	if err := os.WriteFile(filepath.Join(target.dir, "manifest.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	target.acl = mustCommand(t, "icacls.exe", target.dir, "/T")
	junction(t, h.state, target.dir)
	for _, args := range [][]string{{}, {"-Reenroll"}, {"-Update"}} {
		h.mustRefuse("refusing", append(args, "-Name", "fixture", "-Password", "fixture")...)
	}
	h.mustRun("removed.", "-Uninstall")
	h.mustBeGone()
	target.check(t)
	h.freshInstall()
	h.mustRun("removed.", "-Uninstall")
}

// The install directory of a user agent contains its state. If it is a link, so
// is the way to the state, and what is behind it is left alone, in whichever
// order the two are deleted.
func TestWindowsUninstallInstallDirIsJunction(t *testing.T) {
	const order = `    $problems += @(Remove-Tree $StateDir -LockDown:($Scope -eq 'system'))
    $problems += @(Remove-Tree $InstallDir -LockDown:($Scope -eq 'system'))
`
	for _, name := range []string{"state first", "install dir first"} {
		swap := name == "install dir first"
		t.Run(name, func(t *testing.T) {
			h := newWinHarness(t, "user")
			target := newLinkedInstall(t)
			if err := os.MkdirAll(filepath.Dir(h.install), 0o700); err != nil {
				t.Fatal(err)
			}
			junction(t, h.install, target.dir)
			if swap {
				data, err := os.ReadFile(h.installPath)
				if err != nil {
					t.Fatal(err)
				}
				script := strings.ReplaceAll(string(data), "\r\n", "\n")
				if strings.Count(script, order) != 1 {
					t.Fatal("the two deletions are not where they were")
				}
				first, second, _ := strings.Cut(order, "\n")
				script = strings.Replace(script, order, second+first+"\n", 1)
				if err := os.WriteFile(h.installPath, []byte(script), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			out := h.mustRun("removed.", "-Uninstall")
			if !strings.Contains(out, "what it points to is left alone") {
				t.Errorf("not said: the target is left alone\n%s", out)
			}
			h.mustBeGone()
			target.check(t)
			target.checkKey(t)
		})
	}
}

// A directory that looks like a user's install, behind a link.
func newLinkedInstall(t *testing.T) victim {
	t.Helper()
	v := newVictim(t)
	if err := os.MkdirAll(filepath.Join(v.dir, "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(v.dir, "state", "agent_host_key"), []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	v.acl = mustCommand(t, "icacls.exe", v.dir, "/T")
	return v
}

func (v victim) checkKey(t *testing.T) {
	t.Helper()
	if data, err := os.ReadFile(filepath.Join(v.dir, "state", "agent_host_key")); err != nil || string(data) != "keep" {
		t.Errorf("the state behind the link did not survive: %q, %v", data, err)
	}
}

// A state directory somebody put there before any install.
func TestWindowsUninstallPrecreatedState(t *testing.T) {
	h := newWinHarness(t, "system")
	if err := os.Mkdir(h.state, 0o700); err != nil {
		t.Fatal(err)
	}
	planted := filepath.Join(h.state, "agent_host_key")
	if err := os.WriteFile(planted, []byte("planted"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustCommand(t, "icacls.exe", h.state, "/setowner", "*S-1-5-32-545")
	for _, args := range [][]string{{}, {"-Reenroll"}} {
		h.mustRefuse("refusing existing system state without an install manifest", append(args, "-Name", "fixture", "-Password", "fixture")...)
	}
	h.mustRun("removed.", "-Uninstall")
	h.mustBeGone()
	h.freshInstall()
	if data, _ := os.ReadFile(planted); string(data) == "planted" {
		t.Error("the fresh install uses the planted key")
	}
}

func TestWindowsUninstallReportsFailure(t *testing.T) {
	h := newWinHarness(t, "system")
	h.freshInstall()
	// Open without FILE_SHARE_DELETE, as Go opens files.
	held, err := os.Create(filepath.Join(h.state, "held"))
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	out := h.mustRefuse("the uninstall is incomplete", "-Uninstall")
	if strings.Contains(out, "removed.") || !strings.Contains(out, filepath.Join(h.state, "held")) {
		t.Errorf("a failed uninstall is not reported as one:\n%s", out)
	}
	held.Close()
	h.mustRun("removed.", "-Uninstall")
	h.mustBeGone()
}

// Directories below the state are exchanged for junctions, as fast as it goes,
// while it is being deleted. Whether the deletion gets to its end is open; that
// it stays inside is not. The deletion is called again and again for a while, and
// the exchanges during all of these calls are counted: that some fell into one
// particular traversal, or into one that still had something to delete, is not
// shown.
func TestWindowsUninstallRacingJunctions(t *testing.T) {
	h := newWinHarness(t, "system")
	deleting := filepath.Join(h.dir, "deleting")
	h.render(fmt.Sprintf(`$realRemove = ${function:Remove-Tree}
function Remove-Tree([string]$path, [switch]$LockDown) {
    if ($path -ne $StateDir) { return & $realRemove $path -LockDown:$LockDown }
    [IO.File]::WriteAllText('%[1]s', 'x')
    $until = [DateTime]::UtcNow.AddSeconds(5)
    do { $problems = & $realRemove $path -LockDown:$LockDown } while ([DateTime]::UtcNow -lt $until)
    [IO.File]::Delete('%[1]s')
    return $problems
}
`, deleting))
	target := newVictim(t)
	names := make([]string, 8)
	for i := range names {
		names[i] = filepath.Join(h.state, fmt.Sprintf("swap%d", i))
	}
	if err := os.MkdirAll(h.state, 0o700); err != nil {
		t.Fatal(err)
	}
	var stop atomic.Bool
	var before, during atomic.Int64
	done := make(chan struct{})
	go func() {
		defer close(done)
		for !stop.Load() {
			for _, name := range names {
				// The same names as in the target, so that a path resolved
				// through the junction meets something to delete.
				os.MkdirAll(filepath.Join(name, "sub"), 0o700)
				os.WriteFile(filepath.Join(name, "sub", "file"), nil, 0o600)
				os.RemoveAll(name)
				started := exists(deleting)()
				if exec.Command("cmd.exe", "/c", "mklink", "/J", name, target.dir).Run() == nil {
					if started && exists(deleting)() {
						during.Add(1)
					} else {
						before.Add(1)
					}
				}
				os.Remove(name)
			}
		}
	}()
	// Before the directories of the test go, or that fails as well.
	defer func() { stop.Store(true); <-done }()
	for range 3 {
		before.Store(0)
		during.Store(0)
		waitFor(t, "directories being exchanged", time.Minute, func() bool { return before.Load() > 0 })
		out, err := h.run("-Uninstall")
		t.Logf("%d exchanges before and %d during the repeated calls of the deletion; uninstall: %v\n%s", before.Load(), during.Load(), err, out)
		if during.Load() == 0 {
			t.Fatal("nothing was exchanged during the repeated calls of the deletion")
		}
		target.check(t)
	}
	stop.Store(true)
	<-done
	target.check(t)
}

// An agent's session cannot uninstall the system agent: stopping it would end
// the uninstall. For a user agent the keys are gone by then. The agent here is
// the test binary, running the installer as a child.
func TestWindowsUninstallInsideAgentProcess(t *testing.T) {
	if os.Getenv("MULTISSH_TEST_INSIDE") == "" {
		return
	}
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
		"-File", os.Getenv("MULTISSH_TEST_INSIDE"), "-Scope", os.Getenv("MULTISSH_TEST_SCOPE"), "-Uninstall", "-Yes")
	out, err := os.Create(os.Getenv("MULTISSH_TEST_OUTPUT"))
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Run(); err != nil {
		os.Exit(7)
	}
	os.Exit(0)
}

func TestWindowsUninstallInsideAgent(t *testing.T) {
	if os.Getenv("MULTISSH_TEST_WINDOWS_INSTALL") != "1" {
		t.Skip("MULTISSH_TEST_WINDOWS_INSTALL is not set")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	image, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"system", "user", "user-linked"} {
		t.Run(name, func(t *testing.T) {
			scope, _, linked := strings.Cut(name, "-")
			// Processes are compared by path.
			dir, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			install, state := filepath.Join(dir, "multiSSH"), filepath.Join(dir, "multiSSH", "state")
			if scope == "system" {
				install, state = filepath.Join(dir, "programs", "multiSSH"), filepath.Join(dir, "multiSSH")
			}
			var target victim
			if linked {
				target = newLinkedInstall(t)
				junction(t, install, target.dir)
			}
			for _, d := range []string{install, state} {
				if err := os.MkdirAll(d, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			bin, key := filepath.Join(install, "multissh-agent.exe"), filepath.Join(state, "agent_host_key")
			installer, output := filepath.Join(dir, "install.ps1"), filepath.Join(dir, "output")
			script := strings.Replace(powershellInstaller(t), "$env:ProgramFiles", "'"+filepath.Join(dir, "programs")+"'", 1)
			for path, data := range map[string][]byte{bin: image, key: []byte("keep"), installer: []byte(script)} {
				if err := os.WriteFile(path, data, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			agent := exec.Command(bin, "-test.run=^TestWindowsUninstallInsideAgentProcess$")
			agent.Env = append(os.Environ(), "PSModulePath=", "ProgramData="+dir, "LOCALAPPDATA="+dir,
				"MULTISSH_TEST_INSIDE="+installer, "MULTISSH_TEST_SCOPE="+scope, "MULTISSH_TEST_OUTPUT="+output)
			agent.WaitDelay = 10 * time.Second
			if linked {
				target.acl = mustCommand(t, "icacls.exe", target.dir, "/T")
			}
			if err := agent.Start(); err != nil {
				t.Fatal(err)
			}
			err = agent.Wait()
			raw, _ := os.ReadFile(output)
			out := strings.Join(strings.Fields(string(raw)), " ")
			_, gone := os.Stat(key)
			if scope == "system" {
				if agent.ProcessState.ExitCode() != 7 || !strings.Contains(out, "session of the agent it would remove") || gone != nil {
					t.Errorf("%v, key %v\n%s", err, gone, raw)
				}
				return
			}
			said := "the keys are deleted"
			if linked {
				said = "the keys are behind a link and are left alone"
				target.checkKey(t)
			}
			if agent.ProcessState.ExitCode() == 0 || !strings.Contains(out, said) || (gone == nil) != linked {
				t.Errorf("%v, key %v\n%s", err, gone, raw)
			}
			// The installer outlives the agent in this arrangement; let it.
			for deadline := time.Now().Add(time.Minute); time.Now().Before(deadline); time.Sleep(time.Second) {
				if _, err := os.Lstat(install); err != nil {
					if linked {
						target.check(t)
						target.checkKey(t)
					}
					return
				}
			}
			t.Errorf("%s is still there", install)
		})
	}
}
