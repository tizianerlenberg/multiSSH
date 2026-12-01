package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// The agent these tests install is a copy of the test binary, recognised by the
// name it is started under: it has to be a real executable, so that the running
// process can be asked which image it is and with which arguments. Like the
// real one it can run an installer as its child, in the same process group (and
// under systemd in the same cgroup), which is what a session through the agent
// amounts to.
func init() {
	if filepath.Base(os.Args[0]) != "multissh-agent" {
		return
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM)
	driver := filepath.Join(filepath.Dir(os.Args[0]), "driver.sh")
	for {
		select {
		case <-stop:
			os.Exit(0)
		case <-time.After(20 * time.Millisecond):
		}
		if os.Rename(driver, driver+".running") == nil {
			exec.Command("sh", driver+".running").Start()
		}
	}
}

// fakeManager stands in for systemd or launchd: a process of its own, which the
// stubbed systemctl or launchctl asks over HTTP. Like the real ones it finishes
// what it was asked even when that kills whoever asked, kills everything the
// agent started, and runs a definition as it was when last loaded.
type fakeManager struct {
	sync.Mutex
	h       *reenrolHarness
	loaded  []string
	enabled bool
	cmd     *exec.Cmd
	gone    chan struct{}
	settled time.Time // launchd: bootstrap fails before this

	refuseJob bool
	refuse    string // the agent's definition is refused, and how
	requests  []string
	atRestart map[string]string // every file, when the agent was first stopped
	output    string
}

var plistString = regexp.MustCompile(`(?s)<string>(.*?)</string>`)
var quoted = regexp.MustCompile(`"([^"]*)"`)

func (m *fakeManager) running() bool {
	if m.cmd == nil {
		return false
	}
	select {
	case <-m.gone:
		return false
	default:
		return true
	}
}

func (m *fakeManager) start() {
	if m.running() || len(m.loaded) == 0 {
		return
	}
	cmd := exec.Command(m.loaded[0], m.loaded[1:]...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		m.h.t.Errorf("start: %v", err)
		return
	}
	gone := make(chan struct{})
	go func() { cmd.Wait(); close(gone) }()
	m.cmd, m.gone = cmd, gone
}

func (m *fakeManager) stop() {
	if !m.running() {
		return
	}
	if m.atRestart == nil {
		m.atRestart = m.h.files()
		out, _ := os.ReadFile(m.h.log)
		m.output = string(out)
	}
	syscall.Kill(-m.cmd.Process.Pid, syscall.SIGKILL)
	<-m.gone
}

func (m *fakeManager) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.Lock()
	defer m.Unlock()
	body, _ := io.ReadAll(r.Body)
	args := strings.Split(strings.TrimSuffix(string(body), "\n"), "\n")
	m.requests = append(m.requests, strings.Join(args, " "))
	var ok bool
	var out bytes.Buffer
	if r.URL.Path == "/launchctl" {
		ok = m.launchctl(args)
	} else {
		ok = m.systemctl(&out, args)
	}
	// What the command prints, then a line with its exit status.
	status := 0
	if !ok {
		status = 1
	}
	fmt.Fprintf(&out, "%d\n", status)
	w.Write(out.Bytes())
}

func (m *fakeManager) systemctl(w io.Writer, args []string) bool {
	if args[0] == "--user" {
		args = args[1:]
		if m.h.scope != "user" {
			return false
		}
	} else if m.h.scope != "system" {
		return false
	}
	switch args[0] {
	case "daemon-reload":
		unit, _ := os.ReadFile(m.h.unit)
		for _, line := range strings.Split(string(unit), "\n") {
			if command, ok := strings.CutPrefix(line, "ExecStart="); ok {
				exe, rest, _ := strings.Cut(command, " ")
				m.loaded = []string{exe}
				for _, q := range quoted.FindAllStringSubmatch(rest, -1) {
					m.loaded = append(m.loaded, q[1])
				}
			}
		}
	case "enable":
		m.enabled = true
		if slices.Contains(args, "--now") {
			m.start()
		}
	case "is-active":
		if !m.running() {
			fmt.Fprintln(w, "inactive")
			return false
		}
		fmt.Fprintln(w, "active")
	case "start":
		m.start()
	case "restart":
		m.stop()
		m.start()
	default:
		return false
	}
	return true
}

func (m *fakeManager) launchctl(args []string) bool {
	const label = "net.multissh.agent"
	domain := "system"
	if m.h.scope == "user" {
		domain = "gui/" + strconv.Itoa(os.Getuid())
	}
	plist := func(path string) (list []string) {
		data, _ := os.ReadFile(path)
		for _, s := range plistString.FindAllStringSubmatch(string(data), -1) {
			list = append(list, strings.NewReplacer("&lt;", "<", "&gt;", ">", "&amp;", "&").Replace(s[1]))
		}
		return list
	}
	switch args[0] {
	case "print":
		return args[1] == domain+"/"+label && m.loaded != nil
	case "bootstrap":
		if args[1] != domain || time.Now().Before(m.settled) {
			return false
		}
		strings := plist(args[2])
		if strings[0] == label+".restart" {
			if m.refuseJob {
				return false
			}
			cmd := exec.Command(strings[1], strings[2:]...)
			cmd.Env = m.h.env()
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
			if cmd.Start() != nil {
				return false
			}
			go cmd.Wait()
			return true
		}
		if m.loaded != nil || m.refuse == "bootstrap" || m.refuse == "silently" {
			return false
		}
		// ProgramArguments, without the label and the two log paths.
		m.loaded, m.enabled = strings[1:len(strings)-2], true
		m.start()
	case "bootout":
		if args[1] != domain+"/"+label || m.loaded == nil || m.refuse == "bootout" {
			return false
		}
		m.stop()
		m.loaded = nil
		m.settled = time.Now().Add(1500 * time.Millisecond)
	case "load":
		// As the real one: says yes and does not mean it.
		return m.refuse == "silently"
	default:
		return false
	}
	return true
}

type reenrolHarness struct {
	t                                 *testing.T
	os, scope                         string
	real                              bool // the machine's own systemd
	dir, home, bin, state, unit, stub string
	dist, log, script                 string
	server                            *httptest.Server
	manager                           *fakeManager
	proxies                           string
	enrolled                          int
	noManageCopy                      bool
}

// env is the environment of an installer, and of nothing that depends on it.
func (h *reenrolHarness) env() []string {
	return append(os.Environ(), "HOME="+h.home, "PATH="+h.stub+":"+os.Getenv("PATH"),
		"MANAGER="+h.server.URL, "MULTISSH_SCOPE="+h.scope, "MULTISSH_STATE_DIR="+h.state,
		"MULTISSH_PREFIX="+h.bin, "MULTISSH_NAME=fixture", "MULTISSH_PASSWORD=fixture")
}

func (h *reenrolHarness) files() map[string]string {
	out := map[string]string{}
	for _, f := range []string{
		filepath.Join(h.bin, "multissh-agent"), h.unit, filepath.Join(h.state, "manifest"),
		filepath.Join(h.state, "agent_host_key-cert.pub"), filepath.Join(h.state, "proxy_ca.pub"),
		filepath.Join(h.state, "agent_authorized_keys"), filepath.Join(h.state, "config"),
		filepath.Join(h.state, "manage.sh"),
	} {
		data, err := os.ReadFile(f)
		if err != nil {
			data = []byte(err.Error())
		}
		out[f] = fmt.Sprintf("%x", sha256.Sum256(data))
	}
	return out
}

func newReenrolHarness(t *testing.T, goos, scope string, real bool) *reenrolHarness {
	for _, tool := range []string{"sh", "curl", "ssh-keygen"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip("no " + tool)
		}
	}
	// Not t.TempDir: systemd needs to get at it, and under root it must not
	// depend on who owns the parents.
	dir, err := os.MkdirTemp("", "multissh-reenrol-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	// The system state check refuses files writable by a group, and a developer's
	// umask may well make them so.
	umask := syscall.Umask(0o022)
	t.Cleanup(func() { syscall.Umask(umask) })
	h := &reenrolHarness{
		t: t, os: goos, scope: scope, real: real, dir: dir,
		home: filepath.Join(dir, "home"), bin: filepath.Join(dir, "bin"), state: filepath.Join(dir, "state"),
		stub: filepath.Join(dir, "stub"), dist: filepath.Join(dir, "dist"),
		log: filepath.Join(dir, "log"), script: filepath.Join(dir, "install.sh"),
		proxies: "ws://127.0.0.1:1/old",
	}
	for _, d := range []string{h.home, h.bin, h.stub, h.dist} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	h.manager = &fakeManager{h: h}
	mux := http.NewServeMux()
	mux.Handle("/systemctl", h.manager)
	mux.Handle("/launchctl", h.manager)
	mux.HandleFunc("/install.sh", func(w http.ResponseWriter, r *http.Request) {
		if h.noManageCopy {
			http.Error(w, "gone", http.StatusNotFound)
			return
		}
		http.ServeFile(w, r, h.script)
	})
	mux.HandleFunc("/dist/", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, filepath.Join(h.dist, filepath.Base(r.URL.Path)))
	})
	mux.HandleFunc("/enroll", func(w http.ResponseWriter, r *http.Request) {
		h.enrolled++
		json.NewEncoder(w).Encode(map[string]string{
			"certificate": fmt.Sprintf("certificate %d\n", h.enrolled), "ca": "ca\n",
			"authorized_keys": "keys\n", "canonical": "fixture.canonical", "friendly": "fixture",
		})
	})
	h.server = httptest.NewServer(mux)
	t.Cleanup(h.server.Close)

	// Nothing the installer writes may land outside of dir, except for the unit
	// of a real systemd.
	etc, library := "/etc/systemd/system", "/Library/LaunchDaemons"
	if !real {
		etc, library = filepath.Join(dir, "etc"), filepath.Join(dir, "Library")
		if err := os.Mkdir(etc, 0o755); err != nil {
			t.Fatal(err)
		}
		h.stubs()
	} else if scope == "user" {
		h.home = os.Getenv("HOME")
	}
	switch goos + "-" + scope {
	case "linux-system":
		h.unit = filepath.Join(etc, "multissh-agent.service")
	case "linux-user":
		h.unit = filepath.Join(h.home, ".config/systemd/user/multissh-agent.service")
	case "darwin-system":
		h.unit = filepath.Join(library, "net.multissh.agent.plist")
	case "darwin-user":
		h.unit = filepath.Join(h.home, "Library/LaunchAgents/net.multissh.agent.plist")
	}
	if _, err := os.Stat(h.unit); err == nil {
		t.Fatalf("refusing to touch an existing %s", h.unit)
	}
	t.Cleanup(func() {
		if real {
			h.systemctl("disable", "--now", "multissh-agent")
			os.Remove(h.unit)
			h.systemctl("daemon-reload")
			return
		}
		h.manager.Lock()
		defer h.manager.Unlock()
		h.manager.stop()
	})
	h.publish("old build")
	return h
}

func (h *reenrolHarness) stubs() {
	client := func(name string) string {
		return "#!/bin/sh\n" +
			"out=$(printf '%s\\n' \"$@\" | curl -sS --data-binary @- \"$MANAGER/" + name + "\") || exit 1\n" +
			"printf '%s\\n' \"$out\" | sed '$d'\n" +
			"exit \"$(printf '%s\\n' \"$out\" | sed -n '$p')\"\n"
	}
	stubs := map[string]string{
		"systemctl": client("systemctl"), "launchctl": client("launchctl"),
		"loginctl": "#!/bin/sh\necho yes\n",
	}
	// uname and id as the platform and scope under test have them.
	if h.os == "darwin" {
		stubs["uname"] = "#!/bin/sh\n[ \"$1\" = -s ] && echo Darwin || echo x86_64\n"
	} else {
		stubs["uname"] = "#!/bin/sh\n[ \"$1\" = -s ] && echo Linux || echo x86_64\n"
	}
	if h.scope == "system" {
		stubs["id"] = "#!/bin/sh\n[ \"$1\" = -u ] && echo 0 || echo root\n"
	}
	for name, body := range stubs {
		if err := os.WriteFile(filepath.Join(h.stub, name), []byte(body), 0o755); err != nil {
			h.t.Fatal(err)
		}
	}
}

// publish puts a build on the proxy and renders the installer for it.
func (h *reenrolHarness) publish(build string) {
	h.t.Helper()
	self, err := os.Executable()
	if err != nil {
		h.t.Fatal(err)
	}
	image, err := os.ReadFile(self)
	if err != nil {
		h.t.Fatal(err)
	}
	for _, platform := range []string{"linux-amd64", "linux-arm64", "darwin-amd64"} {
		if err := os.WriteFile(filepath.Join(h.dist, platform), append(bytes.Clone(image), build...), 0o755); err != nil {
			h.t.Fatal(err)
		}
	}
	script := installScript(newDistributor(h.dist), testCA(h.t), h.server.URL, []string{h.proxies}, true)
	if !h.real {
		script = strings.ReplaceAll(script, "/etc/systemd/system", filepath.Join(h.dir, "etc"))
		script = strings.ReplaceAll(script, "/Library/LaunchDaemons", filepath.Join(h.dir, "Library"))
	}
	if err := os.WriteFile(h.script, []byte(script), 0o755); err != nil {
		h.t.Fatal(err)
	}
}

func (h *reenrolHarness) systemctl(args ...string) string {
	if h.scope == "user" {
		args = append([]string{"--user"}, args...)
	}
	out, _ := exec.Command("systemctl", args...).CombinedOutput()
	return strings.TrimSpace(string(out))
}

func (h *reenrolHarness) pid() int {
	if h.real {
		pid, _ := strconv.Atoi(h.systemctl("show", "-p", "MainPID", "--value", "multissh-agent"))
		return pid
	}
	h.manager.Lock()
	defer h.manager.Unlock()
	if !h.manager.running() {
		return 0
	}
	return h.manager.cmd.Process.Pid
}

// install runs the installer, piped as from curl, outside of the agent.
func (h *reenrolHarness) install(args ...string) string {
	h.t.Helper()
	out, err := h.tryInstall(args...)
	if err != nil {
		h.t.Fatalf("installer: %v\n%s", err, out)
	}
	return out
}

func (h *reenrolHarness) tryInstall(args ...string) (string, error) {
	h.t.Helper()
	cmd := exec.Command("sh", append([]string{"-s", "--", "-y"}, args...)...)
	script, err := os.ReadFile(h.script)
	if err != nil {
		h.t.Fatal(err)
	}
	cmd.Stdin, cmd.Env = bytes.NewReader(script), h.env()
	out, runErr := cmd.CombinedOutput()
	if err := os.WriteFile(h.log, out, 0o644); err != nil {
		h.t.Fatal(err)
	}
	return string(out), runErr
}

// stubTool puts a command in front of the machine's own.
func (h *reenrolHarness) stubTool(name, body string) {
	h.t.Helper()
	if err := os.WriteFile(filepath.Join(h.stub, name), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		h.t.Fatal(err)
	}
}

// installThroughAgent has the running agent do it, so that the installer dies
// with the agent it restarts.
func (h *reenrolHarness) installThroughAgent(args ...string) {
	h.t.Helper()
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
	var b strings.Builder
	for _, kv := range h.env() {
		name, value, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(name, "MULTISSH_") || slices.Contains([]string{"HOME", "PATH", "MANAGER", "XDG_RUNTIME_DIR"}, name) {
			fmt.Fprintf(&b, "export %s=%s\n", name, quote(value))
		}
	}
	fmt.Fprintf(&b, "exec sh -s -- -y %s < %s > %s 2>&1\n", strings.Join(args, " "), quote(h.script), quote(h.log))
	driver := filepath.Join(h.bin, "driver.sh")
	if err := os.WriteFile(driver+".new", []byte(b.String()), 0o755); err != nil {
		h.t.Fatal(err)
	}
	if err := os.Rename(driver+".new", driver); err != nil {
		h.t.Fatal(err)
	}
}

// waitForNewAgent waits until a process other than old runs, and checks that it
// is the published build with the arguments and certificate of this enrolment.
func (h *reenrolHarness) waitForNewAgent(old int, build string) {
	h.t.Helper()
	deadline := time.Now().Add(45 * time.Second)
	pid := 0
	for ; time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if pid = h.pid(); pid != 0 && pid != old {
			break
		}
	}
	out, _ := os.ReadFile(h.log)
	if pid == 0 || pid == old {
		h.t.Fatalf("the running agent is still pid %d (was %d); requests %q\n%s", pid, old, h.manager.requests, out)
	}
	if old != 0 && syscall.Kill(old, 0) == nil {
		h.t.Errorf("the old agent, pid %d, is still running beside the new one", old)
	}
	// Between fork and exec the image is not there yet.
	var image []byte
	var cmdline string
	for ; time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		image, _ = os.ReadFile(fmt.Sprintf("/proc/%d/exe", pid))
		raw, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
		cmdline = strings.ReplaceAll(string(raw), "\x00", " ")
		if bytes.HasSuffix(image, []byte(build)) {
			break
		}
	}
	if !bytes.HasSuffix(image, []byte(build)) {
		h.t.Errorf("the running process is not %q\n%s", build, out)
	}
	for _, want := range []string{"-proxy " + h.proxies + " ", "-cert " + filepath.Join(h.state, "agent_host_key-cert.pub")} {
		if !strings.Contains(cmdline, want) {
			h.t.Errorf("the running process lacks %q: %s", want, cmdline)
		}
	}
	cert, _ := os.ReadFile(filepath.Join(h.state, "agent_host_key-cert.pub"))
	if strings.TrimSpace(string(cert)) != fmt.Sprintf("certificate %d", h.enrolled) {
		h.t.Errorf("certificate on disk: %q", cert)
	}
}

// checkOrder asserts that nothing stopped the agent before the last write, nor
// before the output that matters was out.
func (h *reenrolHarness) checkOrder() {
	h.t.Helper()
	if h.real {
		return
	}
	h.manager.Lock()
	defer h.manager.Unlock()
	if h.manager.atRestart == nil {
		h.t.Fatal("the agent was never restarted")
	}
	if now := h.files(); !maps.Equal(now, h.manager.atRestart) {
		for f := range now {
			if now[f] != h.manager.atRestart[f] {
				h.t.Errorf("%s was written after the agent was stopped", f)
			}
		}
	}
	if !h.manager.enabled {
		h.t.Error("the service is not enabled")
	}
	if strings.Contains(strings.Join(h.manager.requests, "\n"), "kickstart") {
		h.t.Error("kickstart restarts launchd's old arguments")
	}
}

func (h *reenrolHarness) checkOutput() {
	h.t.Helper()
	out, _ := os.ReadFile(h.log)
	if !h.real {
		// What was out by then is all a session through the agent gets to see.
		h.manager.Lock()
		out = []byte(h.manager.output)
		h.manager.Unlock()
	}
	for _, want := range []string{"installed; restarting the running agent", "fixture.canonical", "--uninstall"} {
		if !strings.Contains(string(out), want) {
			h.t.Errorf("not printed before the restart: %q\n%s", want, out)
		}
	}
}

func (h *reenrolHarness) freshInstall() int {
	h.t.Helper()
	out := h.install()
	if !strings.Contains(out, "installed and running") || strings.Contains(out, "restarting") {
		h.t.Errorf("unexpected output of a fresh install:\n%s", out)
	}
	h.waitForNewAgent(0, "old build")
	h.manager.Lock()
	restarted := h.manager.atRestart != nil
	h.manager.Unlock()
	if restarted {
		h.t.Error("a fresh install stopped a running agent")
	}
	h.proxies = "ws://127.0.0.1:1/new"
	h.publish("new build")
	return h.pid()
}

func TestReenrolRestartsTheRunningAgent(t *testing.T) {
	for _, goos := range []string{"linux", "darwin"} {
		for _, scope := range []string{"user", "system"} {
			t.Run(goos+"-"+scope, func(t *testing.T) {
				h := newReenrolHarness(t, goos, scope, false)
				old := h.freshInstall()
				hostKey, _ := os.ReadFile(filepath.Join(h.state, "agent_host_key"))
				h.installThroughAgent("--reenroll")
				h.waitForNewAgent(old, "new build")
				h.checkOrder()
				h.checkOutput()
				if now, _ := os.ReadFile(filepath.Join(h.state, "agent_host_key")); len(now) == 0 || !bytes.Equal(now, hostKey) {
					t.Error("the host key changed")
				}
			})
		}
	}
}

// Driven from elsewhere, the installer outlives the restart and reports it.
func TestReenrolFromOutsideTheAgent(t *testing.T) {
	h := newReenrolHarness(t, "linux", "system", false)
	old := h.freshInstall()
	if out := h.install("--reenroll"); !strings.Contains(out, "installed; restarting the running agent") {
		t.Errorf("unexpected output:\n%s", out)
	}
	h.waitForNewAgent(old, "new build")
	h.checkOrder()
}

// An agent can be running without a manifest to say so, and then nobody passes
// --reenroll. A missing manage.sh must not get in the way of the restart.
func TestInstallOverAnAgentWithoutManifest(t *testing.T) {
	for _, goos := range []string{"linux", "darwin"} {
		t.Run(goos, func(t *testing.T) {
			h := newReenrolHarness(t, goos, "user", false)
			old := h.freshInstall()
			for _, f := range []string{"manifest", "manage.sh"} {
				if err := os.Remove(filepath.Join(h.state, f)); err != nil {
					t.Fatal(err)
				}
			}
			h.noManageCopy = true
			h.installThroughAgent()
			h.waitForNewAgent(old, "new build")
			h.checkOrder()
			h.checkOutput()
		})
	}
}

// launchd can refuse the one-shot job; a child that ignores the hangup takes
// over. It is in the process group the agent is killed with here, so this is
// run from outside.
func TestReenrolWithoutLaunchdJob(t *testing.T) {
	h := newReenrolHarness(t, "darwin", "user", false)
	old := h.freshInstall()
	h.manager.refuseJob = true
	h.install("--reenroll")
	h.waitForNewAgent(old, "new build")
	h.checkOrder()
}

// launchd goes on refusing the new definition after the old one is gone, or the
// old one will not go. Nobody is watching, so a log says so, and nothing that is
// needed to try again is deleted.
func TestReenrolLaunchdKeepsRefusing(t *testing.T) {
	// The harness restores what it found, which is this for all of them.
	umask := syscall.Umask(0o022)
	t.Cleanup(func() { syscall.Umask(umask) })
	for _, scope := range []string{"user", "system"} {
		for _, refuse := range []string{"bootstrap", "silently", "bootout"} {
			for _, job := range []bool{true, false} {
				t.Run(fmt.Sprintf("%s-%s-job=%v", scope, refuse, job), func(t *testing.T) {
					t.Parallel()
					h := newReenrolHarness(t, "darwin", scope, false)
					h.stubTool("sleep", "PATH=/bin:/usr/bin; exec sleep 0.05\n")
					old := h.freshInstall()
					h.manager.Lock()
					h.manager.refuse, h.manager.refuseJob = refuse, !job
					h.manager.Unlock()
					h.install("--reenroll")
					var log []byte
					for deadline := time.Now().Add(45 * time.Second); !strings.Contains(string(log), "to try again"); time.Sleep(50 * time.Millisecond) {
						if time.Now().After(deadline) {
							h.manager.Lock()
							requests := slices.Clone(h.manager.requests)
							h.manager.Unlock()
							t.Fatalf("restart.log: %q; pid %d, was %d; requests %q", log, h.pid(), old, requests)
						}
						log, _ = os.ReadFile(filepath.Join(h.state, "restart.log"))
					}
					want := "could not be loaded"
					if refuse == "bootout" {
						want = "still running"
					}
					if !strings.Contains(string(log), want) {
						t.Errorf("restart.log: %s", log)
					}
					if pid := h.pid(); (pid == old) != (refuse == "bootout") || (pid != 0 && pid != old) {
						t.Errorf("running is pid %d, was %d", pid, old)
					}

					// What the log says works once launchd is in a better mood.
					h.manager.Lock()
					h.manager.refuse, h.manager.refuseJob = "", false
					h.manager.Unlock()
					_, retry, _ := strings.Cut(string(log), "to try again: ")
					cmd := exec.Command("sh", "-c", retry)
					cmd.Env = h.env()
					if out, err := cmd.CombinedOutput(); err != nil {
						t.Fatalf("%s: %v\n%s", retry, err, out)
					}
					h.waitForNewAgent(old, "new build")
					job := filepath.Join(h.state, "restart.plist")
					for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
						if _, err := os.Stat(job); err != nil {
							break
						}
						if time.Now().After(deadline) {
							t.Fatal("the job's plist outlived its success")
						}
					}
				})
			}
		}
	}
}

// A plist launchd cannot read is found out while the old agent is running, and
// leaves it running.
func TestReenrolChecksThePlistFirst(t *testing.T) {
	h := newReenrolHarness(t, "darwin", "user", false)
	old := h.freshInstall()
	h.stubTool("plutil", "echo \"$2: fixture says no\"\nexit 1\n")
	out, err := h.tryInstall("--reenroll")
	if err == nil || !strings.Contains(out, "the running agent was left alone") ||
		!strings.Contains(out, h.unit+": fixture says no") || strings.Contains(out, "restarting") {
		t.Errorf("unexpected result: %v\n%s", err, out)
	}
	time.Sleep(4 * time.Second)
	if h.pid() != old {
		t.Errorf("the running agent is pid %d, was %d", h.pid(), old)
	}
	h.manager.Lock()
	requests := slices.Clone(h.manager.requests)
	h.manager.Unlock()
	for _, request := range requests {
		if strings.HasPrefix(request, "bootout") {
			t.Errorf("launchctl %s", request)
		}
	}
	h.stubTool("plutil", "exit 0\n")
	h.install("--reenroll")
	h.waitForNewAgent(old, "new build")
}

// The same on the machine's own systemd, for a disposable machine such as a CI
// runner: MULTISSH_TEST_SYSTEMD is the scope, and system needs root. The agent
// runs the installer, so it is in the cgroup the restart kills.
func TestReenrolOnRealSystemd(t *testing.T) {
	scope := os.Getenv("MULTISSH_TEST_SYSTEMD")
	if scope == "" {
		t.Skip("MULTISSH_TEST_SYSTEMD is not set")
	}
	h := newReenrolHarness(t, "linux", scope, true)
	old := h.freshInstall()
	h.installThroughAgent("--reenroll")
	h.waitForNewAgent(old, "new build")
	h.checkOutput()
}
