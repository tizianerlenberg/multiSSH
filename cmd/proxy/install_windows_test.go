package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWindowsSystemInstallerState(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "multiSSH")
	programFiles := filepath.Join(dir, "programs")
	keyPath := filepath.Join(state, "agent_host_key")
	const key = "pre-existing file"
	write := func(path string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Exercise the rendered installer and real filesystem ACLs. Stop before
	// download or agent startup so the test never contacts a proxy or service.
	const scope = "# ------------------------------------------------------------- scope"
	functions, body, ok := strings.Cut(powershellInstaller(t), scope)
	if !ok {
		t.Fatal("installer scope section missing")
	}
	script := functions + `
$SystemInstallDir = Join-Path $env:ProgramData 'programs\multiSSH'
function Download-Binary { Die 'fixture reached download' }
function Invoke-Agent($argstring) {
    if ($argstring -ne '-check-update') { Die 'unexpected agent invocation' }
    return @{ Code = 0 }
}
` + scope + body
	installer := filepath.Join(dir, "install.ps1")
	write(installer, []byte(script))
	run := func(want string, success bool, args ...string) {
		t.Helper()
		cmd := exec.Command("powershell.exe", append([]string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
			"-File", installer, "-Scope", "system", "-Name", "fixture", "-Password", "fixture", "-Yes"}, args...)...)
		// Windows PowerShell must resolve its own modules even when this test
		// was launched by PowerShell 7, which uses a different module path.
		cmd.Env = append(os.Environ(), "ProgramData="+dir, "PSModulePath=")
		out, err := cmd.CombinedOutput()
		if (err == nil) != success || !strings.Contains(string(out), want) {
			t.Fatalf("%v: wanted %q (success %t), got %v\n%s", args, want, success, err, out)
		}
	}

	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	write(keyPath, []byte(key))
	run("refusing existing system state without an install manifest", false)
	run("refusing existing system state without an install manifest", false, "-Reenroll")
	if got, err := os.ReadFile(keyPath); err != nil || string(got) != key {
		t.Fatalf("pre-existing file changed: %q, %v", got, err)
	}
	if err := os.Rename(state, filepath.Join(dir, "parked")); err != nil {
		t.Fatal(err)
	}

	run("fixture reached download", false)
	manifest := filepath.Join(state, "manifest.json")
	data, err := json.Marshal(map[string]string{
		"scope": "system", "state": state, "args": "fixture",
		"binary": filepath.Join(programFiles, "multiSSH", "multissh-agent.exe"),
	})
	if err != nil {
		t.Fatal(err)
	}
	write(manifest, data)
	write(keyPath, []byte(key))
	run("signed update check requested", true, "-Update")
	run("fixture reached download", false, "-Reenroll")
	if got, err := os.ReadFile(keyPath); err != nil || string(got) != key {
		t.Fatalf("verified key changed: %q, %v", got, err)
	}
	write(manifest, []byte("invalid JSON"))
	if out, err := exec.Command("icacls.exe", manifest, "/grant", "*S-1-1-0:R").CombinedOutput(); err != nil {
		t.Fatalf("could not set fixture ACL: %v\n%s", err, out)
	}
	run("refusing system state with an untrusted ACL", false, "-Update")
}

func TestWindowsInstallerRollbackProcess(t *testing.T) {
	if os.Getenv("MULTISSH_TEST_ROLLBACK_PROCESS") != "1" {
		return
	}
	fmt.Fprintln(os.Stdout, "ready")
	io.Copy(io.Discard, os.Stdin)
	os.Exit(0)
}

func TestWindowsInstallerRollback(t *testing.T) {
	dir := t.TempDir()
	installDir := filepath.Join(dir, "multiSSH")
	state := filepath.Join(installDir, "state")
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(path string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	current, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	previous := append(bytes.Clone(current), "previous build"...)
	binary := filepath.Join(installDir, "multissh-agent.exe")
	write(binary, current)
	write(binary+".prev", previous)
	write(binary+".release-floor", []byte("42\n"))
	manifest := filepath.Join(state, "manifest.json")
	originalManifest := []byte(`{"args":"fixture","scope":"user","version":"current"}`)
	write(manifest, originalManifest)

	const scope = "# ------------------------------------------------------------- scope"
	functions, body, ok := strings.Cut(powershellInstaller(t), scope)
	if !ok {
		t.Fatal("installer scope section missing")
	}
	// Exercise the rendered rollback, filesystem and process lookup. Simulate
	// a denied restart task and a detached restart that does nothing, without
	// registering a task or service on the runner.
	script := functions + `
function Try-ScheduleRestart {
    if ($env:MULTISSH_TEST_ROLLBACK_FAIL -eq '1') { Die 'unexpected restart after failed swap' }
    if ((Get-FileHash -LiteralPath $Binary).Hash -ne (Get-FileHash -LiteralPath "$Binary.prev").Hash) {
        Die 'restart requested before the previous image was restored'
    }
    Write-Host 'fixture denied scheduling'
    return $false
}
function Try-DetachedRestart { Write-Host 'fixture detached restart'; return $true }
function Start-Agent($argline) { Die 'fallback lost the running process' }
if ($env:MULTISSH_TEST_ROLLBACK_FAIL -eq '1') {
    # Leave no staged copy so the promotion fails after parking the image.
    function Copy-Item($LiteralPath, $Destination) {}
}
` + scope + body
	installer := filepath.Join(dir, "manage.ps1")
	write(installer, []byte(script))

	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	agent := exec.CommandContext(ctx, binary, "-test.run=^TestWindowsInstallerRollbackProcess$")
	agent.Env = append(os.Environ(), "MULTISSH_TEST_ROLLBACK_PROCESS=1")
	stdin, err := agent.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdin.Close()
	stdout, err := agent.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := agent.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- agent.Wait() }()
	defer agent.Process.Kill()
	if ready, err := bufio.NewReader(stdout).ReadString('\n'); err != nil || strings.TrimSpace(ready) != "ready" {
		t.Fatalf("running image did not start: %q, %v", ready, err)
	}

	run := func(fail bool) (string, error) {
		cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
			"-File", installer, "-Scope", "user", "-Rollback")
		cmd.Env = append(os.Environ(), "LOCALAPPDATA="+dir, "PSModulePath=")
		if fail {
			cmd.Env = append(cmd.Env, "MULTISSH_TEST_ROLLBACK_FAIL=1")
		}
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	assertFile := func(path string, want []byte) {
		t.Helper()
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("unexpected contents in %s (%d bytes): %v", path, len(got), err)
		}
	}
	if out, err := run(true); err == nil || !strings.Contains(out, `Exception calling "Move"`) ||
		!strings.Contains(out, `[IO.File]::Move($staged, $Binary)`) || strings.Contains(out, "unexpected restart") {
		t.Fatalf("expected promotion failure: %v\n%s", err, out)
	}
	assertFile(binary, current)
	assertFile(binary+".prev", previous)
	assertFile(manifest, originalManifest)

	if out, err := run(false); err != nil || !strings.Contains(out, "fixture denied scheduling") ||
		!strings.Contains(out, "fixture detached restart") || !strings.Contains(out, "rolled back to the previous binary") {
		t.Fatalf("rollback failed: %v\n%s", err, out)
	}
	// The detached restart ends it, not the rollback.
	select {
	case err := <-exited:
		t.Fatalf("the rollback ended the running image itself: %v", err)
	case <-time.After(time.Second):
	}
	assertFile(binary, previous)
	assertFile(binary+".prev", previous)
	assertFile(binary+".release-floor", []byte("42\n"))
	data, err := os.ReadFile(manifest)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]string
	if err := json.Unmarshal(data, &got); err != nil || got["version"] != "rolled-back" || got["args"] != "fixture" {
		t.Fatalf("unexpected rollback manifest: %s, %v", data, err)
	}
}
