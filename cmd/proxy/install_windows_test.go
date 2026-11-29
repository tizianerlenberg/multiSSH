package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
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
