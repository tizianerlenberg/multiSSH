//go:build linux || darwin

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTrialTimeoutKeepsKnownGoodBinary(t *testing.T) {
	dir := t.TempDir()
	oldPath, nextPath := filepath.Join(dir, "agent"), filepath.Join(dir, "candidate")
	oldData := "#!/bin/sh\nexec sleep 30\n"
	newData := oldData + "# never registers\n"
	for path, data := range map[string]string{oldPath: oldData, nextPath: newData} {
		if err := os.WriteFile(path, []byte(data), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	worker, err := startUpdateWorker(oldPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer worker.stop()
	u := updater{exe: oldPath}
	next, err := u.trial(t.Context(), worker, nextPath, 50*time.Millisecond)
	if next != nil || err == nil || !strings.Contains(err.Error(), "did not register") {
		t.Fatalf("trial outcome: %v, %v", next, err)
	}
	if data, err := os.ReadFile(oldPath); err != nil || string(data) != oldData {
		t.Fatalf("known-good executable changed: %v, %q", err, data)
	}
}

func TestReleaseFloor(t *testing.T) {
	path := filepath.Join(t.TempDir(), "floor")
	if floor, err := releaseFloor(path, 5); err != nil || floor != 5 {
		t.Fatalf("embedded version: %d, %v", floor, err)
	}
	if err := os.WriteFile(path, []byte("10\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if floor, err := releaseFloor(path, 5); err != nil || floor != 10 {
		t.Fatalf("persisted version after rollback: %d, %v", floor, err)
	}
	if err := os.WriteFile(path, []byte("broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := releaseFloor(path, 5); err == nil {
		t.Fatal("corrupt floor failed open")
	}
}
