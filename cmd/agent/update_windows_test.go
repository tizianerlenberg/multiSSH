package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testRegistration = "MULTISSH_TEST_REGISTRATION"

func TestWindowsReleaseWorkerProcess(t *testing.T) {
	if os.Getenv(workerEnv) != "1" {
		return
	}
	if os.Getenv(testRegistration) == "1" {
		fmt.Fprintln(os.Stdout, "registered")
	}
	io.Copy(io.Discard, os.Stdin)
	os.Exit(0)
}

func TestWindowsReleaseTrial(t *testing.T) {
	for _, register := range []bool{true, false} {
		t.Run(fmt.Sprintf("register=%t", register), func(t *testing.T) {
			self, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(self)
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			exe, staged := filepath.Join(dir, "agent.exe"), filepath.Join(dir, "candidate.exe")
			for _, path := range []string{exe, staged} {
				if err := os.WriteFile(path, data, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			stagedImage, err := updateImage(staged)
			if err != nil {
				t.Fatal(err)
			}
			args := []string{"-test.run=^TestWindowsReleaseWorkerProcess$"}
			t.Setenv(testRegistration, "1")
			// The supervisor and old worker both map the installed image.
			// Stopping the old worker still leaves the supervisor mapped.
			supervisor, err := startUpdateWorker(exe, args)
			if err != nil {
				t.Fatal(err)
			}
			defer supervisor.stop()
			select {
			case <-supervisor.events:
			case <-time.After(10 * time.Second):
				t.Fatal("supervisor process did not start")
			}
			old, err := startUpdateWorker(exe, args)
			if err != nil {
				t.Fatal(err)
			}
			defer old.stop()

			timeout := 10 * time.Second
			if !register {
				t.Setenv(testRegistration, "0")
				timeout = 150 * time.Millisecond
			}
			u := updater{exe: exe, args: args}
			next, err := u.trial(t.Context(), old, staged, timeout)
			if next != nil {
				defer next.stop()
			}
			current, statErr := updateImage(exe)
			if statErr != nil {
				t.Fatal(statErr)
			}
			if !register {
				if next != nil || err == nil || !strings.Contains(err.Error(), "did not register") {
					t.Fatalf("trial outcome: %v, %v", next, err)
				}
				if !os.SameFile(current, old.image) {
					t.Fatal("trial replaced the executable after failing to register")
				}
				return
			}
			if err != nil || next == nil {
				t.Fatalf("trial outcome: %v, %v", next, err)
			}
			prev, err := updateImage(exe + ".prev")
			if err != nil {
				t.Fatal(err)
			}
			if !os.SameFile(current, stagedImage) || !os.SameFile(prev, old.image) {
				t.Fatal("registered candidate was not promoted or the previous image was lost")
			}
		})
	}
}
