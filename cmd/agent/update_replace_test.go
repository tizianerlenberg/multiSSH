package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestReplaceWindowsRelease(t *testing.T) {
	blocked := errors.New("rename blocked")
	for _, tc := range []struct {
		name       string
		failSource string
		want       string
		wantPrev   string
	}{
		{name: "success", want: "candidate", wantPrev: "current"},
		{name: "cannot park old backup", failSource: "agent.exe.prev", want: "current", wantPrev: "older"},
		{name: "cannot move current image", failSource: "agent.exe", want: "current", wantPrev: "older"},
		{name: "cannot install candidate", failSource: "candidate.exe", want: "current", wantPrev: "older"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			exe := filepath.Join(dir, "agent.exe")
			stage := filepath.Join(dir, "candidate.exe")
			prev := exe + ".prev"
			for path, contents := range map[string]string{exe: "current", prev: "older", stage: "candidate"} {
				if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			failed := false
			err := replaceWindowsRelease(exe, stage, prev, func(from, to string) error {
				if !failed && filepath.Base(from) == tc.failSource {
					failed = true
					return blocked
				}
				return os.Rename(from, to)
			})
			if tc.failSource == "" && err != nil || tc.failSource != "" && !errors.Is(err, blocked) {
				t.Fatalf("replace: %v", err)
			}
			for path, want := range map[string]string{exe: tc.want, prev: tc.wantPrev} {
				if data, err := os.ReadFile(path); err != nil || string(data) != want {
					t.Fatalf("read %s: got %q, %v, want %q", filepath.Base(path), data, err, want)
				}
			}
		})
	}
}
