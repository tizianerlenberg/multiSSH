//go:build linux || darwin

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

// The service keeps a supervisor from the known-good build alive throughout
// the trial. The configured executable stays in place until the candidate
// registers, so even losing power during the trial boots the previous build.
func runUpdateSupervisor(enabled, showKeys bool, channel, authKeys, wsHost string) (func(string), error) {
	if !enabled || showKeys {
		return nil, nil
	}
	if os.Getenv(workerEnv) == "1" {
		// fd 3 is the supervisor's lifetime pipe. It also handles SIGKILL of
		// the supervisor and works with launchd as well as systemd.
		lifetime := os.NewFile(3, "supervisor")
		events := os.NewFile(4, "registrations")
		syscall.CloseOnExec(3)
		syscall.CloseOnExec(4)
		os.Unsetenv(workerEnv)
		go func() {
			io.Copy(io.Discard, lifetime)
			os.Exit(0)
		}()
		return func(target string) {
			fmt.Fprintln(events, target)
		}, nil
	}

	u, err := newUpdater(channel, authKeys, wsHost)
	if err != nil {
		return nil, err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	err = superviseUpdates(ctx, u)
	if ctx.Err() != nil {
		os.Exit(0)
	}
	if err == nil {
		err = errors.New("agent worker exited")
	}
	return nil, err
}

func updateImage(path string) (os.FileInfo, error) { return os.Stat(path) }

func configureUpdateWorker(cmd *exec.Cmd, lifeIn, eventOut *os.File) {
	cmd.ExtraFiles = []*os.File{lifeIn, eventOut}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
}

func lockRelease(lock *os.File) error {
	return unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB)
}

func (u updater) refresh(next *updateWorker) (*updateWorker, error) {
	// Refresh the supervisor itself as well as the worker. Re-exec
	// preserves the service PID for systemd, launchd and direct runs.
	next.stop()
	if err := unix.Exec(u.exe, append([]string{u.exe}, u.args...), os.Environ()); err != nil {
		log.Printf("self-update: could not replace supervisor: %v", err)
	}
	return startUpdateWorker(u.exe, u.args)
}

func commitRelease(exe, staged string, known os.FileInfo) error {
	previous := staged + ".prev"
	if err := os.Link(exe, previous); err != nil {
		return err
	}
	defer os.Remove(previous)
	linked, err := os.Stat(previous)
	if err != nil {
		return err
	}
	if !os.SameFile(linked, known) {
		return errors.New("agent executable changed during trial")
	}
	current, err := os.Stat(exe)
	if err != nil {
		return err
	}
	if !os.SameFile(current, known) {
		return errors.New("agent executable changed during trial")
	}
	if err := os.Rename(previous, exe+".prev"); err != nil {
		return err
	}
	if err := os.Rename(staged, exe); err != nil {
		return err
	}
	if dir, err := os.Open(filepath.Dir(exe)); err == nil {
		dir.Sync()
		dir.Close()
	}
	return nil
}
