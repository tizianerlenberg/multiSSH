package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

var (
	checkUpdate = flag.Bool("check-update", false, "request a signed update check from the running Windows agent")
	windowsTask = flag.Bool("windows-task", false, "let the installed Windows scheduled task restart the agent after an update")
)

var restartForUpdate = errors.New("restarting through Windows recovery actions to load the installed release")

func runUpdateSupervisor(enabled, showKeys bool, channel, authKeys, wsHost string) (func(string), error) {
	if *checkUpdate {
		exe, err := os.Executable()
		if err != nil {
			return nil, err
		}
		exe, err = filepath.EvalSymlinks(exe)
		if err != nil {
			return nil, err
		}
		// Only the presence of this file matters. Opening without truncating
		// lets concurrent operator requests coalesce.
		f, err := os.OpenFile(exe+updateRequestSuffix, os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, err
		}
		if err := f.Close(); err != nil {
			return nil, err
		}
		os.Exit(0)
	}
	if !enabled || showKeys {
		return nil, nil
	}
	if os.Getenv(workerEnv) == "1" {
		os.Unsetenv(workerEnv)
		// Go does not support ExtraFiles on Windows. The GUI agent does not
		// use its standard handles for terminal sessions or logging to file.
		go func() {
			io.Copy(io.Discard, os.Stdin)
			os.Exit(0)
		}()
		return func(target string) { fmt.Fprintln(os.Stdout, target) }, nil
	}

	u, err := newUpdater(channel, authKeys, wsHost)
	if err != nil {
		return nil, err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	requests := time.NewTicker(time.Second)
	defer requests.Stop()
	u.requests = requests.C

	if runWindowsService(func() {
		u.restartOnUpdate = true
		if err := superviseUpdates(ctx, u); ctx.Err() == nil {
			// Exiting from inside the service handler without reporting
			// Stopped invokes the existing SCM restart-on-failure action.
			log.Print(err)
			os.Exit(1)
		}
	}, cancel) {
		os.Exit(0)
	}

	u.restartOnUpdate = *windowsTask
	err = superviseUpdates(ctx, u)
	if ctx.Err() != nil {
		os.Exit(0)
	}
	// A nonzero exit invokes the task's configured restart-on-failure.
	return nil, err
}

func configureUpdateWorker(cmd *exec.Cmd, lifeIn, eventOut *os.File) {
	cmd.Stdin, cmd.Stdout, cmd.Stderr = lifeIn, eventOut, os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.CREATE_NO_WINDOW,
	}
}

func lockRelease(lock *os.File) error {
	var offset windows.Overlapped
	return windows.LockFileEx(windows.Handle(lock.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &offset)
}

func updateImage(path string) (os.FileInfo, error) {
	// Stat by handle records the image's file ID now. A path-based Stat
	// defers finding the ID, which could resolve to a replacement image.
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return f.Stat()
}

func (u updater) refresh(next *updateWorker) (*updateWorker, error) {
	if u.restartOnUpdate {
		next.stop()
		return nil, restartForUpdate
	}
	return next, nil
}

func commitRelease(exe, staged string, known os.FileInfo) error {
	current, err := os.Stat(exe)
	if err != nil {
		return err
	}
	if !os.SameFile(current, known) {
		return errors.New("agent executable changed during trial")
	}
	previous := exe + ".prev"
	// A direct run can still be supervising from .prev after an earlier
	// update. Windows lets us rename a mapped image, but cannot delete or
	// replace it. Move that older backup aside if it is still mapped.
	if err := replaceWindowsRelease(exe, staged, previous, os.Rename); err != nil {
		return err
	}
	return nil
}
