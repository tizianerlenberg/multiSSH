//go:build linux || darwin

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"multissh/internal/sshx"
)

const workerEnv = "MULTISSH_RELEASE_WORKER"

const releaseTrialTimeout = 3 * time.Minute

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

	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	exe, err = filepath.EvalSymlinks(exe)
	if err != nil {
		return nil, err
	}
	version, err := strconv.ParseUint(releaseVersion, 10, 64)
	if err != nil {
		return nil, err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	err = superviseUpdates(ctx, updater{
		exe: exe, channel: channel, keys: authKeys, host: wsHost,
		platform: runtime.GOOS + "-" + runtime.GOARCH,
		args:     os.Args[1:], version: version,
	})
	if ctx.Err() != nil {
		os.Exit(0)
	}
	if err == nil {
		err = errors.New("agent worker exited")
	}
	return nil, err
}

type updateWorker struct {
	image  os.FileInfo
	cmd    *exec.Cmd
	life   *os.File
	events <-chan string
	done   chan struct{}
	err    error
}

func startUpdateWorker(path string, args []string) (*updateWorker, error) {
	image, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	lifeIn, lifeOut, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer lifeIn.Close()
	eventIn, eventOut, err := os.Pipe()
	if err != nil {
		lifeOut.Close()
		return nil, err
	}
	defer eventOut.Close()

	cmd := exec.Command(path, args...)
	cmd.Env = append(os.Environ(), workerEnv+"=1")
	cmd.ExtraFiles = []*os.File{lifeIn, eventOut}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		eventIn.Close()
		lifeOut.Close()
		return nil, err
	}
	events := make(chan string, 64)
	worker := &updateWorker{image: image, cmd: cmd, life: lifeOut, events: events, done: make(chan struct{})}
	go func() {
		worker.err = cmd.Wait()
		close(worker.done)
	}()
	go func() {
		defer eventIn.Close()
		in := bufio.NewScanner(eventIn)
		for in.Scan() {
			select {
			case events <- in.Text():
			default:
				// A burst of reconnects does not need one check per event.
			}
		}
	}()
	return worker, nil
}

func (w *updateWorker) stop() {
	w.life.Close()
	w.cmd.Process.Kill()
	<-w.done
}

type updater struct {
	exe, channel, platform, keys, host string
	args                               []string
	version                            uint64
}

func updateInterval() time.Duration {
	return 5*time.Hour + time.Duration(rand.Int63n(int64(2*time.Hour)))
}

func superviseUpdates(ctx context.Context, u updater) error {
	worker, err := startUpdateWorker(u.exe, u.args)
	if err != nil {
		return err
	}
	defer func() { worker.stop() }()

	timer := time.NewTimer(updateInterval())
	defer timer.Stop()
	registered := make(map[string]bool)
	for {
		var targets []string
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-worker.done:
			return worker.err
		case target := <-worker.events:
			registered[target] = true
			targets = append(targets, target)
		case <-timer.C:
			timer.Reset(updateInterval())
			for target := range registered {
				targets = append(targets, target)
			}
		}
		for _, target := range targets {
			next, err := u.check(ctx, worker, target)
			if err != nil {
				log.Printf("self-update: %v", err)
			}
			if next == nil {
				return err
			}
			if worker != next {
				worker = next
				break
			}
		}
	}
}

func (u updater) check(ctx context.Context, old *updateWorker, target string) (*updateWorker, error) {
	src, err := newReleaseSource(target, u.host, u.channel, u.platform)
	if err != nil {
		return old, err
	}
	floorPath := u.exe + ".release-floor"
	floor, err := releaseFloor(floorPath, u.version)
	if err != nil {
		return old, err
	}
	manifest, staged, err := src.candidate(ctx, u.channel, u.platform, u.keys, u.exe, floor)
	if errors.Is(err, noRelease) {
		return old, nil
	}
	if err != nil {
		return old, err
	}
	defer os.Remove(staged)

	// Only one updater can replace a given executable at a time, even if
	// several agents share it. Re-read the floor after taking the lock.
	lock, err := os.OpenFile(u.exe+".update-lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return old, err
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return old, err
	}
	floor, err = releaseFloor(floorPath, u.version)
	if err != nil || manifest.Version <= floor {
		return old, err
	}
	current, err := os.Stat(u.exe)
	if err != nil {
		return old, err
	}
	if !os.SameFile(current, old.image) {
		return old, errors.New("agent executable changed since startup")
	}
	if err := ctx.Err(); err != nil {
		return old, err
	}
	// A failed or interrupted trial consumes its version. A corrected
	// release needs a new number, and replay cannot trigger a restart loop.
	if err := sshx.WriteFileAtomic(floorPath, []byte(strconv.FormatUint(manifest.Version, 10)+"\n"), 0o600); err != nil {
		return old, err
	}

	log.Printf("self-update: trying %s version %d", u.channel, manifest.Version)
	next, err := u.trial(ctx, old, staged, releaseTrialTimeout)
	if err == nil {
		log.Printf("self-update: version %d registered and is installed", manifest.Version)
		// Refresh the supervisor itself as well as the worker. Re-exec
		// preserves the service PID for systemd, launchd and direct runs.
		next.stop()
		if err := unix.Exec(u.exe, append([]string{u.exe}, u.args...), os.Environ()); err != nil {
			log.Printf("self-update: could not replace supervisor: %v", err)
		}
		return startUpdateWorker(u.exe, u.args)
	}
	if ctx.Err() != nil {
		return old, ctx.Err()
	}
	log.Printf("self-update: rolling back version %d: %v", manifest.Version, err)
	next, err = startUpdateWorker(u.exe, u.args)
	return next, err
}

func releaseFloor(path string, version uint64) (uint64, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return version, nil
	}
	if err != nil {
		return 0, err
	}
	stored, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid local release floor: %w", err)
	}
	return max(stored, version), nil
}

func (u updater) trial(ctx context.Context, old *updateWorker, staged string, timeout time.Duration) (*updateWorker, error) {
	old.stop()
	// Save a link to the known-good binary next to the stage, then check
	// for operator replacement before committing the candidate.
	previous := staged + ".prev"
	if err := os.Link(u.exe, previous); err != nil {
		return nil, err
	}
	defer os.Remove(previous)
	known, err := os.Stat(previous)
	if err != nil {
		return nil, err
	}
	if !os.SameFile(known, old.image) {
		return nil, errors.New("agent executable changed before trial")
	}
	next, err := startUpdateWorker(staged, u.args)
	if err != nil {
		return nil, err
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		err = ctx.Err()
	case <-timer.C:
		err = errors.New("candidate did not register before deadline")
	case <-next.done:
		err = fmt.Errorf("candidate exited before registering: %v", next.err)
	case <-next.events:
		err = commitRelease(u.exe, staged, previous, known)
	}
	if err != nil {
		next.stop()
		return nil, err
	}
	return next, nil
}

func commitRelease(exe, staged, previous string, known os.FileInfo) error {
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
