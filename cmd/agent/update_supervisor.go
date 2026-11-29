//go:build linux || darwin || windows

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"multissh/internal/sshx"
)

const workerEnv = "MULTISSH_RELEASE_WORKER"
const updateRequestSuffix = ".update-request"

const releaseTrialTimeout = 3 * time.Minute

func newUpdater(channel, authKeys, wsHost string) (updater, error) {
	exe, err := os.Executable()
	if err != nil {
		return updater{}, err
	}
	exe, err = filepath.EvalSymlinks(exe)
	if err != nil {
		return updater{}, err
	}
	version, err := strconv.ParseUint(releaseVersion, 10, 64)
	if err != nil {
		return updater{}, err
	}
	return updater{
		exe: exe, channel: channel, keys: authKeys, host: wsHost,
		platform: runtime.GOOS + "-" + runtime.GOARCH,
		args:     os.Args[1:], version: version,
	}, nil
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
	image, err := updateImage(path)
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
	configureUpdateWorker(cmd, lifeIn, eventOut)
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
	restartOnUpdate                    bool
	requests                           <-chan time.Time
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
			if worker.err == nil {
				return errors.New("agent worker exited")
			}
			return worker.err
		case target := <-worker.events:
			registered[target] = true
			targets = append(targets, target)
		case <-u.requests:
			if err := os.Remove(u.exe + updateRequestSuffix); err != nil {
				if !errors.Is(err, os.ErrNotExist) {
					log.Printf("self-update: update request: %v", err)
				}
				continue
			}
			for target := range registered {
				targets = append(targets, target)
			}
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
	if err := lockRelease(lock); err != nil {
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
	// The signing key or its options may have changed during the download.
	// Recheck the exact manifest and signature before recording the trial.
	if err := manifest.verify(u.keys); err != nil {
		return old, fmt.Errorf("rechecking release signature before trial: %w", err)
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
		return u.refresh(next)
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
		err = ctx.Err()
		if err == nil {
			err = commitRelease(u.exe, staged, old.image)
		}
	}
	if err != nil {
		next.stop()
		return nil, err
	}
	return next, nil
}
