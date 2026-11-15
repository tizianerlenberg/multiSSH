//go:build !windows

package main

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"syscall"

	"github.com/creack/pty"
	"time"
)

type unixShell struct {
	f   *os.File
	cmd *exec.Cmd
}

// startShell runs an interactive shell, or a single command when one is given.
func startShell(command, term string, cols, rows uint16) (ptyProcess, error) {
	args := []string{shellPath()}
	if command != "" {
		args = append(args, "-c", command)
	}

	cmd := exec.Command(args[0], args[1:]...)
	cmd.Env = append(os.Environ(), "TERM="+term)

	f, err := pty.StartWithSize(cmd, &pty.Winsize{Rows: rows, Cols: cols})
	if err != nil {
		return nil, err
	}
	return &unixShell{f: f, cmd: cmd}, nil
}

func (s *unixShell) Read(p []byte) (int, error)  { return s.f.Read(p) }
func (s *unixShell) Write(p []byte) (int, error) { return s.f.Write(p) }

func (s *unixShell) Resize(cols, rows uint16) error {
	return pty.Setsize(s.f, &pty.Winsize{Rows: rows, Cols: cols})
}

func (s *unixShell) Wait() (uint32, error) {
	err := s.cmd.Wait()
	if ee, ok := err.(*exec.ExitError); ok {
		return uint32(ee.ExitCode()), nil
	}
	return 0, err
}

// Terminate hangs up the terminal and signals the shell's entire process group.
// Closing the pty alone is not enough: removing the group signal was measured
// to leave a foreground process running after an abrupt disconnect. Jobs
// backgrounded with & get their own process group and survive, exactly as they
// do under a normal sshd.
func (s *unixShell) Terminate() {
	s.f.Close()
	if s.cmd.Process != nil {
		syscall.Kill(-s.cmd.Process.Pid, syscall.SIGHUP)
	}
}

func shellPath() string {
	if s := os.Getenv("SHELL"); s != "" {
		return s
	}
	for _, c := range []string{"/bin/bash", "/bin/sh"} {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return "/bin/sh"
}

// outputDrainTimeout bounds the wait for a finished command's output to reach
// the client. A pseudo-terminal here reports EOF once the child has gone and
// its output has been read, so the wait normally ends immediately and this is
// only reached when something the shell left behind still holds the terminal
// open.
const outputDrainTimeout = 5 * time.Second

// errPipesUnsupported is never returned here; it exists so the caller can be
// the same on every platform.
var errPipesUnsupported = errors.New("commands without a terminal are not supported on this platform")

// pipedCommand is a command run without a terminal: stdin, stdout and stderr
// are three plain pipes.
type pipedCommand struct {
	cmd            *exec.Cmd
	stdin          *os.File
	stdout, stderr *os.File
}

// startPiped runs a single command on pipes. It returns the process, the
// command's stderr, and a function that ends its input.
//
// The pipes are made here rather than by exec.Cmd's StdoutPipe: Wait on those
// closes them the moment the process exits, and the caller reads the output
// while it waits, so the last of it would be lost.
func startPiped(command string) (ptyProcess, io.Reader, func(), error) {
	inR, inW, err := os.Pipe()
	if err != nil {
		return nil, nil, nil, err
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		inR.Close()
		inW.Close()
		return nil, nil, nil, err
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		inR.Close()
		inW.Close()
		outR.Close()
		outW.Close()
		return nil, nil, nil, err
	}

	cmd := exec.Command(shellPath(), "-c", command)
	cmd.Env = os.Environ()
	cmd.Stdin, cmd.Stdout, cmd.Stderr = inR, outW, errW
	// Its own session, as the terminal variant gets from the pty: Terminate
	// signals the whole group.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}

	err = cmd.Start()
	// The child holds its own copies now; ours would keep the pipes open
	// after it has gone.
	inR.Close()
	outW.Close()
	errW.Close()
	if err != nil {
		inW.Close()
		outR.Close()
		errR.Close()
		return nil, nil, nil, err
	}

	p := &pipedCommand{cmd: cmd, stdin: inW, stdout: outR, stderr: errR}
	return p, errR, func() { inW.Close() }, nil
}

func (p *pipedCommand) Read(b []byte) (int, error)  { return p.stdout.Read(b) }
func (p *pipedCommand) Write(b []byte) (int, error) { return p.stdin.Write(b) }

// Resize has nothing to resize: there is no terminal.
func (p *pipedCommand) Resize(cols, rows uint16) error { return nil }

func (p *pipedCommand) Wait() (uint32, error) {
	err := p.cmd.Wait()
	if ee, ok := err.(*exec.ExitError); ok {
		if code := ee.ExitCode(); code >= 0 {
			return uint32(code), nil
		}
		// Killed by a signal: report it the way a shell would.
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return uint32(128 + int(ws.Signal())), nil
		}
		return 1, nil
	}
	return 0, err
}

func (p *pipedCommand) Terminate() {
	p.stdin.Close()
	p.stdout.Close()
	p.stderr.Close()
	if p.cmd.Process != nil {
		syscall.Kill(-p.cmd.Process.Pid, syscall.SIGHUP)
	}
}
