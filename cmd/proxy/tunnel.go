package main

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"multissh/internal/sshx"

	"golang.org/x/crypto/ssh"
)

const (
	maxPendingTunnelOpens = 8
	maxStalledTunnelOpens = 2
)

// tunnelOpener is shared by all names of one agent connection. SSH has no
// channel-open cancellation, so a timed-out open still uses a slot until it
// returns. Closing the connection releases opens that never get a reply.
type tunnelOpener struct {
	mu      sync.Mutex
	pending int
	stalled int
	closing bool
}

func (o *tunnelOpener) open(agent ssh.Conn, timeout time.Duration) (ssh.Channel, <-chan *ssh.Request, error) {
	o.mu.Lock()
	if o.closing || o.pending >= maxPendingTunnelOpens {
		o.mu.Unlock()
		return nil, nil, errors.New("agent is closing or has too many pending tunnel opens")
	}
	o.pending++
	o.mu.Unlock()

	type result struct {
		ch   ssh.Channel
		reqs <-chan *ssh.Request
		err  error
	}
	done := make(chan result)
	abandoned := make(chan struct{})
	go func() {
		ch, reqs, err := agent.OpenChannel(sshx.TunnelChannelType, sshx.MarshalTunnelRequest())
		stalled := false
		select {
		case done <- result{ch, reqs, err}:
		case <-abandoned:
			stalled = true
			if err == nil {
				ch.Close()
			}
		}
		o.mu.Lock()
		o.pending--
		if stalled {
			o.stalled--
		}
		o.mu.Unlock()
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case r := <-done:
		if r.err != nil {
			return nil, nil, fmt.Errorf("agent refused tunnel: %w", r.err)
		}
		return r.ch, r.reqs, nil
	case <-timer.C:
		o.mu.Lock()
		o.stalled++
		evict := !o.closing && o.stalled >= maxStalledTunnelOpens
		if evict {
			o.closing = true
		}
		o.mu.Unlock()
		close(abandoned)
		if evict {
			go agent.Close()
		}
		return nil, nil, fmt.Errorf("agent did not answer within %s", timeout)
	}
}
