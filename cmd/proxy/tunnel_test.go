package main

import (
	"io"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/ssh"
)

type controlledTunnelConn struct {
	ssh.Conn
	started chan struct{}
	closed  chan struct{}
	reply   chan ssh.Channel
}

func (c *controlledTunnelConn) OpenChannel(string, []byte) (ssh.Channel, <-chan *ssh.Request, error) {
	c.started <- struct{}{}
	select {
	case <-c.closed:
		return nil, nil, io.EOF
	case ch := <-c.reply:
		return ch, nil, nil
	}
}

func (c *controlledTunnelConn) Close() error {
	close(c.closed)
	return nil
}

type trackedTunnel struct {
	ssh.Channel
	closed bool
}

func (ch *trackedTunnel) Close() error {
	ch.closed = true
	return nil
}

func TestPendingTunnelOpensShareLimitAndEvictStalledConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn := &controlledTunnelConn{
			started: make(chan struct{}, maxPendingTunnelOpens),
			closed:  make(chan struct{}),
		}
		entry := &registration{conn: conn}
		reg := newRegistry()
		for _, name := range []string{"target", "target.aaaa"} {
			if err := reg.add(name, entry); err != nil {
				t.Fatal(err)
			}
		}

		results := make(chan error, maxPendingTunnelOpens)
		for i := 0; i < maxPendingTunnelOpens; i++ {
			go func() {
				agent := reg.get("target")
				_, _, err := agent.tunnels.open(agent.conn, time.Second)
				results <- err
			}()
		}
		synctest.Wait()
		if len(conn.started) != maxPendingTunnelOpens {
			t.Fatalf("started %d tunnel opens, want %d", len(conn.started), maxPendingTunnelOpens)
		}
		alias := reg.get("target.aaaa")
		if _, _, err := alias.tunnels.open(alias.conn, time.Second); err == nil || !strings.Contains(err.Error(), "too many pending") {
			t.Fatalf("open via alias = %v, want immediate rejection at the shared limit", err)
		}

		// The timers all expire together. Closing the transport may cause
		// the remaining opens to return an error before their timers fire.
		for i := 0; i < maxPendingTunnelOpens; i++ {
			if err := <-results; err == nil {
				t.Fatal("open unexpectedly succeeded")
			}
		}
		synctest.Wait()
		select {
		case <-conn.closed:
		default:
			t.Fatal("agent connection stayed open after repeated timeouts")
		}
		if entry.tunnels.pending != 0 || entry.tunnels.stalled != 0 {
			t.Fatal("closing the connection did not release all pending opens")
		}
	})
}

func TestLateTunnelReplyClosesChannelWithoutEvictingAgent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn := &controlledTunnelConn{
			started: make(chan struct{}, 2),
			closed:  make(chan struct{}),
			reply:   make(chan ssh.Channel, 1),
		}
		var opener tunnelOpener
		if _, _, err := opener.open(conn, time.Second); err == nil || !strings.Contains(err.Error(), "did not answer") {
			t.Fatalf("open = %v, want timeout", err)
		}
		if opener.pending != 1 {
			t.Fatal("timed-out open lost its slot before the reply")
		}
		late := &trackedTunnel{}
		conn.reply <- late
		synctest.Wait()
		if !late.closed || opener.pending != 0 || opener.stalled != 0 {
			t.Fatal("late reply did not close the channel and release its slot")
		}

		next := &trackedTunnel{}
		conn.reply <- next
		if ch, _, err := opener.open(conn, time.Second); err != nil || ch != next || next.closed {
			t.Fatalf("next open = %v, %v; want a usable channel", ch, err)
		}
	})
}
