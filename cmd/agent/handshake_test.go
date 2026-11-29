package main

import (
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestProxyHandshakeDeadline(t *testing.T) {
	raw, peer := net.Pipe()
	defer peer.Close()
	defer raw.Close()
	go io.Copy(io.Discard, peer)

	done := make(chan error, 1)
	go func() {
		client, err := handshakeProxy(raw, "127.0.0.1:22", &ssh.ClientConfig{
			Timeout:         50 * time.Millisecond,
			HostKeyCallback: func(string, net.Addr, ssh.PublicKey) error { return nil },
		})
		if client != nil {
			client.Close()
		}
		done <- err
	}()

	select {
	case err := <-done:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("handshake error = %v, want deadline exceeded", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("handshake did not return after the deadline")
	}
}
