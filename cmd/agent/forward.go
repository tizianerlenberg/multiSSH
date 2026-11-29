package main

import (
	"context"
	"io"
	"log"
	"net"
	"strconv"
	"time"

	"golang.org/x/crypto/ssh"
	"multissh/internal/sshx"
)

func serveDirectTCPIP(ctx context.Context, nc ssh.NewChannel, fingerprint string, allowed bool) {
	var request sshx.DirectTCPIP
	decodeErr := ssh.Unmarshal(nc.ExtraData(), &request)
	destination := net.JoinHostPort(request.DestHost, strconv.FormatUint(uint64(request.DestPort), 10))
	if decodeErr == nil {
		log.Printf("embedded TCP forward key=%s destination=%+q", fingerprint, destination)
	}
	if !allowed {
		nc.Reject(ssh.Prohibited, "TCP forwarding is disabled")
		return
	}
	if decodeErr != nil || request.DestHost == "" || request.DestPort == 0 || request.DestPort > 65535 {
		nc.Reject(ssh.ConnectionFailed, "invalid TCP forwarding destination")
		return
	}

	dialer := net.Dialer{Timeout: 10 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", destination)
	if err != nil {
		nc.Reject(ssh.ConnectionFailed, "could not connect to TCP forwarding destination")
		return
	}
	defer conn.Close()

	ch, reqs, err := nc.Accept()
	if err != nil {
		return
	}
	defer ch.Close()
	go func() {
		// Requests end on channel close, even if the TCP peer is still
		// idle. An SSH half-close leaves requests open and TCP can reply.
		ssh.DiscardRequests(reqs)
		conn.Close()
	}()

	tcp := conn.(*net.TCPConn)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if _, err := io.Copy(tcp, ch); err != nil {
			tcp.Close()
			ch.Close()
			return
		}
		tcp.CloseWrite()
	}()
	if _, err := io.Copy(ch, tcp); err != nil {
		tcp.Close()
		ch.Close()
	} else {
		ch.CloseWrite()
	}
	<-done
}
