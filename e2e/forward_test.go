package e2e

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"multissh/internal/sshx"
)

func listenForForward(t *testing.T) *net.TCPListener {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	return listener
}

func TestAgentForwardsTCP(t *testing.T) {
	f := setup(t)
	f.startProxy()
	f.startAgent()
	f.waitForTarget(f.friendly)

	proxy := f.dialProxy()
	defer proxy.Close()
	agent, _, err := f.jumpTo(proxy, f.friendly)
	if err != nil {
		t.Fatal(err)
	}

	listener := listenForForward(t)
	listener.SetDeadline(time.Now().Add(5 * time.Second))
	destination := listener.Addr().String()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	forward, err := agent.DialContext(ctx, "tcp", destination)
	if err != nil {
		t.Fatal(err)
	}
	defer forward.Close()
	peer, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	peer.SetDeadline(time.Now().Add(5 * time.Second))

	request := []byte("request\x00\xff\n")
	reply := []byte("reply\x00\xfe\n")
	if _, err := forward.Write(request); err != nil {
		t.Fatal(err)
	}
	if err := forward.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(peer); err != nil || !bytes.Equal(got, request) {
		t.Fatalf("destination read %q, err %v, want %q and EOF", got, err, request)
	}
	if _, err := peer.Write(reply); err != nil {
		t.Fatal(err)
	}
	if err := peer.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(forward); err != nil || !bytes.Equal(got, reply) {
		t.Fatalf("client read %q, err %v, want %q and EOF", got, err, reply)
	}

	// The bad port makes this request fail without resolving the hostile name.
	badHost := "host.invalid\n\x1b[31m\u202e"
	_, _, err = agent.OpenChannel("direct-tcpip", ssh.Marshal(sshx.DirectTCPIP{
		DestHost: badHost,
		DestPort: 65536,
	}))
	requireChannelRejection(t, err, ssh.ConnectionFailed)

	_, _, err = agent.OpenChannel("direct-tcpip", nil)
	requireChannelRejection(t, err, ssh.ConnectionFailed)

	fp := ssh.FingerprintSHA256(f.userKey.PublicKey())
	f.requireForwardLog(fmt.Sprintf("open key=%s destination=%+q", fp, destination))
	f.requireForwardLog(fmt.Sprintf("refused (bad request) key=%s destination=%+q", fp, net.JoinHostPort(badHost, "65536")))
	f.requireForwardLog(fmt.Sprintf("refused (bad request) key=%s", fp))
	logs := f.agentLog.String()
	if strings.ContainsAny(logs, "\x1b\u202e") || strings.Contains(logs, "host.invalid\n") {
		t.Error("agent log contains unescaped characters from the requested destination")
	}

	if remote, err := agent.Listen("tcp", "127.0.0.1:0"); err == nil {
		remote.Close()
		t.Fatal("remote TCP forwarding was accepted")
	}
}

func (f *fixture) requireForwardLog(outcome string) {
	f.t.Helper()
	want := "embedded TCP forward " + outcome + "\n"
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(f.agentLog.String(), want) {
		if time.Now().After(deadline) {
			f.t.Errorf("agent log missing %q", want)
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func requireChannelRejection(t *testing.T, err error, reason ssh.RejectionReason) {
	t.Helper()
	var rejected *ssh.OpenChannelError
	if !errors.As(err, &rejected) || rejected.Reason != reason {
		t.Fatalf("channel open returned %v, want SSH rejection %v", err, reason)
	}
}

func TestAgentRejectsTCPForwarding(t *testing.T) {
	for _, mode := range []string{"disabled", "unauthorized"} {
		t.Run(mode, func(t *testing.T) {
			f := setup(t)
			if mode == "unauthorized" {
				// Keep the proxy login valid while denying the same key on the agent.
				otherKey, err := sshx.LoadOrCreateHostKey(filepath.Join(f.dir, "other_key"))
				if err != nil {
					t.Fatal(err)
				}
				writePub(t, filepath.Join(f.dir, "agent_authorized_keys"), otherKey.PublicKey())
			}
			f.startProxy()
			if mode == "disabled" {
				f.startAgent("-allow-tcp-forwarding=false")
			} else {
				f.startAgent()
			}
			f.waitForTarget(f.friendly)

			proxy := f.dialProxy()
			defer proxy.Close()
			agent, _, err := f.jumpTo(proxy, f.friendly)
			if mode == "unauthorized" {
				if err == nil || !strings.Contains(err.Error(), "unable to authenticate") {
					t.Fatalf("agent handshake returned %v, want authentication failure", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}

			listener := listenForForward(t)
			destination := listener.Addr().String()
			forward, err := agent.Dial("tcp", destination)
			if err == nil {
				forward.Close()
			}
			requireChannelRejection(t, err, ssh.Prohibited)
			fp := ssh.FingerprintSHA256(f.userKey.PublicKey())
			f.requireForwardLog(fmt.Sprintf("refused (disabled) key=%s destination=%+q", fp, destination))

			listener.SetDeadline(time.Now().Add(100 * time.Millisecond))
			peer, err := listener.AcceptTCP()
			if err == nil {
				peer.Close()
				t.Fatal("agent dialled the destination")
			}
			var timeout net.Error
			if !errors.As(err, &timeout) || !timeout.Timeout() {
				t.Fatalf("accept returned %v, want timeout", err)
			}
		})
	}
}
