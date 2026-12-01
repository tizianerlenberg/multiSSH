// multiSSH agent: runs on the target, dials out to the proxy, and serves a
// self-contained SSH server over the tunnel.
//
// It binds no listening port. It reads no system SSH configuration, uses no
// PAM, and switches no users, which is precisely what makes it a rescue tool:
// a broken sshd on this machine has no bearing on whether you can get in.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"multissh/internal/release"
	"multissh/internal/sshx"
)

const (
	minBackoff = time.Second
	maxBackoff = 60 * time.Second
	// healthySession is how long a connection must last to count as good
	// enough to reset the backoff.
	healthySession = 60 * time.Second
)

// embeddedHandshakeTimeout bounds the inner SSH handshake, the way the proxy's
// handshakeTimeout bounds an unauthenticated connection to it.
//
// It has to be enforced here by hand. The inner server runs over an
// ssh.Channel wrapped in sshx.ChannelConn, whose SetDeadline is a no-op --
// there is nothing underneath an SSH channel for a deadline to act on. So a
// tunnel opened and then left silent held a goroutine and a channel on the
// target for as long as the user's connection lasted, with nothing anywhere
// reporting it. Overridable because the ten-second link this tool exists for
// is exactly where a fixed bound is most likely to be wrong.
var embeddedHandshakeTimeout = 30 * time.Second

// ptyProcess is a shell attached to a pseudo-terminal. The implementations
// live in pty_unix.go and pty_windows.go; nothing else in the agent knows
// which platform it is on.
type ptyProcess interface {
	io.Reader
	io.Writer
	Resize(cols, rows uint16) error
	Wait() (uint32, error)
	// Terminate ends the shell, and as much of what it started as the
	// platform allows.
	Terminate()
}

// Set by the workstation release build. Development and bootstrap builds
// start at zero and retain any committed or attempted version on disk.
var releaseVersion = "0"

// Set by deploy/build.sh and the Nix package to the commit built from, as
// sshx.RevisionFromStamp reads it; empty for a dirty or unknown tree. Display
// only: nothing here or on the proxy decides anything by it.
var sourceStamp = ""

func main() {
	var (
		proxyAddr          = flag.String("proxy", "", "proxy websocket URL, e.g. wss://multissh.example.com/agent")
		hostKey            = flag.String("host-key", "agent_host_key", "host key of the embedded ssh server; it also signs this agent in to the proxy")
		authKeys           = flag.String("authorized-keys", "agent_authorized_keys", "keys allowed to log in here")
		proxyHost          = flag.String("proxy-host", "", "override the HTTP Host header for ws/wss (use when DNS is unavailable)")
		certFile           = flag.String("cert", "agent_host_key-cert.pub", "certificate on the host key naming this machine, issued by the proxy")
		caFile             = flag.String("ca", "proxy_ca.pub", "the proxy's certificate authority, pinned")
		showKeys           = flag.Bool("show-keys", false, "create the host key if absent, print its public half, and exit")
		logFile            = flag.String("log", "", "append logs to this file instead of stderr")
		hsTimeout          = flag.Duration("handshake-timeout", embeddedHandshakeTimeout, "how long a tunnel may stay silent before the embedded server closes it")
		allowTCPForwarding = flag.Bool("allow-tcp-forwarding", true, "allow authenticated users to forward TCP connections from this agent")
		selfUpdate         = flag.Bool("self-update", true, "check for signed updates")
		updateChannel      = flag.String("update-channel", "stable", "signed update channel: stable or beta")

		// Removed in protocol v2. Still parsed, so that a service installed
		// before then fails with a reason in its log rather than with a usage
		// dump that names neither the cause nor the fix.
		oldIdentity = flag.String("identity", "", "removed: the agent signs in with -host-key")
		oldIDCert   = flag.String("identity-cert", "", "removed: see -cert")
	)
	flag.Parse()
	embeddedHandshakeTimeout = *hsTimeout
	log.SetFlags(log.Ltime)

	// The Windows build is linked as a GUI binary so that starting it does not
	// open a console window -- one that anybody could then close, taking the
	// agent with it. That leaves it with no usable stderr, so on Windows this
	// is the only place its logs can go, and the installer always passes it.
	if *logFile != "" {
		f, err := os.OpenFile(*logFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			log.Fatalf("log file: %v", err)
		}
		defer f.Close()
		log.SetOutput(f)
		log.SetFlags(log.Ldate | log.Ltime)
	}

	if *oldIdentity != "" || *oldIDCert != "" {
		log.Fatalf("this agent signs in to the proxy with its host key and has no separate identity key " +
			"(-identity and -identity-cert are gone since protocol v2). Re-enrol: run the installer again " +
			"with --reenroll (-Reenroll on Windows). It keeps agent_host_key, so the machine keeps its name.")
	}

	if !release.IsChannel(*updateChannel) {
		log.Fatal("-update-channel must be stable or beta")
	}
	registered, err := runUpdateSupervisor(*selfUpdate, *showKeys, *updateChannel, *authKeys, *proxyHost)
	if err != nil {
		log.Fatalf("agent supervisor: %v", err)
	}

	hostSigner, err := sshx.LoadOrCreateHostKey(*hostKey)
	if err != nil {
		log.Fatalf("host key: %v", err)
	}
	// Enrolment needs the public half before there is a certificate to run
	// with. Doing it here means the installer needs no ssh-keygen, which a
	// minimal container or a stock Windows box may not have.
	if *showKeys {
		fmt.Printf("host %s", ssh.MarshalAuthorizedKey(hostSigner.PublicKey()))
		return
	}

	log.Printf("host key %s", ssh.FingerprintSHA256(hostSigner.PublicKey()))

	// The certificate carries our names, so the proxy need not remember us.
	// The name we present must match a principal in it.
	//
	// It is a *user* certificate on the host key: it signs this agent in to
	// the proxy and nothing else. The embedded server still presents the
	// plain host key to users, never a certificate. If the proxy certified it
	// as a host key, a compromised proxy could mint one for a machine it
	// controls and impersonate this target to the user with no warning. On
	// trust-on-first-use it cannot, and the canonical name commits to this key
	// so the user can check it by eye. Using one key for both is safe; see
	// docs/design-notes.md.
	cert, err := sshx.LoadCert(*certFile)
	if err != nil {
		log.Fatalf("certificate: %v (enrol this machine first)", err)
	}
	if !sshx.SameKey(cert.Key, hostSigner.PublicKey()) {
		log.Fatalf("certificate %s is not on this host key (%s), perhaps one from before protocol v2; re-enrol",
			*certFile, ssh.FingerprintSHA256(hostSigner.PublicKey()))
	}
	authSigner, err := ssh.NewCertSigner(cert, hostSigner)
	if err != nil {
		log.Fatalf("certificate: %v", err)
	}
	if len(cert.ValidPrincipals) == 0 {
		log.Fatalf("certificate carries no name")
	}
	canonical := cert.ValidPrincipals[0]
	log.Printf("canonical name %s", canonical)

	if !sshx.VerifyCanonicalName(canonical, hostSigner.PublicKey()) {
		log.Fatalf("certificate names %q but that does not match this host key; re-enrol", canonical)
	}

	hostKeyCB, err := proxyVerifier(*caFile)
	if err != nil {
		log.Fatalf("proxy verification: %v", err)
	}

	clientCfg := &ssh.ClientConfig{
		User: canonical,
		Auth: []ssh.AuthMethod{ssh.PublicKeys(authSigner)},
		// The identification string carries the protocol version, so a proxy
		// too new for this agent can say so before authentication rather than
		// failing in some later, less legible way.
		ClientVersion:   sshx.AgentVersion(ownBuildID(), runtime.GOOS, runtime.GOARCH, sshx.RevisionFromStamp(sourceStamp)),
		HostKeyCallback: hostKeyCB,
		// Whatever the proxy refuses us for, it says here. Without this the
		// message would be discarded and the operator would see only that
		// authentication failed.
		BannerCallback: func(msg string) error {
			for _, line := range strings.Split(strings.TrimSpace(msg), "\n") {
				log.Printf("proxy says: %s", strings.TrimSpace(line))
			}
			return nil
		},
		Timeout: 10 * time.Second,
	}
	log.Printf("protocol %s, build %s, platform %s/%s",
		sshx.DescribeProtocol(sshx.ProtocolVersion), ownBuildID(), runtime.GOOS, runtime.GOARCH)

	// Hold a registration open with every proxy at once rather than failing
	// over between them. One certificate is valid at all of them, so this
	// costs one connection each and removes any failover delay: whichever
	// proxy the user reaches, this machine is already there.
	var proxies []string
	for _, p := range strings.Split(*proxyAddr, ",") {
		if p = strings.TrimSpace(p); p != "" {
			proxies = append(proxies, p)
		}
	}
	if len(proxies) == 0 {
		log.Fatal("-proxy is required, e.g. wss://multissh.example.com/agent")
	}

	work := func() {
		var wg sync.WaitGroup
		for _, p := range proxies {
			wg.Add(1)
			go func(target string) {
				defer wg.Done()
				maintain(target, *proxyHost, clientCfg, hostSigner, *authKeys, *allowTCPForwarding, registered)
			}(p)
		}
		wg.Wait()
	}

	// On Windows a machine-wide install runs under the service control
	// manager, which has to be answered or it kills the process for not
	// responding. Everywhere else, and for a Windows user install, this is a
	// no-op and the work simply runs.
	if !runAsServiceIfNeeded(work) {
		work()
	}
}

// ownBuildID hashes this executable, so a machine reports the binary it is
// really running rather than whatever was recorded at install time -- the two
// drift apart the moment an update half-finishes.
//
// Computed once at startup and cached: after an update the file at this path
// has been replaced, and on Linux the running process's executable is by then
// an unlinked inode that cannot be reopened.
var ownBuildID = sync.OnceValue(func() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	id, err := sshx.BuildIDOfFile(exe)
	if err != nil {
		return ""
	}
	return id
})

// maintain keeps one proxy registration alive forever. The agent is the side
// that must survive NAT timeouts, laptop sleep and the proxy restarting, so
// this never gives up.
func maintain(target, wsHost string, cfg *ssh.ClientConfig, hostSigner ssh.Signer, authKeys string, allowTCPForwarding bool, registered func(string)) {
	backoff := minBackoff
	for {
		started := time.Now()
		err := session(target, wsHost, cfg, hostSigner, authKeys, allowTCPForwarding, registered)
		log.Printf("[%s] disconnected: %v", target, err)

		// A session that stayed up proves this proxy is reachable, so start
		// over from a short delay. Without this the backoff only ever grows,
		// and an agent that has reconnected a few times over its life is stuck
		// waiting the maximum every time -- slowest exactly when it matters.
		if time.Since(started) >= healthySession {
			backoff = minBackoff
		}

		jitter := time.Duration(rand.Int63n(int64(backoff / 2)))
		time.Sleep(backoff + jitter)
		if backoff < maxBackoff {
			backoff *= 2
		}
	}
}

// proxyVerifier authenticates the proxy by its certificate authority rather
// than a specific key, so the proxy can be rebuilt on new hardware with a fresh
// host key and every agent still accepts it. That is what makes the proxy
// recoverable from a single backed-up file.
func proxyVerifier(caPath string) (ssh.HostKeyCallback, error) {
	caPub, err := sshx.LoadPublicKey(caPath)
	if err != nil {
		return nil, err
	}
	log.Printf("trusting proxies certified by %s", ssh.FingerprintSHA256(caPub))
	checker := &ssh.CertChecker{
		IsHostAuthority: func(auth ssh.PublicKey, _ string) bool {
			return sshx.SameKey(auth, caPub)
		},
	}
	return checker.CheckHostKey, nil
}

// dialProxy reaches the proxy over a WebSocket, which is ordinary HTTP/1.1
// with an Upgrade header. That survives restrictive firewalls and lets a
// reverse proxy front the service on :443, since it is indistinguishable from
// HTTPS on the wire.
//
// hostOverride sets the HTTP Host header independently of the address dialled,
// so a target can reach the proxy by IP when DNS is unavailable -- a plausible
// state of affairs for something billed as a last resort. It is not enough for
// wss:// to a bare IP, which would also need the TLS SNI overridden.
func dialProxy(target, hostOverride string, timeout time.Duration) (net.Conn, error) {
	if !strings.HasPrefix(target, "ws://") && !strings.HasPrefix(target, "wss://") {
		return nil, fmt.Errorf("-proxy must be a ws:// or wss:// URL, got %q", target)
	}

	// This context bounds the HTTP upgrade only.
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	c, _, err := websocket.Dial(ctx, target, &websocket.DialOptions{Host: hostOverride})
	if err != nil {
		return nil, err
	}
	// The session's own context must outlive the dial, or it would be
	// cancelled the moment this function returns.
	return websocket.NetConn(context.Background(), c, websocket.MessageBinary), nil
}

// canonicalAddr reduces a target to host:port. Host key checking parses this
// with net.SplitHostPort, so handing it a whole ws:// URL fails before the
// certificate is ever examined.
func canonicalAddr(target string) string {
	u, err := url.Parse(target)
	if err != nil {
		return target
	}
	if u.Port() != "" {
		return u.Host
	}
	if u.Scheme == "wss" {
		return net.JoinHostPort(u.Host, "443")
	}
	return net.JoinHostPort(u.Host, "80")
}

// handshakeProxy bounds SSH negotiation separately from the WebSocket upgrade.
func handshakeProxy(raw net.Conn, addr string, cfg *ssh.ClientConfig) (*ssh.Client, error) {
	if cfg.Timeout > 0 {
		if err := raw.SetDeadline(time.Now().Add(cfg.Timeout)); err != nil {
			raw.Close()
			return nil, err
		}
	}
	conn, chans, reqs, err := ssh.NewClientConn(raw, addr, cfg)
	if err != nil {
		return nil, err // NewClientConn closes raw on failure.
	}
	if err := raw.SetDeadline(time.Time{}); err != nil {
		conn.Close()
		return nil, err
	}
	return ssh.NewClient(conn, chans, reqs), nil
}

// session holds one registration open until the connection dies.
func session(addr, wsHost string, cfg *ssh.ClientConfig, hostSigner ssh.Signer, authKeys string, allowTCPForwarding bool, registered func(string)) error {
	raw, err := dialProxy(addr, wsHost, cfg.Timeout)
	if err != nil {
		return err
	}
	client, err := handshakeProxy(raw, canonicalAddr(addr), cfg)
	if err != nil {
		return err
	}
	defer client.Close()

	// A proxy ahead of this agent still serves it -- refusing would strand the
	// machine over a difference it may not even notice -- but the mismatch is
	// worth saying out loud, since an upgrade sweep has to start somewhere.
	if pv := sshx.ParseProxyVersion(client.ServerVersion()); pv > sshx.ProtocolVersion {
		log.Printf("[%s] proxy speaks protocol %s, this agent %s; consider updating this machine",
			addr, sshx.DescribeProtocol(pv), sshx.DescribeProtocol(sshx.ProtocolVersion))
	}
	log.Printf("registered with proxy at %s", addr)

	// Keep the NAT mapping alive from the inside; consumer routers can expire
	// idle entries in well under a minute.
	go func() {
		t := time.NewTicker(25 * time.Second)
		defer t.Stop()
		for range t.C {
			if _, _, err := client.SendRequest("keepalive@openssh.com", true, nil); err != nil {
				client.Close()
				return
			}
		}
	}()

	go func() {
		for nc := range client.HandleChannelOpen(sshx.TunnelChannelType) {
			// The payload only describes the tunnel; nothing in version 1
			// changes what happens next, so an unknown version is served and
			// noted rather than refused. Refusing would turn a proxy upgrade
			// into an outage on every machine not updated in step.
			req := sshx.ParseTunnelRequest(nc.ExtraData())
			ch, chReqs, err := nc.Accept()
			if err != nil {
				continue
			}
			go ssh.DiscardRequests(chReqs)
			go serveEmbedded(ch, hostSigner, authKeys, int(req.Version), allowTCPForwarding)
		}
	}()

	if registered != nil {
		// The proxy answers this existing keepalive after adding the agent
		// to its registry. SSH authentication alone can precede rejection.
		go func() {
			ok, _, err := client.SendRequest("keepalive@openssh.com", true, nil)
			if err == nil && ok {
				registered(addr)
			}
		}()
	}

	return client.Wait()
}

// serveEmbedded runs a complete SSH server across one tunnel channel. The
// client's handshake terminates here, so the proxy sees only ciphertext.
func serveEmbedded(ch ssh.Channel, hostSigner ssh.Signer, authKeys string, tunnelVersion int, allowTCPForwarding bool) {
	if tunnelVersion > sshx.ProtocolVersion {
		log.Printf("tunnel opened at protocol %s, above this agent's %s; serving it anyway",
			sshx.DescribeProtocol(tunnelVersion), sshx.DescribeProtocol(sshx.ProtocolVersion))
	}
	allowed, refused, err := sshx.LoadAuthorizedKeys(authKeys)
	if err != nil {
		log.Printf("authorized_keys: %v", err)
		ch.Close()
		return
	}
	for _, r := range refused {
		log.Printf("authorized_keys: %s: %s", authKeys, r)
	}

	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if !allowed[string(key.Marshal())] {
				return nil, fmt.Errorf("key not authorized")
			}
			return &ssh.Permissions{Extensions: map[string]string{
				"key-fingerprint": ssh.FingerprintSHA256(key),
			}}, nil
		},
	}
	cfg.AddHostKey(hostSigner)

	// Closing the channel is what bounds the handshake: it makes the read
	// underneath NewServerConn fail. Guarded so that a timer firing alongside a
	// handshake that has just succeeded cannot tear down a good session.
	var (
		hsMu     sync.Mutex
		hsDone   bool
		timedOut bool
	)
	hsTimer := time.AfterFunc(embeddedHandshakeTimeout, func() {
		hsMu.Lock()
		defer hsMu.Unlock()
		if hsDone {
			return
		}
		hsDone, timedOut = true, true
		ch.Close()
	})

	conn, chans, reqs, err := ssh.NewServerConn(
		sshx.ChannelConn{Channel: ch, Local: "agent", Remote: "proxy"}, cfg)

	hsMu.Lock()
	hsDone = true
	expired := timedOut
	hsMu.Unlock()
	hsTimer.Stop()

	if err != nil {
		if expired {
			log.Printf("tunnel stayed silent for %s, closed without a handshake", embeddedHandshakeTimeout)
		} else {
			log.Printf("embedded handshake failed: %v", err)
		}
		ch.Close()
		return
	}
	defer conn.Close()
	log.Printf("embedded login as %q (%s)", conn.User(), conn.ClientVersion())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		switch nc.ChannelType() {
		case "session":
			go serveSession(nc)
		case "direct-tcpip":
			go serveDirectTCPIP(ctx, nc, conn.Permissions.Extensions["key-fingerprint"], allowTCPForwarding)
		default:
			nc.Reject(ssh.UnknownChannelType, "unsupported channel type")
		}
	}
	log.Printf("embedded session ended")
}

type ptyRequest struct {
	Term                   string
	Cols, Rows, WidP, HigP uint32
	Modes                  string
}

type winChange struct {
	Cols, Rows, WidP, HigP uint32
}

func serveSession(nc ssh.NewChannel) {
	ch, reqs, err := nc.Accept()
	if err != nil {
		return
	}

	var (
		mu      sync.Mutex
		shell   ptyProcess
		winCols = uint16(80)
		winRows = uint16(24)
		term    = "xterm"
		wantPTY bool
		started bool
	)

	// startSFTP serves the subsystem on this channel until the client is done.
	// It shares the "started" flag with the shell: a channel is one thing or
	// the other, never both.
	startSFTP := func(ch ssh.Channel) bool {
		mu.Lock()
		if started {
			mu.Unlock()
			return false
		}
		started = true
		mu.Unlock()

		server, err := sftp.NewServer(ch)
		if err != nil {
			log.Printf("sftp: %v", err)
			return false
		}
		go func() {
			defer ch.Close()
			// io.EOF is the ordinary way a client says it has finished.
			if err := server.Serve(); err != nil && err != io.EOF {
				log.Printf("sftp: %v", err)
			}
			server.Close()
		}()
		return true
	}

	// Whatever ends the session, the shell must go with it, or a rescue box
	// slowly fills up with orphaned shells.
	defer func() {
		mu.Lock()
		s := shell
		mu.Unlock()
		if s != nil {
			s.Terminate()
		}
		ch.Close()
	}()

	start := func(command string) bool {
		mu.Lock()
		defer mu.Unlock()
		if started {
			return false
		}
		started = true

		// A command the client asked for without a terminal runs on plain
		// pipes, as it does under sshd. Programs that speak a protocol over
		// ssh (rsync, git, anything fed a script on stdin) need exactly that:
		// bytes untouched in both directions, stderr kept apart, and an end
		// of input they can see. A terminal gives them none of the three --
		// `ssh host sh -s <script` simply never returned. Where pipes are not
		// implemented (Windows) the terminal remains, as before.
		var (
			s        ptyProcess
			errOut   io.Reader
			closeIn  func()
			err      error
			viaPipes = command != "" && !wantPTY
		)
		if viaPipes {
			s, errOut, closeIn, err = startPiped(command)
			if err == errPipesUnsupported {
				viaPipes = false
			}
		}
		if !viaPipes {
			errOut, closeIn = nil, nil
			s, err = startShell(command, term, winCols, winRows)
		}
		if err != nil {
			fmt.Fprintf(ch, "multissh: cannot start shell: %v\r\n", err)
			return false
		}
		shell = s

		go func() {
			io.Copy(s, ch)
			if closeIn != nil {
				closeIn()
			}
		}()

		// The output copy is waited on, not fired and forgotten.
		//
		// A process exiting does not mean its output has been read: the last
		// of it is still sitting in the pseudo-terminal, and closing the
		// channel the moment Wait returns throws it away. Silently, and more
		// often the busier the machine is -- which for a command run to
		// diagnose a struggling machine is precisely the wrong way round. It
		// showed up as an exec returning nothing at all under load.
		drained := make(chan struct{})
		go func() {
			errDone := make(chan struct{})
			go func() {
				if errOut != nil {
					io.Copy(ch.Stderr(), errOut)
				}
				close(errDone)
			}()
			io.Copy(ch, s)
			<-errDone
			close(drained)
		}()

		go func() {
			code, _ := s.Wait()
			select {
			case <-drained:
			case <-time.After(outputDrainTimeout):
				// Something else is holding the terminal open -- a job the
				// shell left behind, most likely. Its output is not worth
				// hanging the session for.
				log.Printf("output still draining after %s, closing anyway", outputDrainTimeout)
			}
			ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{code}))
			ch.Close()
		}()
		return true
	}

	for req := range reqs {
		switch req.Type {
		case "pty-req":
			var p ptyRequest
			if err := ssh.Unmarshal(req.Payload, &p); err == nil {
				mu.Lock()
				term, winCols, winRows = p.Term, uint16(p.Cols), uint16(p.Rows)
				wantPTY = true
				mu.Unlock()
			}
			if req.WantReply {
				req.Reply(true, nil)
			}

		case "window-change":
			var w winChange
			if err := ssh.Unmarshal(req.Payload, &w); err == nil {
				mu.Lock()
				winCols, winRows = uint16(w.Cols), uint16(w.Rows)
				if shell != nil {
					shell.Resize(winCols, winRows)
				}
				mu.Unlock()
			}

		case "shell":
			ok := start("")
			if req.WantReply {
				req.Reply(ok, nil)
			}

		case "exec":
			var e struct{ Command string }
			if err := ssh.Unmarshal(req.Payload, &e); err != nil {
				req.Reply(false, nil)
				continue
			}
			ok := start(e.Command)
			if req.WantReply {
				req.Reply(ok, nil)
			}

		case "subsystem":
			// Only sftp, and only once. Copying a file off a machine that is
			// half broken is a large part of what a rescue tool is for, and
			// until now the embedded server could not do it at all: scp on a
			// modern OpenSSH client speaks the sftp subsystem, so both were
			// out.
			var sub struct{ Name string }
			if err := ssh.Unmarshal(req.Payload, &sub); err != nil || sub.Name != "sftp" {
				if req.WantReply {
					req.Reply(false, nil)
				}
				continue
			}
			ok := startSFTP(ch)
			if req.WantReply {
				req.Reply(ok, nil)
			}
			if !ok {
				return
			}

		default:
			if req.WantReply {
				req.Reply(false, nil)
			}
		}
	}
}
