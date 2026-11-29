// Package sshx holds the small pieces the proxy and the agent both need:
// on-disk key handling, an ssh.Channel -> net.Conn adapter, and a copy loop
// that respects SSH half-close.
package sshx

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// TunnelChannelType is the channel the proxy opens toward a registered agent.
const TunnelChannelType = "tunnel@multissh"

// DirectTCPIP is the client-supplied RFC 4254 section 7.2 direct-tcpip payload.
type DirectTCPIP struct {
	DestHost string
	DestPort uint32
	OrigHost string
	OrigPort uint32
}

// WriteFileAtomic writes data to a temporary file in the same directory, syncs
// it, and renames it over path. rename(2) is atomic within a filesystem, so a
// reader sees either the whole old file or the whole new one, never a truncated
// mix. This matters for the files whose partial write is silently wrong rather
// than merely absent -- a half-written revocation list un-revokes whatever fell
// past the cut, a half-written key is unparseable. The temp file must share the
// directory, or the rename crosses filesystems and degrades to copy-and-unlink.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".tmp-"+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	// Best-effort cleanup: harmless if the rename already consumed it.
	defer os.Remove(tmp)

	if err := f.Chmod(perm); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	// Sync the directory so the rename itself survives a crash, not just the
	// file's contents. Best-effort: some platforms disallow opening a dir.
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}

// LoadOrCreateHostKey reads an ed25519 private key, generating and persisting
// one on first run. Written as PKCS#8 so ssh.ParsePrivateKey reads it back.
func LoadOrCreateHostKey(path string) (ssh.Signer, error) {
	if data, err := os.ReadFile(path); err == nil {
		return ssh.ParsePrivateKey(data)
	} else if !os.IsNotExist(err) {
		return nil, err
	}

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := WriteFileAtomic(path, pemBytes, 0o600); err != nil {
		return nil, err
	}
	return ssh.NewSignerFromKey(priv)
}

// Options an authorized_keys entry may carry, by use. Anything else makes the
// entry unusable for that use: honouring only the key of a line written as
// command="..." or from="..." would grant more than its author wrote.
var (
	// LoginOptions are tolerated on login keys. no-touch-required is accepted
	// but not honoured: a security key always has to be touched to log in,
	// which is stricter than the option asks for. It is accepted so that a
	// release signing key can also be a login key.
	LoginOptions = []string{"no-touch-required"}
	// ReleaseOptions are honoured on release signing keys.
	ReleaseOptions = []string{"no-touch-required", "verify-required"}
)

// KeyRefusal describes a key dropped because one of its entries carries an
// option that is not supported for the use the file was loaded for.
type KeyRefusal struct {
	Line        int
	Fingerprint string
	Options     []string // the unsupported option names, lower case
}

func (r KeyRefusal) String() string {
	return fmt.Sprintf("line %d: key %s refused: unsupported option %s",
		r.Line, r.Fingerprint, strings.Join(r.Options, ", "))
}

// LoadAuthorizedKeys returns the set of keys accepted for login, indexed by
// their wire encoding. Blank lines and comments are skipped. A key any of whose
// entries carries an option outside LoginOptions is left out and reported.
func LoadAuthorizedKeys(path string) (map[string]bool, []KeyRefusal, error) {
	keys, refused, err := LoadAuthorizedKeyOptions(path, LoginOptions)
	if err != nil {
		return nil, nil, err
	}
	set := make(map[string]bool, len(keys))
	for key := range keys {
		set[key] = true
	}
	return set, refused, nil
}

// LoadAuthorizedKeyOptions indexes public keys by their wire encoding and
// retains the options from the first valid entry for each key. A key any of
// whose entries carries an option not in supported is left out entirely and
// reported, so a restriction written on one line cannot be bypassed through an
// unrestricted duplicate, nor dropped in silence.
func LoadAuthorizedKeyOptions(path string, supported []string) (map[string][]string, []KeyRefusal, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()

	keys := make(map[string][]string)
	refusedAt := make(map[string]int) // key -> index into refused
	var refused []KeyRefusal
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		pk, _, options, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil {
			continue
		}
		key := string(pk.Marshal())
		if bad := unsupportedOptions(options, supported); len(bad) > 0 {
			delete(keys, key)
			if i, seen := refusedAt[key]; seen {
				refused[i].Options = mergeNames(refused[i].Options, bad)
			} else {
				refusedAt[key] = len(refused)
				refused = append(refused, KeyRefusal{Line: n, Fingerprint: ssh.FingerprintSHA256(pk), Options: bad})
			}
			continue
		}
		if _, gone := refusedAt[key]; gone {
			continue
		}
		if _, exists := keys[key]; !exists {
			keys[key] = options
		}
	}
	if err := sc.Err(); err != nil {
		return nil, nil, err
	}
	return keys, refused, nil
}

// unsupportedOptions returns the names of the options not in supported. Option
// names are case-insensitive, as in OpenSSH; a value after "=" is not part of
// the name. Every supported option is a flag, so a supported name that carries
// a value (verify-required=x) is unsupported too and reported as "name=": the
// release check matches the whole option string, and such a key would
// otherwise lose its restriction in silence.
func unsupportedOptions(options, supported []string) []string {
	var bad []string
	for _, option := range options {
		name, _, hasValue := strings.Cut(option, "=")
		name = strings.ToLower(strings.TrimSpace(name))
		ok := false
		for _, s := range supported {
			if name == s {
				ok = !hasValue
				if hasValue {
					name += "="
				}
				break
			}
		}
		if !ok {
			bad = mergeNames(bad, []string{name})
		}
	}
	return bad
}

func mergeNames(names, more []string) []string {
	for _, m := range more {
		found := false
		for _, n := range names {
			if n == m {
				found = true
				break
			}
		}
		if !found {
			names = append(names, m)
		}
	}
	return names
}

type chanAddr string

func (a chanAddr) Network() string { return "ssh-tunnel" }
func (a chanAddr) String() string  { return string(a) }

// ChannelConn presents an ssh.Channel as a net.Conn, which is what lets the
// agent run a full SSH server over the tunnel without binding a port.
// Deadlines are no-ops; the SSH handshake does not rely on them.
type ChannelConn struct {
	ssh.Channel
	Local, Remote string
}

func (c ChannelConn) LocalAddr() net.Addr              { return chanAddr(c.Local) }
func (c ChannelConn) RemoteAddr() net.Addr             { return chanAddr(c.Remote) }
func (c ChannelConn) SetDeadline(time.Time) error      { return nil }
func (c ChannelConn) SetReadDeadline(time.Time) error  { return nil }
func (c ChannelConn) SetWriteDeadline(time.Time) error { return nil }

// Pipe joins two channels, signalling EOF per direction with CloseWrite so the
// opposite direction can still drain. Closing outright would truncate output.
func Pipe(a, b ssh.Channel) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		io.Copy(a, b)
		a.CloseWrite()
	}()
	go func() {
		defer wg.Done()
		io.Copy(b, a)
		b.CloseWrite()
	}()
	wg.Wait()
	a.Close()
	b.Close()
}
