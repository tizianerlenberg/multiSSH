package release

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"multissh/internal/sshx"
)

func TestOpenSSHSignatures(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen is required")
	}
	for _, tc := range []struct{ key, hash, ns string }{
		{"ed25519", "sha256", namespace},
		{"ed25519", "sha512", namespace},
		{"ecdsa", "sha512", namespace},
		{"rsa", "sha512", namespace},
		{"ed25519", "sha512", "other-namespace"},
	} {
		t.Run(tc.key+"/"+tc.hash+"/"+tc.ns, func(t *testing.T) {
			dir := t.TempDir()
			key := filepath.Join(dir, "signer")
			if out, err := exec.Command("ssh-keygen", "-q", "-t", tc.key, "-N", "", "-f", key).CombinedOutput(); err != nil {
				t.Fatalf("keygen: %v: %s", err, out)
			}
			message := []byte(`{"channel":"stable","version":1,"platform":"linux-amd64","sha256":"test"}`)
			cmd := exec.Command("ssh-keygen", "-Y", "sign", "-f", key, "-n", tc.ns, "-O", "hashalg="+tc.hash)
			cmd.Stdin = bytes.NewReader(message)
			armor, err := cmd.Output()
			if err != nil {
				t.Fatalf("sign: %v", err)
			}
			raw, err := os.ReadFile(key + ".pub")
			if err != nil {
				t.Fatal(err)
			}
			pub, _, options, _, err := ssh.ParseAuthorizedKey(raw)
			if err != nil {
				t.Fatal(err)
			}
			allowed := map[string][]string{string(pub.Marshal()): options}
			err = Verify(message, armor, allowed)
			if tc.ns != namespace {
				if err == nil {
					t.Fatal("signature from a different namespace was accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if Verify(append(bytes.Clone(message), '\n'), armor, allowed) == nil {
				t.Fatal("tampered manifest was accepted")
			}
			if Verify(message, armor, nil) == nil {
				t.Fatal("unknown key was accepted")
			}
		})
	}
}

type signatureEnvelope struct {
	Version   uint32
	Key       string
	Namespace string
	Reserved  string
	Hash      string
	Signature []byte
}

func (e signatureEnvelope) armor() []byte {
	return []byte("-----BEGIN SSH SIGNATURE-----\n" +
		base64.StdEncoding.EncodeToString(append([]byte(magic), ssh.Marshal(e)...)) +
		"\n-----END SSH SIGNATURE-----\n")
}

// Generate FIDO authenticator signatures in software so both wire formats
// can be checked by Go and OpenSSH without physical keys in CI.
func TestSecurityKeySignatures(t *testing.T) {
	for _, algo := range []string{ssh.KeyAlgoSKED25519, ssh.KeyAlgoSKECDSA256} {
		t.Run(algo, func(t *testing.T) {
			message := []byte("signed update manifest")
			const application = "ssh:multissh-test"
			const reserved = "future extension"
			sum := sha512.Sum512(message)
			signed := append([]byte(magic), ssh.Marshal(struct {
				Namespace, Reserved, Hash string
				Digest                    []byte
			}{namespace, "", "sha512", sum[:]})...)
			var public []byte
			var sign func([]byte) []byte
			switch algo {
			case ssh.KeyAlgoSKED25519:
				pub, private, err := ed25519.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				public = ssh.Marshal(struct{ Type, Key, Application string }{algo, string(pub), application})
				sign = func(payload []byte) []byte { return ed25519.Sign(private, payload) }
			case ssh.KeyAlgoSKECDSA256:
				private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				point, err := private.PublicKey.Bytes()
				if err != nil {
					t.Fatal(err)
				}
				public = ssh.Marshal(struct{ Type, Curve, Point, Application string }{algo, "nistp256", string(point), application})
				sign = func(payload []byte) []byte {
					r, s, err := ecdsa.Sign(rand.Reader, private, sha256Bytes(payload))
					if err != nil {
						t.Fatal(err)
					}
					return ssh.Marshal(struct{ R, S *big.Int }{r, s})
				}
			}
			makeEnvelope := func(flags byte) signatureEnvelope {
				details := []byte{flags, 0, 0, 0x12, 0x34} // big-endian counter
				payload := append(sha256Bytes([]byte(application)), details...)
				payload = append(payload, sha256Bytes(signed)...)
				sig := ssh.Signature{Format: algo, Blob: sign(payload), Rest: details}
				return signatureEnvelope{1, string(public), namespace, reserved, "sha512", ssh.Marshal(sig)}
			}
			key, err := ssh.ParsePublicKey(public)
			if err != nil {
				t.Fatal(err)
			}
			line := string(ssh.MarshalAuthorizedKey(key))
			for _, tc := range []struct {
				name, keys string
				flags      byte
				want       string
			}{
				{"presence", line, 0x01, ""},
				{"missing presence", line, 0x04, "requires user presence"},
				{"presence optional", "no-touch-required " + line, 0, ""},
				{"missing verification", "verify-required " + line, 0x01, "requires user verification"},
				{"presence and verification", "verify-required " + line, 0x05, ""},
				{"verification alone", "no-touch-required,verify-required " + line, 0x04, ""},
				{"verification still required", "verify-required,no-touch-required " + line, 0, "requires user verification"},
				{"first matching entry", line + "no-touch-required " + line, 0, "requires user presence"},
				{"unsupported option", `namespaces="file" ` + line, 0x01, "absent from agent_authorized_keys"},
				{"unsupported option on a duplicate", line + "restrict " + line, 0x01, "absent from agent_authorized_keys"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					path := filepath.Join(t.TempDir(), "agent_authorized_keys")
					if err := os.WriteFile(path, []byte(tc.keys), 0o600); err != nil {
						t.Fatal(err)
					}
					allowed, _, err := sshx.LoadAuthorizedKeyOptions(path, sshx.ReleaseOptions)
					if err != nil {
						t.Fatal(err)
					}
					err = Verify(message, makeEnvelope(tc.flags).armor(), allowed)
					if tc.want == "" {
						if err != nil {
							t.Fatal(err)
						}
					} else if err == nil || !strings.Contains(err.Error(), tc.want) {
						t.Fatalf("Verify: %v, want %q", err, tc.want)
					}
				})
			}
			envelope := makeEnvelope(0x01)
			allowed := map[string][]string{string(public): nil}
			if _, err := exec.LookPath("ssh-keygen"); err == nil {
				path := filepath.Join(t.TempDir(), "manifest.sig")
				if err := os.WriteFile(path, envelope.armor(), 0o600); err != nil {
					t.Fatal(err)
				}
				cmd := exec.Command("ssh-keygen", "-Y", "check-novalidate", "-n", namespace, "-s", path)
				cmd.Stdin = bytes.NewReader(message)
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("OpenSSH rejected the fixture: %v: %s", err, out)
				}
			}
			for _, mutation := range []struct {
				name string
				edit func(*signatureEnvelope)
			}{
				{"version", func(e *signatureEnvelope) { e.Version++ }},
				{"hash algorithm", func(e *signatureEnvelope) { e.Hash = "sha1" }},
				{"flags", func(e *signatureEnvelope) { e.Signature[len(e.Signature)-5] ^= 4 }},
				{"counter", func(e *signatureEnvelope) { e.Signature[len(e.Signature)-1] ^= 1 }},
				{"trailing", func(e *signatureEnvelope) { e.Signature = append(e.Signature, 0) }},
			} {
				t.Run(mutation.name, func(t *testing.T) {
					m := envelope
					m.Signature = bytes.Clone(m.Signature)
					mutation.edit(&m)
					if Verify(message, m.armor(), allowed) == nil {
						t.Fatal("altered signature was accepted")
					}
				})
			}
		})
	}
}
