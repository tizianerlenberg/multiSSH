package release

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"fmt"
	"math/big"
	"strings"

	"golang.org/x/crypto/ssh"
)

const (
	namespace = "multissh-release"
	magic     = "SSHSIG"

	skUserPresence     = 0x01
	skUserVerification = 0x04
)

// Verify implements OpenSSH PROTOCOL.sshsig version 1. The key in the envelope
// is only an identifier. It must match an entry in the local authorized keys.
func Verify(message, armored []byte, allowed map[string][]string) error {
	const (
		begin = "-----BEGIN SSH SIGNATURE-----\n"
		end   = "\n-----END SSH SIGNATURE-----"
	)
	if len(armored) > MaxSignature {
		return fmt.Errorf("SSHSIG exceeds %d bytes", MaxSignature)
	}
	armor := bytes.ReplaceAll(armored, []byte("\r\n"), []byte("\n"))
	armor, prefix := bytes.CutPrefix(armor, []byte(begin))
	armor, suffix := bytes.CutSuffix(bytes.TrimSuffix(armor, []byte("\n")), []byte(end))
	if !prefix || !suffix {
		return fmt.Errorf("invalid SSHSIG armor")
	}
	wire, err := base64.StdEncoding.Strict().DecodeString(string(armor))
	if err != nil {
		return fmt.Errorf("invalid SSHSIG encoding: %w", err)
	}
	wire, ok := bytes.CutPrefix(wire, []byte(magic))
	if !ok {
		return fmt.Errorf("invalid SSHSIG magic")
	}

	var envelope struct {
		Version   uint32
		Key       string
		Namespace string
		Reserved  string
		Hash      string
		Signature []byte
	}
	if err := ssh.Unmarshal(wire, &envelope); err != nil {
		return fmt.Errorf("invalid SSHSIG envelope: %w", err)
	}
	if envelope.Version != 1 || envelope.Namespace != namespace {
		return fmt.Errorf("unsupported SSHSIG version or namespace")
	}
	options, ok := allowed[envelope.Key]
	if !ok {
		return fmt.Errorf("release signing key is absent from agent_authorized_keys")
	}
	key, err := ssh.ParsePublicKey([]byte(envelope.Key))
	if err != nil {
		return err
	}
	var digest []byte
	switch envelope.Hash {
	case "sha256":
		sum := sha256.Sum256(message)
		digest = sum[:]
	case "sha512":
		sum := sha512.Sum512(message)
		digest = sum[:]
	default:
		return fmt.Errorf("unsupported SSHSIG hash algorithm")
	}
	// OpenSSH reconstructs the version 1 signed data with an empty
	// reserved field, ignoring the reserved field in the envelope.
	signed := append([]byte(magic), ssh.Marshal(struct {
		Namespace, Reserved, Hash string
		Digest                    []byte
	}{envelope.Namespace, "", envelope.Hash, digest})...)

	var sig ssh.Signature
	if err := ssh.Unmarshal(envelope.Signature, &sig); err != nil {
		return err
	}
	if cert, ok := key.(*ssh.Certificate); ok {
		// The complete certificate blob was required to match a local
		// key. No signing authority is inferred from certificate issuers.
		key = cert.Key
	}
	switch key.Type() {
	case ssh.KeyAlgoSKED25519, ssh.KeyAlgoSKECDSA256:
		return verifySK(key, signed, &sig, options)
	case ssh.KeyAlgoRSA:
		if sig.Format != ssh.KeyAlgoRSASHA256 && sig.Format != ssh.KeyAlgoRSASHA512 {
			return fmt.Errorf("SSHSIG requires RSA SHA-2 signatures")
		}
	default:
		if sig.Format != key.Type() {
			return fmt.Errorf("SSHSIG key and signature types differ")
		}
	}
	if len(sig.Rest) != 0 {
		return fmt.Errorf("trailing SSHSIG signature data")
	}
	return key.Verify(signed, &sig)
}

// The authenticator signs its flags and counter. Release verification requires
// user presence by default and applies the local key's presence and verification
// options. It does not track counters across releases.
func verifySK(key ssh.PublicKey, signed []byte, sig *ssh.Signature, options []string) error {
	if sig.Format != key.Type() {
		return fmt.Errorf("SSHSIG key and security-key signature types differ")
	}
	var details struct {
		Flags   byte
		Counter uint32
	}
	if err := ssh.Unmarshal(sig.Rest, &details); err != nil {
		return err
	}
	required := byte(skUserPresence)
	for _, option := range options {
		switch strings.ToLower(option) {
		case "no-touch-required":
			required &^= skUserPresence
		case "verify-required":
			required |= skUserVerification
		}
	}
	if required&skUserPresence != 0 && details.Flags&skUserPresence == 0 {
		return fmt.Errorf("SSHSIG security-key signature requires user presence")
	}
	if required&skUserVerification != 0 && details.Flags&skUserVerification == 0 {
		return fmt.Errorf("SSHSIG security-key signature requires user verification")
	}
	var application string
	switch key.Type() {
	case ssh.KeyAlgoSKED25519:
		var pub struct {
			Type, Key, Application string
		}
		if err := ssh.Unmarshal(key.Marshal(), &pub); err != nil {
			return err
		}
		application = pub.Application
	case ssh.KeyAlgoSKECDSA256:
		var pub struct {
			Type, Curve, Point, Application string
		}
		if err := ssh.Unmarshal(key.Marshal(), &pub); err != nil {
			return err
		}
		application = pub.Application
	}
	data := ssh.Marshal(struct {
		Application []byte `ssh:"rest"`
		Flags       byte
		Counter     uint32
		Message     []byte `ssh:"rest"`
	}{sha256Bytes([]byte(application)), details.Flags, details.Counter, sha256Bytes(signed)})

	switch pub := key.(ssh.CryptoPublicKey).CryptoPublicKey().(type) {
	case ed25519.PublicKey:
		if ed25519.Verify(pub, data, sig.Blob) {
			return nil
		}
	case *ecdsa.PublicKey:
		var rs struct{ R, S *big.Int }
		if err := ssh.Unmarshal(sig.Blob, &rs); err != nil {
			return err
		}
		if ecdsa.Verify(pub, sha256Bytes(data), rs.R, rs.S) {
			return nil
		}
	}
	return fmt.Errorf("invalid SSHSIG security-key signature")
}

func sha256Bytes(b []byte) []byte {
	sum := sha256.Sum256(b)
	return sum[:]
}
