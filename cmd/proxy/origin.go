package main

import (
	"regexp"
	"strings"

	"golang.org/x/crypto/ssh"
	"multissh/internal/sshx"
)

// Two trust classes of machine. One was signed offline with -sign, by someone
// holding the authority key: a NixOS host from a config repository, say. The
// other enrolled itself through /enroll, the only endpoint reachable without a
// key, with nothing but a password. Both get the same access -- this is not an
// access control -- but they are not the same claim, and a machine someone
// enrolled with a leaked password, named like one of yours, should not blend
// in with the ones you signed yourself. So the certificate records how it was
// issued, and every place that lists machines keeps the classes apart.
//
// The origin travels as a short token, which is also how sightings persist it:
//
//	offline          signed with -sign
//	password:<name>  enrolled with the password of that name
//	password         enrolled, but the name it carries cannot be printed
//	""               no marker: issued before certificates recorded origin
//
// The last is a class of its own rather than either of the others. Before the
// marking existed both paths issued identical certificates, so such a machine
// may have been signed offline or enrolled with a password, and nothing on the
// proxy can say which. Calling it offline-signed would be exactly the
// blending-in this exists to prevent. Re-signing it with -sign moves it.

// The stored token and the certificate extension keep the name "offline". Shown
// to people the class is named after who signed, because "signed offline" under
// ONLINE reads as a machine that is not connected.
const originOffline = "offline"

const operatorHeading = "signed by the operator"

// originClass orders the listing: the more trusted class first.
type originClass int

const (
	classOffline originClass = iota
	classPassword
	classUnmarked
)

// passwordNameRe is what a password name may look like inside a certificate
// and in the listing. Names are chosen by the operator and were never
// validated, so they are sanitised on the way into a certificate rather than
// refused, which would break enrolment with an existing password.
var (
	passwordNameRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	originRe       = regexp.MustCompile(`^(offline|password|password:[A-Za-z0-9._-]{1,64})$`)
)

// sanitisePasswordName maps anything outside passwordNameRe to '_' and cuts
// the result to 64 characters. The name ends up in a certificate, a log line,
// the last-seen file and a generated ~/.ssh/config comment.
func sanitisePasswordName(name string) string {
	var b strings.Builder
	for _, r := range name {
		if b.Len() >= 64 {
			break
		}
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "_"
	}
	return b.String()
}

// passwordOrigin is the extension value /enroll writes.
func passwordOrigin(name string) string { return "password:" + sanitisePasswordName(name) }

// certOrigin reads the origin token from an agent certificate. A password
// marker wins over an offline one: both on one certificate is not something
// this proxy issues, and of the two readings the less trusted is the safe one.
// A password marker whose value is malformed still counts as enrolled.
func certOrigin(cert *ssh.Certificate) string {
	if v, ok := cert.Extensions[sshx.ExtEnrolledBy]; ok {
		if strings.HasPrefix(v, "password:") && validOrigin(v) {
			return v
		}
		return "password"
	}
	if _, ok := cert.Extensions[sshx.ExtSignedOffline]; ok {
		return originOffline
	}
	return ""
}

// validOrigin accepts the tokens above, the empty one included.
func validOrigin(o string) bool { return o == "" || originRe.MatchString(o) }

func classOf(o string) originClass {
	switch {
	case o == originOffline:
		return classOffline
	case strings.HasPrefix(o, "password"):
		return classPassword
	}
	return classUnmarked
}

// classHeading names a class in the listing. Lower case and indented, so the
// awk in deploy/ that reads the ONLINE and NOT CONNECTED sections does not
// take it for the start of another section.
func classHeading(c originClass) string {
	switch c {
	case classOffline:
		return operatorHeading
	case classPassword:
		return "enrolled with a password"
	}
	return "origin not recorded"
}

// passwordOf is the password name in a token, or "".
func passwordOf(o string) string {
	name, ok := strings.CutPrefix(o, "password:")
	if !ok || !passwordNameRe.MatchString(name) {
		return ""
	}
	return name
}

// originNote describes one machine's origin in a sentence fragment, for find,
// config and the log.
func originNote(o string) string {
	switch c := classOf(o); c {
	case classPassword:
		if name := passwordOf(o); name != "" {
			return `enrolled with password "` + name + `"`
		}
		return "enrolled with a password"
	case classOffline:
		return operatorHeading
	}
	return "origin not recorded (issued before certificates recorded it)"
}

// originTag is the short marker a listing row carries: the password a machine
// enrolled with. Quoted, so the name never looks like a target name to a
// script reading the listing.
func originTag(o string) string {
	if name := passwordOf(o); name != "" {
		return `password "` + name + `"`
	}
	return ""
}
