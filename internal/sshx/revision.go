package sshx

import (
	"regexp"
	"strings"
)

// The source revision an agent was built from, for display only.
//
// The hash of the executable says whether a machine runs one of the proxy's
// builds. It cannot say so for a Nix build: the same source, built by another
// toolchain, is a different binary. So a build also carries the commit it was
// made from, and the listing can tell "another binary, same source" from "old".
//
// It is the agent's own word. A hash is self-reported too, but nothing may ever
// rest on this one: not authorization, not the protocol floor, not an update.
//
// It travels in the comment of the SSH identification string, which RFC 4253
// section 4.2 separates from the software version with a space. A proxy from
// before this field cuts the string there before parsing, so it sees exactly
// what it always saw; a further "_" field would instead become part of the
// platform, which it would then drop. A proxy reading an older agent finds no
// comment and so no revision. Neither side needs a protocol version for it.

// revisionLen is a full SHA-1 commit hash. A shortened one would be ambiguous,
// and a fixed length leaves nothing to bound.
const revisionLen = 40

// stampPrefix and stampSuffix wrap the revision in the binary. The proxy reads
// it out of the builds in its dist directory, whatever platform they are for,
// and 40 bare hex digits could not be told from the rest of an executable.
const (
	stampPrefix = "multissh-source-revision:"
	stampSuffix = ":"
)

var (
	revisionRe = regexp.MustCompile(`^[0-9a-f]{40}$`)
	archRe     = regexp.MustCompile(`^[a-z0-9]{1,16}$`) // a GOARCH name
	// Anchored, so that nothing but exactly this is read. A later field can be
	// appended after another space.
	commentRe = regexp.MustCompile(`^rev=([0-9a-f]{40}) arch=([a-z0-9]{1,16})( [!-~ ]*)?$`)
	stampRe   = regexp.MustCompile(stampPrefix + `([0-9a-f]{40})` + stampSuffix)
)

// revisionComment is what AgentVersion appends, or nothing.
func revisionComment(arch, revision string) string {
	if !revisionRe.MatchString(revision) || !archRe.MatchString(arch) {
		return ""
	}
	return " rev=" + revision + " arch=" + arch
}

// ParseAgentRevision extracts the source revision and the architecture from an
// agent's identification string. Both are empty unless the comment is exactly
// of the expected shape: the revision reaches the operator's terminal, and the
// string is written by whoever dials in.
func ParseAgentRevision(id []byte) (revision, arch string) {
	rest, ok := strings.CutPrefix(string(id), agentVersionPrefix)
	if !ok {
		return "", ""
	}
	_, comment, _ := strings.Cut(rest, " ")
	m := commentRe.FindStringSubmatch(comment)
	if m == nil {
		return "", ""
	}
	return m[1], m[2]
}

// RevisionFromStamp reads the value a build was stamped with through -X, empty
// for an unstamped build or one stamped with anything but a full revision.
func RevisionFromStamp(stamp string) string {
	if m := stampRe.FindStringSubmatch(stamp); m != nil && m[0] == stamp {
		return m[1]
	}
	return ""
}

// StampScanner finds the stamp in a binary written through it, in whatever
// pieces. The zero value is ready to use.
type StampScanner struct {
	tail  []byte
	found string
	mixed bool
}

const stampLen = len(stampPrefix) + revisionLen + len(stampSuffix)

func (s *StampScanner) Write(p []byte) (int, error) {
	buf := append(s.tail, p...)
	for _, m := range stampRe.FindAllSubmatch(buf, -1) {
		rev := string(m[1])
		s.mixed = s.mixed || (s.found != "" && s.found != rev)
		s.found = rev
	}
	// What a stamp split across two writes can have left behind.
	s.tail = append([]byte(nil), buf[max(0, len(buf)-stampLen+1):]...)
	return len(p), nil
}

// Revision is the one found. Two different ones mean that whatever this is, it
// is not an agent this repository built, and no answer is better than either.
func (s *StampScanner) Revision() string {
	if s.mixed {
		return ""
	}
	return s.found
}
