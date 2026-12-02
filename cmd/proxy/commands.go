package main

import (
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"multissh/internal/sshx"
)

// Commands a user can pass to the listing session as an exec request:
//
//	ssh proxy                 the listing, unchanged
//	ssh proxy find <term>     matching targets, each with the command to reach it
//	ssh proxy config          Host blocks for ~/.ssh/config
//
// Everything here is informational. Nothing runs on the proxy, nothing is
// dialled, and no new way in is created: the output is text the user could
// have written by hand from the listing. The one thing that needs care is that
// text, because some of it ends up *in a configuration file*: a name carrying a
// newline would let whoever chose it add a ProxyCommand to the reader's
// ~/.ssh/config. So every value printed is checked against a strict pattern
// first, and anything that fails is left out rather than escaped.

// proxyAlias is the Host alias `config` gives the proxy, and the name the
// target blocks jump through.
const proxyAlias = "multissh"

const commandUsage = `usage: ssh <this proxy> [command]

  (no command)   list targets
  find <term>    show matching targets and the command to reach each
  config         print Host blocks for ~/.ssh/config
  help           show this text
`

// proxyAddr is how users reach the ssh listener, as far as the proxy knows it.
// The host comes only from -ssh-host: an ssh client never says what name it
// dialled, and the listener's local address is wrong behind any NAT or port
// forward, so it is not used as a fallback. host == "" means unknown.
type proxyAddr struct {
	host string
	port int // 0: ssh's default, nothing to print
}

var (
	hostnameRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,252}[A-Za-z0-9])?$`)
	// userRe is deliberately narrower than what a system accepts. The value is
	// chosen by the client and printed into a config file and a command line,
	// so a leading dash (an ssh option) or anything outside it is refused.
	userRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$`)
	// platformRe matches what the agent reports as GOOS, so a terminal escape
	// or a newline smuggled into the identification string is not printed.
	platformRe = regexp.MustCompile(`^[a-z0-9_-]{1,32}$`)
)

// parseSSHHost reads -ssh-host. It accepts the forms an operator would write
// for the landing page: "host", "host:port", "[v6]:port", a bare IPv6 address,
// and "host -p port". Anything else is an error, and the caller treats the
// address as unknown rather than printing a guess.
func parseSSHHost(s string) (proxyAddr, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return proxyAddr{}, nil
	}
	f := strings.Fields(s)
	var host, port string
	switch {
	case len(f) == 3 && f[1] == "-p":
		host, port = f[0], f[2]
	case len(f) == 1:
		host = f[0]
		if h, p, err := net.SplitHostPort(host); err == nil {
			host, port = h, p
		} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
			host = host[1 : len(host)-1]
		}
	default:
		return proxyAddr{}, fmt.Errorf("-ssh-host %q: want host, host:port or \"host -p port\"", s)
	}

	a := proxyAddr{host: host}
	if ip := net.ParseIP(host); ip == nil && !hostnameRe.MatchString(host) {
		return proxyAddr{}, fmt.Errorf("-ssh-host %q: %q is not a hostname or an IP address", s, host)
	}
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return proxyAddr{}, fmt.Errorf("-ssh-host %q: bad port %q", s, port)
		}
		if n != 22 {
			a.port = n
		}
	}
	return a, nil
}

// jumpSpec renders the argument to ssh -J, or a placeholder when the address
// is unknown. An unsafe user is dropped; ssh then uses the local user name,
// and the note under the command says so.
func (a proxyAddr) jumpSpec(user string) string {
	if a.host == "" {
		return "<this proxy>"
	}
	host := a.host
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if a.port != 0 {
		host += ":" + strconv.Itoa(a.port)
	}
	if safeUser(user) {
		host = user + "@" + host
	}
	return host
}

// sshCommand renders the command that reaches the proxy itself, without
// anything to run there. The same rules as jumpSpec, in ssh's other spelling.
func (a proxyAddr) sshCommand(user string) string {
	if a.host == "" {
		return "ssh <this proxy>"
	}
	cmd := "ssh "
	if a.port != 0 {
		cmd += "-p " + strconv.Itoa(a.port) + " "
	}
	if safeUser(user) {
		cmd += user + "@"
	}
	return cmd + a.host
}

// connectCommand is what to type to reach a target, for find and the listing.
// An IPv6 address is in brackets, which zsh, and bash with failglob, take for
// a pattern, so then the argument is quoted. The rest never needs it: the
// user, host and name have been checked against patterns without such
// characters.
func connectCommand(user string, addr proxyAddr, e entry) string {
	jump := addr.jumpSpec(user)
	if strings.Contains(jump, "[") {
		jump = "'" + jump + "'"
	}
	return "ssh -J " + jump + " " + e.connectName()
}

func safeUser(u string) bool { return userRe.MatchString(u) }

// entry is one target as the commands see it: online or merely remembered.
type entry struct {
	friendly  string // "" when none is granted, or none is printable
	canonical string
	platform  string // "" when not reported or not printable
	online    bool
	lastSeen  string
	origin    string // a token from origin.go, already validated
}

// connectName is what to type: the friendly name where there is one.
func (e entry) connectName() string {
	if e.friendly != "" {
		return e.friendly
	}
	return e.canonical
}

// entries merges the live listing with remembered targets, dropping anything
// whose name cannot be printed safely. Names come from the agent's certificate
// and are validated on the way in; this is the second check, at the point
// where a bad one would do damage.
//
// Grouped by trust class as the listing is (origin.go), connected before
// remembered within a class, so find and config put offline-signed machines
// first too.
func entries(list []target, missing []sighting) []entry {
	var out []entry
	for _, t := range list {
		if !sshx.ValidCanonicalName(t.Canonical) {
			continue
		}
		e := entry{canonical: t.Canonical, online: true, origin: safeOrigin(t.Origin)}
		if sshx.ValidFriendlyName(t.Friendly) {
			e.friendly = t.Friendly
		}
		if platformRe.MatchString(t.Platform) {
			e.platform = t.Platform
		}
		out = append(out, e)
	}
	for _, m := range missing {
		if !sshx.ValidCanonicalName(m.Name) {
			continue
		}
		out = append(out, entry{canonical: m.Name, lastSeen: ago(m.When), origin: safeOrigin(m.Origin)})
	}
	sort.SliceStable(out, func(i, j int) bool { return classOf(out[i].origin) < classOf(out[j].origin) })
	return out
}

// safeOrigin keeps a token only if it is one origin.go produces. One that is
// not, but claims a password, still sorts with the enrolled machines.
func safeOrigin(o string) string {
	switch {
	case validOrigin(o):
		return o
	case strings.HasPrefix(o, "password"):
		return "password"
	}
	return ""
}

// commandResult is what one exec request produces.
type commandResult struct {
	stdout, stderr string
	status         uint32
}

// runCommand interprets an exec request. It only ever formats text.
func runCommand(cmd, user string, addr proxyAddr, list []target, missing []sighting) commandResult {
	args := strings.Fields(cmd)
	switch {
	case len(args) == 1 && (args[0] == "help" || args[0] == "-h" || args[0] == "--help"):
		return commandResult{stdout: commandUsage}
	case len(args) == 2 && args[0] == "find":
		return findTargets(args[1], user, addr, entries(list, missing))
	case len(args) == 1 && args[0] == "config":
		return commandResult{stdout: sshConfig(user, addr, entries(list, missing))}
	}
	return commandResult{stderr: commandUsage, status: 2}
}

// findTargets lists targets whose friendly or canonical name contains term,
// ignoring case. No match exits 1, as grep does, so it can be scripted.
func findTargets(term, user string, addr proxyAddr, all []entry) commandResult {
	needle := strings.ToLower(term)
	var b strings.Builder
	n := 0
	for _, e := range all {
		if !strings.Contains(e.friendly, needle) && !strings.Contains(e.canonical, needle) {
			continue
		}
		if n > 0 {
			b.WriteString("\n")
		}
		n++
		b.WriteString(e.canonical)
		if e.friendly != "" {
			fmt.Fprintf(&b, "  (%s)", e.friendly)
		}
		if e.platform != "" {
			fmt.Fprintf(&b, "  %s", e.platform)
		}
		if !e.online {
			fmt.Fprintf(&b, "  NOT CONNECTED, last seen %s", e.lastSeen)
		}
		fmt.Fprintf(&b, "\n  %s\n", originNote(e.origin))
		b.WriteString("  to connect:\n")
		fmt.Fprintf(&b, "  %s\n", connectCommand(user, addr, e))
	}
	if n == 0 {
		// The term is the client's own input, but it is still quoted so a
		// control character in it cannot reach the terminal raw.
		return commandResult{stderr: fmt.Sprintf("no target matches %s\n", strconv.QuoteToASCII(term)), status: 1}
	}
	if notes := addrNotes(user, addr); notes != "" {
		b.WriteString("\n" + notes)
	}
	return commandResult{stdout: b.String()}
}

// addrNotes says what the proxy could not fill in, rather than inventing it.
func addrNotes(user string, addr proxyAddr) string {
	var b strings.Builder
	if addr.host == "" {
		b.WriteString("note: this proxy does not know the address you reach it on (-ssh-host is not set);\n" +
			"      put it in place of <this proxy>.\n")
	}
	if !safeUser(user) {
		b.WriteString("note: your user name cannot be printed safely and was left out.\n")
	}
	return b.String()
}

// sshConfig renders Host blocks: one for the proxy, one per target, so that
// afterwards `ssh <name>` works. Offline targets are included under their
// canonical name, since the file outlives this moment.
//
// Every target block connects to the canonical name, the friendly alias
// included. The file outlives this moment, and a friendly name can later be
// granted to another machine; the canonical name commits to the host key and
// so always reaches the same one. Were the canonical alias to dial the
// friendly name, it would follow such a reassignment, and only a pin already
// in known_hosts would notice.
func sshConfig(user string, addr proxyAddr, all []entry) string {
	var b strings.Builder
	b.WriteString("# multiSSH targets, for ~/.ssh/config\n")
	if addr.host == "" {
		b.WriteString("# This proxy does not know the address you reach it on (-ssh-host is not\n" +
			"# set). Fill in HostName, and Port if it is not 22, below.\n")
	}
	if !safeUser(user) {
		b.WriteString("# Your user name cannot be printed safely and was left out.\n")
	}
	fmt.Fprintf(&b, "\nHost %s\n", proxyAlias)
	if addr.host != "" {
		fmt.Fprintf(&b, "    HostName %s\n", addr.host)
	} else {
		b.WriteString("    # HostName unknown\n")
	}
	if addr.port != 0 {
		fmt.Fprintf(&b, "    Port %d\n", addr.port)
	}
	if safeUser(user) {
		fmt.Fprintf(&b, "    User %s\n", user)
	}

	for _, e := range all {
		aliases := []string{}
		if e.friendly != "" && e.friendly != proxyAlias {
			aliases = append(aliases, e.friendly)
		}
		aliases = append(aliases, e.canonical)
		b.WriteString("\n")
		fmt.Fprintf(&b, "# %s\n", originNote(e.origin))
		if !e.online {
			fmt.Fprintf(&b, "# not connected, last seen %s\n", e.lastSeen)
		}
		fmt.Fprintf(&b, "Host %s\n", strings.Join(aliases, " "))
		fmt.Fprintf(&b, "    HostName %s\n", e.canonical)
		fmt.Fprintf(&b, "    ProxyJump %s\n", proxyAlias)
	}
	return b.String()
}
