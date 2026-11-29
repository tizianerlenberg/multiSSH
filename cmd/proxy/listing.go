package main

import (
	"fmt"
	"strings"
	"time"

	"multissh/internal/sshx"
)

// renderListing is what a plain `ssh proxy` prints, with terminal line endings.
//
// Within ONLINE and NOT CONNECTED, machines are grouped by trust class (see
// origin.go): signed offline first, then enrolled with a password, then those
// whose certificate predates the marking. A group heading is indented and
// lower case, and a row's origin tag is quoted, because deploy/update-agents.sh,
// deploy/authorize.sh and deploy/forget.sh read these sections with awk: a
// new top-level heading would end a section early, and an unquoted name with
// a dot would read as a target.
//
// list and missing arrive ordered by class already (registry.listing and
// notConnected), so grouping is a matter of noticing where the class changes.
func renderListing(list []target, missing []sighting, current map[string]bool, knowBuilds bool, staleBefore time.Time, staleAfter time.Duration) string {
	var b strings.Builder
	w := func(format string, args ...any) { fmt.Fprintf(&b, format, args...) }

	// Widths come from the data. Fixed ones truncated nothing but misaligned
	// everything the moment a name outgrew them, which for a canonical name --
	// a label plus a twelve-character hash -- is most of the time.
	nameW, canonW, platW := len("name"), len("address"), 0
	for _, t := range list {
		nameW = max(nameW, len(t.Friendly))
		canonW = max(canonW, len(t.Canonical))
		platW = max(platW, len(t.Platform))
	}
	for _, m := range missing {
		canonW = max(canonW, len(m.Name))
	}

	counts := func(origins []string) map[originClass]int {
		n := map[originClass]int{}
		for _, o := range origins {
			n[classOf(o)]++
		}
		return n
	}
	anyUnmarked := false

	w("\r\n multiSSH proxy\r\n")

	if len(list) == 0 {
		w("\r\n no targets are connected right now.\r\n")
	} else {
		w("\r\n ONLINE (%d)\r\n", len(list))
		origins := make([]string, len(list))
		for i, t := range list {
			origins[i] = t.Origin
		}
		n := counts(origins)
		last := originClass(-1)
		for _, t := range list {
			if c := classOf(t.Origin); c != last {
				last = c
				anyUnmarked = anyUnmarked || c == classUnmarked
				w("\r\n   -- %s (%d)\r\n\r\n", classHeading(c), n[c])
			}
			state := buildState(t.Build, current, knowBuilds)
			row := fmt.Sprintf("   %-*s  %-*s  %-*s  %s %s",
				nameW, t.Friendly, canonW, t.Canonical,
				platW, t.Platform, sshx.DescribeProtocol(t.Proto), state)
			if tag := originTag(t.Origin); tag != "" {
				row = strings.TrimRight(row, " ") + "  " + tag
			}
			w("%s\r\n", row)
			// Two different keys, so both are named. Leaving them unlabelled
			// invited exactly the reading that they were the same thing, or
			// that one was checkable against the other.
			if t.HostFP != "" {
				w("       host key  %s\r\n", t.HostFP)
			}
			w("       identity  %s\r\n", t.FP)
		}
	}

	if len(missing) > 0 {
		w("\r\n NOT CONNECTED (%d)\r\n", len(missing))
		origins := make([]string, len(missing))
		for i, m := range missing {
			origins[i] = m.Origin
		}
		n := counts(origins)
		last := originClass(-1)
		anyStale := false
		for _, m := range missing {
			if c := classOf(m.Origin); c != last {
				last = c
				anyUnmarked = anyUnmarked || c == classUnmarked
				w("\r\n   -- %s (%d)\r\n\r\n", classHeading(c), n[c])
			}
			mark := " "
			if m.When.Before(staleBefore) {
				mark, anyStale = "!", true
			}
			row := fmt.Sprintf("   %s %-*s  last seen %s", mark, canonW, m.Name, ago(m.When))
			if tag := originTag(m.Origin); tag != "" {
				row += "  " + tag
			}
			w("%s\r\n", row)
		}
		if anyStale {
			w("\r\n   ! not seen in over %s\r\n", staleAfter)
		}
	}

	if anyUnmarked {
		w("\r\n   'origin not recorded': the certificate predates origin marking, so the\r\n")
		w("   machine may have been signed offline or enrolled with a password.\r\n")
		w("   Re-sign it with -sign to list it as signed offline.\r\n")
	}

	if len(list) > 0 {
		pick := list[0].Friendly
		if pick == "" {
			pick = list[0].Canonical
		}
		w("\r\n CONNECT\r\n\r\n")
		w("   ssh -J <thisproxy> user@%s\r\n", pick)
		w("\r\n   The username is ignored. On first connect ssh shows the target's\r\n")
		w("   host key fingerprint and offers a (yes/no/[fingerprint]) prompt --\r\n")
		w("   paste the host key above into it and ssh checks it for you.\r\n")
		w("\r\n   'identity' is a different key: the handle for -revoke.\r\n")
	}
	w("\r\n")
	return b.String()
}
