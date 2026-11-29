package main

import (
	"bufio"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// sightings records when each target was last connected.
//
// A rescue tool's real enemy is silent decay: an agent that quietly stopped
// months ago is discovered during the emergency it was meant to cover. The
// registry only knows who is here *now*, so without this there is no way to
// notice an absence. Advisory like the friendly-name ledger -- losing it costs
// history, never access.
//
// Each line is "<name> <time> [<origin>]". The origin (see origin.go) is kept
// so a machine that is not connected is still listed in its trust class; a
// line without one, as written before origins were recorded, reads as
// unmarked. A proxy from before this field skips lines that carry it, so
// downgrading costs those machines their history -- advisory, as above.
type sightings struct {
	mu   sync.Mutex
	path string
	m    map[string]seenRecord
}

type seenRecord struct {
	when   time.Time
	origin string
}

func openSightings(path string) (*sightings, error) {
	s := &sightings{path: path, m: make(map[string]seenRecord)}

	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 2 || len(f) > 3 {
			continue
		}
		t, err := time.Parse(time.RFC3339, f[1])
		if err != nil {
			continue
		}
		rec := seenRecord{when: t}
		// An origin that does not parse is dropped, not trusted: the file is
		// hand-editable, and the token is printed in the listing.
		if len(f) == 3 && validOrigin(f[2]) {
			rec.origin = f[2]
		}
		s.m[f[0]] = rec
	}
	return s, sc.Err()
}

func (s *sightings) seen(name, origin string) {
	s.mu.Lock()
	s.m[name] = seenRecord{when: time.Now().UTC(), origin: origin}
	s.mu.Unlock()
	s.save()
}

// sighting is one target, when it was last connected, and how its
// certificate was issued.
type sighting struct {
	Name   string
	When   time.Time
	Origin string
}

// known returns every target ever seen, oldest sighting first, so the ones
// worth worrying about are at the top.
func (s *sightings) known() []sighting {
	s.mu.Lock()
	defer s.mu.Unlock()

	out := make([]sighting, 0, len(s.m))
	for n, r := range s.m {
		out = append(out, sighting{Name: n, When: r.when, Origin: r.origin})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].When.Before(out[j].When) })
	return out
}

// staleSince returns every target whose last sighting predates cutoff, oldest
// first.
//
// One gap worth naming: a machine that enrolled and never once connected is
// not here to be missed, because enrolment writes nothing to the proxy. The
// installer reports success from the target, so that case is visible there
// instead.
func (s *sightings) staleSince(cutoff time.Time) []sighting {
	var out []sighting
	for _, k := range s.known() {
		if k.When.Before(cutoff) {
			out = append(out, k)
		}
	}
	return out
}

func (s *sightings) save() {
	s.mu.Lock()
	defer s.mu.Unlock()

	var b strings.Builder
	b.WriteString("# target\tlast seen (UTC)\torigin. Advisory: losing this costs history only.\n")
	names := make([]string, 0, len(s.m))
	for n := range s.m {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		r := s.m[n]
		fmt.Fprintf(&b, "%s %s", n, r.when.Format(time.RFC3339))
		if r.origin != "" {
			fmt.Fprintf(&b, " %s", r.origin)
		}
		b.WriteString("\n")
	}
	os.WriteFile(s.path, []byte(b.String()), 0o600)
}

// ago renders a duration the way a person reads it.
func ago(t time.Time) string {
	d := time.Since(t)
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd ago", int(d.Hours()/24))
	}
}

// forget drops a target from the history, for a machine that is gone for good
// rather than merely absent.
func (s *sightings) forget(name string) bool {
	s.mu.Lock()
	_, known := s.m[name]
	if known {
		delete(s.m, name)
	}
	s.mu.Unlock()
	if known {
		s.save()
	}
	return known
}

// reload re-reads the file so an edit lands without a restart.
func (s *sightings) reload() error {
	fresh, err := openSightings(s.path)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m = fresh.m
	return nil
}
