package main

import (
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// fakeConn stands in for an agent's connection. Only Close is ever reached by
// the registry; the embedded interface supplies the rest of the method set and
// would panic loudly if anything else were called, which is the point.
type fakeConn struct {
	ssh.Conn
	mu     sync.Mutex
	closed bool
}

func (c *fakeConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	return nil
}

func (c *fakeConn) isClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

// A laptop that slept leaves a half-open connection behind. When it comes back
// it presents the same identity key, so the live connection must displace the
// ghost -- otherwise the machine is listed but unreachable, which is the worst
// of both.
func TestReconnectReplacesGhost(t *testing.T) {
	reg := newRegistry()
	ghost, live := &fakeConn{}, &fakeConn{}

	if err := reg.add("laptop.abc", &registration{conn: ghost, fp: "SHA256:same", proto: 1}); err != nil {
		t.Fatal(err)
	}
	if err := reg.add("laptop.abc", &registration{conn: live, fp: "SHA256:same", proto: 1}); err != nil {
		t.Fatalf("same machine was refused on reconnect: %v", err)
	}

	got := reg.get("laptop.abc")
	if got == nil {
		t.Fatal("target vanished after reconnect")
	}
	if got.conn != live {
		t.Error("registry still points at the stale connection")
	}
	if !ghost.isClosed() {
		t.Error("the displaced connection was left open")
	}
}

// A different machine claiming a held name must be refused rather than evict
// the holder. Letting it evict would let two machines kick each other off
// forever, leaving neither reliably reachable -- which for a rescue tool is
// indistinguishable from being down.
func TestDifferentKeyCannotStealAName(t *testing.T) {
	reg := newRegistry()
	holder, impostor := &fakeConn{}, &fakeConn{}

	if err := reg.add("laptop", &registration{conn: holder, fp: "SHA256:mine", proto: 1}); err != nil {
		t.Fatal(err)
	}
	err := reg.add("laptop", &registration{conn: impostor, fp: "SHA256:theirs", proto: 1})
	if err == nil {
		t.Fatal("a different key was allowed to take a held name")
	}

	got := reg.get("laptop")
	if got == nil || got.conn != holder {
		t.Error("the holder lost its name to the impostor")
	}
	if holder.isClosed() {
		t.Error("the holder's connection was closed")
	}
}

// A dying connection must not deregister the one that replaced it.
func TestRemoveOnlyAffectsTheCurrentConnection(t *testing.T) {
	reg := newRegistry()
	ghost, live := &fakeConn{}, &fakeConn{}

	reg.add("laptop.abc", &registration{conn: ghost, fp: "SHA256:same", proto: 1})
	reg.add("laptop.abc", &registration{conn: live, fp: "SHA256:same", proto: 1})

	// The ghost's handler now unwinds and cleans up after itself.
	reg.remove("laptop.abc", ghost)

	if reg.get("laptop.abc") == nil {
		t.Fatal("the live registration was removed by the connection it replaced")
	}

	reg.remove("laptop.abc", live)
	if reg.get("laptop.abc") != nil {
		t.Error("the live connection could not remove itself")
	}
}

// The listing pairs the two names of one machine on one row, and carries the
// fingerprint and protocol version the user needs to revoke or to plan an
// upgrade.
func TestListingPairsNames(t *testing.T) {
	reg := newRegistry()
	one, two := &fakeConn{}, &fakeConn{}

	reg.add("laptop.aaaa", &registration{conn: one, fp: "SHA256:one", proto: 1})
	reg.add("laptop", &registration{conn: one, fp: "SHA256:one", proto: 1})
	reg.add("server.bbbb", &registration{conn: two, fp: "SHA256:two", proto: 0}) // no friendly name

	list := reg.listing()
	if len(list) != 2 {
		t.Fatalf("listing has %d rows, want 2 (one per machine, not per name)", len(list))
	}
	// Sorted by canonical name, so laptop comes first.
	if list[0].Friendly != "laptop" || list[0].Canonical != "laptop.aaaa" {
		t.Errorf("row 0 = %+v", list[0])
	}
	if list[0].FP != "SHA256:one" || list[0].Proto != 1 {
		t.Errorf("row 0 lost its fingerprint or version: %+v", list[0])
	}
	if list[1].Friendly != "" || list[1].Canonical != "server.bbbb" {
		t.Errorf("row 1 = %+v", list[1])
	}
}

// A machine holding two names is one machine. Anything sweeping connections --
// revocation, the health count -- must not see it twice.
func TestConnectionsDeduplicates(t *testing.T) {
	reg := newRegistry()
	conn := &fakeConn{}
	reg.add("laptop.aaaa", &registration{conn: conn, fp: "SHA256:one", proto: 1})
	reg.add("laptop", &registration{conn: conn, fp: "SHA256:one", proto: 1})

	got := reg.connections()
	if len(got) != 1 {
		t.Fatalf("one machine under two names counted as %d connections", len(got))
	}
	if got[conn] != "SHA256:one" {
		t.Errorf("fingerprint came back as %q", got[conn])
	}
}

// The listing's one fingerprint is the one the machine authenticated with,
// under every name it holds, and nobody else's.
func TestListingShowsTheAuthenticatedKey(t *testing.T) {
	reg := newRegistry()
	conn, other := &fakeConn{}, &fakeConn{}
	reg.add("laptop.aaaa", &registration{conn: conn, fp: "SHA256:one", proto: 2})
	reg.add("laptop", &registration{conn: conn, fp: "SHA256:one", proto: 2})
	reg.add("server.bbbb", &registration{conn: other, fp: "SHA256:two", proto: 2})

	list := reg.listing()
	if len(list) != 2 {
		t.Fatalf("listing has %d rows", len(list))
	}
	for _, row := range list {
		want := map[string]string{"laptop.aaaa": "SHA256:one", "server.bbbb": "SHA256:two"}[row.Canonical]
		if row.FP != want {
			t.Errorf("row %+v, want fingerprint %s", row, want)
		}
	}
	out := renderListing(list, nil, served{}, "me", knownAddr, time.Now(), time.Hour)
	if !strings.Contains(out, "host key  SHA256:one") || strings.Contains(out, "identity") {
		t.Errorf("listing:\n%s", out)
	}
}

// Every accepted connection costs a goroutine and a socket, and once
// authenticated whatever the session holds. Nothing capped that, so anyone at
// all -- an unauthenticated connection is accepted before it proves anything --
// could open sockets until the proxy ran out of memory, taking every
// registered target down with it.
func TestSlotsBoundConcurrency(t *testing.T) {
	s := newSlots(2, "test")

	if !s.take() || !s.take() {
		t.Fatal("the first two slots were refused")
	}
	if s.take() {
		t.Error("a third connection was admitted past a limit of two")
	}
	if s.inUse() != 2 {
		t.Errorf("inUse = %d, want 2", s.inUse())
	}

	// A finished connection frees its slot for the next one.
	s.give()
	if !s.take() {
		t.Error("a slot was not released when a connection ended")
	}

	// take must never block: a caller made to queue holds its socket open,
	// which is the resource being protected.
	done := make(chan bool, 1)
	go func() { done <- s.take() }()
	select {
	case admitted := <-done:
		if admitted {
			t.Error("admitted past the limit")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("take blocked instead of refusing")
	}
}

// Zero means unlimited, and a nil limiter must be safe to use so the
// unlimited case needs no branches at the call sites.
func TestSlotsZeroIsUnlimited(t *testing.T) {
	var s *slots = newSlots(0, "test")
	if s != nil {
		t.Fatal("a limit of zero produced a limiter")
	}
	for i := 0; i < 1000; i++ {
		if !s.take() {
			t.Fatal("an unlimited limiter refused a connection")
		}
	}
	s.give()
	if s.inUse() != 0 {
		t.Error("an unlimited limiter reported connections in use")
	}
}
