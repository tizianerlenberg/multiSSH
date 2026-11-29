package main

import (
	"strings"
	"testing"
	"time"
)

// Placeholder names only: the shapes are real, the machines are not.
var sampleList = []target{
	{Friendly: "relay", Canonical: "relay.aaaaaaaaaaaa", Platform: "linux"},
	{Canonical: "backup.bbbbbbbbbbbb", Platform: "windows"},
}

var sampleMissing = []sighting{{Name: "oldrelay.cccccccccccc", When: time.Now().Add(-48 * time.Hour)}}

var knownAddr = proxyAddr{host: "proxy.example.net", port: 2022}

func TestParseSSHHost(t *testing.T) {
	for in, want := range map[string]proxyAddr{
		"":                            {},
		"proxy.example.net":           {host: "proxy.example.net"},
		"proxy.example.net:2022":      {host: "proxy.example.net", port: 2022},
		"proxy.example.net -p 2022":   {host: "proxy.example.net", port: 2022},
		"proxy.example.net:22":        {host: "proxy.example.net"},
		"192.0.2.7:2022":              {host: "192.0.2.7", port: 2022},
		"[2001:db8::1]:2022":          {host: "2001:db8::1", port: 2022},
		"2001:db8::1":                 {host: "2001:db8::1"},
		"  proxy.example.net -p 2022": {host: "proxy.example.net", port: 2022},
	} {
		got, err := parseSSHHost(in)
		if err != nil || got != want {
			t.Errorf("parseSSHHost(%q) = %+v, %v; want %+v", in, got, err, want)
		}
	}
	for _, bad := range []string{
		"proxy.example.net:0",
		"proxy.example.net:99999",
		"proxy.example.net -p x",
		"me@proxy.example.net",
		"-oProxyCommand=x",
		"proxy.example.net -o ProxyCommand=x",
		"proxy\nexample",
		"proxy.example.net;id",
	} {
		if got, err := parseSSHHost(bad); err == nil {
			t.Errorf("parseSSHHost(%q) = %+v, want an error", bad, got)
		}
	}
}

func TestFindShowsOnlyMatchesWithTheirConnectCommand(t *testing.T) {
	res := runCommand("find relay", "me", knownAddr, sampleList, sampleMissing)
	if res.status != 0 || res.stderr != "" {
		t.Fatalf("status %d, stderr %q", res.status, res.stderr)
	}
	out := res.stdout
	// Friendly name where one is granted, canonical otherwise.
	if !strings.Contains(out, "ssh -J me@proxy.example.net:2022 relay\n") {
		t.Errorf("no connect line using the friendly name:\n%s", out)
	}
	if !strings.Contains(out, "ssh -J me@proxy.example.net:2022 oldrelay.cccccccccccc\n") {
		t.Errorf("no connect line using the canonical name:\n%s", out)
	}
	if !strings.Contains(out, "NOT CONNECTED") {
		t.Errorf("an offline match is not marked as such:\n%s", out)
	}
	if strings.Contains(out, "backup") {
		t.Errorf("a target that does not match was shown:\n%s", out)
	}
	if strings.Contains(out, "note:") {
		t.Errorf("a note was printed although the address and user are known:\n%s", out)
	}

	// Case does not matter; the canonical name is searched too.
	if res := runCommand("find BBBB", "me", knownAddr, sampleList, nil); !strings.Contains(res.stdout, "ssh -J me@proxy.example.net:2022 backup.bbbbbbbbbbbb\n") {
		t.Errorf("canonical search failed:\n%s", res.stdout)
	}
}

func TestFindWithoutMatchFailsLikeGrep(t *testing.T) {
	res := runCommand("find nothing\x1b[2J", "me", knownAddr, sampleList, sampleMissing)
	if res.status != 1 || res.stdout != "" {
		t.Errorf("status %d, stdout %q", res.status, res.stdout)
	}
	if strings.ContainsRune(res.stderr, 0x1b) {
		t.Errorf("the search term reached the terminal unescaped: %q", res.stderr)
	}
}

func TestFindSaysWhatItDoesNotKnow(t *testing.T) {
	res := runCommand("find relay", "me", proxyAddr{}, sampleList, nil)
	if !strings.Contains(res.stdout, "ssh -J <this proxy> relay\n") {
		t.Errorf("an unknown address was not shown as a placeholder:\n%s", res.stdout)
	}
	if !strings.Contains(res.stdout, "-ssh-host is not set") {
		t.Errorf("no note that the address is unknown:\n%s", res.stdout)
	}
}

func TestUnknownCommandPrintsUsageAndFails(t *testing.T) {
	for _, cmd := range []string{"id", "find", "find a b", "config x", "", "rm -rf /"} {
		res := runCommand(cmd, "me", knownAddr, sampleList, nil)
		if res.status == 0 {
			t.Errorf("%q exited 0", cmd)
		}
		if !strings.HasPrefix(res.stderr, "usage:") || res.stdout != "" {
			t.Errorf("%q: stdout %q, stderr %q", cmd, res.stdout, res.stderr)
		}
	}
	if res := runCommand("help", "me", knownAddr, nil, nil); res.status != 0 || !strings.HasPrefix(res.stdout, "usage:") {
		t.Errorf("help: %+v", res)
	}
}

func TestConfigPrintsHostBlocks(t *testing.T) {
	res := runCommand("config", "me", knownAddr, sampleList, sampleMissing)
	if res.status != 0 {
		t.Fatalf("status %d: %s", res.status, res.stderr)
	}
	for _, want := range []string{
		"Host multissh\n    HostName proxy.example.net\n    Port 2022\n    User me\n",
		"Host relay relay.aaaaaaaaaaaa\n    HostName relay.aaaaaaaaaaaa\n    ProxyJump multissh\n",
		"Host backup.bbbbbbbbbbbb\n    HostName backup.bbbbbbbbbbbb\n    ProxyJump multissh\n",
		"# not connected, last seen 2d ago\nHost oldrelay.cccccccccccc\n",
	} {
		if !strings.Contains(res.stdout, want) {
			t.Errorf("config lacks\n%s\ngot:\n%s", want, res.stdout)
		}
	}

	// Port 22 is ssh's default and is not printed.
	res = runCommand("config", "me", proxyAddr{host: "192.0.2.7"}, nil, nil)
	if strings.Contains(res.stdout, "Port") || !strings.Contains(res.stdout, "HostName 192.0.2.7\n") {
		t.Errorf("default port config:\n%s", res.stdout)
	}
}

func TestConfigLeavesTheUnknownAddressBlank(t *testing.T) {
	res := runCommand("config", "me", proxyAddr{}, sampleList, nil)
	if strings.Contains(res.stdout, "    HostName proxy") || !strings.Contains(res.stdout, "    # HostName unknown\n") {
		t.Errorf("an unknown address was filled in:\n%s", res.stdout)
	}
	if !strings.Contains(res.stdout, "-ssh-host is not\n# set") {
		t.Errorf("no comment that the address is unknown:\n%s", res.stdout)
	}
}

// The config is meant to be appended to ~/.ssh/config, so a name or user that
// carried a newline or whitespace would write directives of its chooser's
// making into the reader's ssh configuration.
func TestNothingUnsafeReachesTheOutput(t *testing.T) {
	hostile := []target{
		{Friendly: "evil\n    ProxyCommand touch /tmp/x", Canonical: "evil.dddddddddddd", Platform: "linux\x1b]0;x\x07"},
		{Friendly: "two words", Canonical: "words.eeeeeeeeeeee"},
		{Canonical: "bad\nHost *.ffffffffffff"},
		{Canonical: "bad name.gggggggggggg"},
		{Friendly: "fine", Canonical: "fine.hhhhhhhhhhhh"},
	}
	missing := []sighting{{Name: "gone\r\n    ProxyCommand x", When: time.Now()}}
	users := []string{"me\n    ProxyCommand x", "-oProxyCommand=x", "a b", "me"}

	for _, user := range users {
		for _, cmd := range []string{"config", "find e", "find ."} {
			res := runCommand(cmd, user, knownAddr, hostile, missing)
			out := res.stdout + res.stderr
			if strings.Contains(out, "ProxyCommand") || strings.Contains(out, "*") {
				t.Errorf("%q as %q injected a directive:\n%s", cmd, user, out)
			}
			if strings.ContainsAny(out, "\r\x1b\x07") {
				t.Errorf("%q as %q printed a control character: %q", cmd, user, out)
			}
			for _, line := range strings.Split(out, "\n") {
				if strings.HasPrefix(line, "Host ") || strings.HasPrefix(line, "  ssh -J ") {
					for _, f := range strings.Fields(line)[1:] {
						if strings.HasPrefix(f, "-") && f != "-J" {
							t.Errorf("%q as %q printed an option: %q", cmd, user, line)
						}
					}
				}
			}
			if strings.Contains(out, "two words") || strings.Contains(out, "bad name") {
				t.Errorf("a name with whitespace was printed:\n%s", out)
			}
		}
		res := runCommand("config", user, knownAddr, hostile, missing)
		// The machine with a bad friendly name is still reachable canonically.
		if !strings.Contains(res.stdout, "Host evil.dddddddddddd\n") || !strings.Contains(res.stdout, "Host fine fine.hhhhhhhhhhhh\n") {
			t.Errorf("safe names were dropped too:\n%s", res.stdout)
		}
		if user != "me" && (strings.Contains(res.stdout, "    User") || !strings.Contains(res.stdout, "cannot be printed safely")) {
			t.Errorf("unsafe user %q: not left out with a note:\n%s", user, res.stdout)
		}
	}
}

// A target that happens to be called like the proxy alias must not shadow it.
func TestConfigDoesNotShadowTheProxyAlias(t *testing.T) {
	list := []target{{Friendly: proxyAlias, Canonical: proxyAlias + ".aaaaaaaaaaaa"}}
	res := runCommand("config", "me", knownAddr, list, nil)
	if strings.Count(res.stdout, "Host multissh\n") != 1 || !strings.Contains(res.stdout, "Host multissh.aaaaaaaaaaaa\n") {
		t.Errorf("config:\n%s", res.stdout)
	}
}

// A friendly name can later be granted to another machine, so no target block
// may dial it: every alias, friendly or canonical, connects to the canonical
// name, which commits to the host key (issue #19).
func TestConfigDialsTheCanonicalName(t *testing.T) {
	res := runCommand("config", "me", knownAddr, sampleList, sampleMissing)
	if res.status != 0 {
		t.Fatalf("status %d: %s", res.status, res.stderr)
	}
	blocks := 0
	var aliases []string
	for _, line := range strings.Split(res.stdout, "\n") {
		if rest, ok := strings.CutPrefix(line, "Host "); ok {
			aliases = strings.Fields(rest)
			continue
		}
		host, ok := strings.CutPrefix(line, "    HostName ")
		if !ok || len(aliases) == 0 || aliases[0] == proxyAlias {
			continue
		}
		blocks++
		canonical := aliases[len(aliases)-1]
		if !strings.Contains(canonical, ".") || host != canonical {
			t.Errorf("Host %s dials %q, want its canonical name %q", strings.Join(aliases, " "), host, canonical)
		}
	}
	if blocks != len(sampleList)+len(sampleMissing) {
		t.Errorf("checked %d target blocks, want %d:\n%s", blocks, len(sampleList)+len(sampleMissing), res.stdout)
	}
}
