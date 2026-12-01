# Security

Trust model, what is and is not verified, and the gaps that are known and
open. See the [README](../README.md) for the overview.

---

## Security

### Trust model

The proxy is a **certificate authority**, but deliberately only for its own
business. It issues each agent a *user* certificate on the agent's host key,
so it can authenticate the agent without remembering anything, and it signs its
own host key so agents can accept a rebuilt proxy. It does **not** certify
target host keys as host keys: a user certificate is a credential for signing
in to the proxy, and means nothing to a client verifying a server.

| Hop | Server identity | Who is allowed |
|---|---|---|
| you → proxy | host certificate signed by the CA (bare key also offered) | `users_authorized_keys` |
| agent → proxy | host certificate, agent pins the **CA** | user certificate on the agent's host key, carrying the names; the canonical name must be derived from that key |
| **you → target (E2E)** | **trust-on-first-use, proxy not involved** | agent's `agent_authorized_keys` |

**The proxy is not in the trust chain for your connections to targets**, and
that is on purpose. Were it to certify target host keys, a compromised proxy
could mint one for a machine it controls, route you there, and your client
would accept it in silence — pubkey auth would not leak your key, but you would
be typing into someone else's shell. Leaving targets on trust-on-first-use
means such a substitution trips the usual `HOST KEY CHANGED` warning.

A compromised proxy therefore cannot read your sessions and cannot impersonate
a target you have already pinned — a substituted host key trips the
`HOST KEY CHANGED` warning. That warning protects **pinned** targets only. On
first contact there is nothing to compare against, and the fingerprint the
proxy's listing shows comes from the proxy itself: a compromised proxy could
show the substitute's key there as well. So on first contact take the
fingerprint from an independent source, such as the machine itself
(`ssh-keygen -lf` on its host key) or whoever set it up, not from the
listing.

A compromised proxy can deny access or withhold releases. Linux, macOS and Windows
agents accept self-updates signed in the `multissh-release` SSHSIG namespace
by a key in their own `agent_authorized_keys`. They verify the signed
channel, platform, version and binary SHA-256, and reject versions at or
below the local release floor. Every key in this file can already run
commands with the agent's OS privileges. The proxy's user keys and CA play
no role in release verification. A failed candidate leaves the previous
binary installed and consumes its version to prevent repeated failed trials.

Bootstrap and older copies of the management scripts can execute code from
the proxy. See [Update trust](operations.md#update-trust) for migration.

### TCP forwarding

An SSH client authenticated by the agent's `agent_authorized_keys` can ask
the embedded server to connect to any TCP destination reachable from the
target. That includes loopback services and private networks accessible to
the target. The same authorized keys already grant shell and command execution
with the agent's OS privileges. Disabling the built-in forwarding channel
still leaves that access in place.

Forwarding defaults to on. Configure `-allow-tcp-forwarding=false` to disable
it per agent. The agent logs each channel-open outcome with the SHA256
fingerprint of the authenticated user key and the escaped destination when
the request can be decoded. The request travels inside the encrypted
client-to-agent session. The proxy continues to route only to registered
agents by label. The agent refuses remote forwarding (`ssh -R`).

### authorized_keys options

`users_authorized_keys` and `agent_authorized_keys` use the OpenSSH format,
but neither the proxy nor the agent implements OpenSSH's per-key options
(`command=`, `from=`, `restrict`, `no-pty`, `permitopen=` and the rest).
Honouring only the key of such a line would grant more than it says: a key
written as `command="..."` would get a full shell, one limited with `from=`
would work from anywhere. So both fail closed: a key with an option that is
not supported is **refused for login**, and the refusal is logged with the
line number, the key's fingerprint and the option's name (never its value),
for example `line 3: key SHA256:... refused: unsupported option command`. The
proxy logs it when it loads the file, at start and on `SIGHUP`; the agent on
every connection, since it re-reads the file each time. If any line for a key
carries an unsupported option, every line for that key is refused, so an
unrestricted duplicate cannot undo the restriction.

| Option | Login (proxy and agent) | Release signatures (agent) |
|---|---|---|
| `no-touch-required` | accepted, not honoured: a security key must always be touched to log in | honoured |
| `verify-required` | key refused, the user-verification flag cannot be checked at login | honoured |
| anything else | key refused | key refused |

Both supported options are flags. Written with a value
(`verify-required=yes`, `no-touch-required=x`) they count as unsupported and
the key is refused, logged as `unsupported option verify-required=` with the
value left out.

A release signing key carrying `verify-required` therefore cannot also log in
with the same line; give it a separate key for logging in. The installers copy
the proxy's `users_authorized_keys` verbatim and add no options of their own,
and `deploy/authorize.sh` refuses a keys file with options on any line before
it reads or writes a target.

### Two names per target

```
laptop.niwru7dfuvu5     canonical: derived from the target's own host key
laptop                  friendly: convenience, granted only when unclaimed
```

The canonical name embeds a hash of the target's host key **and of its own
label**, so it is unique by construction and needs no bookkeeping. More
usefully, **the name commits to the key your client verifies**: no other machine
can be given that name, because the string is derived from a key it does not
hold.

⚠️ The name's hash is **not** comparable by eye with what ssh prints. Both derive
from the same host key, but through different functions and different alphabets:

```
sha256(key)              base64  3kii8sLzg3y2UzY4nmFwhzllHFj7lwCUDA5EB83tesk   <- ssh prints this
sha256(domain|label|key) base32  p7tq2yx5krjg                                  <- the name uses this
```

To check the key on first connect, compare against the fingerprint taken from
the machine itself, in the same format ssh prints — or paste it into ssh's
`(yes/no/[fingerprint])` prompt and let ssh compare for you. The **host key**
line in `ssh proxy` is in that format too and catches a mix-up, but it comes
from the proxy and so is no check against the proxy itself (see above).

`ssh proxy config` writes every target block, friendly alias included, to
connect to the **canonical** name. A friendly name is only granted while
unclaimed and can pass to another machine once it is free again; a config
file outlives that moment, and an alias that dialled the friendly name would
follow the reassignment, leaving only a known_hosts pin, and nothing on first
contact, between you and the other machine.

The label goes into the hash as well as in front of it. Hashing the host key
alone would leave the label free, so one machine could be presented under any
number of canonical names — each verifying perfectly — and `laptop` and
`backup-server` could be the same box with no way to tell.

Friendly names may not contain a dot; canonical names always do. That is the
whole of the namespace separation, so the two can never be confused.

The friendly name is the only ambiguous surface, so the proxy grants it only to
the machine that holds it, recorded in `friendly_labels`. A second machine
wanting the same name keeps its canonical name and the clash is logged rather
than silently resolved. That file is **advisory**: losing it costs a convenient
name, never access.

### Two trust classes

A machine reaches the proxy's listing one of two ways, and they are not the
same claim:

- **signed offline** — `proxy -sign`, run by someone holding `proxy_ca_key`,
  for example from a configuration repository;
- **enrolled with a password** — `/enroll`, the one endpoint reachable without
  a key, by anyone who knows an enrolment password.

Both get exactly the same access; this is not access control. What differs is
how much it takes to appear in the list, so the listing keeps them apart. A
machine someone enrolled with a leaked password and named like one of yours
shows up under *enrolled with a password*, tagged with that password, instead
of blending in with the machines you signed yourself. `ssh proxy find` and
`ssh proxy config` carry the same mark per entry and the same order.

The origin is recorded **in the certificate**, as an extension the authority
signs, so an agent cannot choose it:

| Issued by | Extension | Listed as |
|---|---|---|
| `-sign` | `signed-offline@multissh` (empty) | signed offline |
| `/enroll` | `enrolled-by@multissh=password:<name>` | enrolled with a password |
| either, before this marking existed | none | origin not recorded |

The password name is sanitised to letters, digits, `.`, `_` and `-` before it
is signed in. Extensions are non-critical, so agents and OpenSSH ignore them
and no protocol version changes; the proxy remembers each machine's origin in
`last_seen`, so a machine that is not connected stays in its class.

**Certificates from before the marking are their own class, deliberately.**
Until then `-sign` and `/enroll` issued byte-for-byte equivalent certificates,
so nothing can tell them apart afterwards. Filing them as *signed offline* would
put any older password enrolment — including one made with a password that has
since leaked — exactly where this is meant to stop it hiding. That is also why
`-sign` now marks its certificates positively rather than relying on the
absence of a password marker. To move an older machine you trust, re-sign its
host key with `-sign` and replace `agent_host_key-cert.pub` on it; the host
key, and so its name and revocation, are unchanged.

`-disable-enrol` switches `/enroll` off entirely, for a proxy whose machines
are all signed offline; see [Switching enrolment off](operations.md#switching-enrolment-off).
There is still no expiry for enrolled certificates: an expired certificate
locks a machine out until someone re-enrols it on site, which is the situation
this tool exists for. Stale entries show as `not seen in over …` and go with
`-forget`; a machine you do not control goes with `-revoke`.

### Recovering the proxy

**Back up `proxy_ca_key` once.** Not after every enrollment — once, ever.

Rebuild the proxy on new hardware, restore that one file, and every target
reconnects on its own. A fresh host key is signed by the restored CA at
startup, so agents accept the replacement without being touched, and your own
`@cert-authority` line still matches. This is tested: the test deletes the
proxy's host key and every advisory record, restarts with only the CA key, and
watches the agent come back unaided *and be reachable*, not merely listed.

What each file costs you if it is lost:

| File | Losing it costs |
|---|---|
| `proxy_ca_key` | **everything** — every machine must be re-enrolled by hand |
| `revoked_keys` | **silently un-revokes every entry**; back this up too |
| `users_authorized_keys` | nothing you do not already have — your own public keys |
| `friendly_labels` | a convenient name, until the machine reconnects and reclaims it |
| `last_seen` | history, so decay is harder to notice for a while |
| `enrol_passwords.json` | the ability to enrol new machines until you make another |

```bash
# enrol a machine: the proxy certifies its host key (writing
# agent_host_key-cert.pub beside it) and derives its canonical name from that
# same key, storing nothing
./proxy -sign agent_host_key.pub -sign-label laptop
./proxy -show-ca > proxy_ca.pub

# your known_hosts needs the authority only for the proxy itself; targets are
# pinned individually on first use, which is what keeps the proxy out of the
# trust chain
echo "@cert-authority multissh.example.com $(cat proxy_ca.pub)" >> ~/.ssh/known_hosts
```

Certificates never expire by default. For a rescue tool that is deliberate: a
machine switched off longer than its certificate lasts would otherwise lock
itself out. Use `-sign-validity` if you want expiry.

### Retiring a machine

Uninstalling the agent leaves the proxy holding two things about it: the
friendly name it claimed, and its place in the last-seen record.

```bash
multissh-proxy -forget winbox.bbbb        # canonical or friendly name
systemctl reload multissh-proxy
```

The name is the part that matters. **Reinstalling a machine from scratch
generates a new host key**, and so a new canonical name; the ledger still binds the name to the old one, and the machine
comes back reachable under its canonical name only — correct by the rules, and
baffling if you do not know the rules. Forget it first and the name is free
again.

This is housekeeping, not security: an uninstalled agent has no certificate
left to connect with. To bar a machine you do not physically control, use
[revocation](#revoking-a-machine).

### Revoking a machine

Because certificates do not expire, revocation is the only lever that removes a
machine's access, and the trade above is only honest if it works.

```bash
./proxy -revoke SHA256:2LnQxYd8… -revoke-note "stolen laptop"
./proxy -list-revoked
./proxy -unrevoke SHA256:2LnQxYd8…
```

The handle is the SHA256 fingerprint of the agent's **host key** — the key it
signs in with, the one ssh prints on first connect — shown by `ssh proxy` and
logged on every registration. Not the certificate serial:
fingerprints survive re-issuing a certificate, whereas serials would need a
name-to-serial map — exactly the growing state the certificate design removed.

A running proxy re-reads `revoked_keys` every 30 seconds and **drops matching
connections that are already established**, so revoking does not wait for the
machine to reconnect, and does not mean restarting the proxy and killing every
other session.

`-revoke` and `-unrevoke` serialize updates using `revoked_keys.lock` beside the
list (or the path from `-revoked` with `.lock` appended). Keep the lock file in
place so every writer uses the same lock. Use the CLI for changes to a live list.
`-list-revoked` and the running proxy read snapshots without taking the lock.

⚠️ **`revoked_keys` is the one file that is not advisory.** `friendly_labels`
and `last_seen` cost you a convenient name or some history; losing *this* one
silently un-revokes every entry. Back it up with `proxy_ca_key`. The file says
so in its own header.

⚠️ Revocation bars a **key**, not a machine. Anyone still holding a valid
enrolment password can enrol the same machine afresh under a new host key —
which means a new canonical name and a new `known_hosts` entry, the right
outcome for a machine you no longer trust, but still a way back in. If the
hardware is genuinely out of your hands, `-remove-password` too, or switch
enrolment off with `-disable-enrol`.

### Verified by test

`go test ./...` runs everything in this first list. The end-to-end tests build
the real proxy and agent binaries and run them over loopback, including a real
PTY, so they check the shipped programs rather than a rehearsal of them.
`-short` skips those and leaves the unit tests. A second list, *Checked by hand*,
follows — read the boundary between them, because the difference is the point.

The routing and identity boundaries:

- **`ssh -L` to the proxy reaches only registered agents** — routing is a map
  lookup, so the client-supplied host is never dialled and the client-supplied
  port is ignored. This matters:
  `-L` and `-J` are byte-identical on the wire, so that lookup *is* the
  security boundary, not merely routing
- an authenticated agent connection forwards TCP in both directions. Tests
  check the logs for opened channels and disabled or invalid requests,
  including the user key fingerprint and any escaped destination. An
  unauthorized key cannot open an agent connection. Disabling forwarding
  rejects the channel with `administratively prohibited`
- each agent connection allows eight pending tunnel opens across both names.
  An open times out for the user after ten seconds and keeps its slot until it
  finishes. The proxy closes the agent connection when two timed-out opens
  are still pending, so the agent can reconnect. A late channel reply is
  closed if the user has already received a timeout
- an unregistered label is rejected; subsystems on the proxy are refused, and an
  `exec` runs nothing: `find` and `config` only format the listing, anything
  else gets usage and a non-zero status
- a target name, platform or user name that could inject into the output of
  `find` or `config` (a newline, whitespace, a control character, a leading
  dash) is left out rather than printed, so the generated `~/.ssh/config`
  carries only directives the proxy wrote
- a reconnecting agent cannot be deregistered by the ghost connection it
  replaced
- a certificate from `/enroll` names its password (sanitised) and one from
  `-sign` is marked offline; the listing, `find` and `config` group machines
  by that origin, offline-signed first, and a certificate without either is
  listed as origin not recorded rather than as offline-signed; a malformed
  origin cannot reach the generated config, and the deploy scripts still parse
  the grouped listing
- `/enroll` accepts an omitted platform or one of the supported build
  platforms. An unsupported platform gets HTTP 400, and successful
  enrolment logs quote the platform
- with `-disable-enrol`, `/enroll` answers 403 without a password check, and
  neither its answer nor the page at `/` mentions a password; the installer
  refuses a fresh install before asking for anything
- the proxy survives being destroyed: with only `proxy_ca_key` restored and a
  brand new host key, the agent re-registers unaided
- `sftp` moves files in both directions through the tunnel (`scp` rides the same
  subsystem)

The authentication boundaries, several added after an external audit found the
first of them:

- an agent presenting a certificate from **any other authority** is refused —
  the proxy verifies the signing CA, not just that the certificate is
  self-consistent (this was a real bypass; the test fails against the old code)
- an agent signs in with its **host key**: a genuine certificate on any other
  key, or one naming a machine whose canonical name is not derived from the key
  it is on, is refused, so the fingerprint in the listing is the key the agent
  proved it holds; `-sign` and `/enroll` certify the host key itself, as a user
  certificate, never as a host one
- a proxy **host** certificate cannot be used as an **agent** credential
- rate limits are charged to the real client: `X-Forwarded-For` is trusted only
  from a `-trusted-proxies` peer, and its rightmost, unforgeable entry is used
- a certificate principal carrying a control character cannot reach the log or
  the last-seen file; a build/platform string carrying a terminal escape cannot
  reach the listing
- a build file whose name is not `<os>-<arch>` never reaches the rendered
  installer
- the revocation list, passwords and host key are written atomically; a
  malformed revocation line fails closed; concurrent revocation commands
  preserve one another's changes
- a revoked agent cannot register, and un-revoking lets it back in; a revoked
  host key cannot enrol either
- failed ssh handshakes are counted per source and refused past a threshold
- an agent below the configured protocol floor is refused, and told why; one
  from before host key authentication (protocol v2) is refused whatever the
  floor, and told to re-enrol, and a new agent started with the old
  `-identity` flags stops with the same advice
- release verification accepts OpenSSH signatures, including both security-key
  formats, and rejects altered manifests or signatures, other namespaces,
  unknown keys, ineligible versions or platforms, and binary hash mismatches.
  A signing key removed during the binary download cannot start a trial
- an authorized_keys line with an option that is not implemented makes the
  key unusable for login on the proxy and on the agent, with a log line naming
  the option; release keys keep `no-touch-required` and `verify-required` and
  refuse any other option; `deploy/authorize.sh` refuses to push options

The operational properties:

- fresh system installs refuse state left without an install manifest before
  using its files. Windows also checks existing system state ownership and ACLs
  before using its manifest
- a re-enrolment, or an install over a running agent, ends with the agent
  restarted: the process runs the new binary with the new arguments, and nothing
  stops the old one before the last file is written. Run as a child of the agent
  it restarts, for Linux and macOS in both scopes against stand-ins for
  `systemctl` and `launchctl`, and in CI on a real systemd in both scopes. The
  stand-in for `launchctl` also goes on refusing: an unreadable plist leaves the
  old agent running, and a later failure, including a job that is loaded but has
  no process that stays, leaves a log and a way to try again
- an installation is not ended by a restart somebody else asked for, two
  installers take turns, and the lock ends with the process, even if a
  `systemctl`, `loginctl` or `launchctl` it ran hangs: against the same
  stand-ins, and the first for an update during a re-enrolment on a real systemd.
  An uninstall takes no lock, on purpose: it is an explicit removal, and a lock
  held in a directory that is not trusted must not be in its way
- a re-enrolment that is refused after its download leaves the binary there was
  and its `.prev`, and a restart still to come from an earlier one starts that.
  On macOS a plist is checked before it replaces the old one, with a stand-in
  for `plutil`
- on Windows CI, with the real agent: re-enrolment restarts the service and
  replaces the scheduled task of an older system install, both with the one-shot
  task and without it; the new agent signs in with the new certificate; an old
  agent that cannot be ended is not taken for the new one; restarts
  and installations take turns, and a restart that comes late leaves the task of
  a later one alone and opens nothing in a system agent's state directory,
  also when that is exchanged for a junction after its check; only
  administrators have access to the lock of a system agent, and a lock or a
  download left with more access is refused or replaced; a binary that cannot
  be replaced is put back; system state with the ACL an older installer left is
  refused, uninstalled and followed by an install with a new key; the uninstall
  does not read a manifest, does not follow a junction, symlink or hard link in
  or in place of the state directory, or in place of a user's install directory, and does not report success while
  something is left
- `/healthz` reports without naming a single target
- a withdrawn enrolment password stops working on reload, and a corrupt
  password file leaves the previous set in force rather than disabling enrolment
- publishing a new agent build and reloading with `SIGHUP` disconnects no agent,
  and the listing flips to `OUTDATED`
- the agent gives the WebSocket upgrade and the outer SSH handshake separate
  10-second deadlines. A failed handshake returns to the reconnect loop, and
  a successful one clears the deadline before registration
- the agent's inner handshake is bounded, so a tunnel opened and left silent is
  closed rather than held
- `authorize.sh` adds and removes login keys, keeps a key whose removal was
  declined, and refuses to push an empty set
- a signed update registers over loopback and becomes the installed binary.
  A candidate that cannot start leaves the known-good build installed and the
  agent reconnects with it
- on Windows CI, a registered trial replaces a running image by renaming it,
  and a trial that times out leaves the previous image installed
- several regressions are frozen against their original shapes, including two
  that were invisible in exactly the configuration first tested — one build
  served, one request made — and only appeared in the shape a real deployment
  takes

### Checked by hand, not automated

These held when last exercised by hand but are **not** in `go test`, so treat
them as claims backed by a person, not a machine. Some resist automation for
reasons the end-to-end package explains; the rest are simply not automated yet.

- session teardown leaves no orphan after `kill -9` of the client, and a frozen
  agent (`SIGSTOP`) is evicted within ~30s
- the proxy drops a silent *unauthenticated* client after 30s (the *agent's*
  inner-handshake equivalent **is** tested)
- reconnect backoff resets after a healthy session
- X11 and agent forwarding are refused (only `exec`/`subsystem` refusal is tested)
- the installer works over real TLS through real Caddy (Caddy appears only in a
  comment and the manual walkthrough)
- the macOS install path on a real launchd — it has been run and works, but
  only by hand: the tests run it on Linux against a stand-in for `launchctl`
- a re-enrolment or uninstall on Windows through a real session of the agent;
  the tests check the order of its steps and start it from outside

### Reading the commit history

Commit messages from the hardening pass reference identifiers like `H4`, `M2`
or `M15`. Those come from a security review of this codebase whose findings are
not published as a document: the high ones are closed, and the ones deliberately
left open are the **Known gaps** below, described there in full. The identifiers
are kept in the messages so that a commit can still be traced to the finding it
answers, not because a separate report is being withheld.

### Before exposing it publicly

This has run on a LAN against a handful of agents on Linux, Windows and macOS,
but not at scale or under hostile traffic; treat internet exposure as
lightly tested rather than proven. Connection caps exist (`-max-user-connections`,
`-max-agent-connections`, enforced before the handshake) and failed handshakes
and `/enroll` attempts are rate limited per source — but the source is only
trustworthy behind a reverse proxy listed in `-trusted-proxies` (default
loopback), so set that correctly if you front it with anything else. If you
do not need password enrolment, `-disable-enrol` removes that endpoint.

What is genuinely *not* there: **no per-user access control** — any key in
`users_authorized_keys` reaches every registered target — and the **legacy Windows
and POSIX update paths** described under [Update trust](operations.md#update-trust).

---

## Known gaps

| | Issue | Impact |
|---|---|---|
| 🔴 | The agent is **not code signed**. On Windows with Smart App Control enforced it can be blocked from starting, which shows up only as scheduled task result `0x800704C7` and an agent that never reconnects. | The installer strips the Mark of the Web and warns when Smart App Control is on. A real fix needs a code-signing certificate. |
| 🟡 | Windows: a machine-wide install is a real service; a user install is a scheduled task, because creating a service needs rights a user does not have. | The user-scope agent stops when you log out. Its task is set to restart three times on failure, but Task Scheduler was not seen to do so when the agent was killed; it then stays down until the next logon. |
| 🟡 | `wss://` to a bare IP does not override TLS SNI, so `-proxy-host` alone is not enough to bypass DNS over TLS. | Works for `ws://` behind a TLS-terminating reverse proxy; direct `wss://` needs a resolvable name. |
| 🟡 | Processes a session starts survive disconnect, on both platforms. | Deliberate on Unix, as under a normal sshd. On Windows a Job Object would fix it, but it interrupted the original script-based restart. The signed updater now runs its trial outside the SSH session. |
| 🟡 | Everyone with a user key reaches every target. No ACLs. | Fine for one operator; wrong the moment a second key is added for someone else. |
| 🟡 | Proxy configuration is entirely flags, held in the systemd unit. | `install-proxy.sh` writes the unit once and never overwrites it, so changes are edited on the server. |
| 🟡 | A stable release rolls out automatically on Linux, macOS and Windows. | Use beta to test before promotion. Automatic rollback covers builds that fail to register within three minutes. A regression that still registers needs a corrective release with a higher version. |
| 🟡 | **Bootstrap and legacy management scripts trust the proxy.** | Current management scripts trigger signed checks. Older Windows and POSIX installations need a one-time migration, including replacement of the saved management script. See [Update trust](operations.md#update-trust). |
| 🟡 | **Windows system agents installed by an older installer** may have a state directory that inherited its access rights from `%ProgramData%`, so that any local user could read the private host key. | The installer refuses such state for everything but `-Uninstall`. Reinstall with a new key and revoke the old one; see [operations](operations.md#windows-system-agents-installed-by-an-older-installer). |
| 🟡 | Revocation is **per-proxy**: `-revoke` on the primary does not reach a standby, which enforces its own list. | Matters only if you run standbys. Until then, moot; when you do, copy `revoked_keys` across as part of revoking. |
| ⚪ | A machine that enrolled but never once connected is invisible to the proxy — enrolment writes nothing there. | The installer reports success on the target instead. |
