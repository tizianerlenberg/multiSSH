# Operations

Installing targets, deploying and updating the proxy, NixOS, managing who
can log in, and running behind a reverse proxy. See the [README](../README.md) for
the overview.

---

## Installing a target

The proxy serves a page at its own address with the install commands and a
button that copies them — worth having, because the machine you are installing
on is by definition one with no convenient way to get text onto it.


The proxy serves the installer and the agent builds itself. It has to be
reachable for the agent to work at all, so serving from it adds no failure mode
— and it can bake **its own authority into the script**, so the agent pins the
right one from its first connect and there is no trust-on-first-use window for
the agent-to-proxy hop.

```bash
# on the target
curl -fsSL https://multissh.example.com/install.sh | sudo sh          # linux, macos
irm https://multissh.example.com/install.ps1 | iex                    # windows, elevated
```

Re-running the installer on an enrolled machine triggers a signed release
check. On Linux and macOS it restarts the agent. On Windows it queues a check
in the running agent. Pass `--reenroll` on POSIX or `-Reenroll` on Windows to
enrol again while keeping the host key and machine name. That restarts the
agent as its last step, after every file is written and everything is printed,
so it can be run through the agent itself; the session ends with the restart.
On macOS and Windows a restart that fails after the session has ended leaves a
line in `restart.log`, with the command to try again on macOS. Installing,
rolling back and restarting the agent take turns, through `restart.lock`. Both
are in the state directory, and for a Windows system agent in `restart` in the
install directory. A run that finds another one under way waits up to four
minutes and then gives up without having changed anything. A signed self-update
takes no part in this. On Linux and macOS the lock needs `flock` or `perl`;
without either there is none. A re-enrolment that the proxy refuses leaves the
installed binary and the one before it as they were. Once the proxy has accepted
it, the certificate, the service definition and the binary are not replaced as
one: if a late step fails (a full disk, a file that cannot be renamed) the run
reports failure, the running agent is left alone, and running the installer
again repairs it.
Set startup
options at enrolment by passing `--update-channel=beta` or `--no-self-update`
to `install.sh`. On an existing Linux or macOS install, edit the systemd unit
or launchd plist to pass `-update-channel=beta` or `-self-update=false` and
restart the agent. On Windows, set the same startup flags in the `args` field
of `manifest.json` in the state directory and apply them with the local
`manage.ps1 -StartOnly` from a Windows session outside the tunnel. On NixOS use
the module instead, which turns self-update off (see [NixOS](#nixos)).

It asks two things — the machine's name, defaulting to `ms-` and the hostname
(so it never shadows the machine's ordinary ssh name), and the
enrollment password — shows every path it will touch, and takes one
confirmation. Answering `c` walks each setting. Scope follows reality: root
installs system-wide, anyone else installs for themselves.

A fresh system install requires an unused state path. Review and move any
leftover state without a manifest aside before retrying. If you customise a
POSIX system state path, use a parent directory controlled by the administrator.
On Windows, `-Uninstall` also deletes such leftover state, without reading
anything in it; see [Windows](windows.md#uninstalling).

**Private keys are generated on the target and never transmitted.** The
initial installer and binary come from the proxy. On first enrolment, the
proxy supplies the login keys that become the target's `agent_authorized_keys`.

The POSIX script and a manifest of what it installed are saved beside the agent:

```bash
sh /var/lib/multissh-agent/manage.sh --update      # restart and check the configured signed channel
sh /var/lib/multissh-agent/manage.sh --rollback    # explicitly restore the previous binary
sh /var/lib/multissh-agent/manage.sh --uninstall
```

These commands can run over the tunnel. Restarting closes the current session.

Piped from curl, installer options go after `--`:

```bash
curl -fsSL https://multissh.example.com/install.sh | sudo sh -s -- --update-channel=beta
```

Unattended installs read `MULTISSH_PASSWORD` and the other settings listed
by `install.sh --help`.

### Update trust

**Signed self-updates on Linux, macOS and Windows** trust only keys in the target's
own `agent_authorized_keys`. The agent verifies the signature before downloading
the binary, then checks it again under the update lock against the current
keys and their options before recording or starting a trial. The proxy stores
and serves release files.
A proxy compromise can hide or delay a release. Substituted files fail
verification and older signed releases cannot lower the agent's version.

**Workstation pushes on Linux and macOS** transfer the operator's binary
and installer over the authenticated tunnel, encrypted to the target's host
key. Use the workstation sweep once to migrate existing installations to
the signed updater and replace older copies of `manage.sh`. Those older
copies fetch and execute a script from the proxy.

**Windows** queues a signed check with the local `manage.ps1 -Update`.
For the system service, run it in elevated PowerShell. For a user install,
use that user's PowerShell and the user state directory.

```powershell
$m = Join-Path $env:ProgramData 'multiSSH\manage.ps1'
# User scope: Join-Path $env:LOCALAPPDATA 'multiSSH\state\manage.ps1'
& ([scriptblock]::Create((Get-Content $m -Raw))) -Update
```

Older Windows copies of `manage.ps1` fetch and execute a script from the
proxy. An installation that still uses a separate identity key must first
[migrate to host key authentication](#migrating-to-host-key-authentication-protocol-v2).
For an installation that already uses host key authentication, build the
current agent with `sh deploy/build.sh dist` on a trusted workstation.
Transfer `dist/windows-amd64` and the current
`cmd/proxy/scripts/install.ps1` over a trusted channel. From a local
PowerShell, stop the `multissh-agent` service or the user task
`multiSSH agent (<username>)`. Replace the installed `multissh-agent.exe`
with the build and replace `manage.ps1` in the state directory with the
current script. Keep the other state files, including any release floor.
Run the new local script with `-StartOnly -Scope system` or
`-StartOnly -Scope user` to apply the installed startup arguments and restart.
The [Windows layout](windows.md) lists the install and state directories.

### Managing enrolment passwords

```bash
multissh-proxy -passwords /var/lib/multissh/enrol_passwords.json -list-passwords
multissh-proxy -passwords ... -add-password laptops -password-validity 720h
multissh-proxy -passwords ... -remove-password laptops
systemctl reload multissh-proxy      # picks it up; no agent is disconnected
```

There is no "change" command: passwords are stored only as argon2id hashes, so
there is nothing to edit. Replace one by removing it and adding it again under
the same name. Names are create-only, and the clash is reported *before* you
are asked to type anything.

**The reload is not optional.** Passwords are held in memory, so until the
proxy re-reads the file a withdrawn password keeps working. Run it as root and
hand the file back: the password is read from your terminal and a service
account cannot open a terminal owned by you.

```bash
sudo multissh-proxy -passwords /var/lib/multissh/enrol_passwords.json -add-password laptops
sudo chown multissh:multissh /var/lib/multissh/enrol_passwords.json
sudo systemctl reload multissh-proxy
```

Passwords are argon2id-hashed with a lifetime chosen when created, `/enroll` is
rate limited, and enrolment writes nothing to the proxy — so none of this adds
anything to back up. A revoked host key is refused at `/enroll` too, rather
than being handed a certificate that would then fail forever at connect time.

Every certificate `/enroll` issues names the password it was issued with, and
`ssh proxy` lists those machines apart from the ones you signed offline (see
[Two trust classes](security.md#two-trust-classes)). Give passwords names that
say who or what they are for: the name is what the listing shows. Characters
other than letters, digits, `.`, `_` and `-` are replaced with `_` in the
certificate.

### Switching enrolment off

```bash
multissh-proxy ... -disable-enrol
```

When every machine is signed offline (`-sign`), `/enroll` — the only endpoint
reachable without a key — need not exist. With `-disable-enrol` it answers
`403` saying enrolment is switched off, without reading the password file or
running a single password check; the page at `/` drops the install commands,
and the installer refuses a fresh install before it asks for anything.
Updating, rolling back and uninstalling installed machines still work, since
the installer is still served. The flag lives in the systemd unit like every
other.

---

## Deploying the proxy

One command from your own machine, first time and every time after:

```bash
sh deploy/push.sh root@vps --public-url https://multissh.example.com   # first install
sh deploy/push.sh root@vps                                            # every update after
```

It builds all five platforms plus the proxy, ships them over ssh, and runs
`deploy/install-proxy.sh` on the far end, which creates the `multissh` system
user, the state directory and a hardened unit, then reports `/healthz`.

It finishes by reading `/healthz` and checking the `build` there against the
binary it just shipped, so a deployment is confirmed rather than assumed — a
command exiting zero is not evidence the new binary is the one running.

It is **safe to run against a live proxy**, and acts only on what changed:

| What changed | What happens |
|---|---|
| nothing | nothing |
| agent builds only | `systemctl reload` — **no agent loses its connection** |
| the proxy binary | a restart; agents reconnect on their own in a second or two |

The unit is written on first install and **never overwritten**, so flags you
edit on the server survive every later push. `install-proxy.sh` can also be run
by hand on the box; `push.sh` only builds, copies and calls it.

## Updating agents

### Publishing signed releases

Run the release command on the workstation with a key present in the target's
local `agent_authorized_keys`. Pass a private key path or the public key path
of a key available through `ssh-agent`.

For a security key (`sk-*`), the agent requires the signature to attest user
presence, typically a touch. Add `no-touch-required` to the key's line in
`agent_authorized_keys` to allow a signature without user presence. Add
`verify-required` to require user verification, such as a PIN, even if
`no-touch-required` is also set. If the same key appears on multiple lines,
the agent uses the first matching line's options for release verification.
Any other option on the key's line makes it unusable for releases, and
`verify-required` also makes it unusable for login; see
[authorized_keys options](security.md#authorized_keys-options).

```bash
sh deploy/release.sh beta 101 ~/.ssh/release-key proxy-admin
sh deploy/release.sh stable 101 ~/.ssh/release-key proxy-admin --promote
```

Use a single increasing sequence of positive integers across both channels.
The command builds all five binaries, including `windows-amd64`, and keeps
them locally in `dist/signed-builds/<version>`. Promotion signs the same binaries'
manifests for stable. Keep the local builds for promotion and retries. Give
any changed binary a new version.

The script signs each manifest with `ssh-keygen -Y sign -n multissh-release`
on the workstation. It uploads the manifest, detached signature and binary
over SSH. The SSH account needs write access to the proxy's distribution
directory, normally `/var/lib/multissh/dist`. Set `MULTISSH_RELEASE_DIST`
if the proxy uses another path. Publish to each proxy that should offer the
release. The proxy serves the files immediately without reload. It retains
digest-addressed artifacts so agents already downloading can finish.

The agent checks after each successful registration and on a jittered timer
every five to seven hours. Stable is the default. Beta checks the beta channel
only. Switching a beta node to stable takes effect when stable has a higher
version than that node's local floor.

During a trial, existing sessions close and the candidate has three minutes to
register. If startup or registration fails, the supervisor starts the
previous binary again. The installed executable changes only after the
candidate registers. On Windows, the supervisor renames the running image to
`multissh-agent.exe.prev`, moves the registered candidate into place and lets
the installed service or task restart it using the configured recovery action.
If power is lost between those two renames and the installed path is missing,
restore the `.prev` image to `multissh-agent.exe` and start the service or task.

The adjacent release floor file (`multissh-agent.release-floor` on POSIX,
`multissh-agent.exe.release-floor` on Windows) records versions already tried,
including failures. Keep it across restarts and operator rollbacks. Publish
fixes with a higher version.

### Workstation sweep


```bash
sh deploy/update-agents.sh multissh          # every target reported OUTDATED
sh deploy/update-agents.sh multissh laptop   # just this one
sh deploy/update-agents.sh multissh --stop   # stop at the first failure
sh deploy/update-agents.sh multissh --yes    # do not ask about Windows
```

**Windows targets are asked about one at a time** and skipped unless confirmed,
including when there is no terminal to ask at. The sweep requests a signed
check from the installed agent. Migrate older Windows agents first and publish
the desired release to their configured channel. The sweep pushes the local
build and installer to Linux and macOS targets.

Every step is bounded and a machine that does not answer is **skipped**, not
allowed to stall the sweep — unreachable targets are the normal state for this
tool, not an exception. The run reports what it could not do and exits
non-zero. The command sent depends on the target's platform, which the agent
reports: a POSIX snippet pasted into PowerShell is not a graceful failure, it
is a page of parser errors and no update.

The sweep updates targets **one at a time**, waiting for each to come back
before touching the next. Use `--stop` to halt at the first failure. That ordering is the
point: an update that goes wrong on a rescue tool takes away the very thing you
would use to fix it, so the blast radius of a bad build has to be one machine.

`ssh proxy` marks each target `current` or `OUTDATED`, and `/healthz` counts
them. The agent hashes **its own executable** at startup and reports that, so
what you see is the binary a machine is really running rather than what someone
recorded at install time — the two drift apart the moment an update half
finishes.

## NixOS

The repository is a flake. It provides `packages.<system>.agent` and
`packages.<system>.proxy`, and two NixOS modules that declare everything the
installers would otherwise write: `nixosModules.agent`
(`services.multissh-agent`) and `nixosModules.proxy`
(`services.multissh-proxy`). Every option is documented in
[`nix/agent.nix`](../nix/agent.nix) and [`nix/proxy.nix`](../nix/proxy.nix).

### Following `stable` or `main`

Machines take the flake as an input and follow a branch rather than a pinned
release:

```nix
inputs.multissh.url = "github:tizianerlenberg/multiSSH/stable";   # normal machines
inputs.multissh.url = "github:tizianerlenberg/multiSSH/main";     # a beta machine
inputs.multissh.inputs.nixpkgs.follows = "nixpkgs";
```

`flake.lock` still pins a commit. A machine moves to the branch's newest
commit when its rebuild re-resolves the input: `nix flake update multissh` in
the config repository, or `--override-input multissh github:…/stable` on a
scheduled rebuild, which needs no change to the lock file at all. With `follows`, the consumer's
nixpkgs must provide the Go release `go.mod` names or a newer one.

**Promoting to stable is a fast-forward** of `stable` to a commit already on
`main`, after it has run on the beta machines:

```bash
git fetch origin
git merge-base --is-ancestor origin/stable <commit> && git push origin <commit>:refs/heads/stable
```

Never force-push `stable` and never commit to it directly: every machine on it
rebuilds from whatever it points at. `git push` without `--force` refuses
anything that is not a fast-forward, so `stable` only ever moves to commits
`main` already had. The `stable` branch does not exist until the first
promotion creates it (the same push, without the `merge-base` check); that
push is what starts the rollout.

### Secrets stay out of the store

Everything in the Nix store is world-readable, and a store path ends up in
binary caches and closures copied to other machines. Private keys are
therefore given as **path strings** to a file outside the store, such as a
sops-nix secret:

```nix
hostKeyFile = config.sops.secrets.multissh-agent-host-key.path;   # right: a string
hostKeyFile = "/run/secrets/multissh-agent-host-key";              # right
hostKeyFile = ./agent_host_key;                                    # WRONG: copied into the store
```

The options holding private keys (`services.multissh-agent.hostKeyFile`,
`services.multissh-proxy.hostKeyFile` and `.caKeyFile`) are typed as strings,
so a path literal is a type error, and evaluation fails if the string points
into the store. The secret must be readable by the account the service runs
as (`root` for the agent by default, `multissh` for the proxy).

Certificates, the authority's public key and authorized keys are public and
go into the store as ordinary text.

### An agent

Enrol a Nix machine offline, once: generate its host key on the workstation,
store it as a secret, and certify the public half where the CA key is
(see [Two trust classes](security.md#two-trust-classes)):

```bash
ssh-keygen -t ed25519 -N '' -C '' -f agent_host_key   # private half -> sops, then delete it here
multissh-proxy -ca-key /var/lib/multissh/proxy_ca_key -sign agent_host_key.pub -sign-label laptop
```

The certificate does not expire by default and lives in the config repository
next to the machine's configuration.

```nix
{ config, inputs, ... }:
{
  imports = [ inputs.multissh.nixosModules.agent ];

  sops.secrets.multissh-agent-host-key = { };   # owned by root

  services.multissh-agent = {
    enable = true;
    proxies = [ "wss://multissh.example.com/agent" "wss://backup.example.net/agent" ];
    caPublicKey = "ssh-ed25519 AAAA...";                       # multissh-proxy -show-ca
    certificate = builtins.readFile ./agent_host_key-cert.pub;
    hostKeyFile = config.sops.secrets.multissh-agent-host-key.path;
    authorizedKeys = [ "ssh-ed25519 AAAA... you" ];
    allowTcpForwarding = true;
  };
}
```

What differs from an installed agent:

- **Self-update is always off** (`-self-update=false`). The store is
  read-only and Nix owns the binary; a new agent arrives with the next
  rebuild. Signed releases, `manage.sh` and `deploy/update-agents.sh` do not
  apply.
- **`authorizedKeys` is the login set.** `deploy/authorize.sh` cannot write
  to it; change it in the configuration.
- The agent runs as **root** by default, as the installer's system-wide
  install does: it is the way in when sshd is broken. Sessions get the
  system's `PATH` (setuid wrappers such as `sudo` first) and
  `/run/current-system/sw/bin/bash` as `SHELL`. `user` runs it as another
  account, created as a system user, and `sandbox = true` adds systemd
  sandboxing, which sessions inherit, so they can then look but not repair.
- A changed agent is restarted, which closes open sessions. `nixos-rebuild`
  runs the switch in a unit of its own, so a rebuild started over the agent
  still completes. Background jobs survive the restart (`KillMode=process`,
  as for sshd).
- `ssh proxy` marks a Nix-built agent `OUTDATED` whenever the proxy also
  serves agent builds: the build is identified by the hash of the executable,
  and a Nix build is never byte-identical to the one in the proxy's `dist`.

### The proxy

```nix
{ config, inputs, ... }:
{
  imports = [ inputs.multissh.nixosModules.proxy ];

  sops.secrets.multissh-ca-key.owner = "multissh";
  sops.secrets.multissh-proxy-host-key.owner = "multissh";

  services.multissh-proxy = {
    enable = true;
    userAddr = ":2022";
    agentAddr = "127.0.0.1:8080";
    publicUrl = "https://multissh.example.com";
    sshHost = "multissh.example.com -p 2022";
    caKeyFile = config.sops.secrets.multissh-ca-key.path;
    hostKeyFile = config.sops.secrets.multissh-proxy-host-key.path;
    authorizedKeys = [ "ssh-ed25519 AAAA... you" ];
    revokedKeys = [ "SHA256:... laptop, stolen 2026-11-01" ];
    enrol.enable = false;
  };
  networking.firewall.allowedTCPPorts = [ 2022 ];
}
```

The flags of the hand-edited unit are options; one left unset (`null`) is
not passed, so the proxy's own default applies. State lives in
`/var/lib/multissh` as with `install-proxy.sh`, so an existing proxy keeps its
ledger, passwords and `dist` when it moves to the module. The unit runs as
the `multissh` system user under systemd's sandboxing, with
`CAP_NET_BIND_SERVICE` so a port below 1024 works.

- **`authorizedKeys`** and **`revokedKeys`**, when set, replace the files in
  the state directory. They are copied to `/var/lib/multissh/declared/` on
  start and on reload, and a change to either makes `nixos-rebuild` reload
  the proxy rather than restart it, so no agent loses its connection. Left
  unset, the proxy reads `users_authorized_keys` and `revoked_keys` in the
  state directory as before, managed by hand and with `-revoke`.
- With `revokedKeys` declared, it is the only revocation list:
  `multissh-proxy -revoke` on the machine writes to a file the proxy no
  longer reads. The module takes the revocation file lock when it replaces
  the declared copy. Revoke in the configuration. A declared list is backed up
  with it, which the [revocation](security.md#revoking-a-machine) file needs.
  When moving an existing proxy to a declared list, copy every entry of
  `multissh-proxy -list-revoked` into it first: entries left behind are no
  longer barred.
- **`enrol.enable = false`** is `-disable-enrol`. Enrolment passwords stay
  mutable state in `enrol_passwords.json`, managed with `-add-password` as
  above; the module puts `multissh-proxy` on the system path for that.
- A standby sets `caPublicKey` and `hostCertificate` instead of `caKeyFile`.
- `dist` stays a mutable directory, since `deploy/release.sh` uploads into it.

## Migrating to host key authentication (protocol v2)

Agents used to carry two keys: a host key for their embedded server and a
separate identity key for signing in to the proxy. From protocol v2 there is
one, the host key, with the proxy's certificate on it (`agent_host_key-cert.pub`);
see [One key per machine](design-notes.md#one-key-per-machine). The change is
deliberately **big bang**, with no period in which both are accepted:

- a v2 proxy refuses every older agent by version, before authentication,
  whatever `-min-agent-protocol` says, and the banner tells the agent's log to
  re-enrol;
- a v2 agent started with the old `-identity` flags stops and says the same;
- `manage.sh --update` (and `deploy/update-agents.sh`, which runs the same
  update) refuses an install from before v2 instead of swapping the binary
  under arguments it no longer understands;
- `/enroll` refuses a request from an old installer that still sends an
  identity key.

Once the proxy is upgraded, old agents can no longer connect, so the
reinstall in step 4 needs some other way onto each machine (its ordinary ssh,
a console). Plan for that before starting.

1. **Upgrade the proxy** (`deploy/push.sh`, `install-proxy.sh`). Old agents
   drop off from here on.
2. **Start with an empty ledger and an empty revocation list.** Both hold
   identity key fingerprints that nothing presents any more. A stale ledger is
   worse than useless: it binds every friendly name to an identity key, so each
   machine would come back reachable under its canonical name only. Move the
   files aside rather than editing them, then reload:

   ```bash
   cd /var/lib/multissh
   sudo mv friendly_labels friendly_labels.pre-v2
   sudo mv revoked_keys revoked_keys.pre-v2
   sudo systemctl reload multissh-proxy
   ```

   If you know the **host** key of a machine you had revoked, revoke that
   again (`-revoke SHA256:…`); the old list cannot be carried over.
3. **Rotate every enrolment password** (`-list-passwords`, `-remove-password`,
   `-add-password`, then reload; see
   [Managing enrolment passwords](#managing-enrolment-passwords)). The empty
   revocation list no longer bars anything, so this is what stops a machine you
   had revoked from simply enrolling again with its host key.
4. **Reinstall every agent, keeping `agent_host_key`.** Re-run the installer
   with `--reenroll` (`-Reenroll` on Windows) and a new password. It keeps the
   host key, so the canonical name and every user's `known_hosts` entry stay
   valid, and it removes the old identity key files. For a machine you sign
   offline, run `multissh-proxy -sign agent_host_key.pub -sign-label <name>`
   and install with the resulting `agent_host_key-cert.pub`.

   **An agent re-enrolled with an older installer needs a restart.** Installers
   served by a proxy from before this was fixed wrote the new binary,
   certificate and unit and left the old process running, which the proxy goes
   on refusing. `systemctl daemon-reload && systemctl restart multissh-agent`
   (with `--user` for a user install) starts the new one. On macOS,
   `launchctl bootout` the job `net.multissh.agent` and `launchctl bootstrap`
   its plist again; `kickstart` keeps the old arguments. On Windows, run the
   current installer with `-Reenroll` once more: besides not restarting the
   agent, the older one failed to update the command line of an existing
   service.

   **A Windows system agent whose state is refused cannot be carried over.**
   See [below](#windows-system-agents-installed-by-an-older-installer).

Users change nothing: the proxy is still trusted through `@cert-authority` for
itself only, and targets keep their host keys.

## Windows system agents installed by an older installer

Older installers could leave `%ProgramData%\multiSSH` with the access rights it
inherits from `%ProgramData%`: every local user could read it, the private host
key included, and create files in it. The current installer refuses such state
(`refusing system state with an untrusted ACL`, or `owner`) for `-Reenroll`,
`-Update`, `-Rollback` and `-StartOnly`. Tightening the rights would not help:
the key may have been read already, and its certificate does not expire. Treat
the key as exposed and reinstall with a new one.

From an elevated PowerShell on the machine, or through its user-scope agent if
that gives you one, but not through the system agent itself:

```powershell
powershell -NoProfile -Command "& ([scriptblock]::Create((irm https://multissh.example.com/install.ps1 -UseBasicParsing))) -Uninstall -Scope system"
powershell -NoProfile -Command "& ([scriptblock]::Create((irm https://multissh.example.com/install.ps1 -UseBasicParsing))) -Scope system"
```

Run the installer from memory like this, or from a directory only
administrators can write to. **Never run `manage.ps1` from the refused
directory**: it is one of the files a local user may have replaced.

Then [revoke](security.md#revoking-a-machine) the old host key, and
[forget](#clearing-out-machines-that-are-gone) the old machine so that the new
one gets its friendly name. The new key means a new canonical name, and a
`HOST KEY CHANGED` warning for anyone who had pinned the friendly name.

## Changing who can log in

The keys a target accepts are frozen at enrolment: removing someone from the
proxy's `users_authorized_keys` does **not** reach the machines, and re-enrolling
each one is impossible for a fleet you can only reach through this tool. The
lever is an operator-driven push, deliberately outside the proxy's hands — the
proxy is not in a position to rewrite who may log into your machines, so you are,
over the authenticated session:

```bash
sh deploy/authorize.sh multissh users_authorized_keys          # every connected target
sh deploy/authorize.sh multissh users_authorized_keys laptop   # just this one
sh deploy/authorize.sh multissh users_authorized_keys --yes    # approve every change
```

It reads each target's current key set, diffs it against the file you give, and
puts **each addition and removal to you one at a time**. Nothing is written
unless you approve a change, a key whose removal you decline stays even when
it is not in the file, and it refuses to push an empty set — at two points,
so approving away every key cannot lock you out. The agent re-reads the file on
its next connection, so there is no restart and no window where the machine is
unreachable, which makes this safer than the update sweep. `KEYSFILE` is yours to
curate; nothing trusts the proxy to supply it.

## Noticing decay

The realistic failure mode is not a breach. It is an agent that quietly stopped
months ago, discovered during the emergency it was meant to cover.

- `ssh proxy` lists machines it has seen before but that are **not connected
  now**, oldest first, and marks with `!` anything past `-stale-after`
  (30 days by default).
- The same warning is logged at proxy startup.
- `/healthz` on the agent listener answers monitoring:

```json
{"status":"ok","connected":3,"known":5,"stale":1,"stale_after":"720h0m0s","outdated":1,"revoked":0,"protocol":1,"build":"a4e9348d8d24"}
```

It is **unauthenticated and deliberately anonymous** — counts only, no names and
no fingerprints. It shares a public hostname with the installer, and which
machines exist is itself worth something to an attacker. Names live in the
authenticated listing.

### Clearing out machines that are gone

An uninstalled agent stays in the listing as not connected until the proxy is
told to forget it. `deploy/forget.sh` walks every target that is not connected
right now and asks about each one — Enter forgets, `s` skips, `q` stops:

```bash
sh deploy/forget.sh multissh server@vps            # every target not connected
sh deploy/forget.sh multissh server@vps --stale    # only those past -stale-after
```

The first argument is how you reach the proxy's ssh listener, for the listing;
the second is a login with sudo on the machine the proxy runs on. Nothing
changes until the whole list has been answered and the choice confirmed once
more; then every chosen name goes through `multissh-proxy -forget` as the
service account, in one ssh session, followed by a single reload. Connected
targets are never offered, and forgetting revokes nothing: a machine that comes
back simply shows up again.

## Standby proxies

Verifying a certificate needs only the authority's public key; issuing one
needs the private key. A standby therefore runs on the public half alone: it
authenticates every agent and can enrol nothing, so the private key stays on
one machine while access survives losing it.

```bash
# once, on the primary: certify the standby's host key
./proxy -sign-proxy-host standby_host_key.pub

# on the standby: no private authority material at all
./proxy -ca proxy_ca.pub -host-key standby_host_key -host-cert standby_host_key-cert.pub
```

Agents hold **one** certificate, valid at every proxy, and connect to all of
them at once rather than failing over — which costs a connection each and
removes any failover delay.

Your `known_hosts` needs no changes either: target entries are keyed by the
target's name, not the proxy, so the same pin works through either route.

Losing the primary costs you *enrolment*, not access. Every target stays
reachable through a standby while you rebuild, and adding new machines is the
thing that can wait.

⚠️ Put standbys on a different provider **and a different domain**. Two
subdomains of one zone share a registrar and a DNS provider, either of which
can take out both at once.

## Deployment behind a reverse proxy

The intended production shape, on a single VPS also hosting other services on
their own subdomains:

```
        :22   ─────────────────────────────►  multiSSH proxy (users)   direct, bypasses Caddy
VPS
        :443  ──►  Caddy  ──┬──  multissh.example.com  ──►  127.0.0.1:8080
                            ├──  other.example.com     ──►  another service
                            └──  …
```

The agent transport is a WebSocket (`wss://`), which is ordinary HTTP/1.1 with
an `Upgrade` header, so Caddy's `reverse_proxy` carries it natively and it looks
like plain HTTPS to any firewall or DPI in between. **Implemented and tested
against real Caddy.**

Note that **peeking at the first bytes to demux SSH and TLS on one port does
not work here** — Caddy owns `:443` and routes on TLS SNI, and raw SSH has no
SNI. That trick only applies if multiSSH owns the port outright.

Two properties this gains:

- The agent listener binds **loopback only** and is never directly exposed.
- Caddy terminates TLS but sees **only ciphertext**, because the SSH transport
  runs inside the WebSocket. Terminating TLS at the reverse proxy reveals
  nothing.

The user-facing SSH listener stays on `:22` and bypasses Caddy, since an `ssh`
client cannot speak through it. Putting the client side on `:443` too would
need a `ProxyCommand` helper, which breaks "stock ssh client, nothing extra".

---
