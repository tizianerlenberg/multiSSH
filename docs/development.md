# Development

Building, the checks CI runs, and how the protocol version is handled.
See the [README](../README.md) for the overview.

---

## Protocol versioning

The agent runs on machines nobody touches; that is the entire point. So a
protocol change has to be something both ends can *see*, rather than something
that surfaces as an inexplicable failure months later.

- The version rides in the SSH identification string, exchanged before
  anything else. `-min-agent-protocol` refuses agents below a floor, and the
  proxy sends a **banner** saying so, which the agent prints to its own log —
  rather than leaving an unattributed authentication failure.
- The floor defaults to the oldest protocol the proxy can serve at all.
  Refusing an old agent strands a machine, so raising it stays a decision taken
  deliberately rather than one a proxy upgrade makes for you.
- **Version 2 is the one exception, and a hard floor.** From it the agent signs
  in with its host key and a certificate on that key, instead of a separate
  identity key, and the proxy requires the canonical name to be derived from
  the key it signed in with. An older agent cannot meet that, so the proxy
  refuses anything below v2 whatever `-min-agent-protocol` says, with a banner
  telling the agent to re-enrol, rather than letting it fail authentication
  without a word. The migration is in
  [operations](operations.md#migrating-to-host-key-authentication-protocol-v2).
- The tunnel channel carries a versioned payload with a reserved `Extra` field.
  New fields go *inside* it, because `ssh.Unmarshal` rejects a payload that does
  not match its struct exactly — so adding a field directly would break every
  agent already in the field. There is a test that fails if that ever stops
  being true.
- The agent's **source revision** travels the other way, agent to proxy, where
  there is no such payload. It is a comment in the identification string, which
  the RFC separates from the version with a space:
  `SSH-2.0-multissh_agent_2_<build>_linux rev=<40 hex> arch=amd64`. The fields
  before the space are positional, and a proxy from before the revision would
  take a further `_field` for part of the platform and drop both; the comment it
  has always cut off before parsing. An unstamped agent sends the string it
  always sent. So neither side needs a protocol version, and proxies and agents
  can be upgraded in any order. The revision is display only (see
  [security](security.md#the-source-revision)). A later field is appended after
  another space, and the whole string stays below 253 characters.
  `internal/sshx/revision_test.go` keeps a frozen copy of the older parser, and
  `e2e/compat_test.go` builds the commit before the revision with
  `git archive` and runs its proxy and agent against today's; it is skipped in a
  clone without that commit, and fails there in CI.
- Agent certificates may carry **extensions** the proxy reads, such as the
  origin marker (see [Two trust classes](security.md#two-trust-classes)).
  Extensions are non-critical: agents never inspect them and an implementation
  that does not know one ignores it, so adding one needs no version. A
  *critical option* would be refused by every verifier that does not know it,
  and would need one.

---

## Development

```bash
sh deploy/check.sh       # everything CI runs, including shellcheck and pwsh
go test ./...            # unit tests plus end-to-end, ~20s
go test -short ./...     # unit tests only
sh deploy/build.sh dist  # every platform
nix build .#agent .#proxy  # the flake's packages
nix flake check -L       # packages, modules and the NixOS VM test
```

Run `deploy/check.sh` before pushing. Two of CI's checks need tools that are on
neither a development machine nor the proxy — `shellcheck` and a PowerShell
parse — so they are easy to push and forget. The script runs both through a
container, or says plainly that it skipped them.

`deploy/build.sh` and the flake stamp the commit into the agent
(`-X main.sourceStamp=multissh-source-revision:<40 hex>:`), from a clean
checkout only. The prefix is what the proxy finds the commit by in the builds it
serves. `deploy/release.sh` builds through `build.sh`; a release built from a
dirty tree carries none.

Deployment lives in `deploy/`: `push.sh` (build and ship to the proxy host),
`install-proxy.sh` (run there, idempotent), `update-agents.sh` (roll a build
out to targets one at a time), `release.sh` (build, sign and publish an agent
release from the workstation), and `authorize.sh` (push a curated login-key
set to targets, each change confirmed).

CI runs `gofmt`, `go vet`, `go test -race`, a cross-compile of all five
platforms, `sh -n` and `shellcheck` over the shell scripts, and a PowerShell
parse check of `install.ps1`. A native Windows job exercises worker startup,
promotion of a running image and the registration timeout. On Windows, the
installer tests check pre-existing state and ACLs and run `-Rollback` with a
mapped executable. They verify restoration after a failed swap and exercise
the restart fallback. A separate job installs, re-enrols and uninstalls the
real agent on the runner, with its service, scheduled tasks and system
directories (`MULTISSH_TEST_WINDOWS_INSTALL=1`). Another re-enrols through a
running agent on a real systemd, in both scopes (`MULTISSH_TEST_SYSTEMD=system`
or `user`). Set those variables only on a machine that is thrown away
afterwards; without them the tests are skipped. launchd is only ever a
stand-in.

A separate CI job runs `nix flake check`: both packages build, and a NixOS VM
test brings up a proxy and an agent configured only through the modules and
logs in through one to the other. `deploy/check.sh` does not run it, since it
needs Nix and, to be quick, KVM.

The packages build with a fixed `vendorHash` in `nix/package.nix`. Changing
`go.mod` or `go.sum` changes the dependencies it hashes, and the Nix job fails
until it is updated: set it to `lib.fakeHash`, run `nix build .#agent`, and
copy the hash Nix reports. The Nix files are formatted with `nix fmt`.
