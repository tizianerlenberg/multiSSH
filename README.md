# multiSSH — reverse jump host

SSH into machines that cannot accept inbound connections. The target dials
*out* to a proxy and holds that connection open; you reach it by using the
proxy as a normal `ProxyJump` host, with a stock OpenSSH client and nothing
else installed on your side.

Built as a **tool of last resort** — for when Tailscale is down, the firewall
is hostile, or you locked yourself out of `sshd` with a bad config. That last
case is why the agent runs its **own** SSH server rather than forwarding to the
system one: a broken `sshd` on the target has no bearing on whether you can get
in.

> **Status: working prototype, in use on Linux, macOS and Windows. Internet exposure still lightly tested.**
> See [Security](docs/security.md) and [Known gaps](docs/security.md#known-gaps) before exposing it.
>
> The Python implementation this replaces is at the `v0-python` tag.
> `docs/spikes/` holds the throwaway programs that established *why* the design
> is shaped this way — chiefly that `ssh -L` and `ssh -J` are indistinguishable
> on the wire, and that closing one channel does not collapse the others.

---

## What it's for

Some machines you cannot SSH into, not for want of credentials, but because
nothing can open a connection *to* them:

- a box at home behind CGNAT, where port forwarding is not yours to configure
- a laptop that moves between networks and is never at a fixed address
- a machine on a network you do not control: a client site, a conference, a hotel
- a server where you just edited `sshd_config`, reloaded, and locked yourself out

The usual answers are a VPN or an overlay network like Tailscale, and where
those work they are the better tool. multiSSH is for when they do not: when the
VPN is the thing that broke, when you cannot install an overlay on the machine,
or when what you need to repair *is* the SSH daemon.

## Compared with a normal jump host

From your side, there is no difference at all. Same command, same client,
nothing to install:

```bash
ssh -J proxy you@laptop
```

The difference is the last hop. A normal jump host **dials the target**, so the
target has to have a listening `sshd` that the bastion can reach:

```mermaid
flowchart LR
    C["you<br/>stock ssh"] -->|"ssh -J"| B["bastion<br/>public IP"]
    B ==>|"dials the target:<br/>needs a reachable, listening sshd"| T["target<br/>port 22 open<br/>to the bastion"]
```

multiSSH turns that last arrow around. The target dials the proxy and holds the
connection open, so when you connect the proxy never dials anything: it splices
your session into a tunnel that already exists.

```mermaid
flowchart LR
    C["you<br/>stock ssh"] -->|"ssh -J"| P["proxy<br/>public IP"]
    T["target<br/>NO open ports"] ==>|"dials OUT first,<br/>connection held open"| P
    P -.->|"splices you into<br/>the existing tunnel"| T
```

Hence *reverse* jump host: everything about the first hop is ordinary, and only
the direction of the second one changes.

| | normal jump host | multiSSH |
|---|---|---|
| client software | stock `ssh` | stock `ssh`, identical command |
| how the last hop happens | the bastion dials the target | the target already dialled the proxy |
| open ports on the target | at least one, reachable from the bastion | **none** |
| behind NAT or CGNAT | needs port forwarding or a VPN | works as-is |
| the target's address | resolved and dialled | a label looked up in a registry, never dialled |
| if the target's system `sshd` is broken | you are locked out | unaffected, the agent has its own |
| the target must be | reachable at connect time | *connected*, which it does on its own and re-does after a drop |

What it does **not** replace: a bastion in front of infrastructure you already
control, where inbound reachability is a given and audit and access control are
the point. multiSSH has neither audit trails nor per-user access control (see
[Known gaps](docs/security.md#known-gaps)). It solves reachability, not
governance.

---

## How it works

The rest of this section is the mechanism. Skip it if you only wanted to know
what the thing is.

### The pieces, and what talks to what

Three machines and two programs. Everything the
proxy serves over HTTP rides the same listener the agents connect to, which is
bound to loopback and fronted by TLS; the user-facing SSH port is separate and
does not go through it.

```mermaid
flowchart TB
    subgraph ws["your workstation — nothing installed"]
        SSH["stock ssh"]
        DEP["deploy/ scripts"]
    end

    subgraph host["proxy host — the only public IP"]
        RP["TLS reverse proxy<br/>(Caddy, or none)"]
        P["<b>multissh-proxy</b><br/>· user SSH listener<br/>· agent WebSocket listener<br/>· HTTP: installers, /dist, /enroll, /releases<br/>· certificate authority<br/>· registry: label → live connection"]
    end

    subgraph tgt["target — zero open ports"]
        AG["<b>multissh-agent</b>"]
        EM["embedded SSH server<br/>PTY · exec · sftp"]
    end

    SSH -->|"① ssh -J proxy you@target"| P
    AG ==>|"② wss://…/agent<br/>dialled OUT, held open"| RP
    AG -->|"③ POST /enroll, once at install"| RP
    AG -->|"⑦ GET /releases: signed updates"| RP
    RP --> P
    P -.->|"④ tunnel channel, opened back down ②"| AG
    AG --> EM
    DEP -->|"⑤ ssh: deploy the proxy"| host
    DEP -.->|"⑥ ssh -J + sftp: push a new agent binary"| AG
```

| | Direction | Carries | When |
|---|---|---|---|
| ① | you → proxy | your SSH session; the proxy sees a `direct-tcpip` naming the target | every connection |
| ② | agent → proxy | registration, then tunnels. WebSocket, so it looks like HTTPS | always, re-dialled after a drop |
| ③ | agent → proxy | enrolment: the CA certifies the target's host key, as a user certificate for signing in to the proxy | once, at install |
| ④ | proxy → agent | a new channel *inside* ②, spliced onto ① | per connection |
| ⑤ | you → proxy host | the proxy binary and the agent builds it serves | when you deploy |
| ⑥ | you → agent | an operator-pushed agent binary, end-to-end through ① and ④ | during a manual rollout |
| ⑦ | agent → proxy | a signed agent release | after registration and periodically on Linux, macOS and Windows |

Note which arrows never exist: nothing ever dials the target, and the proxy
never dials anything at all. In ⑥ the binary travels through the tunnel
encrypted to the target's host key. In ⑦ the agent verifies the release
against its local login keys before running it.

### Why the label is not an address

The trick is that `ssh -J proxy user@laptop` makes your client send the proxy a
`direct-tcpip` request naming `laptop` — **verbatim, without resolving it**. So
`laptop` is just a label the proxy looks up in its registry. The proxy then
opens a channel back down the agent's existing connection, and splices the two
together.

```mermaid
sequenceDiagram
    participant C as ssh client
    participant P as proxy
    participant A as agent
    participant S as embedded server

    A->>P: dial out, authenticate, register as "laptop"
    Note over A,P: connection stays open, keepalive every 25s

    C->>P: connect, authenticate
    C->>P: direct-tcpip host="laptop"
    P->>P: registry lookup (never a dial)
    P->>A: open tunnel channel
    A->>S: serve SSH over that channel
    C-->>S: SSH handshake, end to end
    Note over C,S: proxy relays ciphertext it cannot read
```

Because the inner handshake terminates at the agent, the proxy **cannot read
your session** and never learns which user you log in as. Three layers of
encryption end up on the proxy-to-agent wire: your session, inside the tunnel
channel, inside the agent's registration connection.

### Why no dynamic ports

Everything is multiplexed inside connections that already exist, so the proxy
opens exactly two listeners for its whole life and the target opens none.

---

## Using it

Build:

```bash
go build -o proxy ./cmd/proxy
go build -o agent ./cmd/agent
```

### Proxy

`users_authorized_keys` is a normal `authorized_keys` listing who may use the
proxy at all. There is no list of agents: they present certificates instead.
Per-key options such as `command=` or `from=` are not implemented, so a key
carrying one is refused rather than let in unrestricted; see
[authorized_keys options](docs/security.md#authorized_keys-options).

```bash
./proxy -user-addr :2022 -agent-addr 127.0.0.1:8080
```

The host key and CA key are generated on first run if absent. Agents connect
over a WebSocket, so bind that to loopback and let Caddy terminate TLS:

```caddyfile
multissh.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

**This is tested against real Caddy**, with subdomain routing and another
service sharing the same port: registration, `exec`, an interactive PTY, 1 MB
of throughput and a 70-second idle session all work through it.

### Agent

```bash
./agent -proxy wss://multissh.example.com/agent

# or several, comma separated: the agent registers with all of them at once
./agent -proxy wss://multissh.example.com/agent,wss://backup.example.net/agent
```

`-proxy-host` overrides the HTTP `Host` header independently of the address
dialled, so a target can reach the proxy by IP when DNS is broken — a plausible
state of affairs for a last-resort tool.

On first run it generates a host key, the one key it has: its embedded server
presents it to you, and it signs the agent in to the proxy. It then needs the
certificate the proxy issued on that key, the proxy's CA public key, and an
`agent_authorized_keys` holding the key you will log in with. It refuses to
start if its certificate is not on its own host key, or names a machine the
host key does not match.

Linux, macOS and Windows agents check for signed releases after registration and about
every six hours. The default channel is `stable`. Set `-update-channel=beta`
to opt in or `-self-update=false` to disable checks. The agent verifies the
manifest with its own `agent_authorized_keys` and keeps the previous binary
if the candidate fails to register. See [updating agents](docs/operations.md#updating-agents)
for publishing, update settings and how to migrate older installations.

On NixOS, the flake in this repository provides both programs as packages and
as modules, with self-update off; see [NixOS](docs/operations.md#nixos).

### Connecting

```bash
$ ssh proxy

 multiSSH proxy

 ONLINE (2)

   -- signed by the operator (1)

   homeserver  homeserver.4kfq2wtnbxue  linux  v2 current
       host key  SHA256:/XmRlLQzuatMnjzd87t4qacwiU+MNBNBwdkce60vTz4

   -- enrolled with a password (1)

   laptop      laptop.2pw3653v75s3      linux  v2 OUTDATED  password "laptops"
       host key  SHA256:S24BJx1KW8bOzfIfTjNSByiP22NMpgLiJ3R/XpGwbtA

 NOT CONNECTED (1)

   -- signed by the operator (1)

   ! oldbox.7hs3kqp2mfxa    last seen 94d ago

   ! not seen in over 720h0m0s

 CONNECT

   ssh -J you@proxy.example.net:2022 homeserver
   to find others: ssh -p 2022 you@proxy.example.net find <term>, or config for ~/.ssh/config

$ ssh -J proxy you@homeserver
you@target:~$
```

Each target shows its **host key**: the target's SSH host key, the one your
client checks. This is the string ssh prints on first connect, in exactly this
format. Compare them, or paste it into ssh's `(yes/no/[fingerprint])` prompt and
let ssh do it. It is also the key the agent signed in to the proxy with — the
proxy read it from that authentication and checked that the canonical name is
derived from it — and the handle [`-revoke`](docs/security.md#revoking-a-machine)
takes. One key per machine; [why one is enough](docs/design-notes.md#one-key-per-machine).

`v2` is the agent's protocol version, and `current`/`OUTDATED` says whether the
machine runs a binary this proxy still serves. `current (nix, <rev>)` is another
binary that says it was built from the same source, as a Nix build does — see
[updating agents](docs/operations.md#updating-agents).

Machines are grouped by how their certificate was issued: **signed by the
operator** with `-sign` first, then **enrolled with a password** through
`/enroll`, each tagged with the password it used. A machine someone enrolled with a leaked
password, named like one of yours, lands in the second group rather than
beside your own. Certificates issued before this marking existed carry no
origin and are listed as **origin not recorded**; see
[Two trust classes](docs/security.md#two-trust-classes).

### Commands

`ssh proxy` takes a command, for scripts and for finding one machine among
many. No terminal or console is involved; each is an ordinary `exec`.

```bash
$ ssh proxy find home
homeserver.4kfq2wtnbxue  (homeserver)  linux
  signed by the operator
  to connect:
  ssh -J you@proxy.example.net:2022 homeserver

$ ssh proxy config >> ~/.ssh/config
$ ssh homeserver
```

`find` shows only the matches (friendly and canonical names, ignoring case),
each with the command to reach it, and exits 1 when nothing matches. `config`
prints Host blocks: one for the proxy, called `multissh`, and one per target
jumping through it, under its friendly and canonical names. Both aliases
connect to the canonical name, so the block keeps reaching the same machine
even if the friendly name is later granted to another one. Machines that are
remembered but not connected are included under their canonical name. Both
mark each machine with its origin (a line in `find`, a comment in `config`)
and list operator-signed machines first.

The proxy's address in that output comes from `-ssh-host` (`host`,
`host:port` or `host -p port`), and the user from the name you connected
with. An ssh client never tells the server which name it dialled, so without
`-ssh-host` the proxy says the address is unknown instead of guessing one.
Anything else prints a short usage and exits 2. These commands only format
the listing; they open nothing and run nothing on the proxy.

### Forwarding through a target

After authenticating to the target with a key in its `agent_authorized_keys`,
you can use that agent as another jump host or open local and dynamic TCP
forwards. The target resolves the destination and connects from its own network,
including to services bound to its loopback interface.

```bash
ssh -J proxy,relay user@host.example
ssh -N -J proxy -L 8080:service.example:80 relay
ssh -N -J proxy -D 1080 relay
```

Forwarding defaults to on. To disable it per agent, start the agent with
`-allow-tcp-forwarding=false`. When enrolling, pass `--no-tcp-forwarding`
to the Linux/macOS installer or `-NoTcpForwarding` to the Windows installer
(run the saved script with that argument). The agent logs each forwarding
outcome with the authenticated key fingerprint and any decoded destination.
Remote forwarding (`ssh -R`) is unsupported. See
[TCP forwarding](docs/security.md#tcp-forwarding) for the access this grants.

---

## Documentation

The detail lives in `docs/`, so this page stays an overview:

| | |
|---|---|
| [docs/security.md](docs/security.md) | Trust model, what is verified by test and what is only checked by hand, revoking and retiring machines, and the **known gaps** |
| [docs/operations.md](docs/operations.md) | Installing targets, deploying the proxy, updating agents, NixOS (flake, modules, `stable` and `main`), changing who can log in, standbys, running behind a reverse proxy |
| [docs/windows.md](docs/windows.md) | What an install gives you on Windows, and how the two scopes differ |
| [docs/development.md](docs/development.md) | Building, the checks CI runs, protocol versioning |
| [docs/design-notes.md](docs/design-notes.md) | Why a few things are shaped the way they are |
