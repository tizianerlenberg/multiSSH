# Design notes

Why a few things are shaped the way they are. Background rather than
instruction; nothing here is needed to run the tool.

See the [README](../README.md) for the overview.

---

## Why updating over the tunnel needed care

The installer used to stop the agent before moving the new binary into place.
Driven over the agent's own tunnel — which for a machine behind NAT is the only
way to reach it — that stop killed the update script too, because systemd tears
down the whole cgroup it was running in. The binary was never replaced, the
unit stayed stopped, and systemd would not restart it because it had been
stopped deliberately. **One update and the machine was gone for good.** This
was reproduced on a real systemd install, twice; `setsid` and `nohup` do not
help, as they escape the process-group kill but not the cgroup kill.

The stop was only there because a running executable cannot be overwritten in
place — `ETXTBSY`. But `rename(2)` has no such restriction: the running process
keeps its own inode and the new file simply takes the name. So the binary is
downloaded, verified, and swapped atomically, and *only then* is anything
restarted — by which point the update is already committed. If the script is
killed before that, the old agent is still running and the next restart picks
up the new binary. There is no window in which the machine has neither.

`--uninstall` is ordered the same way, for the same reason, and so is
`--reenroll`: unit and manifest are written and the summary printed before the
restart that may end the script. launchd keeps the arguments a job was loaded
with, so its job is booted out and loaded again, by a one-shot job of its own
outside the agent's process group.

The outgoing binary is kept as `.prev`, so `--rollback` works, over the tunnel,
without the proxy.

## How signed updates recover from a failed start

The agent's service or scheduled task process supervises its registration
worker. The supervisor verifies and stages the candidate beside the installed
binary, stops the old worker, and starts the candidate as a trial. It keeps
the installed path bootable during the trial and watches a private pipe for
the candidate's first successful registration. A failed start, timeout or
interrupted trial therefore leaves the previous binary ready to start. On
success, the supervisor saves the outgoing binary as `.prev` and renames the
candidate into place. On Linux and macOS it re-executes the service process
in place. On Windows it moves the running image out of the way first. The
service then exits and its restart-on-failure action reloads the supervisor. A
scheduled task cannot do this: Task Scheduler's restart settings only cover a
task that fails to launch, not one whose process exits (issue #35). The task's
supervisor therefore keeps running from the old image, as a direct run does,
and only the worker runs the new release until the next logon or until
`manage.ps1 -StartOnly` restarts it. Backups that this supervisor still maps
cannot be deleted; an update after it has ended removes them, and so does
uninstalling.

Two consequences. First, the supervisor that is already running decides what
happens after an update, so user agents from before #35 still exit and stay
down until the next logon the first time they update. Before publishing the
first release with the fix, re-run the installer on them with `-Reenroll`,
which installs the proxy's current binary and restarts the agent on it. Second, a user who never
logs off keeps an old supervisor indefinitely while its workers move ahead.
Changes to the supervisor-worker protocol (the `MULTISSH_RELEASE_WORKER`
variable, registration lines on stdout, lifetime on stdin) must therefore stay
compatible with older supervisors, or every update on such a machine is rolled
back. A worker that exits on its own still ends the task, which then also
stays down until the next logon.

The proxy answers the existing SSH keepalive after inserting the agent into
its registry. The agent uses the reply to confirm registration. Releases ride
separate HTTP endpoints, with no change to the SSH wire format.

---

## One key per machine

An agent has one key, its host key. Its embedded server presents it to users,
and it signs the agent in to the proxy, with a user certificate the proxy
issued on it. There used to be a second, separate identity key for that, and
the question whether one key is really enough has come up more than once.

It is, for three reasons:

- **The proxy stays out of the end-to-end trust chain.** What it issues on the
  host key is a *user* certificate: a credential for signing in to the proxy,
  which no ssh client verifying a server will accept. Users' `known_hosts`
  trusts the authority only for the proxy itself
  (`@cert-authority multissh.example.com …`); targets are still pinned on first
  use, and the canonical name still commits to the host key. A hostile proxy
  can mint as many user certificates as it likes, and none of them makes a
  target's host key say anything to your client.
- **A signature cannot be carried from one use to the other.** As a server the
  key signs the exchange hash `H`; signing in, it signs
  `string session_id || byte 50 || …`, the userauth request. The two formats
  cannot be confused, so a hostile proxy cannot turn a signature it collected
  in one role into one it could use in the other.
- **The two keys were never independent anyway.** Both private halves lived on
  the same disk, readable by the same process. "Rotate the proxy credential,
  keep the host key" bought very little, since whoever had one had the other.

What one key buys is **proof of possession of the host key**. The proxy now
requires the canonical name to be derived from the very key the agent signed
in with (`VerifyCanonicalName(c.User(), cert.Key)`), so a machine is listed
only under the name of a key it holds, and the fingerprint the listing shows is
read from the authentication rather than reported by the agent afterwards. The
separate host key report that used to fill it in is gone.

The consequence to accept: revoking a machine bars its host key, so a machine
that comes back needs a new one — a new canonical name and a new `known_hosts`
entry. For a machine you stopped trusting, that is the right outcome.
