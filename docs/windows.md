# Windows

What an install actually gives you on Windows, and how the two
scopes differ. See the [README](../README.md) for the overview.

---

### What you get on Windows

The machine-wide agent runs as a Windows service under **SYSTEM**, so the machine is
reachable before anyone logs in — which is the whole point for a rescue tool.
The shell you get is PowerShell running as SYSTEM, and that is a genuinely
different account from yours, not merely an elevated one:

- **No user profile.** `$HOME`, `%LOCALAPPDATA%` and `HKCU` are SYSTEM's, under
  `C:\Windows\System32\config\systemprofile`, not yours.
- **Per-user apps are missing.** `winget` in particular is an app execution
  alias in `%LOCALAPPDATA%\Microsoft\WindowsApps`, which is on *your* PATH and
  not on SYSTEM's — so it is "not recognized" in the session while working fine
  in your own PowerShell. The same goes for scoop, pyenv, and anything else
  installed per user.
- **No network identity of yours.** SYSTEM authenticates to other machines as
  the *computer* account, so mapped drives and shares behave differently.
- More privilege locally than an administrator, less reach outward.

If you would rather have a session as **yourself**, install a second agent in
user scope. Both can run side by side — the SYSTEM one is the rescue path, the
user one is the comfortable one, and they keep separate directories and keys. The user agent runs from a
scheduled task when you log in:

```powershell
# in a NORMAL (unelevated) PowerShell -- no flag needed
irm https://multissh.example.com/install.ps1 -OutFile $env:TEMP\ms.ps1
powershell -ExecutionPolicy Bypass -File $env:TEMP\ms.ps1
```

Scope follows elevation, as it does on Linux: an elevated shell installs for
the machine, anyone else installs for themselves. The confirmation prompt names
the scope it picked and why, so `-Scope` is only for overriding it — installing
for yourself *from* an elevated shell, say.

| Scope | Executable directory | State directory |
|---|---|---|
| System service | `%ProgramFiles%\multiSSH` | `%ProgramData%\multiSSH` |
| User task | `%LOCALAPPDATA%\multiSSH` | `%LOCALAPPDATA%\multiSSH\state` |

A fresh system install requires an unused state path. If the installer finds
an existing directory without a manifest, review it and move it aside before
retrying. Updates and `-Reenroll` can reuse state from an installation whose
manifest and files pass the ownership and access checks. State that does not
pass was accessible to local users and cannot be repaired; see
[Windows system agents installed by an older installer](operations.md#windows-system-agents-installed-by-an-older-installer).

`-Reenroll` restarts the running agent as its last step, with the new binary and
arguments. A system agent that still runs as a scheduled task, from before the
service, becomes a service and the task is removed. The restart is a one-shot
scheduled task that needs nothing from the state directory. Where none can be
registered, a running service is ended and its manager starts it again. Task
Scheduler would not, so a user agent, or one being migrated, is restarted by a
detached process instead, and left alone with an error if that fails too.

The restart waits for an installation, rollback or `-StartOnly` that is running,
so that it does not end the session one of them runs in, and they wait for it.
If that restart does not end the old agent it starts nothing beside it. This, and
an agent that does not start again, leave a line in `restart.log`. The log and
the lock of a system agent are in `C:\Program Files\multiSSH\restart`, which only
SYSTEM and administrators have access to; a user agent has them in its state
directory. An install directory that others may write to is refused, also when
its rules only give them that on what is created in it, as is a file beside the
lock that others have access to. A binary that cannot be replaced is put back,
together with its `.prev`.

See [Update trust](operations.md#update-trust) for signed update checks and
migration from older management scripts.

To restore the saved `multissh-agent.exe.prev` from the state directory's
`manage.ps1`, run the script with `-Rollback` and the matching `-Scope system`
or `-Scope user`. Use elevated PowerShell for the system service. Rollback
can replace the executable while the agent runs. If placing the saved image
fails, the script restores the outgoing executable. On success the installed
service or task restarts the agent, which closes any active sessions. The
saved image and the [release floor](operations.md#publishing-signed-releases)
are preserved. Installations with an older `manage.ps1` need the current
script for rollback while running.

#### Uninstalling

`-Uninstall` never reads the state directory. It stops and removes the service,
the scheduled tasks and the two directories of its scope, all by the fixed names
above, so it also works on state the installer refuses, and on a state directory
without a manifest that something else put there (a fresh install refuses that
one until it is moved aside or uninstalled). Links are deleted as links, never
followed. That includes the install directory, which holds a user agent's state:
if it is a link, its target is left alone, keys included, and the uninstall says
so. It prints `removed.` only when all of it is gone, and otherwise what
is left and why.

Run it from outside the agent it removes. A system uninstall started in a
session of that same agent is refused before it changes anything. A user
uninstall deletes the keys first; the session then ends with the agent, and the
log and the binary may be left behind.

When the other scope is already installed, the suggested name avoids the one it
holds — `winbox-user` beside `winbox` — because both agents can ask for a
friendly name but only one can have it, and the loser is reachable under its
canonical name alone. The user-scope agent is **not reachable while you are
logged out**, which is the trade.

There is no `sudo -u` on Windows to switch between them from inside a session:
`runas` wants the password typed at a real console, and `Start-Process
-Credential` detaches the process so its output never comes back. Two agents is
the workable answer.

`whoami` says `nt authority\system`. To check what you are:

```powershell
whoami
[Security.Principal.WindowsIdentity]::GetCurrent().Name
([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
  ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
```

For `winget` specifically, the package payload is present machine-wide even
though the alias is not, so it can be called by full path:

```powershell
$w = (Get-ChildItem 'C:\Program Files\WindowsApps' -Filter winget.exe -Recurse `
        -ErrorAction SilentlyContinue | Select-Object -First 1).FullName
& $w list
```

Microsoft does not support running `winget` as SYSTEM, and it may still fail on
source registration even when found. `--scope machine` installs are the ones
most likely to work. MSI installers and `Add-AppxProvisionedPackage` do not
have this problem.

**The username is ignored by both hops.** The proxy does not use it (the target
is chosen by hostname), and the agent's embedded server does not switch users —
it runs the shell as whoever the agent runs as. So `ssh -J proxy root@laptop`
on a user-scope install silently gives you a *non-root* shell. Write whatever
you like; only your key matters.

`scp` and `sftp` work, which matters because getting a file *off* a machine
that is half broken is a large part of what a rescue tool is for:

```bash
scp -J proxy user@laptop:/etc/ssh/sshd_config .     # rescue a file
sftp -J proxy user@laptop                           # or browse
```

⚠️ **Do not quote the remote path.** In SFTP mode the path is taken literally,
not passed through a shell, so quotes become part of the filename:

```bash
scp -J proxy file.txt 'winbox:C:/Users/Some Name/Downloads/file.txt'    # right
scp -J proxy file.txt 'winbox:"C:\Users\Some Name\Downloads\file.txt"'  # wrong
```

Backslashes work as well as forward slashes on Windows. Quote the whole
argument once, against your *local* shell, and stop there. Relative paths land
in the agent's working directory, which is often not writable — use an absolute
one.

Only the `sftp` subsystem is served; the embedded server is not a general
subsystem host. On Windows the files are reached as SYSTEM or as you,
[depending on scope](#what-you-get-on-windows).

---
