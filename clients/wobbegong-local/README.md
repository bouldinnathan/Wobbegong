# Wobbegong Local

Wobbegong Local is the first runnable, local-first community and messaging
vertical slice. It provides a recognizable desktop conversation experience
without changing the frozen synthetic Linux comparison protocols elsewhere in
the repository.

Current working behavior:

- community, room, forum, voice-room, DM, and group-DM navigation;
- a durable bounded JSON event store with atomic mutation and recovery checks;
- local text composition, replies, threads, reactions, read markers, unread
  counts, member presence, and literal local search;
- a responsive community rail, channel list, conversation surface, member
  context panel, command palette, density controls, and voice-control preview;
- explicit text labels for current confidentiality and carrier state;
- keyboard focus styles, live announcements, reduced-motion behavior, mobile
  overlays, and no remote frontend assets; and
- an optional file-open demo mode whose mutations intentionally disappear on
  reload.

## Security status

This is not a secure messenger yet. The durable state is local plaintext JSON.
There are no identity keys, endpoint cryptography, peers, homeserver, network
delivery, attachments, notifications, calls, or media capture. The UI therefore
labels rooms `Local plaintext prototype` and the route `This device only`. Do
not enter secrets or sensitive conversation.

The server binds only to IPv4 loopback, serves bundled assets, uses a restrictive
content-security policy, and gives its own browser session a random capability
for access to plaintext API routes. This narrows cross-origin and opportunistic
local access; it is not an OS sandbox or protection from another process running
as the same user. The JSON state file must be protected as sensitive plaintext.
On POSIX systems the store requires owner-only permissions on the state file and
its immediate directory. On Windows it rejects reparse points at state and lock
files it opens and relies on the inherited ACL of the user's LocalAppData
directory because Python's standard library cannot inspect or harden that ACL.
Do not override the state path to a shared directory.

The contribution lab is disabled. Shared compute remains a separate local-only
control-plane model that executes no jobs and creates no value. Both the
workload-safety and crypto-economic moratoria remain active.

The optional headless updater uses HTTPS and verifies the immutable release's
uploaded asset size and GitHub-reported SHA-256 digest. Those checks establish
download integrity, not independent publisher authenticity. Downloaded ZIPs
remain opaque and are never extracted, imported, executed, or activated. A
separately reviewed release-attestation/signing verifier is required before an
activation path can exist.

## Install and run from source

Python 3.10 or newer and a web browser are required; the client has no
third-party Python runtime dependencies. Node.js is needed only for the optional
JavaScript syntax check under [Verify](#verify). Private unsigned Linux
installer fixtures also exist, but they package only this same plaintext
prototype and are neither supported nor authorized for public distribution.

On Linux or macOS, run either the self-isolating launcher from the repository
root:

```sh
python3 clients/wobbegong-local/wobbegong-local --port 0
```

or the package entry point from the client directory:

```sh
cd clients/wobbegong-local
python3 -m wobbegong_local
```

On Windows, run:

```bat
.\clients\wobbegong-local\wobbegong-local.cmd --port 0
```

Open the exact loopback address printed by the launcher. Stop it with
`Ctrl+C`. The default durable state location is platform-native:

- Linux: `$XDG_STATE_HOME/wobbegong/local-client.json`, or
  `~/.local/state/wobbegong/local-client.json` when `XDG_STATE_HOME` is unset;
- macOS: `~/Library/Application Support/Wobbegong/local-client.json`; and
- Windows: `%LOCALAPPDATA%\Wobbegong\local-client.json`, falling back to the
  user's `AppData\Local` directory.

Override it for development with an absolute private path:

```sh
python3 clients/wobbegong-local/wobbegong-local \
  --state /absolute/private/path/local-client.json \
  --port 8765
```

To inspect the non-durable interface where loopback sockets are unavailable,
open `clients/wobbegong-local/web/index.html` from the repository root, or
`web/index.html` from this directory. File mode loads only bundled assets and
makes no network request; reload resets all changes.

## Private internal Linux installer

From the repository root, create and install the unprivileged portable fixture:

```sh
installer_build=$(mktemp -d /tmp/wobbegong-build.XXXXXXXX)
installer_archive=$(python3 packaging/wobbegong-local-linux/build.py portable \
  --output-dir "$installer_build/portable")
installer_dir=$(mktemp -d /tmp/wobbegong-installer.XXXXXXXX)
tar -xzf "$installer_archive" -C "$installer_dir"
cd "$installer_dir/wobbegong-local-prototype-0.1.0-1"
./install.sh --check
./install.sh
"$HOME/.local/wobbegong-local-prototype/bin/wobbegong-local" --port 0
```

The builder also has native `deb`, `rpm`, and `arch` modes. Exact
prerequisites, native install/remove commands, the bounded resumable portable
uninstaller, package contents, verification, and evidence limitations are
documented in the
[private Linux packaging README](../../packaging/wobbegong-local-linux/).
Generated packages are unsigned internal test artifacts under ignored
`target/` storage. The unresolved [license policy](../../LICENSE_POLICY.md)
still blocks public source or binary distribution.

## Headless service and same-user discovery

The separate headless launcher runs the same numeric-IPv4-loopback server and
publishes a bounded private descriptor only after the socket binds. An OS-held
per-user lock is the live-instance authority; PID values are diagnostic only.
The descriptor contains the loopback host/port, PID, start time, and a
non-secret instance identifier. It never contains the browser session
capability, a message, state path, credential, URL query, or content key.

On Linux or macOS, start it from the repository root with:

```sh
clients/wobbegong-local/wobbegong-headless serve
```

On Windows, run:

```bat
.\clients\wobbegong-local\wobbegong-headless.cmd serve
```

Another same-user process can find the capability-free navigation URL without
knowing the selected port:

```sh
clients/wobbegong-local/wobbegong-headless discover
```

On Windows, run:

```bat
.\clients\wobbegong-local\wobbegong-headless.cmd discover
```

This is filesystem-based same-user discovery, not LAN, mDNS, Tor, I2P, radio,
or mesh advertisement. The plaintext prototype never binds or advertises
beyond `127.0.0.1`. Each additional headless instance must use distinct
`--state` and `--discovery-file` paths; updater state must also remain separate.

## Automatic GitHub update staging

Update traffic is off unless both an explicit public `OWNER/REPO` and one exact
ZIP asset name are supplied. To check immediately at startup and then on the
durable schedule:

```sh
clients/wobbegong-local/wobbegong-headless serve \
  --update-repository OWNER/REPOSITORY \
  --update-asset wobbegong-local.zip \
  --current-version 0.1.0 \
  --update-interval 21600
```

On Windows, use the same options with the Windows launcher:

```bat
.\clients\wobbegong-local\wobbegong-headless.cmd serve --update-repository OWNER/REPOSITORY --update-asset wobbegong-local.zip --current-version 0.1.0 --update-interval 21600
```

The updater accepts only a newer stable SemVer release marked immutable by
GitHub, resolves its tag to a commit, requires exactly one uploaded asset with
the configured name and SHA-256 digest, manually validates every HTTPS
redirect, enforces download/archive bounds, and atomically stages the opaque
ZIP. A failed check uses durable bounded backoff. An exact already-staged
release is an idempotent success.

The updater does not send GitHub authorization credentials, so the configured
release repository must be public. This private source repository is not an
automatic-update channel.

Staging does **not** update the current checkout or running process. Automatic
activation is hard-disabled because GitHub metadata and a digest obtained from
the same service are not independent authorization to run downloaded code.
The exact immutable asset must be published by the configured repository;
otherwise the check fails closed.

The local package includes trust-boundary helpers for loopback discovery records and
immutable release-manifest parsing/staging under `wobbegong_local/headless.py` and
`wobbegong_local/updater.py`. They remain staging-only; no update activation path
is implemented in this prototype.

Regenerate its deterministic projection after changing `demo.py`:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 \
  clients/wobbegong-local/scripts/build_demo_state.py
```

## Verify

Run these commands from the repository root. Node.js is required only for the
second command.

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover \
  -s clients/wobbegong-local/tests \
  -t clients/wobbegong-local -v
node --check clients/wobbegong-local/web/app.js
```

On Windows, run the commands without the POSIX environment assignment:

```bat
py -3 -m unittest discover -s clients/wobbegong-local/tests -t clients/wobbegong-local -v
node --check clients/wobbegong-local/web/app.js
```

The portability contracts exercise Linux, macOS, and Windows path, lock,
launcher, MIME, and bind branches without opening sockets. CI is configured to
run the complete suite and native launcher smoke tests on all three operating
systems. Windows uses a simulated `msvcrt` backend in platform-neutral unit
tests and native store/lock round trips in its Windows CI job. Windows directory
entry flushing and ACL inspection are not available through the Python standard
library, so crash-durability and same-user isolation remain weaker evidence
there. These checks establish source/runtime portability for this plaintext
prototype, not signed packaging, device certification, or production platform
support.
