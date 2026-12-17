# Local contributor control service

`wobbegong-contributor-service` durably records the local, off-by-default
consent and resource-policy state modeled by `wobbegong-contributor-control`.
Its `wobbegong-contributor` binary is a one-shot local command-line tool. It is
not a daemon and never stays resident after a command completes.

This crate is only a control-plane simulation. `Active` records a local
operator preference; it is never authority to execute anything. The crate has
no workload or job type, payload input, runner, scheduler, sandbox, process
launcher, socket, listener, remote endpoint, wallet, reward, credit, settlement,
or other economic-value path. It does not inspect the host or enforce resource
limits. Every capacity, protected foreground floor, and contribution cap is an
operator-supplied control-plane fact.

Both independent moratoria remain unconditionally active:

- the workload-safety moratorium prohibits external anonymous jobs,
  requester-supplied or arbitrary code, private AI work, training, and
  fine-tuning;
- the crypto-economic moratorium prohibits live tokens, wallets, rewards,
  auctions, settlement, and every other value-bearing path.

No current command, state record, or public capability in this crate can switch
either moratorium off. Lifting one would not lift the other.

## Durable state boundary

The service keeps a bounded, deterministic binary event journal in a directory
separate from the messaging client. A lifetime filesystem lock prevents two
writers. Each complete frame is length-protected, checksummed, synced before a
mutation succeeds, and replayed through a fresh `ContributorController` on
open. A mutation open may truncate only a physically incomplete final frame
after a valid initializer and valid prefix; `status` uses read-only inspection
and never performs that repair. Complete malformed frames fail closed.

On Unix, the service creates the final state directory as `0700`, creates the
lock/journal as `0600`, uses no-follow descriptor opens, checks descriptor/path
identity, rejects extra hard links, and refuses existing artifacts with any
group/other permission bits. Windows uses inherited directory ACLs, rejects
reparse-point state artifacts, and holds a safe deny-sharing file handle for
the lifetime lock. Rust's standard library does not provide portable Windows
directory-entry flushing, so the synced staged genesis and journal handles are
the available persistence boundary there.

The checksum detects ordinary corruption and torn writes. It is not an
authenticator and cannot detect replacement with an older internally valid
journal. The status output therefore always reports `local-unanchored` and
`rollback_protected=false`. Because this crate has no execution or intake path,
even rollback to an older `Active` record cannot start work.

`pause`, `drain`, `complete-drain`, and `stop` only change modeled state. They
certify no cleanup of jobs, reservations, processes, sockets, or scratch data;
this crate owns none. Ordinary mutations require the controller generation the
operator observed. `stop` remains generation-independent so a stale view cannot
prevent the local emergency state transition.

## CLI

Run `wobbegong-contributor --help` for the exact closed command surface:

```text
wobbegong-contributor [--state-dir PATH] init
wobbegong-contributor [--state-dir PATH] status
wobbegong-contributor [--state-dir PATH] activate ...
wobbegong-contributor [--state-dir PATH] pause --expected-generation N
wobbegong-contributor [--state-dir PATH] resume --expected-generation N
wobbegong-contributor [--state-dir PATH] drain --expected-generation N
wobbegong-contributor [--state-dir PATH] complete-drain --expected-generation N
wobbegong-contributor [--state-dir PATH] stop
```

Activation requires all twelve capacity/floor/cap quantities, a policy
generation, a fresh consent sequence, the observed controller generation, and
four separately named acknowledgement flags. There is deliberately no
`--yes`, acknowledgement bundle, environment-based consent, implicit
initialization, reset, submit, run, listen, wallet, or reward command. Numeric
values must be canonical unsigned ASCII decimal.

When `--state-dir` is omitted, the platform default is distinct from Wobbegong
Local messaging state:

- Linux and other Unix desktops: `$XDG_STATE_HOME/wobbegong-contributor`, or
  `$HOME/.local/state/wobbegong-contributor`;
- macOS: `$HOME/Library/Application Support/Wobbegong Contributor`;
- Windows: `%LOCALAPPDATA%\Wobbegong Contributor`.

`WOBBEGONG_CONTRIBUTOR_STATE_DIR` is an absolute-only override on every
platform. A relative explicit CLI path is resolved against the current working
directory before the store is opened.

POSIX state directories/files are required to be owner-only, and symlink or
hard-link aliases fail closed. Windows rejects reparse points and opens the
lock, journal, and staging files with sharing denied. Safe standard-library
metadata at the current Rust floor cannot identify a hard-link alias that
already existed before a Windows open, and the standard library cannot flush a
Windows directory entry. These are explicit durability/alias-detection limits,
not workload authority: this service has no workload path to activate.
