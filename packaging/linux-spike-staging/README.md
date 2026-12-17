# Internal Linux spike staging fixture

This directory defines an **ephemeral, internal-only `DESTDIR` test fixture**
for the synthetic Linux GTK4/core-host spike. It is not a Debian package, Arch
package, AppDir, AppImage, installer, release artifact, framework decision,
installable client, or Linux-support claim. Do not publish, upload, sign,
redistribute, or retain its generated staging trees.

The project-wide license policy remains unresolved. This fixture deliberately
contains no invented license metadata, AppStream metadata, icon, maintainer
script, service, updater, MIME handler, protocol handler, or later-platform
artifact. The crypto-economic moratorium and the independent workload-safety
moratorium both remain active. The staged client accepts only fixed synthetic
local state; it does not enable real identities, secrets, content, network
destinations, resource service, anonymous jobs, requester-supplied code,
training, credits, tokens, bids, rewards, settlement, or value.

`stage.py` accepts an already compiled Linux core-host executable and creates a
fresh FHS-shaped tree only below `/tmp` or this workspace's ignored `target/`
directory. It refuses an existing destination and never removes or overwrites
one. The tree contains:

- the strict Rust standard-I/O host;
- the isolated Python launcher and exactly eleven Python package modules;
- one relative `/usr/bin` launcher symlink;
- one hidden, non-D-Bus-activatable desktop entry; and
- one canonical internal policy/content manifest.

Build the host, create a disposable parent, stage, verify, and then remove the
temporary parent using a tool whose exact target you have independently
checked:

```sh
cargo build -p wobbegong-client-core-stdio-host --locked
temporary_parent="$(mktemp -d)"
python3 packaging/linux-spike-staging/stage.py stage \
  --core-host "$PWD/target/debug/wobbegong-client-core-host" \
  --destdir "$temporary_parent/root"
python3 packaging/linux-spike-staging/stage.py verify \
  --core-host "$PWD/target/debug/wobbegong-client-core-host" \
  --destdir "$temporary_parent/root"
```

The commands prove only deterministic staging layout, source equivalence,
file modes, desktop-entry syntax when the validator is available, and the
existing synthetic shell/host behavior. The actual-host test exercises the v3
lifecycle: closed room browsing plus fixed composer preview, metadata-only
attachment progress, cancellation, deterministic failure, one-use retry,
completion, all three exact both-moratoria denials, post-lock `ProfileLocked`,
and fresh selection after re-unlock. This remains a staged boundary check; it
does not demonstrate that a displayed UI renders or virtualizes those rows, or
that any real message/file is stored or transferred. When a compiled host and `readelf` are
available, the tests also record a narrow ELF staging check for PIE, NX stack,
RELRO, immediate binding, loader search paths, and allowlisted direct runtime
libraries. That is not a security review or binary/package-hardening claim.
These commands do not prove package-manager installation, upgrades, rollback,
removal, reproducibility, signing, accessibility, display behavior, native
integration, or platform support.

Run the fixture tests without writing bytecode into the source tree:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 \
  packaging/linux-spike-staging/test_staging.py -v
```
