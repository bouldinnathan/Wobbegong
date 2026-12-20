# Testing the current Wobbegong build

Updated **2026-11-21**. Test the code path being changed and the security
boundary it touches. Routine development runs are diagnostic and repeatable.
The Alpha, Beta, and production transitions each get one bounded candidate
review and owner decision. Do not create per-task evidence receipts or full
suite checkpoints.

## Fast local checks

The Rust 1.91 toolchain is pinned in `rust-toolchain.toml`. Use the shared
`target/` directory. The current E2E packages are `wbg-crypto`, `wbg-dht`,
`wbg-vault`, `wbg-overlay`, `wbg-daemon`, and `wbg-e2e-tests`.

```sh
python3 task.py validate
cargo fmt --all -- --check
cargo test --locked -p wbg-crypto -p wbg-dht -p wbg-vault -p wbg-overlay -p wbg-daemon
python3 scripts/run_tests.py python clients/wobbegong-secure/test_client_ui.py
```

Choose only the packages relevant to a small change. `scripts/run_tests.py`
keeps output compact and can run independent Python test files in separate
processes. Its worker ceiling is 80% of CPUs available to the process. Rust
build and test concurrency should use the same ceiling when running on the
large development host. Shared external state, timing-sensitive assertions,
and VM workflows run sequentially or with independent fixtures.

## Hosted CI while GitHub Actions is unavailable

The `.circleci/config.yml` pipeline runs the progress, Python, format, and
current E2E package checks on every connected branch. On `testing`, it also
builds the ordinary Linux archive and the eight-program native profile archive
from the same commit, smokes both, and collects the two archives and their
CycloneDX inventories under one **unsigned** manifest. The CircleCI artifact
is a private build input for publisher review, not an invitation or a human
release. No publisher signing key belongs in CircleCI.

The repository owner must [connect the private GitHub repository to a CircleCI
project](https://circleci.com/docs/guides/getting-started/create-project/) and
select the committed `.circleci/config.yml` before this becomes a hosted gate.
Keep the project private and review CircleCI's artifact retention setting.
CircleCI's [Free plan](https://circleci.com/pricing/) includes the configured
medium Linux VM resource class and monthly credits; if the balance runs out,
builds wait for the next allocation. Record a successful run against the exact
`testing` commit before treating the hosted gate as working. The existing
GitHub Actions workflows remain available if the owner's account billing
block is resolved.

The four-node `wbg-e2e-tests` canary exercises relay restart, call delivery to
both recipients, revocation for new messages, and
the disk leak scan. It collects audio and screen frames in either order.
Run it when fixing those paths or reviewing an exact candidate:

```sh
cargo test --locked -p wbg-e2e-tests --test full_stack_canary_e2e \
  four_node_encrypted_mesh_and_disk_leak_scan -- --exact --nocapture
```

`clients/wobbegong-secure/test_real_browser_e2e.py` checks a browser and live
daemon. Run it for UI integration or a candidate review when the required
browser environment is present.

For the Linux native storage workflow, read the failure label from the
custody runner. Stage 1 runs the encrypted repository tests. Stage 2 runs
the first-device endpoint tests. Stage 3 runs an explicitly selected
extension. `NATIVE_CUSTODY_STAGE_1_TEST_FAILED`, for example, identifies a
nonzero exit from the repository stage. `TEST_TIMEOUT` identifies an elapsed
deadline. The runner keeps the subprocess output private.

## Staging a disposable VM from `testing`

Pin each guest to one `testing` commit. Build that source in the guest, and
identify the guest distribution, kernel, toolchain, and result in the short
transition summary. Keep `target/` and routine output local and ignored.
Retain a failure observation before resetting a guest.

Ordinary `wbg-daemon` builds accept overlay peers only on numeric IPv4 loopback.
For a disposable cross-VM test, explicitly build the daemon with
`--features experimental-remote` and record that build choice with the source
commit. The feature opens the experimental network path for development only;
it is not an Alpha admission or production release decision.

Before staging a build, confirm the two guests can reach the intended overlay
port over their test network. If the connection is refused, check the same
guest address and port using a temporary TCP listener. Keep the daemon IPC and
browser UI on loopback. Use an isolated guest network and a listener limited
to the intended test interface. Record any manually observed DM or invite
result alongside the verified VM result, with its actual environment if known.

For a LAN timeout, run `ip -4 route get PEER_IP` on both test hosts. A VPN
policy route can send replies away from the LAN. If an interface-bound TCP
probe succeeds where the default path times out, record the interface and
keep the product failover test open until Wobbegong traffic uses that path.

An experimental Linux `wbgd` can select the test interface with
`--overlay-interface NAME`. Set `--listen-addr` to an address on that
interface, and use numeric peer addresses. The option binds both the
overlay TCP listener and its outgoing TCP connections. An unavailable
interface fails startup. HTTP IPC still binds to `127.0.0.1`.

For an existing TCP port forward in that test network, give the receiving
endpoint to `wbgd --relay --relay-advertise-addr IP:PORT` and keep
`--listen-addr` set to the local end of the forward. Use a numeric unicast IP
and nonzero port. Read `relay_peer_spec` from the running relay with
`wbg --data-dir DIR status` to share its address and key. To have it announce
itself to an existing seed, run `wbg --data-dir DIR peers connect SEED_SPEC --relay`.
The seed only accepts an announcement when its IP matches the connection
source. Configure the forward and route so the announced IP is also the IP
the seed observes. IPC remains local.

The `testing` source includes the standalone PIDFD boundary harness at
`testing/pidfd_ancillary/`, its Python controller
`scripts/test_linux_pidfd_ancillary.py`, and
`scripts/validate_linux_pidfd_ancillary.py`. The validator is tied to the
historical endpoint design and is not a clean-VM preflight. The Python
controller can be checked separately:

```sh
python3 scripts/run_tests.py python scripts/test_linux_pidfd_ancillary.py
```

Existing native profile, GTK, and storage harnesses remain available for a
specific regression. They are not recurring Alpha gates merely because they
are present in the branch. VM setup authority and cleanup boundaries are in
[`AGENTS.md`](../AGENTS.md#disposable-test-guests).

## Sign and verify a private test package

`scripts/build_package.py` writes `wobbegong-packages.v1.json` alongside the
Linux, Windows, or Android outputs. It records the full source commit,
filenames, sizes, and SHA-256 digests for the packages and their `.cdx.json`
sidecars. To sign one manifest for builds produced separately, place the
trusted outputs in their respective directories below. Each directory needs
its original manifest, package, and inventory. From the approved checkout,
paste the command with the directories you want to combine.

```sh
python3 scripts/build_package.py collect \
  --commit "$(git rev-parse HEAD)" --output-dir target/collected-test-packages \
  target/ci-linux-package target/ci-native-profile-package \
  target/ci-debian-package target/ci-arch-package \
  target/ci-windows-package target/ci-android-package
```

Collection checks the commit, file sizes, and checksums from each build.
The CircleCI paired Linux job already performs this collection into
`target/ci-paired-linux-package`; use that directory directly if its build
result and exact commit have been reviewed. Both Linux archives then share one
manifest signature. `--install-linux` selects the ordinary three-program
archive, while `--install-native-profile` selects the separate eight-program
native profile archive after the same signature and commit checks.
Review and approve the resulting unsigned manifest on the publishing
machine. Use a separate OpenSSH
Ed25519 signing key there. Set `WBG_PACKAGE_SIGNER` to that key's path and
`WBG_BUILD_DIR` to the package output directory.

```sh
ssh-keygen -Y sign \
  -f "${WBG_PACKAGE_SIGNER:?Set the publisher signing key path}" \
  -n wobbegong-private-test-packages-v1 \
  "${WBG_BUILD_DIR:?Set the package output directory}/wobbegong-packages.v1.json"
```

With `WBG_EXPECTED_COMMIT` set from the independently approved source, verify
each Linux archive using the publisher public key before distributing it:

```sh
for wbg_archive in "${WBG_BUILD_DIR:?Set the package output directory}"/*.tar.gz; do
  python3 scripts/package_manifest.py \
    --public-key "${WBG_PACKAGE_SIGNER:?Set the publisher signing key path}.pub" \
    --commit "${WBG_EXPECTED_COMMIT:?Set the approved full commit}" \
    "$wbg_archive"
done
```

Give the tester the expected commit and publisher public key through their
existing trusted contact. Distribute the manifest and detached signature
with the package and its `.cdx.json` sidecar. They can pass either filename
to the verification command and verify it without downloading
the other platform outputs. The desktop ZIP and Android APK still have
their own platform signing requirements. A test manifest signature covers
exact package and inventory bytes and source identification.

For an approved private GitHub release, include the package, its inventory,
`wobbegong-packages.v1.json`, and its detached signature as release assets.
Give testers the exact tag and asset filename alongside the independently
approved commit and pinned publisher key.
[Fetch and verify commands](../DEVELOPMENT.md#verify-a-privately-distributed-test-package)

### Rotate a private test publisher key

Create the replacement signing key on the publishing machine. Sign the
approved manifest with it and give testers the replacement public key through
their existing trusted contact. To revoke the retired key, set
`WBG_RETIRED_PUBLISHER_KEY` to its public key file and
`WBG_PACKAGE_REVOCATIONS` to the publisher's maintained revocation list.

```sh
(
  set -eu
  wbg_revocations="${WBG_PACKAGE_REVOCATIONS:?Set the maintained KRL path}"
  wbg_retired_key="${WBG_RETIRED_PUBLISHER_KEY:?Set the retired public key path}"
  if [ -e "$wbg_revocations" ] || [ -L "$wbg_revocations" ]; then
    ssh-keygen -k -u -f "$wbg_revocations" "$wbg_retired_key"
  else
    ssh-keygen -k -f "$wbg_revocations" "$wbg_retired_key"
  fi
)
```

Give testers who use a local KRL the updated list through the trusted contact.
They save it as `test-package-revocations.krl` beside their pinned key, then
replace the key with the independently obtained new one. For an enrolled
revocation authority, add the retired key to the cumulative list and issue a
fresh signed list before distributing the replacement key. Verification and
both desktop install modes check revocations before running package code.
[OpenSSH key revocation lists](https://man.openbsd.org/ssh-keygen.1)

### Require signed revocation lists

Use a separate OpenSSH Ed25519 key for revocations. Keep it under the release
owner's control. Set `WBG_REVOCATION_SIGNER` to that private key path,
`WBG_REVOKED_KEYS` to a file containing the cumulative revoked public keys (one
per line, initially empty), and `WBG_REVOCATION_VERSION` to a positive version
that increases with each new list. Set `WBG_REVOCATION_OUTPUT` to a fresh output
directory. Keep the version and cumulative key list across publisher rotations.

```sh
(
  set -eu
  wbg_revocation_key="${WBG_REVOCATION_SIGNER:?Set the separate revocation signing key path}"
  wbg_revocation_version="${WBG_REVOCATION_VERSION:?Set the next list version}"
  wbg_revocation_output="${WBG_REVOCATION_OUTPUT:?Set a fresh output directory}"
  mkdir -- "$wbg_revocation_output"
  wbg_revocation_list="$wbg_revocation_output/test-package-revocations.krl"
  ssh-keygen -k -z "$wbg_revocation_version" -f "$wbg_revocation_list" \
    "${WBG_REVOKED_KEYS:?Set the cumulative revoked public key file}"
  ssh-keygen -Y sign -n wobbegong-private-test-package-revocations-v1 \
    -f "$wbg_revocation_key" "$wbg_revocation_list"
  python3 - "$wbg_revocation_key.pub" "$wbg_revocation_version" \
    "$wbg_revocation_output/test-package-revocation-policy.v1.json" <<'PY'
import json
from pathlib import Path
import sys

key, version, output = sys.argv[1:]
with Path(output).open("x", encoding="utf-8") as policy:
    json.dump({"authority_key": Path(key).read_text().strip(), "minimum_version": int(version)}, policy)
    policy.write("\n")
PY
)
```

Give testers the initial policy through the same independent trusted contact
that confirms their publisher key and expected commit. They use
`--enroll-revocations` with that policy, the pinned publisher key, and the
downloaded KRL and matching `.krl.sig`. The verifier commits the initial
policy and first list together beside the pinned publisher key. Preserve
that installed file across updates.

Use `--update-revocations` for later lists. It saves the signed list and
advances the local minimum version atomically. It also honors the version of
a signed list already installed using separate KRL and signature files.
[Linux commands](../DEVELOPMENT.md#verify-a-privately-distributed-test-package)
· [Windows commands](../packaging/wobbegong-secure-windows/INSTALL.md#install-from-a-signed-zip)

Refresh the signed list at least every seven days. The verifier uses the
signed generation time and allows five minutes of forward clock skew.
When a publisher is revoked, distribute the new KRL and signature and give
testers the expected version through their trusted contact. They can compare
that version with the one reported by the update command. [OpenSSH KRL format](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.krl)

### Inspect build and runtime dependencies

On a matching x86-64 Linux host, the desktop smoke command also accepts a
trusted Debian or Arch package file with its `.cdx.json` beside it. It checks
the package digest and source commit against the inventory, extracts the
files with `dpkg-deb` or `bsdtar`, and checks browser pairing and launcher
readiness. It creates a temporary encrypted vault and reopens the same
account with the standalone daemon. It requires no system installation.
Packages with embedded commit stamps also verify that each installed
program's `--version`, the paired browser status, and the standalone
daemon status report the approved source commit and a common version.

```sh
python3 scripts/smoke_desktop_package.py \
  "${WBG_NATIVE_PACKAGE:?Set the trusted .deb or .pkg.tar.zst file}" \
  --commit "${WBG_EXPECTED_COMMIT:?Set the approved full Git commit}"
```

The CycloneDX inventory comes from Cargo's successful build output and includes
cached, build-time, and target-specific packages. The package hash identifies
the artifact and registry hashes identify published `.crate` archives. Cargo
license fields are recorded as declarations. The inventory marks its composition
incomplete. It includes hashes for the installed or archived payload and the
embedded browser assets. The binary readers report direct ELF or PE imports.
Windows imports of the bundled `libunwind.dll` point to the hashed file in the
ZIP. Linux inventories also report the ELF interpreter name and each
binary's version requirements for the libraries it imports. `build.json`
records the derived glibc minimum when one is present. Arch passes the minimum
to pacman. Debian continues to require its documented 2.41 baseline and
refuses to package binaries that require a newer glibc. [GNU readelf](https://www.sourceware.org/binutils/docs/binutils/readelf.html) · [Arch package dependencies](https://man.archlinux.org/man/PKGBUILD.5)

For a trusted extracted Linux archive, add `--runtime-report` to the desktop
smoke command to record the files the test host's glibc loader resolves at
startup. The report includes each file's SHA-256 digest and any installed
package version available from pacman or dpkg. It records library names,
the package source commit, and the host distribution, architecture, and kernel.
The report uses default loader settings and stays local until you include it
with a transition review. [GNU dynamic linker](https://sourceware.org/glibc/manual/latest/html_node/Dynamic-Linker-Invocation.html) · [pacman query commands](https://man.archlinux.org/man/pacman.8) · [dpkg-query](https://manpages.debian.org/trixie/dpkg/dpkg-query.1.en.html)

```sh
python3 scripts/smoke_desktop_package.py \
  "${WBG_EXTRACTED_PACKAGE:?Set the extracted Linux package directory}" \
  --commit "${WBG_EXPECTED_COMMIT:?Set the approved full Git commit}" \
  --runtime-report ./wobbegong-linux-runtime.json
```

Coverage for libraries loaded after startup, non-Cargo static components,
other release environments, and remaining dependency relationships is still
open.
Public release also needs an approved signing root, authenticated distribution
and freshness checks for revocations, and the release review.
[Verification steps](../DEVELOPMENT.md#verify-a-privately-distributed-test-package)

## Transition summary

For an Alpha, Beta, or production candidate, keep a concise source commit,
artifact identity, environment, checks actually run, failures/skips, known
limits, cleanup, and owner decision. This is a release record, not a running
historical test ledger. Public promotion also requires the applicable
independent security review.
