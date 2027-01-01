# Private Linux package for Wobbegong Secure

Build the desktop launcher, headless daemon, and CLI into one unsigned test
archive. The build uses Cargo's lockfile. The desktop can reconnect to
approved routers while the browser UI stays on loopback.
The archive records its source commit, architecture, toolchain, and
payload hashes. Archive metadata is deterministic for identical binaries.
Native compatibility across Linux distributions requires separate testing.

From a clean committed Linux checkout with the [source prerequisites](../../DEVELOPMENT.md#get-the-source), run:

```sh
python3 packaging/wobbegong-secure-linux/build.py \
  --output-dir target/wobbegong-secure-private
```

Extract the printed archive into a fresh directory and follow the included
[install guide](INSTALL.md). The installer works as the current Linux user and
uses a dedicated program directory.
The archive also includes an optional [systemd user service](INSTALL.md#run-as-a-linux-user-service)
for the headless client.

## Prepare a one-command Linux install invitation

After the exact build and tester are approved, stage the signed desktop test
archive at an HTTPS URL the invited machine can download. Use a URL without
embedded credentials, query parameters, or a fragment. From a trusted checkout,
use the publisher key obtained independently and the approved full commit to
prepare the invitation. Set the environment variables from your handoff record.

```sh
python3 scripts/package_manifest.py \
  --first-install-command "${WBG_DOWNLOAD_URL:?Set the approved HTTPS archive URL}" \
  --public-key "$HOME/.config/wobbegong/test-package-publisher.pub" \
  --commit "${WBG_EXPECTED_COMMIT:?Set the approved full Git commit}" \
  "${WBG_PACKAGE:?Set the local signed archive path}"
```

Deliver the entire output through your trusted private invitation channel. The
invite pins the SHA-256 of the locally verified archive. The tester pastes that
output once to download, check, extract, install, and open Wobbegong using `curl`
and standard Linux utilities. Use the [signed package workflow](../../DEVELOPMENT.md#verify-a-privately-distributed-test-package)
for reinstalling, updating, or taking an existing revocation policy into account.

## Paired native profile candidate

The opt-in native profile and private QUIC recovery tools have a separate
Linux archive. Build both archives from the same clean, committed source and
collect their inventories into one unsigned manifest:

```sh
python3 scripts/build_package.py linux \
  --output-dir target/wbg-ordinary-candidate --jobs 2
python3 scripts/build_package.py native-profile \
  --output-dir target/wbg-native-candidate --jobs 2
python3 scripts/build_package.py collect \
  target/wbg-ordinary-candidate target/wbg-native-candidate \
  --commit "$(git rev-parse HEAD)" \
  --output-dir target/wbg-paired-candidate
```

The two archives and their CycloneDX inventories in
`target/wbg-paired-candidate` are bound to one full commit by the collected
manifest. A publisher must sign that exact manifest before an authorized
handoff. Install the ordinary archive first, then the native profile archive.
The native archive installs eight programs into a distinct prefix and includes
three optional user service templates. Follow its [native install guide](NATIVE_PROFILE_INSTALL.md)
for the host requirements and recovery setup. Neither archive is a human
release admission.

## Linux ARM64 test package

Build the ARM64 test archive with the following command.

```sh
python3 scripts/build_package.py linux-arm64 --output-dir target/linux-arm64-test
```

On x86-64 Linux, put `aarch64-linux-gnu-gcc` and `aarch64-linux-gnu-ar` on your
path with a matching ARM64 glibc development sysroot. The builder prepares the
pinned Rust target. It records the GLIBC version requirements of the binaries
in `build.json` and the CycloneDX inventory. On ARM64 Linux, the same command
uses the native compiler.

To request the hosted native check, push a test tag pointing to a commit on
`testing`. The tag runs the ARM64 package build, install and vault-reopen
smoke check, and uploads the unsigned archive on a private repository run.

```sh
(
  set -eu
  git fetch origin testing
  wbg_arm64_tag="wbg-test-linux-arm64-$(git rev-parse --short=12 FETCH_HEAD)-$(date -u +%Y%m%d%H%M%S)"
  git push origin "FETCH_HEAD:refs/tags/$wbg_arm64_tag"
)
```

## Debian and Arch packages

Build and install native packages using the [Debian 13 amd64 guide](DEBIAN.md)
or the [Arch Linux x86-64 guide](ARCH.md).

Artifacts are for approved internal testing. The owner still needs to approve
the exact build and each invited tester. Signing, update verification, and public
distribution remain release work. [Private testing policy](../../licensing/PRIVATE_TESTING.md)
