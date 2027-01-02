# Linux release packages

Linux v0.1.8 installs package `wobbegong` revision `0.1.8-1` on Ubuntu
24.04 and 26.04, Debian 13, Arch Linux and Manjaro on x86-64. The package contains the desktop
launcher and the two systemd user services. The `--headless` and `--router`
bootstrap options select which service to start at boot. A fresh router can
use the suggested private address or a fixed local IP. It accepts a verified
upstream or starts independently.

The [v0.1.8 release](https://github.com/bouldinnathan/Wobbegong/releases/tag/v0.1.8)
includes signed APT and pacman feeds, signed stable system and portable
notices, and a signed [release record](#verify-a-complete-linux-release).
The signed packages use source commit
[`db497d13d091`](https://github.com/bouldinnathan/Wobbegong/commit/db497d13d0910f08d5100a5a847650f74cc408ef).
Check the source commit, version and revision together in that record.

The previous public package was `0.1.7-1`. The earlier
[installer refresh](#prepare-a-release) kept revision `0.1.5-1`.
Public package `0.1.4-3` used source commit
`100fcc32a20d156ca53b10bb11367a7585b7bb99`. The private `0.1.4-1`
and `0.1.4-2` candidates used different sources.

## Prepare a release

Use the existing Linux archive and SBOM for the intended source commit. The
archive must target glibc 2.39 or older to cover Ubuntu 24.04. Build it with
source path remapping so the executables carry generic diagnostic paths.
Use Python 3.11 or later, GNU binutils with `/usr/bin/readelf`, `dpkg-deb`,
`repo-add`, and the release signing key in GnuPG. Provide a clean Arch root
with `makepkg`, `fakeroot`, and empty
`/build` and `/out` directories. Bubblewrap uses that isolated root for the Arch
package so its build metadata records the package environment.

Use a checkout in a generic location such as `/var/tmp/wobbegong-source` and
put the build target outside your home directory. OpenSSL records its own
build and module paths, including compiler flags. From that checkout, use
generic C compiler paths and remap Rust paths. The Linux archive builder
sets `SOURCE_DATE_EPOCH` from the source commit for Cargo and its build
scripts. Use a fresh target for each release. A reused dependency can
still contain the timestamp from a different build.

```sh
wbg_build_target=$(mktemp -d /var/tmp/wobbegong-build.XXXXXXXX)
export RUSTFLAGS="--remap-path-prefix=$HOME=/build --remap-path-prefix=$PWD=/src/wobbegong --remap-path-prefix=$wbg_build_target=/build/wobbegong"
export CFLAGS="-ffile-prefix-map=$PWD=/src/wobbegong"
export CXXFLAGS="$CFLAGS"
python3 -B packaging/wobbegong-secure-linux/build.py --platform linux \
  --target-dir "$wbg_build_target" --output-dir "$wbg_release_archive_dir"
```

Before signing, you can [compare two clean Linux builds offline](#compare-two-builds-before-signing).

For a stable release, set `wbg_native_index` to the latest published
`native/stable/index.json` in a trusted local snapshot of the packages
branch. Its signature must be beside it. [Check the history](#system-package-notices)
first. For the very first notice only, replace the entire
`--previous-native-index` line with `--initial-native-notice \`.
Also [select the stable portable index](#signed-portable-channels).
If that channel has never issued a notice, replace its entire
`--previous-portable-index` line with `--initial-portable-notice \`.

Set `wbg_version` to the source version and `wbg_package_release` to the
numeric package revision. For v0.1.8 use `0.1.8` and `1`, giving
`wbg_package_version=0.1.8-1`. Always pass the revision explicitly because
omitting it defaults to `1`. A new publication needs a higher version or
revision than the previous offer and any withdrawal.

```sh
python3 -B packaging/wobbegong-secure-linux/stage-release.py \
  --previous-native-index "${wbg_native_index:?Select the latest signed system notice}" \
  --previous-portable-index "${wbg_portable_index:?Select the latest signed stable portable notice}" \
  --archive "$wbg_archive" --sbom "$wbg_archive.cdx.json" \
  --commit "$wbg_source_commit" --version "$wbg_version" \
  --package-release "${wbg_package_release:?Set the numeric package revision}" \
  --arch-build-root "$wbg_arch_root" \
  --license-file "$wbg_license" --signing-key "$wbg_release_fingerprint" \
  --output-dir "$wbg_release_output"
```

Keep the original source commit available in the local Git checkout.
Staging uses its timestamp to assemble both packages. The portable index
gets a fresh issue date and 30-day validity window on every publication.
Before signing, staging checks the archive and its matching CycloneDX
inventory, including the clean-source declaration, executable digests,
packaged files and declared UI hashes. Staging inspects each x86-64
executable with `readelf` without running it. Each program's loader, direct
dependencies, versioned symbols and packed relocation flag must match its
inventory. The highest glibc requirement must match the manifest and stay
at or below 2.39, even if all the declared library names look correct.

Staging reads the ten UI assets directly
from the recorded Git commit, compares them with the inventory and checks
that the launcher contains their exact bytes, including the bundled GIFs.
Missing source files and mismatches stop staging. This establishes the
presence of the assets. Independent builds are still needed to compare
the compiled programs. Staging compares the observed Cargo
components and registry checksums to that commit’s `Cargo.lock`. It checks
the registry packages against the crate index in `THIRD_PARTY_NOTICES.txt`,
including names, versions, sources, license expressions and text references.
A renamed or mismatched sidecar stops staging.

Read each **Review before publication** warning. Missing notice files,
undeclared licenses and older private testing headers need a distribution
review. Warnings leave the original notices intact. These checks cannot
establish license compatibility or prove that the build captured every
dependency. The lockfile also lists crates for other platforms.

The notice generator includes the [upstream license files for two rc-zip
packages](../../licensing/rc-zip/README.md) omitted from their Cargo archives.
Keep those files in the build checkout. If the pinned metadata or text
differs, review the dependency and its recorded upstream revision before
changing the mapping.

Upload the whole `release/` directory, including `release.json` and
`release.json.sig`, as assets of the GitHub release at `v$wbg_version`.
Commit the contents of `feed/` to the `packages` branch of
[`bouldinnathan/Wobbegong`](https://github.com/bouldinnathan/Wobbegong/tree/packages).
When updating the branch, copy the new feed over the old one so
versioned package files and APT by-hash indexes stay available to clients with
older cached metadata. The new indexes select the new version. The first line in
`install-command.txt` is the copyable bootstrap line for this release. Publish
it on the install page and in the release README.

Set `--version` to the local `wbg-daemon` version in the source commit's
`Cargo.lock` and build inventory. Stable and preview staging reject a
different label. For a packaging-only correction, keep that version and
bump `--package-release` so existing users receive the corrected packages
through their package manager.

Keep versioned installers immutable. Publish changes with the next version
and generate the three system roles, the `--update-only` command and the
portable desktop command from the same `install-linux.sh` asset. Check that
`@UPDATE_ONLY@` in the release README template was replaced with the
verified command. The portable command pins the complete
package version including the revision. It requires the published package,
detached signature and public key in the pacman feed. Publish the README
only after the signed files are reachable.
Check that its package feed supplies the matching CLI before publishing.
Verify the downloaded bytes against the source. The installer already
pins the public package key. Stable staging rejects a different signing key and
copies the script unchanged into the next release.

**One-time v0.1.5 exception.** At the project owner's request, the
[installer at the existing release URL](https://github.com/bouldinnathan/Wobbegong/releases/download/v0.1.5/install-linux.sh)
was refreshed to support Wobbegong-only setup and updates. The package
revision remained `0.1.5-1`. Keep the original installer, release record
and signature together, separate from the refreshed set. Commands with
the old checksum stop before execution. Ask users to copy the complete
current command and never bypass verification.

## Verify a complete Linux release

For stable builds staged with this version of the tool, download all ten
assets into an empty directory. Exclude GitHub's generated source archives.
For v0.1.5 keep the installer, record and signature from the same set.
Linux `0.1.4-3` is the first public release with this record. Linux v0.1.3
and the two earlier private v0.1.4 candidates predate it.
Run the following from a trusted source checkout using the previously
approved publisher fingerprint, full source commit and package version.
The package version includes the revision, for example `0.1.8-1`.

```sh
python3 -B packaging/wobbegong-secure-linux/release_record.py \
  "${wbg_download_dir:?Set the release download directory}" \
  --fingerprint "${wbg_release_fingerprint:?Set the approved publisher fingerprint}" \
  --commit "${wbg_source_commit:?Set the approved 40-character source commit}" \
  --package-version "${wbg_package_version:?Set the approved version and revision}"
```

The verifier checks the detached signature against the expected primary
key and compares the release identity, filenames, lengths and SHA-256
digests. It also checks the commit and package revision in `build.json`
and the local daemon version in the published inventory. It runs offline
with a temporary keyring. A key supplied in the
download cannot establish the publisher's identity on its own. Check for
withdrawals and signing-key changes separately before distribution.

The signed record identifies the input archive, its incomplete dependency
inventory and the eight published assets. To compare package assembly,
stage twice with the same inputs, source checkout, packaging tools and Arch
root. Compare the `.deb` and `.pkg.tar.zst` bytes. Signatures and feed
timestamps can differ. This comparison covers packaging an existing archive.
Rebuilding its binaries independently from source is a separate check.

### Compare two builds before signing

Build twice at the same commit using the [separate build setup](#compare-a-separate-source-build)
below. Keep each `.tar.gz` beside its `.tar.gz.cdx.json` in a separate
output directory. From a trusted checkout containing that commit, run

```sh
python3 -B packaging/wobbegong-secure-linux/release_inventory.py \
  --archive "${wbg_archive:?Set the original Linux archive path}" \
  --rebuilt-archive "${wbg_rebuilt_archive:?Set the second Linux archive path}" \
  --commit "${wbg_source_commit:?Set the full source commit}" \
  --package-version "${wbg_package_version:?Set the version and revision}"
```

This optional check needs local Git objects and `readelf`. It runs no
packaged program and needs no signing key. It rejects shared files and
validates each archive and inventory before comparing their bytes. On a
mismatch, investigate the named files, archive metadata or inventory before
staging. Matching copies alone cannot establish that two builds took place.

### Compare a separate source build

Use a separate checkout at the exact approved commit. Follow
[Prepare a release](#prepare-a-release) through the archive build only,
with a fresh Cargo target and empty output directory. Use the same
toolchain, dependency versions, compiler flags and build paths as the
original publisher. For the comparison, use isolated build environments
with matching internal paths for the source and fresh target. Two
different temporary names can survive in the binaries even with Rust
path remapping. Keep the downloaded files separate from the rebuild.
This step needs no signing key.

For a release with a signed record, point `wbg_rebuilt_archive` at
the new `.tar.gz` file. Keep its generated `.tar.gz.cdx.json` beside it.
Run the verifier from a trusted checkout.

```sh
python3 -B packaging/wobbegong-secure-linux/release_record.py \
  "${wbg_download_dir:?Set the release download directory}" \
  --fingerprint "${wbg_release_fingerprint:?Set the approved publisher fingerprint}" \
  --commit "${wbg_source_commit:?Set the approved 40-character source commit}" \
  --package-version "${wbg_package_version:?Set the approved version and revision}" \
  --rebuilt-archive "${wbg_rebuilt_archive:?Set the rebuilt Linux archive path}"
```

The verifier authenticates the published record and checks all downloads
before comparing the new archive and inventory with their signed names,
lengths and digests. It never executes the rebuilt programs. A mismatch
can come from toolchain differences, embedded paths or changed inputs.
Investigate before publishing. Do not replace a mismatched inventory
with the downloaded one. A match alone cannot prove who ran the build,
which inputs they used, or that the software is safe.

## System package notices

Each stable release stages a separate signed notice in `feed/native/stable/`
for the [manual system check](PUBLIC_INSTALL.md#check-a-system-package-notice).
Publish `index.json` and `index.json.sig` alongside the matching APT and
pacman indexes. Portable-only actions leave the system notice alone.

Before staging a release, pause or renewal, confirm the latest approved
packages commit and the last withdrawn revision independently. Older
notices can still have valid signatures. Keep the latest notice even if
it has expired. Staging verifies its original signature and carries
forward the withdrawn range so a user who missed a pause gets the warning
with the correction. The next offered revision must exceed both the last
offer and the withdrawn range. A pause must cover the last offer.
Only use `--initial-native-notice` if no system notice has ever been issued.
If history is missing, recover it before signing.

System notices expire after 30 days. The [daily expiry check](../../.github/workflows/update-notices.yml)
reads both stable notices from the published `packages` branch. It fails
when either has seven days or less left. Renew each affected notice before
its own deadline. The check has no signing key or write access.

To refresh the dates on the same
approved offer or pause, check the signing clock and run the following.

```sh
python3 -B packaging/wobbegong-secure-linux/stage-release.py \
  --renew-native-index "${wbg_native_index:?Select the latest signed system notice}" \
  --signing-key "${wbg_release_fingerprint:?Set the stable publisher fingerprint}" \
  --output-dir "${wbg_renewal_output:?Choose a new staging directory}"
```

Verify the signed result. With approval, update only those two files in
one commit. Renew the portable notice separately. A login that has checked
the signed system notice retains its highest withdrawn revision. The
v0.1.8 installer enforces that restriction for native setup, repair
and offline transfers by that login. Continue to withdraw affected packages
from both native indexes. Automatic update jobs and direct package manager
commands use the system feeds independently.

## Signed portable channels

Standard staging also writes `feed/portable/stable/index.json` and its
detached signature `index.json.sig`. The index names the current package
version, size and SHA-256 digest. Stable uses the existing signed package
under `feed/arch/x86_64/` and `feed/wobbegong.gpg`. The generated release
command still pins an exact version. For on-demand updates, follow the
[signed portable channel instructions](PUBLIC_INSTALL.md#signed-portable-channels)
using the verified release installer and `--portable stable`.

Set `wbg_portable_index` to the latest approved `portable/stable/index.json`
or `portable/preview/index.json` for the channel you are staging. Keep
its adjacent signature. Confirm the packages commit and last withdrawal
independently. A signature alone cannot tell you which notice is newest.
Keep expired indexes for this purpose. Recover missing history before
signing. Only the first notice for a channel can use
`--initial-portable-notice` in place of the previous index argument.

A pause must cover at least the last offer or pause on that channel.
Each new offer must be newer, and retains the last withdrawn revision
in `through`. Check that value against the advisory before publication.
The system, stable portable and preview histories are separate.

For preview, use a **dedicated preview-only OpenPGP key**. Confirm its
full uppercase primary fingerprint independently with the publisher
before sharing it. The feed cannot establish trust in its own key. Keep
the preview secret key separate from the stable release key. A stable
subkey does not qualify. Stage from the intended build in a new directory.

```sh
python3 -B packaging/wobbegong-secure-linux/stage-release.py \
  --portable-preview --signing-key "$wbg_preview_fingerprint" \
  --previous-portable-index "${wbg_portable_index:?Select the latest signed preview notice}" \
  --archive "$wbg_archive" --sbom "$wbg_archive.cdx.json" \
  --commit "$wbg_source_commit" --version "$wbg_version" \
  --package-release "${wbg_package_release:?Set the numeric preview package revision}" \
  --arch-build-root "$wbg_arch_root" --license-file "$wbg_license" \
  --output-dir "$wbg_preview_output"
```

Publish only the contents of `feed/portable/preview/` at the matching
path on the packages branch. This directory holds its own key, package,
index and both detached signatures. Keep previous versioned files.
Preview staging produces no system feed or release instructions. Users
opt in with `--portable-preview "$wbg_preview_fingerprint"` on the verified installer.
Use the separate preview directory and keep real accounts out of preview.

### Renew a portable index

Both indexes expire after 30 days. Check the signing host's clock and
renew before expiry if the channel still offers the same version. Use
the currently approved package from your trusted release archive, with
its original filename and adjacent `.sig`. Check the version against
the latest approved release for that channel. Older packages can still
have valid signatures.

```sh
python3 -B packaging/wobbegong-secure-linux/stage-release.py \
  --renew-portable-index "$wbg_stable_package" \
  --previous-portable-index "${wbg_portable_index:?Select the latest signed stable portable notice}" \
  --signing-key "$wbg_release_fingerprint" --output-dir "$wbg_renewal_output"
```

For preview renewal add `--portable-preview`, use the preview package and
preview fingerprint, select the latest preview notice and choose a new
output directory. Renewal verifies the package and index signatures,
version, size and digest. It preserves any withdrawal. If the latest
notice is a pause, [renew the pause](#pause-a-portable-channel) instead.
Publish just `index.json` and `index.json.sig` together under
`portable/stable/` or `portable/preview/` in one packages-branch update.
Leave the package, its signature, the key and versioned installers in
place. If a key changes, distribute the new fingerprint independently
and update the trusted installer for a stable key change.

## Pause all stable Linux feeds

If a stable build is unsafe and the publisher key is still trusted, stop
release automation. Identify the highest affected package revision.
Check the signing clock and [select the latest system notice](#system-package-notices).
Also [select the stable portable notice](#signed-portable-channels).
Use the first-notice options above only for feeds without any prior notice.
Stage the withdrawal in a new directory.

```sh
python3 -B packaging/wobbegong-secure-linux/stage-release.py \
  --pause-stable-through "${wbg_last_affected:?Set the last affected version and revision}" \
  --previous-native-index "${wbg_native_index:?Select the latest signed system notice}" \
  --previous-portable-index "${wbg_portable_index:?Select the latest signed stable portable notice}" \
  --signing-key "${wbg_release_fingerprint:?Set the stable publisher fingerprint}" \
  --output-dir "${wbg_pause_output:?Choose a new staging directory}"
```

This command only stages metadata. Verify the APT `InRelease`, both pacman
databases and their aliases, and both signed stable notices against the
approved key. With release approval, overlay the contents of `feed/` on the
packages branch in one commit. Keep the existing keys, older APT by-hash
objects, package files and unrelated channels. Check the published indexes
with disposable clients that previously saw the affected revision.

After a successful refresh, APT and pacman offer **no Wobbegong packages**
from these feeds. They have no permanent block on older revisions. A failed
refresh can leave a previous offer cached. Stable portable clients that
accept the notice block revisions through the specified one. Renew both
notices within 30 days if the pause continues.

Notify users independently and handle direct downloads separately. A pause
cannot stop a running program, recall downloaded files or reach an offline
device. For a compromised signing key, arrange independent key replacement.
To resume, qualify a higher revision against an existing profile, obtain
release approval and publish fresh signed packages and indexes. Check both
native package listings and portable recovery before updating the advisory.

## Pause a portable channel

Use this when a portable build is unsafe and the channel signing key is
still trusted. Stop release automation first. Identify the highest affected
package revision, including the numeric suffix. A pause covers that
revision and every earlier one, even after the notice expires for new readers.
Check the signing clock and use an empty output location that does not exist yet.

```sh
python3 -B packaging/wobbegong-secure-linux/stage-release.py \
  --pause-portable-through "${wbg_last_affected:?Set the last affected version and revision}" \
  --previous-portable-index "${wbg_portable_index:?Select the latest signed portable notice for this channel}" \
  --signing-key "${wbg_release_fingerprint:?Set the stable publisher fingerprint}" \
  --output-dir "${wbg_pause_output:?Choose a new staging directory}"
```

For preview, add `--portable-preview` and use the dedicated preview
fingerprint and preview index. Check the channel, architecture, `through` and dates in
`feed/portable/CHANNEL/index.json`. Verify its detached signature with the
approved key. After release approval, replace just the index and signature
together in the affected channel. Confirm a clean client sees the pause
before it downloads a package. Renew the signed notice within 30 days if
the pause continues.

Publish an advisory separately. Name affected builds, whether to stop
running them, how to protect the profile and when to expect an update.
Users without a fresh index may never see a pause. A compromised signing
key needs independent notification and a new trust anchor. For a stable
issue affecting APT or pacman too, [pause all stable Linux feeds](#pause-all-stable-linux-feeds).

To resume, qualify a signed revision higher than the paused range. Check
the startup failure path and reopen a disposable pre-update vault with the
corrected build. Obtain release approval and publish its signed index and
package. Confirm the affected installation keeps its identity and data,
then update the advisory. Do not clear a user's saved restriction.

## Manage updates

### Linux v0.1.9 development builds

The [development update modes](PUBLIC_INSTALL.md#development-update-modes)
require the matching installer and native client. Normal setup, unattended
installs and `--update-only` select Automatic unless given an explicit
mode flag. Public Debian and pacman packages apply the same policy on
direct upgrades from the configured signed repository. The installer
suppresses the package hook while it handles the transaction itself.
Run `wbg updates` to compare `/etc/wobbegong/update-mode` with the timer state.

**Automatic** schedules `wobbegong-only-updates.timer` at minutes 00,
15, 30 and 45, with one catch-up after missed runs. Neither full-system
pacman upgrades nor shared APT jobs run on this timer. Existing managed
preferences and disabled timers switch to Automatic. The installer leaves
custom units, overrides, masks and independent jobs alone.
**Ask first** and **Manual** turn off Wobbegong’s scheduled installation
until the next normal installation or upgrade.
Ask first checks after unlock and every 15 minutes while the local desktop
is visible. Manual waits for a user request. The portable desktop still
requires manual installation.

In Automatic mode the installer and native package hooks queue
`wbg updates apply-upgrade` in each running systemd user session.
The job waits for package activation and checks the user's withdrawal
record before stopping a replaced executable. A running desktop receives
SIGTERM to lock its vault and shut down cleanly. The job reopens it with
its launch options. Active headless and router units use `try-restart`.
An unlocked vault, ongoing call or busy router does not defer the update.
Test a v0.1.8 to v0.1.9 upgrade with an unlocked disposable vault and
check that the same account opens locked. Check that a second run without
a package change leaves it alone.

### Published Linux v0.1.8

Run `wobbegong` to reconnect to approved routers after unlock. On v0.1.8,
the local Linux desktop checks for a signed update after the first unlock
of each launch. Choose **Yes** for the Wobbegong-only update or **No**
to skip this launch. Remote browsers and `wobbegong --offline` skip this
check.

On v0.1.7 or later, open **Settings → Update → Check for updates** and
choose **Update Wobbegong** when offered. Confirm in a local terminal.
The equivalent package command is `wbg updates install`. Paired browsers
and stable portable installations offer a command to copy.
Users still on `0.1.5-1` need to
[update and restart](PUBLIC_INSTALL.md#update-only-wobbegong) before the
button appears.

The [package-only command](PUBLIC_INSTALL.md#update-only-wobbegong) uses
`--update-only` on installed APT and pacman systems. It leaves roles,
vaults and running applications alone. It keeps the existing schedule
unless given `--auto-updates` or `--manual-updates`.
For limited role setup or repair, add `--wobbegong-only` to `--desktop`,
`--headless`, `--router` or `--repair`. Both modes refresh and install from
the signed Wobbegong repository alone and stop if system dependencies
need upgrading. For unattended updates use `--update-only --unattended`.
On Arch and Manjaro, limited unattended setup uses `--wobbegong-only` in
place of `--accept-system-upgrade`. Portable and offline modes are unchanged.

At the Arch or Manjaro system upgrade prompt, **Enter**, `n`, `no` or
`w` selects Wobbegong only for that transaction. Type `y` to upgrade the
whole system or `q` to quit. The separate setup scheduling prompt keeps
the current schedule on **Enter**, even if it covers the whole system.
Type `y` at the limited scheduling prompt to switch to Wobbegong-only updates.

In limited mode, opting in to automatic updates replaces the old Wobbegong
update policy with the daily `wobbegong-only-updates.timer` around 04:00
local time on either package manager. If the computer is off at update time,
the new timer catches up once after boot. To upgrade an older timer, run
the new installer with `--update-only --auto-updates`. Independent system
timers remain unchanged.

Use `--update-only --manual-updates` for a final package update
and to turn off Wobbegong scheduling.

The original system setup offers automatic updates. On Ubuntu and Debian the
Wobbegong APT origin joins the host's allowed unattended-upgrade origins. On Arch
and Manjaro the optional `wobbegong-arch-updates.timer` runs a full system upgrade at about
04:00 local time. Existing desktop and service processes pick up the new
binaries on restart.

Ubuntu and Debian manual update.

```sh
sudo apt-get update && sudo apt-get install --only-upgrade wobbegong
```

Arch and Manjaro full system upgrade.

```sh
sudo pacman -Syu
```

To disable the original APT automatic update configuration, remove only its
configuration file.

```sh
sudo rm -f /etc/apt/apt.conf.d/52wobbegong-updates
```

To disable Wobbegong's original full-system pacman upgrades, turn off the timer.

```sh
sudo systemctl disable --now wobbegong-arch-updates.timer
```
