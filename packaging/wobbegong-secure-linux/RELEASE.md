# Linux release packages

The release package installs the existing Linux build as `wobbegong` on Ubuntu
24.04, Debian 13, Arch Linux, and Manjaro on x86-64. The package contains the desktop
launcher and the two systemd user services. The `--headless` and `--router`
bootstrap options select which service to start at boot. A fresh router can
use the suggested private address or a fixed local IP. It accepts a verified
upstream or starts independently.

## Prepare a release

Use the existing Linux archive and SBOM for the intended source commit. The
archive must target glibc 2.39 or older to cover Ubuntu 24.04. Build it with
source path remapping so the executables carry generic diagnostic paths.
Use Python 3.11 or later, `dpkg-deb`, `repo-add`, and the release signing key
in GnuPG. Provide a clean Arch root with `makepkg`, `fakeroot`, and empty
`/build` and `/out` directories. Bubblewrap uses that isolated root for the Arch
package so its build metadata records the package environment.

Use a checkout in a generic location such as `/var/tmp/wobbegong-source` and
put the build target outside your home directory. OpenSSL records its own
build and module paths, including compiler flags. From that checkout, use
generic C compiler paths and remap Rust paths.

```sh
wbg_build_target=$(mktemp -d /var/tmp/wobbegong-build.XXXXXXXX)
export RUSTFLAGS="--remap-path-prefix=$HOME=/build --remap-path-prefix=$PWD=/src/wobbegong --remap-path-prefix=$wbg_build_target=/build/wobbegong"
export CFLAGS="-ffile-prefix-map=$PWD=/src/wobbegong"
export CXXFLAGS="$CFLAGS"
python3 -B packaging/wobbegong-secure-linux/build.py --platform linux \
  --target-dir "$wbg_build_target" --output-dir "$wbg_release_archive_dir"
```

```sh
python3 -B packaging/wobbegong-secure-linux/stage-release.py \
  --archive "$wbg_archive" --sbom "$wbg_archive.cdx.json" \
  --commit "$wbg_source_commit" --version "$wbg_version" \
  --arch-build-root "$wbg_arch_root" \
  --license-file "$wbg_license" --signing-key "$wbg_release_fingerprint" \
  --output-dir "$wbg_release_output"
```

Upload the contents of `release/` to the GitHub release at `v$wbg_version`.
Commit the contents of `feed/` to the `packages` branch of the distribution
repository. When updating the branch, copy the new feed over the old one so
versioned package files and APT by-hash indexes stay available to clients with
older cached metadata. The new indexes select the new version. The first line in
`install-command.txt` is the copyable bootstrap line for this release. Publish
it on the install page and in the release README.

For a packaging-only correction, bump `--package-release` so existing users
receive the corrected packages through their package manager.

Keep versioned installers immutable. Publish changes with the next version
and generate the three system roles and the portable desktop command from
the same `install-linux.sh` asset. The portable command pins the complete
package version including the revision. It requires the published package,
detached signature and public key in the pacman feed. Publish the README
only after the signed files are reachable.
Check that its package feed supplies the matching CLI before publishing.
Older one-paste commands must retain their original checksums.

For an installer-only fix compatible with the current packages, publish
the same `install-release.sh` from an immutable source commit. Pin that
full commit and the script's SHA-256 digest in all three README commands.
Verify the downloaded bytes against the source. The installer already
pins the public package key. Staging rejects a different signing key and
copies the script unchanged into the next release.

## Manage updates

The first install prompts for automatic updates. On Ubuntu and Debian the
Wobbegong APT origin joins the host's allowed unattended-upgrade origins. On Arch
and Manjaro the optional `wobbegong-arch-updates.timer` runs a full system upgrade at about
04:00 local time. Existing desktop and service processes pick up the new
binaries on restart.

Ubuntu and Debian manual update.

```sh
sudo apt-get update && sudo apt-get install --only-upgrade wobbegong
```

Arch and Manjaro manual update.

```sh
sudo pacman -Syu
```

To disable Wobbegong's APT automatic update configuration, remove only its
configuration file.

```sh
sudo rm -f /etc/apt/apt.conf.d/52wobbegong-updates
```

To disable the scheduled pacman upgrades, turn off the timer.

```sh
sudo systemctl disable --now wobbegong-arch-updates.timer
```
