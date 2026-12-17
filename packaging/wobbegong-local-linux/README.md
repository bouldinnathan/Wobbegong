# Private Linux installers for Wobbegong Local

This directory packages only the existing Discord-like, numeric-IPv4-loopback
Wobbegong Local slice. These are **private, unsigned, internal-only installer
fixtures**. They do not package the secure foundation, carrier adapters, or
contributor/compute code, and they do not turn the plaintext prototype into an
encrypted or remotely connected messenger.

Public distribution remains blocked by [`LICENSE_POLICY.md`](../../LICENSE_POLICY.md).
`NOASSERTION` in RPM and Arch metadata means that no license is asserted; it is
not a license grant or a claim that a public distro repository would accept the
package. Generated artifacts stay under ignored `target/` storage and must not
be uploaded or published.

## Fast private install (no administrator access)

Python 3.10 or newer must already exist at `/usr/bin/python3`. From the
repository root, build a portable installer:

```sh
installer_build=$(mktemp -d /tmp/wobbegong-build.XXXXXXXX)
installer_archive=$(python3 packaging/wobbegong-local-linux/build.py portable \
  --output-dir "$installer_build/portable")
```

The builder requires a fresh output directory. `--output-dir` must name a
nonexistent child below `/tmp` or the repository's `target/` directory. To
retain an artifact under `target/` instead:

```sh
mkdir -p target/wobbegong-local-prototype/manual
installer_archive=$(python3 packaging/wobbegong-local-linux/build.py portable \
  --output-dir "$PWD/target/wobbegong-local-prototype/manual/portable-1")
```

Extract, validate, and install the resulting archive as your normal user. Only
extract the archive just produced by this checkout (or one received through a
separately authenticated channel); checks inside an unsigned bundle do not
authenticate who created it. Use a new empty extraction directory:

```sh
installer_dir=$(mktemp -d /tmp/wobbegong-installer.XXXXXXXX)
tar -xzf "$installer_archive" -C "$installer_dir"
cd "$installer_dir/wobbegong-local-prototype-0.1.0-1"
./install.sh --check
./install.sh
```

The default dedicated prefix is
`$HOME/.local/wobbegong-local-prototype`. It must not already exist. A custom
prefix is accepted only below a private user-owned immediate parent whose full
ancestry is non-writable by other users (apart from owner-protecting sticky
directories such as `/tmp`). Start the local plaintext UI, then open the exact
loopback URL it prints:

```sh
"$HOME/.local/wobbegong-local-prototype/bin/wobbegong-local" --port 0
```

Start the optional headless process in one terminal:

```sh
"$HOME/.local/wobbegong-local-prototype/bin/wobbegong-headless" serve
```

While it is running, discover its loopback URL from a second terminal:

```sh
"$HOME/.local/wobbegong-local-prototype/bin/wobbegong-headless" discover
```

Stop all Wobbegong processes before changing installed files. From the
extracted installer directory, remove only the dedicated program prefix with:

```sh
./uninstall.sh
```

The bounded uninstaller first moves a recognized program prefix into a private
removal quarantine and can resume after an interrupted deletion. It never
targets `/usr`; use the native package manager for native installs. Uninstall
deliberately leaves per-user plaintext state under
`$XDG_STATE_HOME/wobbegong` (or `~/.local/state/wobbegong`) untouched. The
uninstaller refuses an unrecognized prefix or any unexpected entry instead of
recursively deleting it.

## Native private package builds

Each command uses the native builder already installed on that distro. It does
not invoke `sudo`, access the network, or install its output.

Builder/runtime prerequisites are Python 3.10+ plus `dpkg-deb` on
Ubuntu/Debian, `rpmbuild` on Fedora, or `makepkg`, `fakeroot`, `bsdtar`, and
`zstd` on Arch. Typical administrator setup commands on a disposable builder
are `apt-get install python3 dpkg`, `dnf install python3 rpm-build`, or
`pacman -S python base-devel`; review the distro transaction before accepting
it. The Wobbegong builder itself never runs those commands.

Ubuntu/Debian:

```sh
python3 packaging/wobbegong-local-linux/build.py deb
sudo apt-get install ./target/wobbegong-local-prototype/deb/wobbegong-local-prototype_0.1.0-1_all.deb
```

Fedora/RPM:

```sh
python3 packaging/wobbegong-local-linux/build.py rpm
sudo dnf install ./target/wobbegong-local-prototype/rpm/wobbegong-local-prototype-0.1.0-1.noarch.rpm
```

Arch:

```sh
python3 packaging/wobbegong-local-linux/build.py arch
sudo pacman -U ./target/wobbegong-local-prototype/arch/wobbegong-local-prototype-0.1.0-1-any.pkg.tar.zst
```

Stop Wobbegong processes first. Remove native installs with the matching
package manager; all three commands preserve per-user plaintext state:

```sh
# Ubuntu/Debian
sudo apt-get remove wobbegong-local-prototype

# Fedora
sudo dnf remove wobbegong-local-prototype

# Arch
sudo pacman -R wobbegong-local-prototype
```

Those administrator commands are examples for a disposable private test host;
review the artifact first. Each direct native build mode rejects an oversized,
linked, structurally changed, privileged, or hook-bearing result before it
prints the artifact path. Native packages depend on Python 3.10 or newer and
install no service, desktop entry, autostart item, updater configuration,
maintainer script, user, `/etc` file, or writable system state. They install
regular `/usr/bin` wrappers that invoke `/usr/bin/python3 -I -B` and the fixed
payload under `/usr/lib/wobbegong-local-prototype`.

When Python is available only on the machine creating the inputs, generate all
bounded native inputs once:

```sh
python3 packaging/wobbegong-local-linux/build.py prepare
```

`BUILD_COMMANDS.txt` in the fresh output directory gives the three native,
non-installing build commands. This is useful for clean builders that do not
contain a repository checkout. It is not an update or release channel.

## Verify

Run the structural and adversarial suite from the repository root:

```sh
PYTHONDONTWRITEBYTECODE=1 \
  python3 packaging/wobbegong-local-linux/test_packaging.py -v
```

After an install, run the application-level smoke test as the unprivileged user
who will own the state:

```sh
python3 -I -B packaging/wobbegong-local-linux/verify_installed.py --prefix /usr
```

For the portable default, use:

```sh
python3 -I -B verify_installed.py \
  --prefix "$HOME/.local/wobbegong-local-prototype"
```

The smoke test validates only package-owned paths when `/usr` is supplied, so
normal unrelated system symlinks are outside its scope. It uses private
temporary state, checks both launchers under a hostile Python environment,
proves the listener is exactly `127.0.0.1` with no IPv6 listener, checks
the bundled UI and API capability boundary, restarts durable plaintext state,
exercises headless discovery and duplicate-instance refusal, and confirms that
update activation remains closed. It opens no external network connection.

These checks do not establish a displayed browser/GUI or accessibility result,
E2EE, remote delivery, signed/reproducible packages, public redistribution,
upgrade/rollback support, a separate-kernel result, or general distro support.
