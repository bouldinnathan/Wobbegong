# Install the private native Linux profile tools

This archive contains the eight opt-in native profile and device recovery
programs. Its `build.json` records the full source commit, architecture, and
private recovery QUIC feature. The CycloneDX inventory beside the archive
records its files and external loader imports. This archive does not contain
the ordinary WBG0 desktop launcher, daemon, or CLI.

Install the ordinary WBG0 archive first if this machine also needs it. The
ordinary programs use `$HOME/.local/wobbegong-secure-private`; these tools use
`$HOME/.local/wobbegong-native-recovery`. Their vaults and keyring entries are
separate. Neither installer selects or converts an account vault.

For a signed download, use the repository's package verifier with
`--install-native-profile`. It verifies the signed manifest and archive against
the independently approved full commit before installing the native programs.
The adjacent inventory has its own signed checksum in the manifest; pass the
`.cdx.json` file to the verifier separately to check it.
See the [signed download
instructions](https://github.com/bouldinnathan/Wobbegong/blob/dev/DEVELOPMENT.md#verify-a-privately-distributed-test-package).

For an archive built from a trusted checkout, extract it and run this from the
archive's root directory:

```sh
./install.sh --native-profile-tools
```

The installer verifies one checksum per program and checks that the three
standalone entry points start on this host. It atomically replaces only the
program directory on reinstall. Run the same command from a newer approved
archive to update. To remove the eight programs, stop their processes and any
enabled revocation services, then run:

```sh
./install.sh --native-profile-tools --uninstall
```

Profiles, vaults, and pending recovery notices are stored outside the program
directory and remain after removal. Set `WBG_NATIVE_RECOVERY_PREFIX` to an
absolute path if a separate program location is required. The bundled systemd
unit templates use the default path and need explicit adjustment for a custom
prefix.

The host must provide compatible GTK 4.14+ libraries, a Wayland desktop for
the graphical tools, and a working Secret Service user keyring. The native
libraries and minimum glibc version required by this exact build are listed in
the adjacent CycloneDX inventory and `build.json`. The installer also needs
`sha256sum`, `flock`, `timeout`, and Python 3. The bundled SQLCipher backend is
part of the Rust build.

The archive includes the receiver service, retry service, and retry timer
templates at its root. After configuring a native profile and route, follow
the [private recovery service guide](https://github.com/bouldinnathan/Wobbegong/blob/dev/docs/NATIVE_DEVICE_RECOVERY.md#run-the-paired-recovery-path-as-a-linux-user-service).
In that guide's unit-copy loop, use the extracted archive root as the source:

```sh
for unit in wobbegong-revocation-receiver@.service \
            wobbegong-revocation-retry@.service \
            wobbegong-revocation-retry@.timer; do
  install -D -m 0644 "$unit" "$(systemd-path user-configuration)/systemd/user/$unit"
done
systemctl --user daemon-reload
```

These units are not enabled by installing the programs. The route and profile
configuration must be created before a receiver or timer is enabled.

The full [native device recovery guide](https://github.com/bouldinnathan/Wobbegong/blob/dev/docs/NATIVE_DEVICE_RECOVERY.md)
describes profile setup, authorized renderer hashes, the recovery ceremony,
and private revocation delivery. The ordinary browser account remains a WBG0
vault; the native profile uses its own device-bound vault.
