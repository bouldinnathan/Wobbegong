# Linux desktop license/source-evidence inventory

[`inventory.v1.json`](inventory.v1.json) is a bounded, machine-readable
snapshot of the ADR-0013 experimental Linux desktop/reference-client slice. It
records source evidence and the license state actually declared or absent in
this repository. It does not select a project license, decide compatibility,
verify full license texts, act as an SBOM, or authorize use or distribution.

The 80 records cover:

- six Linux artifacts: the Rust API and standard-I/O host, framework-neutral
  fixture, Python/GTK shell, C++/Qt/QML pre-probe, and internal staging fixture;
- the 18 exact registry packages in the locked Rust host closure and nine
  observed system/runtime requirements;
- all 38 Rust workspace package manifests; and
- nine explicitly unresolved policy gaps, including the root, client,
  specification/schema/test-vector, asset/branding, contribution, outbound,
  third-party-notice, trademark/conformance, and staging-distribution policy.

The lockfile closure includes target-conditional packages; these records do
not assert that every package is linked into a Linux executable.

`declared_in_manifest` means only that the cited repository manifest contains
the recorded expression. `declared_in_external_metadata` means the expression
was transcribed from inspected external package-manifest metadata for the
locked identity; those strings and locators are observations, not verified
authoritative texts or compatibility findings. `unknown_in_repository` means
this inventory found no repository declaration for that item. It does not mean
the underlying project or system component lacks a license.

Every artifact inventoried for that ADR-0013 slice remains non-installable,
unsigned, non-public, and unauthorized for distribution here. In particular,
`linux-spike-staging` remains an ephemeral internal test fixture, not a
distributable package. Both independent moratoria remain active. This inventory
performs no later-platform work and cannot lift a moratorium or a release
blocker.

The standalone `clients/wobbegong-local` plaintext prototype and its private
installer fixtures are outside this 80-record reference-client inventory. They
remain separately blocked from public distribution by `LICENSE_POLICY.md` and
their package status manifest; their existence does not make this inventory a
complete SBOM or advance the ADR-0013 packaging gate.

The dependency-free validator operates offline. It rejects duplicate keys,
noncanonical or oversized JSON, unsafe/symlink evidence paths, unknown fields,
missing policy gaps, distribution-state laundering, moratorium drift, Cargo
manifest/license/publication drift, Cargo.lock closure/source/checksum drift,
and system-observation drift. It never invokes Cargo, a package manager, or the
network:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 \
  scripts/validate_linux_desktop_license_inventory.py \
  licensing/linux-desktop/inventory.v1.json
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest \
  scripts/test_linux_desktop_license_inventory.py -v
```

Passing those checks establishes only that this bounded snapshot agrees with
its cited repository facts. The unresolved decisions and public-release
blockers remain canonical in [`LICENSE_POLICY.md`](../../LICENSE_POLICY.md).
