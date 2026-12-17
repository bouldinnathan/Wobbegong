# A-05 Linux package candidate

**Bounded result, December 5, 2026.** This is a local, privately signed test
candidate and guest qualification record. It is not an invitation or an owner
decision to distribute an Alpha build.

## Exact candidate

- Source commit: `0feedecc80e222e35209140256d28c80da69ea8a`.
- The x86-64 Linux build used Rust 1.91.0 from `rust-toolchain.toml`.
  Both archives report minimum glibc 2.39 and `experimental_remote=false`.
- Local output: `target/a05-paired-candidate-0feedec/`. Its single
  `wobbegong-packages.v1.json` names both archives and both CycloneDX
  inventories. The detached signature uses the private-test-package OpenSSH
  namespace and a dedicated local Ed25519 test publisher key kept outside Git.
  Independently pin the public key with fingerprint
  `SHA256:rfMEvB9Cu5JeQzcxiY3FGeykdws3Kk5P+XyMObOR9Og` before any later
  authorized tester install.

| Signed-manifest entry | SHA-256 |
| --- | --- |
| `wobbegong-secure-private-0feedecc80e2-linux-x86_64.tar.gz` | `c61f48c5e87a9fbc49172f0c6ebe5517b6114981fba02c80ca57cd32e35be985` |
| Ordinary archive `.cdx.json` | `22aeb4583089c80dacda7a63b9e10f54f1c7caa2a64597e122558e0ec00d8a2d` |
| `wobbegong-native-profile-private-0feedecc80e2-linux-x86_64.tar.gz` | `8f4c1fb6e32def1e139c37f9d11347b98d145108964cde501223d8826283a11d` |
| Native archive `.cdx.json` | `e9461667fa113baa6a78378609c373384e49802e05931d2febea1aa5d3ebcf43` |

The manifest SHA-256 is
`70f7e8e81f3a0c1ac2213477f3212b7959dec395b13cfc7c26027aa35de0a90a`;
its detached signature SHA-256 is
`de4670ffff7c4358d6f55f2b740b65a80135b5bdf28eab562858973314aa23de`.

## Checks that passed

- The local package verifier authenticated the signature and exact commit for
  both archives and both inventories. Both extracted archive smokes passed;
  the signed installer installed and removed both profiles in isolated
  prefixes while preserving a separate vault marker.
- The local progress/review, UI, package-manifest, native-package, Rust package,
  and formatting gates passed. The A-04 fail-closed vault discovery tests were
  updated to expect refusal before graphical browser binding.
- Disposable Arch Linux and Ubuntu guests received the same signed files
  and public key. Each verified all four manifest
  entries, installed the ordinary archive, paired the browser, created and
  reopened a vault, reinstalled the headless client, and removed programs
  without removing vault data.
- On both guests, the signed desktop launcher searched a parent directory,
  selected the complete vault, remembered it, and reopened without prompting.
  The packaged launcher ran unmodified; a deterministic Zenity dialog shim
  supplied picker responses because no active display session was available.
  An Arch UI runtime check passed compact invite preview, full-value clipboard
  copy, manual-copy fallback, and safety-code behavior. The checked UI assets
  matched the installed launcher bytes on both guests.
- On both guests, the signed user-service install started against that vault,
  unlocked it, restarted locked, unlocked the same account again, and paired a
  fresh browser. The separate signed native archive installed all eight
  checksum-matching programs and included the three recovery user-unit
  templates. Removing the native and ordinary programs preserved the vault
  database and salt byte for byte. The six existing A-03 evidence files on
  each guest still matched their pre-test SHA-256 baselines.
- Task fixtures, synthetic credentials, test services, and program prefixes
  were removed on both guests. The SHA-256 digests for the Arch and Ubuntu
  test summaries are
  `eea3b619ac2da567a7dd6599a31d89443d95c6525f88185edac1591730e8bf91`
  and `36c568b19bcabdc4f51468a5c5a57078811318b3ec99d258152267dd59c73d89`.

## Limits and next decisions

- This result covers the x86-64 guests above and the ARM64 guest below.
  Native recovery uses a separate device-bound profile and manually pinned
  private QUIC path. The ordinary WBG0 build uses loopback under the
  [A-04 boundary](ALPHA_SECURITY_BOUNDARIES.md).
  Live native recovery was qualified in A-03 and was not repeated for this
  packaging change.
- The local signed test key has not been admitted as an owner-approved human
  publisher key. No tester permission form or exact-build owner decision has
  been executed. A-06 owns the exact-build review and invitations.
- On December 6, 2026, the owner accepted the signed local and guest
  qualification to close A-05. The hosted retry stopped before allocating a
  runner because of billing.
  [GitHub Actions retry](https://github.com/bouldinnathan/Wobbegong/actions/runs/47503460347/job/145872002614)

## ARM64 paired archives

The ordinary and native Linux archives and their CycloneDX inventories
were built from
`0feedecc80e222e35209140256d28c80da69ea8a` with Rust 1.91.0 on a
disposable Ubuntu ARM64 guest. Both archives declare glibc 2.39 as their
minimum and have `experimental_remote=false`.

The paired manifest and signature are in `target/a05-arm64-paired-0feedec/`.
The verifier authenticated both archives and inventories against the same
commit and publisher pin on the publishing machine and on the guest.

| Signed-manifest entry | SHA-256 |
| --- | --- |
| Ordinary archive | `4f7f137bb184e777cbb2ba71f24a8528810b6ee302a3077915f8a9c5af11fc48` |
| Ordinary archive `.cdx.json` | `b608c4ccf0a07a154863c9b20bd33dc59d494e3c6633b7839d73708d74c0cf60` |
| Native archive | `6a721ddefc71ae4ed9ef64aa044053d0dd76a1b7a698b1997d3d14b7d5ea0cb1` |
| Native archive `.cdx.json` | `33668704d6e1cb55c468721bd2ec0171ec0f5c97324b6e86feaef241275fc123` |
| Paired manifest | `0c83f0ac54147db2de72af956f161fef302be3ffaf0f6ab94be9b396fd937dce` |
| Detached signature | `29a9d994c2dfaa1dc0b247b28f0c65a69610d0a103a64cc89e83fbc35b2a4299` |

The paired ordinary archive and inventory matched the bytes previously
qualified under the ordinary-only manifest. The ordinary package passed
desktop startup and browser pairing,
first-run vault discovery and remembered reopen, headless reinstall,
standalone vault reopen, and systemd user-service install, restart, and
same-account unlock. Uninstall preserved the vault and salt byte for byte.
The graphical picker used a deterministic Zenity shim. The ARM64 glibc
loader emitted an unnamed first row that the original runtime-report parser
rejected. The corrected parser collected the report for all three packaged
programs with the original archive bytes. The native package passed install,
reinstall, all eight program checksums, shared-library resolution, recovery
CLI startup, and removal with the separate vault marker preserved.

Synthetic credentials, the test vault, and the user service were removed.
The private test records include separate reports for both ARM64 archives.
