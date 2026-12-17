# A-06 private Alpha transition review

**December 13, 2026. A-06 closed by owner decision.** The signed Linux x86-64
candidate at `ce44115e1fd433f1fe2efbce31c84d665fed8969` passed bounded pinned
cross-host messaging, negative security boundary checks, local install/removal
smoke checks, and third-party notice bundling. On December 13, 2026, the owner
closed A-06 for this candidate with publisher pin
`SHA256:rfMEvB9Cu5JeQzcxiY3FGeykdws3Kk5P+XyMObOR9Og`. External pre-handoff
records (`bit-loop` contributor rights, embedded UI GIF provenance, and
per-tester `licensing/PRIVATE_TESTING.md` v1 acceptance) remain tracked outside
the repository before delivering binaries to invited testers. `main` remains
untouched.

On December 16, 2026, the owner confirmed distribution rights for the
`bit-loop` contributions and bundled GIFs in the separate public Linux 0.1.0
binary release. [Binary release policy](../LICENSE_POLICY.md)

## Exact candidate

- Source commit: `ce44115e1fd433f1fe2efbce31c84d665fed8969` (built on Linux
  x86-64 with Rust 1.91.0; `elf_glibc_minimum: 2.39`, `experimental_remote: false`).
  The ordinary package sets `pinned_remote_relays: true` and
  `embedded_source_commit: true`. The native profile package sets
  `native_profile_tools: true` and `private_recovery_quic: true`.
- Local signed output: `target/a06-pinned-candidate-ce44115/`.
- Publisher pin (owner-selected Ed25519 key):
  `SHA256:rfMEvB9Cu5JeQzcxiY3FGeykdws3Kk5P+XyMObOR9Og`.
- Manifest SHA-256:
  `57a82849c62e63b44ad82925e07ef97089a4273689737520d097c5cd6fac7271`.
- Detached signature SHA-256:
  `9eb817dcb18c9f768d46c404d5cb1140e574b1f0bc98111915d209b7508022c7`.

| Signed-manifest entry | SHA-256 |
| --- | --- |
| `wobbegong-secure-private-ce44115e1fd4-linux-x86_64.tar.gz` | `d026997c91e5ad8821f8b8491140876ee8153ff4d09b2bfeee056f697612d1c2` |
| Ordinary archive `.cdx.json` | `c5ce0bf83ab40851637f02b69a1126bf13092b6bfc7f41a23254e2931d4e14be` |
| `wobbegong-native-profile-private-ce44115e1fd4-linux-x86_64.tar.gz` | `bc2cd084b9b649df031b75d5f61b05a35829a6e369e1df1d0344a784ff59f0e4` |
| Native archive `.cdx.json` | `8520571a64c4f877d72f926f49ab2a2dd9dc9d91b152989fb2ece566d105e96a` |

`scripts/package_manifest.py` authenticated all four signed entries against the
publisher pin and commit `ce44115e1fd433f1fe2efbce31c84d665fed8969`. Local
`scripts/smoke_desktop_package.py` and `scripts/smoke_native_profile_package.py`
passed install, reinstall, build-identity, vault-preserving removal, and
`THIRD_PARTY_NOTICES.txt` checks. This supersedes the earlier loopback-only
`0feedecc80e222e35209140256d28c80da69ea8a` draft.

## Pinned cross-host verification

Disposable x86-64 guests running Manjaro and Ubuntu each independently
verified the signed manifest, ordinary x86-64 archive, CycloneDX inventory,
embedded `SHA256SUMS`, `THIRD_PARTY_NOTICES.txt`, `build.json`, and
`wbgd --version` (`ce44115e1fd4`). The commands below use a documentation
address for the relay.

- **Permitted cross-host configuration:**
  - Relay (Manjaro):
    `wbgd --relay --allow-pinned-remote-relays --listen-addr 192.0.2.10:19410`
    (publishes pinned `relay_peer_spec` `192.0.2.10:19410#<HOP_KEY>`).
  - Clients (Manjaro and Ubuntu):
    `wbgd --allow-pinned-remote-relays --bootstrap-relay 192.0.2.10:19410#<HOP_KEY>`.
  - Local IPC and browser UI stayed strictly on `127.0.0.1`; public handle
    publication remained off by default.
- **Negative boundaries verified cross-host from Ubuntu:**
  - Default mode (without `--allow-pinned-remote-relays`) refused non-loopback
    `--listen-addr` and refused non-loopback `--bootstrap-relay` even with a
    `#KEY` pin.
  - Pinned mode refused bare/TOFU `--bootstrap-relay 192.0.2.10:19410` at
    startup, refused `--ipc-addr 0.0.0.0:18420`, and at runtime refused a
    wrong-key pin (`relay_key_mismatch`) and bare/TOFU connect
    (`403 remote_transport_disabled`).
- **End-to-end cross-host messaging verified:**
  - Independent accounts created (Manjaro: 8.3 s; Ubuntu: 13.4 s) and connected
    to the pinned relay across hosts.
  - Cross-host contact invite accepted; both 60-digit safety codes matched and
    were verified on both hosts.
  - Bidirectional encrypted DMs delivered (`manjaro -> ubuntu` and
    `ubuntu -> manjaro`) with authenticated `ReadByRecipient` receipts confirmed
    on both senders.
  - Offline delivery and restart: Ubuntu `wbgd` stopped; Manjaro queued an
    encrypted DM; restarted Ubuntu began locked, unlocked the same account,
    reconnected to the pinned relay on Manjaro, received and read the offline
    DM, and Manjaro confirmed the authenticated `ReadByRecipient` receipt.
- **Cleanup:** All test `wbgd` processes were stopped and test directories
  removed on both guests. [Alpha network boundaries](ALPHA_SECURITY_BOUNDARIES.md)

## Supported tester environments and limitations

- **Targeted private Alpha environment:** Linux x86-64 portable archive
  (`wobbegong-secure-private-ce44115e1fd4-linux-x86_64.tar.gz`) on glibc 2.39 or
  newer. Qualification covered Manjaro, Ubuntu, and Arch Linux.
  Optional `zenity` provides the graphical vault picker.
  The separate native profile archive
  (`wobbegong-native-profile-private-ce44115e1fd4-linux-x86_64.tar.gz`) is an
  opt-in recovery/revocation package requiring host GTK4/GLib and PAM libraries.
- **Not admitted in this handoff:** Linux ARM64 `.tar.gz` (optional/not rebuilt
  for `ce44115`), Debian `.deb`, Arch `.pkg.tar.zst`, Windows x86-64 `.zip` (no
  native Windows runtime or custom-path ACL qualification), and Android `.apk`
  (debug-signed internal build; GrapheneOS physical testing pending).
- **Install, removal, and recovery evidence:** Local `ce44115` smoke tests and
  [A-05 guest qualification](ALPHA_PACKAGE_CANDIDATE.md) verified signed
  install, headless reinstall, systemd user-service startup, vault-preserving
  removal, and vault reopen. Live native device recovery and lost-device
  revocation were qualified in A-03 at `9129f7a` on disposable Arch and Ubuntu
  and were not re-run live on `ce44115`. Ordinary `wobbegong-secure-private`
  binaries do not include device recovery.
- **Known tester limitations:**
  - Trusted single-user Linux desktop only: HTTP session cookies are host-scoped
    on `127.0.0.1` and not port-isolated, excluding shared hosts.
  - No automatic or verified update activation; reinstall requires manual
    verification of a newly signed package.
  - Fresh device-bound Alpha accounts only; no legacy WBG0 migration.
  - No guaranteed two-hop privacy floor (two-relay paths can fall back to the
    recipient's entry relay); relays can observe network addresses, timing, and
    packet sizes.
  - Public `user@domain` handle publication is off by default and non-retractable
    from remote relays if enabled.
  - Media, Spaces/communities, calls, and screen sharing are not Alpha promises.
  - A-05 graphical vault-picker checks used a deterministic Zenity shim without
    a live physical Wayland/X11 session.
  - Both active moratoria (crypto-economic and workload-safety) remain in force.

## Artifact rights and dependency compatibility

- **Dependency compatibility:** Audited all components in both `ce44115`
  CycloneDX inventories (231 ordinary components, 220 with standard CycloneDX
  `licenses`; 249 native components, 226 with standard CycloneDX `licenses`).
  Zero GPL, AGPL, or LGPL crates are statically linked; none of the workspace's
  `AGPL-3.0-or-later` crates are linked into either archive.
- **Third-party notices bundled:** Both archives ship deterministic
  `THIRD_PARTY_NOTICES.txt` (ordinary: 643,084 bytes; native: 573,068 bytes; no
  host path leakage) with verbatim copyright, `LICENSE`, and `NOTICE` texts for
  all statically linked permissive crates (`MIT`, `Apache-2.0`, `BSD-2/3-Clause`
  including `sqlcipher-src`, `ISC` including `ring`/`rustls-webpki`/`untrusted`,
  `Unicode-3.0`, `CDLA-Permissive-2.0`, etc.) and host dynamic-library notices.
- **Native profile copyleft and modification notices:** The native archive's
  `THIRD_PARTY_NOTICES.txt` includes the MPL-2.0 §3.2/§3.3 source-availability
  notice for `pam-client2 0.5.5` (preserving recipients' MPL-2.0 rights per
  `licensing/PRIVATE_TESTING.md` §4) and the Apache-2.0 §4(b) modification
  notice for locally patched `third_party/vodozemac-0.10.0` (citing
  `third_party/VODOZEMAC_PATCH.md`).
- **Open provenance items before distribution:**
  1. **Contributor rights (`bit-loop`):** Owner
     confirmed `bit-loop` is a separate contributor (17 commits in `ce44115`'s
     ancestry touching `wbg-daemon`, `wbg-dht`, `wbg-overlay`, `wbg-vault`, and
     `clients/wobbegong-secure/ui/*`). Obtain and retain recorded permission /
     rights covering those contributions before listing that code under "Covered
     material" in any private-testing record.
  2. **Embedded UI GIF assets:** Confirm owner authorship or record third-party
     license/notices (or remove and rebuild) for
     `clients/wobbegong-secure/ui/gif-{coffee,doggie,sprinting}.gif` (added in
     `7b4b68f`).

## Pre-handoff checklist (tracked outside the repository)

1. Retain recorded rights/permission for `bit-loop` contributor commits and
   provenance confirmation (or removal/rebuild) for
   `gif-{coffee,doggie,sprinting}.gif` before listing that material under
   "Covered material".
2. Record the scope, evaluation period, permitted pinned-relay configuration
   (`--allow-pinned-remote-relays` + `HOST:PORT#KEY`), and
   `licensing/PRIVATE_TESTING.md` Version 1 (2026-10-18) terms for commit
   `ce44115e1fd433f1fe2efbce31c84d665fed8969` and publisher pin
   `SHA256:rfMEvB9Cu5JeQzcxiY3FGeykdws3Kk5P+XyMObOR9Og`.
3. Complete a separate private permission record (retained outside the public
   repository) and obtain each tester's acceptance before delivering binaries.
   [Private-testing permission form](../licensing/PRIVATE_TESTING.md)
