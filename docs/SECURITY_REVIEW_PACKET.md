# Prepare a source packet for independent review

Use the [Alpha delivery plan](PRIVATE_ALPHA_PLAN.md) to scope the endpoint and
relay path review for the invited build. The production transition requires a
broader independent review of the exact source and artifacts the owner intends
to release.

The [source list](security-review/source-files.v1.json) includes the encrypted
daemon, its desktop and headless entry points, the embedded browser UI, the
vault, cryptography, DHT, wire and carrier crates, and packaging code for
the Linux, Windows, and internal Android builds. It includes the CLI archive
readers and their synthetic fixtures. The creator checks the tracked client,
carrier, and packaging trees against the exact source list before writing a
packet. When adding a source, review its contents and add its exact path to the
list. Review dependency and artifact provenance from the pinned checkout and
the package's dependency inventory.

From a clean Linux checkout at the candidate commit, create and verify a packet
in a fresh private directory. The verifier prints the snapshot SHA-256 and
reports the review status as `UNREVIEWED`.

```sh
(
  set -eu
  test -z "$(git status --porcelain)"
  wbg_review_dir=$(mktemp -d /tmp/wbg-review.XXXXXXXX)
  python3 -B scripts/security_review_packet.py create --output "$wbg_review_dir/packet"
  python3 -B scripts/security_review_packet.py verify --packet "$wbg_review_dir/packet"
  printf 'Review packet is at %s\n' "$wbg_review_dir/packet"
)
```

Give the reviewer the expected full Git commit, snapshot SHA-256, and identity
of the separately verified artifact through an authenticated channel. The
reviewer uses a trusted checkout of this verifier and sets
`WBG_REVIEW_COMMIT` and `WBG_REVIEW_SNAPSHOT` to the independently supplied
values. Set `WBG_REVIEW_PACKET` to the local packet directory, then run:

```sh
python3 -B scripts/security_review_packet.py verify \
  --packet "${WBG_REVIEW_PACKET:?Set the local packet directory}" \
  --expected-commit "${WBG_REVIEW_COMMIT:?Set the expected Git commit}" \
  --expected-snapshot "${WBG_REVIEW_SNAPSHOT:?Set the expected snapshot SHA-256}"
```

Pinned verification requires both values and a clean checkout snapshot.

On Linux with Python 3.11 or newer, verify the source and a signed candidate
together from the trusted checkout. Place the package, its `.cdx.json`
inventory, the manifest, and the detached signature together. Set
`WBG_REVIEW_ARTIFACT` to the package file and `WBG_REVIEW_PUBLISHER_KEY` to
the independently obtained publisher public key.

```sh
python3 -B scripts/package_manifest.py \
  "${WBG_REVIEW_ARTIFACT:?Set the local package file}" \
  --public-key "${WBG_REVIEW_PUBLISHER_KEY:?Set the pinned publisher key file}" \
  --commit "${WBG_REVIEW_COMMIT:?Set the expected Git commit}" \
  --review-packet "${WBG_REVIEW_PACKET:?Set the local packet directory}" \
  --review-snapshot "${WBG_REVIEW_SNAPSHOT:?Set the expected snapshot SHA-256}"
```

The command checks all three against the pinned commit. It verifies the
package and inventory bytes against the publisher's signed manifest and
checks that the inventory identifies that exact package. It reads the
package as data and prints the three digests with `REVIEW_STATUS=UNREVIEWED`.

For Alpha, examine account identity, invitations, DM ratchets and receipts,
sealed envelopes and relay paths, local vault and IPC authorization, and
discovery metadata. Check which remote endpoints and bindings the exact build
permits. For production, also review recovery, group membership and revocation,
updates, deletion, storage and resource limits for the promoted features.
Record the reviewer, candidate, environment, findings, fixes, residual limits,
and owner decision in the relevant transition summary.
