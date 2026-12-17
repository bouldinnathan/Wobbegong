# Pinned vodozemac plaintext cleanup patch

Wobbegong selects a local vodozemac **0.10.0** source patch. Its algorithms,
public APIs, wire/pickle formats and production dependency features are unchanged.
This patch is unreviewed local code; upstream audit results do not approve it.
Production promotion remains disabled.

## Provenance and exact scope

The 52 build, test, documentation and license inputs in
[`vodozemac-0.10.0.provenance.json`](vodozemac-0.10.0.provenance.json) were extracted
from the cached [published 0.10.0 crate](https://crates.io/crates/vodozemac/0.10.0).
Its SHA-256 is
`b98bf83c0992966775b8012f194b07b44928996163e5a05b741b43891571ae5b`,
matching the pre-patch workspace lockfile. Upstream copyright notices and the
[Apache-2.0 license](vodozemac-0.10.0/LICENSE) are retained. Upstream CI/editor
configuration, maintainer documents, original manifest and lockfile are omitted;
the published normalized manifest and all its source/benchmark inputs are retained.
The repository lockfiles determine the selected dependency graph.

Forty-nine inputs remain byte-identical. Three functions differ:

- `utilities::unpickle` retains decrypted JSON inside `Zeroizing<Vec<u8>>` through
  deserialization, including the early JSON-error return. Previously explicit
  wiping followed successful deserialization only.
- `Cipher::decrypt` puts the existing zero-initialized output allocation under
  the same guard before CBC decryption/padding validation. The old cipher helper
  allocated this buffer and returned an error without wiping it on invalid padding.
  Success truncates and transfers the original allocation, without an extra copy.
- The Olm root-ratchet `kdf` guards its 64-byte HKDF output with
  `Box<Zeroizing<[u8; 64]>>`. Both callers copy the root and chain keys into
  their existing guarded owners; the intermediate output is now wiped on drop.
  This is the exact three-line backport of
  [upstream PR 446](https://github.com/matrix-org/vodozemac/pull/446), addressing
  [RUSTSEC-2026-0451](https://github.com/rustsec/advisory-db/blob/309392b18f6b17022f82c701f300433126901068/crates/vodozemac/RUSTSEC-2026-0451.md).
  Package identity remains 0.10.0; no advisory suppression or fabricated
  upstream version is used. Registry-only advisory scans can omit local path
  packages, so a clean scan alone would not establish this correction.

MAC verification still precedes pickle decryption. Keys, CBC/padding operations,
return types and error variants are unchanged. A successful raw `Cipher::decrypt`
still transfers plaintext ownership to its caller; `unpickle` immediately guards
that result. The serialization function is unchanged. Source inspection of
[upstream 0.11.1](https://github.com/matrix-org/vodozemac/blob/0.11.1/src/utilities/mod.rs)
also found the JSON-error ordering; upgrading is not a substitute for this fix.

## Verification and limits

`python3 scripts/validate_vodozemac_patch.py` checks the pinned provenance bytes,
all 52 exact input hashes, absence of additional vendor inputs, local patch
selection, unchanged production dependency features and fixture lock alignment.
It rejects symlinked inputs. Changing the patch requires reviewing and updating
the exact patched hashes and provenance commitment; the checker is an integrity
check, not an independent review or authorization to execute downloaded code.

The [isolated native probe](../testing/pickle_cleanup/README.md) compares the
published and patched builds at release optimization level 3 using a fixed public
marker in synthetic inputs.
It requires the original JSON and padding failures to reproduce, and requires
the patched failures, successful restorations, MAC/key/truncation refusals and
cross-build exchange to leave no complete marker in observed deallocations.

The separate `--root-ratchet` mode exercises the actual private HKDF function
using fixed public Curve25519 inputs. Only disposable fixture copies receive a
visibility wrapper. The original 0.10.0 function must expose its complete
64-byte public output at deallocation; the corrected function must not. Both
must produce the same output and reject a low-order remote key. A fixture-only
optimization barrier keeps this allocation observable; this does not establish
which allocations every production compiler retains. The production API and
both callers receive no diagnostic wrapper or barrier.

This is evidence about those exercised buffers and paths on Linux/glibc. It does
not prove erasure of all parser temporaries, serialization reallocations, register
copies, operating-system copies or allocator internals, and it is not independent
cryptographic interoperability. Native custody/desktop acceptance, aggregate
resource accounting, reconciliation and qualified security/release review remain
separate requirements.
