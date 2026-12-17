# ADR 0017: Private testing and deferred public licensing

- Status: accepted
- Date: 2026-10-18
- Decision authority: interim repository owner
- Scope: interim licensing and artifact-sharing policy for private pre-alpha tests
- Related: [license policy](../../LICENSE_POLICY.md),
  [governance](../../GOVERNANCE.md), and [ADR 0013](0013-linux-desktop-client-and-ffi-strategy.md)

## Context

The owner wants a useful build for a small invited group before considering
public distribution. Company use and commercialization require the owner's
separate permission at this stage. The owner wants to retain the option to grant
exceptions, choose different public terms, or hand maintenance over in the future.

The owner accepted staged private testing in the 2026-10-18 discussion. This
records that approval; it does not infer a final license from the workspace's
mixed or absent manifest declarations. Ownership and provenance still need to
be established for the material in any artifact being shared.

## Decision

1. Keep the repository and development artifacts private. Invite individuals
   explicitly for personal, noncommercial evaluation.
2. Complete the [private-testing permission form](../../licensing/PRIVATE_TESTING.md)
   before a human-test handoff: identify the tester, exact artifact, covered
   owner-controlled material, applicable dependency terms, and acceptance.
   Pseudonymous invitations are sufficient; legal names and identity documents
   are not required. Product account-key verification is a separate operation.
3. This policy grants no commercial use, company deployment, resale, public
   redistribution, or authority to invite further testers. The owner may grant
   a separate written exception but has no obligation to negotiate or sell one.
4. Preserve existing rights and third-party terms. Review dependency compatibility,
   notices, source availability and offers before sharing each combined artifact.
   The restricted permission cannot override an existing copyleft grant or reduce
   independently held rights. An incompatible artifact cannot use this route.
5. Defer the final public license, contribution agreement, and trademark policy.
   No automatic timed conversion to another license is promised. Any future
   change requires a recorded decision and rights sufficient for the affected
   material; previously granted rights remain governed by their original terms.
6. Keep implementation, private-test admission, production activation, and public
   distribution as separate decisions. Existing disposable-guest authority,
   plaintext loopback isolation, sealed-only carriers, reviewed endpoint/path
   encryption requirements, and production gates remain in force.

## Alternatives considered

- Immediate public copyleft release: defers the owner's desired decision about
  commercial access and requires unresolved compatibility and release evidence.
- Public noncommercial source availability: may fit a later stage, but its
  commercial boundaries, source-sharing obligations and compatibility need review.
- Automatic future conversion: commits permissions on a schedule before the owner
  knows the resources or maintenance arrangements that will be available.
- Repository access without written scope: leaves tester permissions unclear and
  does not establish the rights needed to distribute dependencies.

## Consequences and verification

An accepted interim policy now exists. The form remains unexecuted until an actual
tester/artifact record is complete. No recipient or binary is admitted by this ADR.
Public-license and release evidence stays open, and all machine promotion gates
remain unchanged. No runtime restriction, identity check, license server, tracking,
or software expiry mechanism is added.

Record any future contribution rights explicitly before integration; receiving a
patch does not transfer copyright or imply permission to relicense it. A license
provides legal permissions and obligations, not a technical guarantee against misuse.

Verification for this documentation change consists of local link/ADR checks,
the existing license-inventory validator, and unchanged promotion-ledger checks.
It is not independent legal review or product-security acceptance.

## Moratoria

The crypto-economic and workload-safety moratoria remain active and independent.
Neither licensing permission nor a private invitation lifts either one.

## Reference material

- [GitHub's explanation of absent licenses and private permissions](https://choosealicense.com/no-permission/)
- [GNU licensing FAQ on rights holders and multiple licenses](https://www.gnu.org/licenses/gpl-faq.en.html#DeveloperViolate)
- [Open Source Definition](https://opensource.org/osd): commercial restrictions
  do not constitute standard open-source terms.
