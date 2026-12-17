# Private-testing permission form

Version: 1, 2026-10-18. Implements the owner's accepted
[ADR 0017](../docs/adrs/0017-private-testing-and-deferred-public-licensing.md)
and [license policy](../LICENSE_POLICY.md).

**Unexecuted form.** This file alone grants no permission and admits no artifact
or tester. Complete a separate private record for each handoff. The actual artifact
must pass the applicable rights, compatibility, and test-admission checks first.
This is a limited evaluation permission, not a project-wide public license.

## Required private record

| Field | Required content |
| --- | --- |
| Owner authorization | Reference to the owner's explicit authorization for this tester, artifact and terms version |
| Tester | Individual's chosen alias and a private way to confirm that individual's acceptance; no legal name or identity document required |
| Purpose and period | Personal, noncommercial evaluation; the agreed test scope and end date or end condition |
| Artifact | Exact version, SHA-256 digest, and source snapshot; identify the source or binaries actually supplied |
| Covered material | Explicit list or manifest of material the owner has the rights to license under these terms |
| Existing and third-party rights | Applicable licenses, notices, source/offer obligations and the recorded compatibility review for the actual artifact |
| Test admission | Applicable security and environment checks, permitted test configuration and known limitations |
| Acceptance | Owner approval and tester acceptance of this version and the completed scope before delivery |

Retain actual recipient records outside the public repository. Do not put account
keys, credentials, invite capabilities, message content, or private connection
details in the record. Product invitations and cryptographic contact confirmation
do not replace the owner authorization or acceptance above.

## Evaluation terms

These terms apply only to the material identified as covered in the completed
record and only to rights the owner controls.

1. **Personal evaluation.** During the agreed period, the invited individual may
   install, run and copy the supplied covered material as reasonably needed for
   the agreed private tests. If source is supplied, the individual may inspect
   and privately modify that covered source for those tests.
2. **Limited sharing.** The individual may exchange the agreed test traffic with
   other owner-authorized testers. This permission does not allow distributing
   covered source or binaries outside the recorded scope, publishing a fork,
   transferring the invitation, or granting permission to additional people.
3. **Commercial and organizational use.** This grant excludes business use,
   deployment on behalf of a company or other organization, resale, paid hosting,
   and use in a commercial product or service. Such uses need separate written
   authorization. An individual's employment alone does not make their personal
   testing organizational use. No fee, renewal payment or automatic commercial
   permission arises from this form.
4. **Existing rights.** Existing licenses, statutory rights and separately granted
   permissions remain effective. Dependencies and material outside the covered
   list retain their own terms. This form cannot restrict redistribution,
   modification, source access or other rights independently granted for that
   material. If those rights make the restricted combined artifact incompatible,
   do not use this form to distribute it.
5. **Ownership and attribution.** Retain applicable copyright, licensing and
   provenance notices. No copyright transfer, sublicensing authority, trademark
   license or right to claim official project endorsement is granted.
6. **Feedback and changes.** Test observations may be provided privately to the
   owner. Sharing a patch does not assign its copyright or automatically permit
   its integration or relicensing; follow the [contribution policy](../CONTRIBUTING.md).
   Do not send real messages, content keys, credentials or other sensitive data
   as part of a report.
7. **End of evaluation.** When the recorded evaluation period ends, stop using
   and remove copies relying solely on this permission, unless the owner grants
   further permission. Independently granted rights and their obligations remain
   effective. This condition is not an account-deletion or remote-data-erasure
   instruction and adds no remote-disable, telemetry or license-server mechanism.
8. **Experimental scope.** The material is pre-alpha and supplied as is to the
   extent applicable law permits, without a support, availability or security
   warranty. Use test content within the admitted configuration. A private
   invitation grants no authority to bypass production gates, authentication,
   reviewed encryption requirements or either active moratorium.

## Before using the form

Check the exact owner-controlled scope, provenance and artifact dependencies;
review the actual permission record and applicable license texts before a human
handoff. A manifest label or `publish = false` does not establish compatibility.
No public or commercial distribution permission is created here. The final public
license and any later commercial exceptions require separate owner decisions.
