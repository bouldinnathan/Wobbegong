# Wobbegong community policy and later Discord migration

Owner interview began **2026-11-12**; the final policy readback was **confirmed on 2026-11-14**. This is the authoritative requirement record for Wobbegong community rules, bans, history observations, archives, erasure and later shared storage, including the Discord adapter. It replaces the earlier provisional Q36 snapshot and release-order baseline. Use [the tracker](PROJECT_TRACKER.md) for implementation state and evidence; owner confirmation and documentation do not demonstrate a working feature.

## Delivery order and scope

**Deliver the first usable native alpha/beta first:** A1's accounts and encrypted text DMs in disposable guests, then A2's admitted invited-human use and its required backup, recovery, security, privacy and licensing checks. Work required to clear those gates has the highest priority. Discord cloning/migration, shared or distributed storage, storage reciprocity, VPS contributions and rewards are later work, not prerequisites to that first native alpha/beta. Do not delay native text testing for a connector, donated-storage service or economic system.

The later Discord goal remains an ongoing shared copy of selected server/category/channel structure and obtainable text history, kept current while an eligible contributor supplies updates. A one-time migration alone does not satisfy that later goal. Start with the owner and personally known friends. Keep growth driven by use; no promotion or influencer-payment program is approved.

| Program | Required interpretation |
| --- | --- |
| Native A1/A2 | Keep the accepted [private-alpha plan](PRIVATE_ALPHA_PLAN.md) and security/admission gates. Community retention settings do not silently change native private-DM deletion, recovery or cryptographic contracts. |
| Native communities, A7 | These community rules apply to authorization, consent, moderation, retention and interfaces, rather than only to a future Discord importer. Group-cryptography review remains required. |
| Later Discord beta, DBETA | Selective ongoing imports exclude Discord DMs/private group chats. Each viewer proves their own source eligibility; another eligible contributor can supply data. A permitted continuous member-side source remains unproven. |
| Later shared capacity, P8/STEP-25/STEP-26 | Honor the storage and VPS decisions below before enabling these services. Existing local fixtures are not a deployed provider network. |
| Economics, P9 | Tokens, staking, slashing, payouts, influencer compensation and valuable-resource pilots remain deferred; existing moratoria remain. The resource-accounting principle does not approve proposed ADR formulas or financial mechanisms. |

Use capitalized Wobbegong as the active project directory; the lowercase interview folder is historical. This document records agreed policy, technical uncertainties and deferred parameters separately. Do not maintain a conflicting policy copy in another plan or agent handoff.

## Rules and affirmative agreement

- Show **all applicable community rules before entry** and make them viewable at any time afterward, including the accepted version and change history.
- Rules include access, posting, archive visibility, automatic preservation on banning, deletion windows, retention, and any later storage obligations or grace periods. Describe their real limits before agreement.
- Changes require fresh affirmative agreement. A user chooses whether a change applies to older posts; no silent retroactivity or inference from continued use.
- Provide export, account/data-management, deletion and exit controls **before accepting new terms**. Existing data remains governed by the prior agreement while the user makes that choice, subject to required erasure. Such controls do not bypass a ban or reveal channel content the user may no longer read.
- Keep community policy version/consent records separate from infrastructure permissions and from native private-DM rules. Hosting a server does not make its operator a moderator or content owner.

Exact operational durations and archive triggers must be specified and disclosed before enabling them. The policy decisions below are confirmed; leaving a deployment parameter open does not reopen the decisions or permit a hidden default.

## Current access, bans and administrator authority

Current reader authorization, historical observations and storage possession are different checks. Enforce them in the data model, APIs, storage and interfaces; hiding a view alone is insufficient.

| Situation | Confirmed behavior |
| --- | --- |
| Alice is banned from a server/channel | Revoke read and post access to that place, **including all old history**. Stop delivery, retrieval and backfill, even for messages created before the ban. |
| Alice already received a snapshot | Cooperating clients remove her cached channel history when they learn of the ban. The earlier proposal to retain an accessible personal snapshot is superseded. |
| Current source access cannot be checked | Pause further delivery until it is verified. Do not invent an exact revocation time or treat an outage as proof of misconduct. |
| Alice made valid observations while eligible | An ordinary moderation ban does not invalidate those reports. Keeping an eligible historical report does not let Alice read the channel afterward. |
| Fabrication or key compromise is established | Review, quarantine and re-evaluate affected reports using attributable evidence and their observation-time eligibility. A ban or minority vote alone is insufficient. |
| A server administrator removes Bob's posts | The administrator can de-list them and request deletion on nodes they own or that explicitly delegated the relevant limited authority. They cannot erase arbitrary third-party disks or act as Bob. |

A place-specific ban applies to that place. Repeated bans can prompt spam/abuse review, but automatic network-wide punishment is not agreed. Archive modes and storage roles must never bypass original channel permissions or bans.

Bob controls his own disk and can stop hosting a community's data. This is **storage withdrawal**, not authority to erase other authors' copies across the network. His authenticated requests about his own authored content follow the retention and erasure rules below. Likewise, a moderator's de-listing action alone does not authorize global content erasure.

An offline client cannot learn a ban immediately, and independent or hostile recipients can retain copies. State those limits honestly; the cooperating app must still revoke access and clean its managed caches when informed. Account/deletion controls may remain usable without re-exposing banned channel history.

## Historical observations, versions and disputes

### Native messages and imported history

Use the native protocol's reviewed authentication and device/group authority for native messages. Do not require a network vote to authenticate every native message or describe every native DM as publicly signed evidence.

Imported Discord history requires trust in observations. A signed witness report establishes who made that report and whether it changed; it is not the original Discord author's signature or proof that the starting content was true. Preserve collection provenance, source/message/version identifiers and capture coverage while that retention remains permitted.

Only a direct observer authorized to view the channel/message **at observation time** can contribute an eligible witness report. Keep source creation/edit time, capture time, coordinator receipt time and applicable access checks distinct. Do not invent missing timestamps.

### Agreement and honest drift

- Storage replicas, relay copies and repeated imports of one report do **not** create new witnesses. Separate linked accounts do not by themselves establish independent humans or operators.
- For the small, high-trust group, use two matching direct observations for corroborated history; one source can display as unconfirmed. When two disagree, seek a third or more. A later strict majority can change the selected version, preserving explainable dispute/version lineage subject to erasure.
- Compare the same message/version and overlapping capture coverage. Edits, deletions, permission changes, pagination and incomplete captures can explain honest differences.
- Distinguish **unconfirmed**, **corroborated**, **edited**, **source removed**, **not captured** and **disputed**. Absence alone does not establish deletion or an opposing vote.
- An old message appearing in a later snapshot may have been outside earlier coverage. Treat it as a discrepancy to investigate, rather than automatic proof of fabrication.
- New messages may display promptly as unconfirmed. Older history can accumulate actual corroboration over time; age supplies no proof by itself.
- Retain useful provenance, content/version hashes, handling records and witness reports only as compatible with the accepted retention and erasure rules. A quorum selects the app's accepted account; it does not guarantee authenticity, completeness or legal admissibility.
- Disagreement, missing data and source edits/deletions alone are not lies. Suspected deliberate fabrication requires attributable evidence and review; contribution suspension is the agreed nonfinancial response. Do not punish someone merely for losing a vote.

Thresholds for larger communities, the denominator, independence controls and collusion resistance remain to be designed. Membership, eligible source readers, direct witnesses, storage replicas and active devices are different counts. The 100–1,000 participant range calls for lower-trust operation; around 10,000, plan for adversaries and correlated failures. These stages do not imply that a small group cannot contain a bad actor.

## De-listing, attribution removal and content erasure

These are three distinct actions, with distinct authority and visible outcomes:

| Action | Required result |
| --- | --- |
| Unpublish/de-list | Remove the shared channel/server listing. A retained copy can still exist under its accepted archive/retention policy; do not label de-listing as completed erasure. |
| Remove attribution while retaining useful text | On an authorized author request, remove managed message-specific author links and authorship proofs, including moderator-only archives, identifying witness/proof records, source links and indexes. Remove or redact identifying details in retained text and managed quotes as well. Label the remainder an **unattributed derived/preserved copy**, not an original authenticated author record. |
| Erase content | Honor authorized and required erasure across applicable participating managed content, replicas, archives, caches, indexes and associated identifying records, with disclosed backup cleanup. If the author and server both want deletion, participating copies must honor it, including any ban archive. |

Attribution removal aims to stop Wobbegong directly certifying the named person's authorship forever while useful text may remain under an accepted policy. It does **not** guarantee anonymity or formal cryptographic deniability: context, independent screenshots/exports, and previously retained signatures can still identify a person. Do not retain a private original author proof in an administrator archive while claiming that proof was removed. Do not delete an account's identity/recovery keys merely to redact one message, or give administrators the author's signing authority.

A moderator can point to preserved text as their explanation of a ban. After authorship proof removal, that is a **moderator claim**, not verified original authorship. Any modified/redacted text is a derived record and must not masquerade as the unchanged authenticated original. Confidence/provenance records that survive must not secretly reconstruct the removed author link.

### Deletion windows and private information

- Each server sets and discloses its routine full-post deletion window. **24 hours is an example**, not a fixed network-wide duration.
- Within the accepted deletion window, normal full deletion applies to **all participating managed copies, including ban archives**. Automatic preservation must not defeat that right.
- After that window, requests to redact personal information and remove attribution remain available. Private information embedded in useful text, including a home address, needs its own redaction path.
- Required erasure takes precedence over optional archival. A proposed public-figure exception remains deferred; a community rule or evidence label is not a blanket exemption from applicable source or erasure duties.
- Cooperating storage and restores must apply deletion and attribution-removal state; restoring a backup must not resurrect erased material or removed author proofs. Declare backup expiry and cleanup behavior before enabling archival.
- Do not promise recall of hostile or independent screenshots, exports or copies. State which participating copies were removed, which are pending cleanup and which cannot be controlled.

Source edits and removals may be represented as new versions or **source removed** where retention is permitted. They do not make an earlier honest observation fraudulent. Source-specific acquisition, sharing and deletion duties still need validation for the chosen connector.

## Per-server archives and automatic preservation

Automatic preservation/cloning of a user's posts on banning is **per server, default OFF**, and must be explicitly accepted on entry. Enabling or changing it later follows fresh-agreement and user-selected retroactivity rules.

| Archive mode | Who may read the separate archive |
| --- | --- |
| Members | Members who are currently eligible to read the original channel; no broader server-wide disclosure. |
| Administrators | Authorized administrators who are eligible for that channel/archive; infrastructure/root/storage operators gain no content access. |
| Off | No separate archive or automatic preservation of removed/unpublished posts. |

All modes respect original channel restrictions, current bans, author/privacy requests and required erasure. **Off still permits encrypted replication and recovery copies of active data**, under disclosed retention/deletion rules; it does not permit an undeclared archive of removed content.

Specify exact ban types/triggers and retention periods before enabling automatic preservation. Keep it separate from ordinary backup, donated storage, contribution grace and a departing host's handoff. Retaining useful information is a policy choice, not permission to preserve every identifying detail or defeat full deletion.

## Later shared storage, reciprocity and VPS nodes

These are agreed design requirements for later capacity work, **not first native-alpha/beta prerequisites**. No contributor daemon, provider network, remote audit/delegation protocol or payout system is accepted as deployed.

- Allow donations dedicated to one server or pooled for network assignment. Shared storage for popular channels should reduce repeated copies and improve speed/redundancy within authorization and encryption boundaries.
- A recipient of shared storage should contribute at least what their use actually costs. **Replication overhead counts; plan for 3:1 or more**, rather than crediting one unreplicated byte as sufficient backing. Exact byte-time rules, service classes, placement, repair headroom, bootstrap and redundancy/coding layout remain later engineering parameters.
- Measure useful assigned and checked storage/service over time. Offered empty disk, duplicate claims or keys alone do not prove service. Storage proofs/audits concern possession or retrieval service, not message truth, source authorship, membership or extra history votes. Do not manufacture credit through duplicate/self-storage claims.
- A VPS may hold its **own limited, revocable storage-node operational key/credential**, linked to the user's resource account. It must never receive the user's identity, recovery or message-decryption private keys. Node authentication and actual storage/retrieval verification are separate.
- Multiple keys, VMs, IP addresses or accounts do not by themselves establish independent operators or failure domains. Validate placement, outages, audits and repair before expanding beyond known participants; no custom cryptographic scheme is selected here.
- Hosts can withdraw their own storage. Give graceful handoff/replication an incentive through useful-service accounting; redundancy and repair must tolerate abrupt loss. Do not assume the app can compel an offline or hostile host to stay.
- A community may fund a **donated reserve** to cover temporary member contribution shortfalls. It must be finite, backed and capped, separate from personal earned contribution and repair headroom. Life interruptions are not automatically fraud.
- If reserve/capacity cannot cover use, pause new unfunded storage, notify affected users and allow the agreed export/migration opportunity before disclosed expiry. Do not silently promise unlimited retention or trigger surprise mass deletion.
- Keep **three clocks distinct:** member contribution grace, archive retention, and host withdrawal/handoff. None restores a banned member's channel access.
- Reciprocity applies to consumption of the later shared-storage service. It does not gate identity, recovery/revocation, leaving, deletion, abuse reporting, export, basic protected text or authorized direct/local paths. Existing encryption and component isolation remain.

[ADRs 0005–0010](adrs/README.md) remain proposals except where separately accepted. These policy decisions do not adopt all their numeric formulas, select a token or activate staking, financial penalties, rewards or influencer payments. Donated service and financial compensation are separate decisions.

## Later Discord acquisition and posting

- Ordinary members supplying authorized history/updates is the intended model; administrator-installed bots are a possible later consideration, not an assumed initial dependency.
- Import all accessible and obtainable text history progressively, including history a user opens **only if the selected source mechanism permits collection**. Check full-history availability but expose gaps and limits; visible scrolling does not prove a supported collection API.
- Contributors explicitly select server channels **before transmission**. Exclude Discord DMs, private group chats and unrelated account-package details. Native private DMs remain a separate feature.
- Merge shared contributions by source server/channel/message identity without multiplying one imported conversation or counting replicas as witnesses.
- Capture text, permitted attribution, source timestamps/identifiers, replies and media/attachment URLs, subject to subsequent erasure. Permanent binary video/GIF/media preservation is later; a URL does not promise permanence.
- Every viewer links and verifies their own Discord source eligibility. They need not run a relay continuously when another eligible contributor supplies updates. Portable native identity does not generally require Discord or real-world identity.
- Incoming collection never authorizes outgoing messages under the contributor's account on someone else's behalf. Posting requires the actual author's own authorized account and current permission; **Open in Discord to reply** is the fallback when supported direct sending is unavailable.
- Prove the exact permitted read/update route, scopes, revocation, history limits and source/viewer authorization before enabling a live connector. No source access control bypass, consumer-token automation or unapproved scraping is authorized. Public sample data can support parser research; it does not prove a real continuous connector or grant blanket reuse rights.

## Acceptance cases and canonical task mapping

The [editable registry](project-tasks.v1.json) and [generated view](PROJECT_PLAN.md) hold work state. DBETA.POLICY records the **confirmed decision only**; DBETA.SOURCE remains a separate technical feasibility gate. A7 covers native community enforcement; STEP-25/STEP-26 cover later storage. None is accepted by this document.

| Work/test scope | Required evidence |
| --- | --- |
| A1/A2 | First native account/text-DM and admitted-human workflows under their existing contracts. No Discord or donor-service dependency is added. |
| A7 contract/implementation/verification | Community rules, affirmative agreement, authorization, ban-cache cleanup, administrator limits, archives, redaction/erasure and restoration behavior, alongside reviewed group membership/encryption. |
| DBETA.POLICY | Owner-confirmed release order, total ban/history revocation, valid historical reports distinct from bans, consent/retention/archive rules, and deferred storage parameters accurately recorded. |
| DBETA.SOURCE/IMPORT | Real permitted ongoing source; selective pre-upload filtering; structure/text/URLs, deduplication, coverage and freshness. A sample or one-time export is insufficient. |
| DBETA.ACCESS/HISTORY | Independent current reader access and author-only posting; versioned direct witnesses, honest drift, disputes and reviewed fraud findings. |
| DBETA.RETENTION/INVITED-TEST | Enforced community consent, archives, de-listing versus attribution removal versus erasure, replica/restore cleanup, and an admitted real end-to-end workflow. |
| DBETA.ACCOUNTING | Later nonfinancial observation/service accounting; no storage witness inflation, new reader rights or activated provider/economic network. |
| P8/STEP-25/STEP-26 | Scoped encrypted storage/VPS authority, measured useful backing including overhead, donated reserve, separate grace clocks, host withdrawal and repair. |
| P9 | Separate explicit decisions and review before any financial or workload capability; existing moratoria stay active. |

Use these cases in implementation/review and update them whenever requirements change:

1. Alice reads an eligible channel using Bob's supplied data without acquiring Bob's posting authority; Bob cannot send as Alice.
2. A place ban blocks Alice's old and new history, late pre-ban backfill, posting and archive access. An informed cooperating client removes its cached history.
3. Unknown current permissions stop further delivery. Offline cleanup limits are visible; a quorum or donor role never overrides access.
4. Valid observation-time testimony survives an ordinary moderation ban without giving its witness new access. Proven fabrication/compromise receives separate review.
5. One direct observation is unconfirmed; two matching observations corroborate; disagreement seeks more. Copies/missing captures do not add opposing or supporting witnesses.
6. Edited, source-removed, not-captured and disputed states remain distinct. A previously unseen old message or source deletion alone causes no fabrication penalty.
7. A new entrant sees all rules. A rules change requires agreement, preserves the user's retroactivity choice, and leaves export/deletion/exit controls available before acceptance.
8. Default-off automatic ban preservation cannot silently enable itself. Members/admin/off modes intersect channel access and bans; storage operators gain no read authority.
9. Archive-off permits encrypted active-data recovery, but no separate archive of removed posts; restores cannot revive erased content or removed attribution.
10. De-listing changes visibility without claiming global erasure. An administrator's deletion request reaches only owned or explicitly delegated nodes.
11. Within the configured deletion window, all participating copies including ban archives honor normal full deletion; 24 hours remains an example. Private-information redaction and attribution removal remain available afterward.
12. Attribution removal clears managed author links/proofs, including moderator archives, witness records, quotes and indexes, and redacts identifying text. The remainder is labelled derived/unattributed; a moderator's explanation is not verified original authorship.
13. Joint author/server erasure includes managed archives/replicas and declared backup cleanup; independent-copy limits are stated without promising cryptographic deniability.
14. An import containing DMs/private chats or unrelated account data transmits only selected permitted server data. A disconnect exposes freshness and coverage limits rather than claiming complete history.
15. Later storage credits useful verified service with actual redundancy overhead; a donor gains no history vote or decryption authority. Unfunded reserve use pauses with notice and agreed exit options.
16. A VPS node can authenticate its own bounded service without owner identity/recovery/decryption keys. Key possession alone is not proof of data possession or independent hosting.
17. Member grace, archive expiry and host handoff are separate; host withdrawal cannot globally delete another author's content or restore banned access.

## Technical uncertainties and deferred choices

Still unproven: a permitted ordinary-member continuous Discord history route and its complete-history/viewer-check capabilities; deployed distributed storage/audits/delegation; resistance to collusion and identity multiplication. Current native/component evidence retains its exact scope.

Still to specify before their later features are enabled: larger-community quorum denominator/thresholds; archive triggers and concrete retention/deletion/backup periods; consent-version migration details; provider byte-time/service classes, coding/placement, bootstrap, capacity caps/reserve funding, grace/exit deadlines and independent failure domains. Do not mark all engineering gates resolved merely because policy is agreed.

Deferred: imported private Discord chats, permanent binary media archiving, public-figure erasure exceptions, monetary tokens/staking/slashing/payouts, influencer compensation and live economic/workload pilots.

## Reference material and maintenance

- [Storage-network/incentives research](DISCORD_NETWORK_INCENTIVES_RESEARCH.md): Sia, Filecoin, Render, Storj, Arweave and transferable mechanisms; not financial activation authority.
- [Import policy](IMPORTS.md) and [transport/import matrix](../TRANSPORT_AND_IMPORT_MATRIX.md): permitted source mechanisms and current capability checks.
- [Discord OAuth scopes](https://docs.discord.com/developers/topics/oauth2#oauth2-scopes), [local RPC](https://docs.discord.com/developers/topics/rpc), [Developer Terms](https://support-dev.discord.com/hc/en-us/articles/8562894815383-Discord-Developer-Terms-of-Service) and [Developer Policy](https://support-dev.discord.com/hc/en-us/articles/8563934450327-Discord-Developer-Policy): revalidate the exact route and duties during source feasibility; these links do not establish access.
- [NIST IR 8387](https://nvlpubs.nist.gov/nistpubs/ir/2022/NIST.IR.8387.pdf): evidence preservation/provenance, not certification of starting truth.
- [NIST SP 800-188](https://csrc.nist.gov/pubs/sp/800/188/final) and [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032): context can remain identifying, and removing an app-held author link does not revoke independent signature copies.

Maintain one authoritative policy here. Update the relevant tracker acceptance/test definitions when authorization, historical observations, consent, retention or storage rules change. Keep approved requirements distinct from runtime acceptance, technical uncertainty and later work.
