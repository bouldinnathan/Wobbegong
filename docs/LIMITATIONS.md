# Public limitations

**Use Wobbegong for non-sensitive trials with people you know.** The
[public Linux v0.1.8 release](https://github.com/bouldinnathan/Wobbegong/releases/tag/v0.1.8)
supports encrypted direct messages (DMs) and voice calls.
Keep another way to reach your contact and keep original files elsewhere.

1. [Install the desktop client](../README.md) on x86-64 Ubuntu 24.04 or 26.04,
   Debian 13, Arch Linux or Manjaro. Use a trusted LAN or VPN. Your desktop
   needs no inbound port.
2. Enter a known router's host. Compare its fingerprint with the operator
   through another channel before trusting it. Stop if the key changes
   unexpectedly. Nearby suggestions confer no trust. **Only routers I choose**
   disables discovery.
3. Invite a friend and compare contact safety codes separately. The default
   allows sending after a warning. Enable **Require verified contacts** to
   block new outgoing DMs, attachments and calls until you verify.
4. **Keep your vault files and passphrase.** You need both after restart.
   There is no operator reset. The separate native recovery tools cannot
   restore a browser account on a replacement device.

## Which build does this describe?

| Build | Distribution and evidence |
| --- | --- |
| [Public Linux v0.1.8](https://github.com/bouldinnathan/Wobbegong/releases/tag/v0.1.8) · `0.1.8-1` · [`db497d13d091`](https://github.com/bouldinnathan/Wobbegong/commit/db497d13d0910f08d5100a5a847650f74cc408ef) | Signed APT and pacman packages and a signed portable desktop. Includes DM voice calls, Watch Together and startup update prompts. Run `wobbegong` to reconnect to approved routers after unlock. |
| [Previous Linux v0.1.7](https://github.com/bouldinnathan/Wobbegong/releases/tag/v0.1.7) · `0.1.7-1` · [`48c9cbbfa04f`](https://github.com/bouldinnathan/Wobbegong/commit/48c9cbbfa04fd84128fa88fcf244d8ad31f5ff3f) | Introduced Simple view, Settings and customizable preview privacy. Direct calls were disabled. |
| [Previous Linux v0.1.6](https://github.com/bouldinnathan/Wobbegong/releases/tag/v0.1.6) · `0.1.6-1` · [`2827b6c86f3a`](https://github.com/bouldinnathan/Wobbegong/commit/2827b6c86f3ae8da3f9902d93664b23c9a2f0e35) | Introduced the Wobbegong-only Update action and collapsible long messages. |
| [Previous Linux v0.1.5](https://github.com/bouldinnathan/Wobbegong/releases/tag/v0.1.5) · `0.1.5-1` · [`e52bd96a292b`](https://github.com/bouldinnathan/Wobbegong/commit/e52bd96a292b6d36709d26dd60c83dcd2a951f6d) | Signed APT and pacman packages and a signed portable desktop. Includes an opt-in linked-device preview. Earlier guest results cover their respective builds only. |
| [Previous Linux v0.1.4](https://github.com/bouldinnathan/Wobbegong/releases/tag/v0.1.4) · `0.1.4-3` · `100fcc32a20d` | Shipped restricted device profiles, router linking, local `wbg doctor` checks and contact blocking. See the [v0.1.4 package checks](PROJECT_PLAN.md#linux-v014-release). |
| [Earlier Linux candidate 0.1.4-2](PROJECT_PLAN.md#linux-v014-candidate) · `ddaabf539f60` | A disposable Manjaro upgrade preserved router identities and client history. The latest edit arrived after an outage. A DM marked **Stored remotely** arrived once after the mailbox router restarted and the recipient returned. |
| [Previous Linux v0.1.3](PROJECT_PLAN.md#linux-v013-release-check) · `0d8c678fa27c` | An isolated Manjaro trial delivered six DMs in order across an outage and a rejected key change. Delivery and read receipts worked both ways. |

## Product and platform limits

- **[Linked devices](PRIVACY.md#linked-device-preview)** — Use disposable
  accounts. Linking alone transfers no chats. Choose contacts or history
  separately. Live linked inboxes need a verified contact, approval from
  the original account and acceptance by that contact. In the public
  build, use the Linux launcher and a pinned router at `127.0.0.1`
  for a same-computer trial. Ordinary DM router settings do not extend
  this preview to another host. Saved texts can be read offline. A
  missed revocation can leave an inbox active until its grant expires.
  There is no remote wipe or account recovery through the link.

- **DM edits during an outage** — Linux v0.1.3 and the superseded
  private build `0.1.4-1` can still send a queued edit after its
  original was deleted. If an edit arrives first, the recipient can
  see only the original text when it arrives later. On these builds,
  wait for recipient delivery before editing and send important corrections
  as a new message. Deletion cannot recall content already sent.
  Both `0.1.4-2` and `0.1.4-3` include the
  [DM edit fixes](PRIVACY.md#edited-and-deleted-messages).

- [Headless clients](../README.md#headless-client) use the same locked
  vault model. Keep the browser on loopback. Use an SSH tunnel for remote
  pairing. Never expose the browser port.
- A [router](../README.md#router) runs separately without a chat account.
  Restrict **TCP 19410** to trusted peers. Optional **UDP 19410** is for
  nearby discovery. There is no default public router list.
  [Public exposure](ROUTER_LINKS.md#public-exposure-review) awaits
  independent operators and sustained-load evidence.
- [Scheduled package updates](../README.md#updates) are optional and separate
  from the [startup prompt](../clients/wobbegong-secure/README.md#update-wobbegong).
  An existing full-system schedule stays in effect until you change it.
  Restart running programs to use new binaries.
  The [portable desktop](../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#portable-desktop)
  requires manual updates in the same directory.
  Successful guest upgrades do not establish safe rollback after failure.
- The two-person desktop trial on physical Linux devices remains open.
  An earlier Ubuntu 26.04 guest running headless Firefox Snap could not
  open a local test page or pair automatically. Graphical pairing still
  needs confirmation. Keep the launcher open for [manual pairing](../packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#manual-browser-pairing).
- **No public Android APK is included.** [GrapheneOS and Android](PLATFORM_SUPPORT.md#current-matrix) need
  real-phone checks of enrollment, delivery, background notifications,
  battery use, updates, recovery and lost-device revocation. Emulator
  results apply only to the internal builds tested. iOS and macOS are deferred.
  Windows lacks signed native qualification. Linux ARM64 has private
  archives only. The [Linux hosting trial](LINUX_HOSTING.md) preserved a
  router's identity, custom limits and a stored attachment through upgrade.
  NAS hardware remains unverified. The [local Home Assistant app](LINUX_HOSTING.md#stage-a-local-home-assistant-router)
  needs Supervisor installation and upgrade checks. ARM64
  and Home Assistant support decisions remain open.

## Security and privacy limits

- Recipients and compromised devices can copy plaintext. Routers and
  providers may observe addresses, timing, sizes and relationships.
  Deletion cannot guarantee erasure from other devices, backups or
  legally retained copies. See [release privacy limits](PRIVACY.md#what-linux-v018-ships).
- The plaintext local prototype and experimental native messaging
  components are separate from the encrypted Linux client. Their tests
  cannot establish the released client's confidentiality or authorize a
  plaintext fallback.
- HTTPS and a checksum from the same source cannot independently establish
  publisher identity. Package signatures do not assess the code. Protocol,
  implementation, recovery and update trust still require independent
  assessment, remediation and rechecking.

## Communication, media, and integration limits

- **Multiple Spaces with the same owner** — In v0.1.3 and the earlier
  v0.1.4 candidates, two Spaces from one owner can write membership updates
  to the same network record. A device can then miss channel updates or
  a removal. Avoid relying on separate Spaces from the same owner in
  those builds. Revision `0.1.4-3` gives each newly created Space a
  separate record. Older Spaces keep their original records and show a
  warning. If an active Space already uses an invitation's record,
  [review and dismissal](PRIVACY.md#older-spaces-and-missed-updates)
  remain available. Joining is blocked even offline. Existing collisions
  still require a replacement Space created on an updated build.
  An offline device cannot see a removal it has not yet received.
- A router accepting or storing a message cannot confirm recipient delivery.
  Mail can be evicted at 512 frames per destination, 1,024 destinations or
  64 MiB overall. If a router adds no mail for a destination for 30 days,
  that destination's entire queue expires. Reachability and available
  capacity matter.
- [Uploaded media](MEDIA.md)
  can buffer locally during playback. Saving a full encrypted copy is
  optional. Queued saves can leave partial data through a restart.
  Repair needs a surviving, authorized source.
- Linux v0.1.8 needs a [YouTube Data API key](MEDIA.md#hosted-media-provider-adapters)
  for embedded playback. The development desktop can sync local MP4 and WebM
  files and use the YouTube player without a key. The optional Linux download
  requires a recent `yt-dlp` and a public, non-live combined video and audio
  stream up to 256 MiB. A public silent clip downloaded with a current helper,
  EJS and Node 22. The older local setup received HTTP 403 for the same clip.
  Video availability and helper compatibility vary.
- [Discord import](IMPORTS.md) covers selected server channels in authorized
  exports. It excludes private chats and cannot reconstruct missing history
  or keep a live server synchronized.
- Both people need a compatible client such as Linux v0.1.8 to use
  [voice calls in DMs](../clients/wobbegong-secure/README.md#voice-calls-in-dms).
  Voice works without screen sharing or a camera.
  [Voice channel controls](../clients/wobbegong-secure/README.md#voice-channels-and-gaming-shortcuts)
  apply to your device. Older builds share the Space key with every member.
  On updated clients, [Space call media](MEDIA.md#space-call-audience)
  needs a fresh join confirmation. Anyone in the Space can join, and
  devices may see different rosters while a change is in transit. A lost
  leave notice can delay exclusion for up to 90 seconds after the last
  announcement. Earlier copies remain available to their recipients.
  Simulated screen sharing cleared on stop, mute and peer departure.
  Physical permission loss and stale frames across devices remain unchecked.
- Messaging uses TCP. [Experimental QUIC](TRANSPORTS.md#development-daemon-transport-decision-net-09)
  lacks approved cross-transport handoff. General federation, TURN/SFU,
  Tor, I2P and third-party extensions have no production acceptance.

## Cooperative resource limits

- Encrypted attachment blocks default to 256 MiB per client and 64 MiB per
  managed router. New temporary router copies default to 24 hours. Mail,
  text, directories, temporary files and database overhead use extra disk.
  Hosting earns no guaranteed storage, payment or credit.
- More users need not increase usable capacity after replication, repair,
  retries, validation and safety margins. Distinct keys, devices, addresses
  or network operators cannot prove independent people, disks or failure
  domains. No real-node scaling benefit has been established.
- [Personal storage matching](KEY_DATA_SEPARATION_AND_RECIPROCITY.md#strict-personal-storage-reciprocity)
  models a 1:1 limit within the same service class and credential. Use plus
  reservations must fit verified provider byte-time after deductions.
  Advertised, empty, sparse, self-stored, sponsored, transferred or
  other-class capacity earns nothing. The model cannot prove global storage.
  Any future federation token could only bid for available service.
  Guaranteed capacity would require separately reserved resources, funding
  and bonds for a specific time.

## Economic and workload safety limits

The crypto-economic moratorium prohibits a live or value-bearing token,
wallet, reward, validator network, auction, slashing contract, bridge, cash
path, custom production economic cryptography or public market. Fixed-supply
and recycling models have no monetary value.

The independent workload-safety moratorium prohibits external anonymous job
intake, requester-supplied or arbitrary code, private AI work, training and
fine-tuning. The compute models run no workloads. Each restriction requires
a separate explicit architecture decision and its named independent reviews
to lift. Documentation, tests, friends-only use or lifting one restriction
cannot authorize the other.

## Operations, governance, and evidence limits

- Follow the [private reporting instructions](../SECURITY.md#reporting-a-vulnerability).
  There is no production support commitment, incident response service,
  abuse desk or legal operations team. Monitoring, independent backup and
  restore, split-brain recovery and failed-update recovery remain unproven.
- Release authority, governance, conduct enforcement, licensing, contributor
  attestations, dependency inventories, reproducible builds, provenance,
  distribution policy, key rotation and incident ownership need review.
  Experimental schemas and vectors cannot guarantee stable APIs or
  interoperability.
- In an eight-second Linux development check with one idle offline Space
  and one event subscriber, duplicate Space updates fell from 23 to zero.
  The daemon used about 0.5% of one core in both samples and ended at
  19.0 and 18.5 MiB resident memory respectively. Neither sample recorded
  disk writes. This short check measures redundant events. Battery use,
  sustained online load and resource use on target devices remain unmeasured.
- Keyboard and screen-reader access, touch, contrast, motion and localization
  still need verification on the intended devices.

## Release rule

Update this guide for every candidate using the exact build, tested platforms,
retained measurements, known defects, dependency and policy checks, and
independent security, privacy and accessibility reviews. A passing test
covers only the conditions exercised. Missing, stale or out-of-scope evidence
leaves a capability unsupported. Follow the [project plan](PROJECT_PLAN.md),
[testing guidance](TESTING.md) and [platform gates](PLATFORM_SUPPORT.md)
before expanding invitations or claiming production readiness.
