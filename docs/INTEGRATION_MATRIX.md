# Integration capability matrix

This document is the maintained human-readable projection of the twelve
requested integration records in
[`integration-capabilities.v1.yaml`](../schemas/integration-capabilities.v1.yaml).
The source evidence and detailed rationale remain in
[`TRANSPORT_AND_IMPORT_MATRIX.md`](../TRANSPORT_AND_IMPORT_MATRIX.md).

The matrix records design eligibility, not runtime support. No listed carrier
or importer is implemented, packaged, conformance-tested, or supported in the
current repository. The portable Rust `CarrierCapabilities` type is only a
small policy primitive; it neither probes nor opens any integration.

## Status vocabulary

Carrier status has these meanings:

- `not a carrier`: the option is a lower network layer and cannot accept an
  opaque Wobbegong envelope directly;
- `design only`: the canonical matrix permits a future binding after all
  implementation and release gates pass;
- `conditional design`: only a precisely documented subset of the platform
  interface may be usable after capability tests;
- `experimental design`: feasibility and live policy review are still required
  even before ordinary implementation gates;
- `disabled-by-default design`: the generic relay is prohibited; only the
  narrowly described opt-in business/platform case could be reconsidered; and
- `not applicable`: no import authority follows from that integration.

`Supported lanes` below means lanes allowed by the design record if a future
adapter passes its gates. It never means a runtime path exists. An empty lane
set means the integration is below the carrier layer or has no independently
claimed application-lane capability.

Every per-row `reviewed at` value is **2026-07-26**, inherited from the dated
research snapshot containing all twelve rows. It is not a claim that provider
policy was rechecked after that date. Before implementation and every release,
unstable APIs, SDK behavior, export formats, terms, quotas, pricing, and review
requirements must be checked again and the affected row updated.

## Current matrix

| Integration | Layer / role | Carrier design status | Import design status | Supported lanes by design | Trust class | Runtime supported | Reviewed at |
| --- | --- | --- | --- | --- | --- | --- | --- |
| IP | Network substrate beneath an authenticated transport | Not a carrier | Not applicable | None | Untrusted network substrate | No | 2026-07-26 |
| TCP | Reliable ordered transport substrate | Design only | Not applicable | `CONTROL`, `EVENT`, `BULK` | Untrusted transport substrate | No | 2026-07-26 |
| UDP | Datagram substrate for reviewed QUIC/WebRTC bindings | Design only | Not applicable | `AUDIO`, `VIDEO` | Untrusted transport substrate | No | 2026-07-26 |
| IRC | Open-protocol fallback carrier and user-authorized history source | Design only | Design only | `CONTROL`, `EVENT`, `BULK` | Untrusted ciphertext carrier / local plaintext importer | No | 2026-07-26 |
| I2P | Anonymity overlay through a locally controlled router/SAM binding | Experimental design | Not applicable | `CONTROL`, `EVENT`, `BULK` | Untrusted anonymity overlay | No | 2026-07-26 |
| Tor | Onion-service stream carrier | Design only | Not applicable | `CONTROL`, `EVENT`, `BULK` | Untrusted anonymity overlay | No | 2026-07-26 |
| Discord | Closed-platform policy relay and archive/API source | Experimental design | Design only | `EVENT`, `BULK` | Untrusted policy relay / local plaintext importer | No | 2026-07-26 |
| TeamSpeak | Conditional self-hosted query/text/file binding and TS3 desktop importer | Conditional design | Design only | `EVENT`, `BULK` | Untrusted policy relay / local plaintext importer | No | 2026-07-26 |
| Facebook/Messenger | Archive/Page inbox source; narrow business relay only | Disabled-by-default design | Design only | `EVENT` | Untrusted policy relay / local plaintext importer | No | 2026-07-26 |
| X/Twitter | Archive/legacy-DM source and possible legacy-DM relay | Experimental design | Design only | `EVENT`, `BULK` | Untrusted policy relay / local plaintext importer | No | 2026-07-26 |
| Instagram | Archive/professional inbox source; narrow business relay only | Disabled-by-default design | Design only | `EVENT` | Untrusted policy relay / local plaintext importer | No | 2026-07-26 |
| ownCloud | User-selected WebDAV source and ciphertext mailbox/blob carrier | Design only | Design only | `EVENT`, `BULK` | Untrusted ciphertext store / local plaintext importer | No | 2026-07-26 |

## Per-integration constraints

### IP

IP supplies addresses and packet routing only. It requires an authenticated
transport such as QUIC, peer-authenticated TLS, DTLS/WebRTC, or a reviewed
equivalent. Direct routing exposes addresses, ports, timing, sizes, and path
changes and therefore requires the route privacy policy to permit that
exposure. IP provides no confidentiality, peer identity, message framing, or
import authority.

### TCP

TCP requires explicit framing plus peer-authenticated TLS or another reviewed
secure channel around Wobbegong's inner E2EE envelope. It is suitable by design
for control, events, and files, but loss-induced head-of-line blocking makes it
an unsuitable default for deadline media. Connection success and TLS server
identity are not Wobbegong device identity.

### UDP

UDP is admitted only through a reviewed QUIC/QUIC DATAGRAM or WebRTC binding;
raw UDP needs a separate security and congestion-control ADR. It has no native
delivery, ordering, duplicate protection, congestion control, or
confidentiality. Implementations must handle pacing, replay, PMTU, loss, and
FEC without relying on IP fragmentation or placing state-changing content in
replayable 0-RTT data.

### IRC

IRC, including capability-tested IRCv3 extensions, may carry small, chunked
opaque ciphertext over validated TLS when network rules permit it, with strict
line-size, rate, retry, expiry, and gap handling.
It is not a voice/video path. Accounts, nicks, targets, IPs, sizes, and timing
remain visible, and an IRC identity never grants Wobbegong identity or room
membership. Imports are limited to logs/history the user is authorized to
read; source gaps and extension differences remain explicit.

### I2P

I2P uses a local router and a tightly restricted SAM connection: local Unix
socket/loopback, or authenticated TLS for a deliberately remote bridge. The
initial design treats Streaming as control/event/bulk capable. Small datagram
audio remains a measurement experiment, not a supported lane. Large datagrams,
slow-hop limits, correlation, Sybil, harvesting, flooding, local-router trust,
and blocking remain explicit. Native participating relays are a separate
Wobbegong subsystem and do not inherit I2P anonymity claims.

### Tor

Tor onion services are stream-oriented. They may carry control, events, and
files but make no UDP, HD-video, or ordinary low-latency audio promise.
Anonymity-only mode performs no clearnet DNS resolution, direct candidate
gathering, or silent fallback. Tor can be blocked or denied service and does
not defeat an observer correlating both ends.

### Discord

The import design permits a user-selected data package and separately scoped
guild-bot history where the bot is legitimately installed. The possible
carrier is an opt-in guild-bot or user-initiated bot-DM experiment after a
fresh policy review. It never uses a self-bot, ordinary user token, scraping,
deprecated group-DM assumptions, an undocumented client API, or Discord voice.
Data packages are not complete two-sided history; privileged intents, dynamic
rate limits, transformations, edits/deletions, and attachment gaps remain
visible.

### TeamSpeak

Only pinned SSH or validated HTTPS to a self-hosted TS6 ServerQuery endpoint,
with a dedicated least-privilege account and versioned capability tests, may be
considered for small text/file envelopes. ServerQuery is administration/query,
not a client or media API. The separate TS3 desktop importer uses mutually
authenticated user-only IPC and persistent consent for selected text/files or
optional PCM. HTTP Query, broad stored `serveradmin`, background PCM capture,
native voice tunneling, and undocumented TS6 client/video/screenshare claims
are forbidden.

### Facebook/Messenger

Personal export and approved Page inbox import are the initial source paths.
Generic personal/group relay is disabled. A later Page-to-person opaque relay
would require an approved app, Page, scoped `pages_messaging`-class permission,
server-held Page token, webhook connector, recipient-initiated/currently
permitted window, and current App Review. Business templates or regional
exceptions are not generic relay permission, and consumer UI automation is
forbidden.

### X/Twitter

Import uses a user archive or currently authorized legacy-DM lookup, whose
history window may be incomplete. A possible carrier is limited to opted-in
legacy DMs through official OAuth, with prior recipient intent, easy opt-out,
dynamic quotas, and current deletion/update duties. Store-and-forward events
or small chunks only are eligible; live media and undocumented XChat content
access are not. XChat notification events do not authorize content read/send.

### Instagram

Import uses an Accounts Center archive or approved professional-account inbox
access. Generic relay is disabled. A later one-person business relay would
require a professional account, approved messaging access, correct server-held
token/webhook handling, recipient initiation, and current messaging-window
compliance. Group messaging is not assumed, `HUMAN_AGENT` is not an automation
loophole, and consumer UI automation is forbidden.

### ownCloud

ownCloud may import explicitly selected WebDAV files/folders/shares and may
later store randomly named immutable Wobbegong ciphertext objects with signed
encrypted heads, capability discovery, bounded resumable transfer, and
checkpoint gossip. HTTPS and a revocable token/app password are mandatory;
ETag or SHA-1 is not Wobbegong integrity. Classic and Infinite Scale behavior
must be capability-tested. The operator sees the account, IP, time, size,
quota, object count, and share graph; signed old state does not prove latest
completeness. It is asynchronous bulk/store-and-forward, never a live call
path or identity authority.

## Machine-readable parity rules

The YAML file contains exactly the twelve rows above, a fixed identifier set,
field semantics, allowed status values, design lanes, trust classes,
requirements, limitations, and per-row review dates. A consumer must reject:

- an unknown schema version or duplicate/missing integration identifier;
- `runtime_supported: true` in this version;
- an unknown status, lane, layer, or trust class;
- an empty `reviewed_at`, requirements list, or limitations list; and
- a carrier/import permission inferred from another record or trust class.

There is no generator or runtime loader yet. Until one is implemented and
tested, human/YAML parity is reviewed manually and any ambiguity fails closed
to unavailable. Carrier and importer roles remain separately authorized.

## Moratoria

No integration lifts either active gate. The crypto-economic moratorium
forbids live tokens, wallets, rewards, auctions, validators, or value-bearing
service through these paths. The workload-safety moratorium forbids external
anonymous jobs, arbitrary or requester-supplied code, private AI work, and
training/fine-tuning. A platform message, upload, webhook, archive, or API
result is neither useful-service evidence nor permission to execute work.
