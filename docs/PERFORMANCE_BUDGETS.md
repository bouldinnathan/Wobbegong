# Phase 0 performance budgets

## Private-alpha priorities — 2026-10-18

The owner-approved [private-alpha plan](PRIVATE_ALPHA_PLAN.md) prioritizes a
responsive always-open client, with Discord-like resource usage acceptable and
lower idle CPU/memory/wakeups preferred. "Discord-like" is a comparison goal,
not an accepted numeric baseline or permission to claim a measurement.

Record startup, input/send response, scrolling, steady idle CPU, wakeups,
retained/peak memory, and download/installed/cache/state sizes in pinned VM
allocations. Prefer prompt honest pending state and asynchronous work; do not
block the UI on quorum/replication or show completion before the relevant ACK.
Theme modularity remains behind the same core authority and admission boundaries.

Aim below 1 GB for the application package as a soft goal. Disclose scope and
separate development toolchains/build outputs from the application package and
user data. Keep cache/state growth bounded. The soft goal selects no new hard
ceiling, accepted benchmark, exclusion rule or performance pass.

Current hardware is virtual; existing budgets and ADR 0013's predeclared
comparison still require their declared evidence. The week aspiration changes
no operation deadline, resource pool or correctness/security check.

This document converts the master plan's performance hypotheses into a
reproducible measurement contract. **No installable/product client, server,
media path, carrier, storage network, compute runner, or end-to-end benchmark
baseline has been measured.** The experimental Linux synthetic
`ClientCoreApi`/standard-I/O host/common fixture/GTK4/Qt-QML/internal-staging
bundle has only functional headless/offscreen and disposable-layout evidence.
The fixture runner's monotonic spawn/call/total observations, Qt self-test
duration, staging-test duration, Rust unit-test durations, and CI completion
times are not product baselines. They were not produced by the predeclared
candidate workload/environment/statistical method below. Every value marked
`Unset` must be established from Phase 0 evidence before that feature can be
promoted; it must not be filled with an estimate presented as a result.

The bounded
[`ADR-0013 Linux predeclaration`](../measurements/adr-0013-linux-desktop/)
currently has only a canonical `incomplete`/`not_collection_ready` example.
Its default validator blocks collection until the source, candidates, pinned
Linux environments, full common workload, sample/failure method, metrics,
hard gates, fixed scoring and Pareto views, accessibility protocol, privacy
policy, and raw-record digest binding are predeclared. It creates no result or
threshold. Existing fixture, Qt, GTK, staging, Rust, and CI durations cannot be
imported into the eventual ADR comparison.

The few numeric targets already selected in the master plan are reproduced
below as unmeasured initial targets. Changing one requires measured ADR
evidence. Platform support remains governed by
[`PLATFORM_SUPPORT.md`](PLATFORM_SUPPORT.md), and all capacity/compute claims
remain subject to the two moratoria.

## Measurement environment

Every report commits a versioned workload/environment manifest before the run:

- source commit, schema/protocol versions, feature flags, release build profile,
  compiler/toolchain, dependency lock, package/signature, and whether symbols
  or instrumentation change timing;
- exact CPU/GPU, cores, RAM/VRAM, storage/filesystem, display, audio devices,
  battery capacity/health, power mode, thermal state, NIC/radio, firmware and
  drivers;
- OS/distribution/build, desktop compositor/session, mobile profile, secure-
  storage and notification mode, package/install path, and background policy;
- topology, endpoint/server/SFU/TURN/relay regions and operators, RTT, link
  rates, MTU, NAT/CGNAT type, wired/Wi-Fi/mobile network, metering/roaming,
  competing load, and clock synchronization;
- codec, resolution/frame rate, bitrate, FEC/DTX, simulcast/SVC layers, capture
  path and hardware acceleration;
- accounts/rooms/devices/messages/files/listeners/publishers/providers,
  contributor rate, role/resource caps, churn/failure/Sybil traces, durability
  profile, compute compatibility/task mix, seeds, and warm/cold-cache state;
- trial count, warm-up rule, duration, sampling interval, instrumentation,
  timeout, accepted/rejected/failed-run policy, and raw-result location; and
- privacy-safe telemetry inventory. Reports contain no conversation plaintext,
  keys, filenames, stable cross-route IDs, imported content, wallet secrets, or
  task plaintext.

The desktop client comparison includes a named 8 GiB Linux reference machine
and, when scheduled, a comparable 8 GiB Windows machine while a declared game
workload runs. Linux is still the first promotion target. Windows measurement
does not promote Windows or delay Linux; GrapheneOS, broader Android, and Apple
native suites are added only in that promotion order. The only early exception
is a manually invoked, one-shot, predeclared aggregate-capped, disposable, and
nonblocking shared-boundary probe; it never counts as product performance
evidence.

## Statistical and reporting method

1. Predeclare hypotheses, metric definitions, budgets, run exclusions, seeds,
   and tolerated failure/impairment traces. Do not choose a threshold after
   inspecting the candidate result.
2. Use monotonic high-resolution clocks and distinguish UI instrumentation,
   endpoint encryption, queue, network, carrier, server, decrypt/apply, media
   capture/encode/transit/decode/playout, and persistence spans.
3. Report sample count, successes, rejects, timeouts and failures; p50, p95 and
   p99 where meaningful; mean only when useful; minimum/maximum; dispersion;
   and confidence intervals. A dropped timeout remains a failure/tail value,
   not an excluded outlier.
4. Run enough independent trials to estimate the required percentile and
   confidence interval; publish the method (for example, bootstrap strategy)
   and raw per-trial data. Correlated frames/packets within one call do not
   masquerade as independent sessions.
5. Compare candidate and accepted baseline on the same environment and paired
   workload where possible. Report both absolute budget and delta, separating
   practical effect from statistical noise.
6. Preserve cold-start and first-use trials separately from warmed cache/JIT/
   connection pools. State whether installation, migration, key unlock, device
   permission, and network bootstrap are included.
7. Publish regressions and improvements; failed or rejected difficult work may
   not be removed to make scale, delivery, queue, or capacity results pass.

For a numeric budget, the regression gate fails when the predeclared decision
statistic crosses the budget. Until an `Unset` budget and practical regression
threshold are accepted through a baseline report/ADR, that feature has no
performance pass badge and cannot be called release-ready. “No significant
change” is not a substitute for an absolute resource or latency ceiling.

## Startup and interaction responsiveness

| Metric | Measurement boundary | Initial target | Current evidence |
| --- | --- | --- | --- |
| Install-to-first-launch | Package invocation through first accessible onboarding surface, separately including migration/preflight | `Unset` in Phase 0 | No measured/installable product application |
| Cold start | Process creation with cold application caches through accessible, responsive main surface | `Unset` in Phase 0 | No measured/installable product application |
| Warm start | Process creation with ordinary warm caches through responsive main surface | `Unset` in Phase 0 | No measured/installable product application |
| Unlock/resume | User unlock through decrypted local timeline ready, without remote dependency | `Unset` in Phase 0 | No identity/client storage |
| Crash recovery | Restart through recovered local state or explicit safe recovery error | `Unset`; correctness and no silent reset are mandatory | Only isolated Rust journals exist |
| Local send acknowledgment | User activation through durable/local accepted UI state, excluding remote delivery | **p95 < 100 ms** under the documented regional normal-load test | Unmeasured |
| Common UI action | Open room/settings/search/call control through accessible response | `Unset` in Phase 0 per action and dataset size | Synthetic headless/offscreen UI only; no measured/installable product UI |

Startup reports break down loader/runtime, database/key unlock, migration,
event-log rebuild, UI render, and network bootstrap. A client may render an
honest offline surface before network readiness; it may not hide unsafe state
recovery behind a fast splash screen.

## Messaging latency and delivery

| Metric | Workload and boundary | Initial target / gate | Current evidence |
| --- | --- | --- | --- |
| Local acknowledgment | Send action to local accepted state | **p95 < 100 ms** | Unmeasured |
| Two-homeserver delivery | Authorized sender action through recipient device decrypt/authenticate/apply under normal regional load | **p95 < 1 second** | No homeserver/client/network |
| Direct or relayed delivery | Authorized sender action through recipient apply, per route/privacy class | Phase 0 per-lane p50/p95/p99 SLO is `Unset` | No route implementation |
| Offline mailbox recovery | Recipient reconnect through authenticated apply of bounded queued backlog | `Unset` by backlog and expiry class; zero unauthorized/corrupt apply | No mailbox |
| Failover | Primary-path fault through recipient apply on permitted successor | `Unset` for events; fresh outer wrapper, no duplicate application or downgrade are hard gates | No multipath implementation |
| Valid intended delivery at scale | Every declared tolerated trace with online authorized recipient, mutually capable route, and honest-overlay assumptions | At least **99.9%** complete within the predeclared event SLO; all accepted apply once and zero unauthorized/corrupt events apply | Simulation absent |

Reports include loss, carrier accepts, device acknowledgements, duplicates,
application deduplication, expiry, rejects, convergence, queue depth/age,
retries, outer bytes, and p50/p95/p99 per route and payload class. “Carrier
accepted” is not delivery.

## Voice, video, and screen sharing

The initial media targets apply only to a documented regional broadband
environment with named hardware, codec/bitrate/FEC/DTX, geography, SFU/TURN
path, load, impairment, and instrumentation.

| Metric | Boundary | Initial target | Current evidence |
| --- | --- | --- | --- |
| Capture-to-playout | Captured audio sample through remote audible playout | **p95 < 200 ms** | No media client/path |
| Join-to-audio | User join activation through authenticated remote audio playout | **< 2 seconds** | Unmeasured |
| Warm reconnect | Connectivity restoration with compatible warm path through protected media resumes after ICE/rekey | **< 5 seconds** | Unmeasured |
| Video/screen latency | Capture through displayed decoded frame, per resolution/layer | `Unset` in Phase 0 | No media implementation |
| Quality under impairment | Random/burst loss, jitter, reordering and dropouts | Named objective metric or human-MOS threshold is `Unset`; must be predeclared | No baseline |
| Three-person E2EE call | Join/leave/rekey plus captured SFU output | Functional gate: authorized playout succeeds and SFU capture is indecipherable | No E2EE/SFU path |
| Stage workload | 1,000 listeners, eight active publishers, protected simulcast/SVC and at most one standby | Per-path latency/join/loss targets predeclared; no relay exceeds **70% sustained egress** | Simulation absent |

Audio/video results report packet/frame loss, late drops, jitter buffer, encode/
decode, quality metric, CPU/GPU, memory, power, thermals, bytes, layer changes,
congestion, relay/SFU load, re-ICE/rekey gap, counter/key rotation, and duplicate
rejection. Without a compatible warm standby, report interruption/reconnect;
never claim seamless stateful SFU failover.

## Client CPU, memory, battery, and artifact size

All absolute budgets and practical regression thresholds in this table are
**Unset** pending Phase 0 measurement. The required outcome is a published
ceiling per supported platform/profile, not permanent `Unset` values.

| State/profile | CPU/GPU metrics | Memory metrics | Energy/thermal metrics | Binary/install metrics |
| --- | --- | --- | --- | --- |
| Cold/warm startup | CPU time, wall time, peak threads/wakeups | Peak RSS/PSS/private/graphics allocation | Energy and thermal change where available | Download, installed, first-run cache and migration growth |
| Idle/offline | Mean/p95 CPU, wakeups, disk writes | Steady and p95 memory over declared duration | Desktop power; mobile battery drain/hour and thermal state | Persistent local-state growth separated from binary |
| Active messaging/scroll/search | CPU/frame time, storage I/O | Working set and cache/index growth | Energy per workload | Optional assets/indexes separated |
| Voice call | Encode/decode/audio CPU, hardware acceleration | Steady/peak call memory | Energy/hour, temperature, throttling | Codec/runtime contribution |
| Video/screen share | Capture/encode/decode/GPU and dropped frames | Frame/encoder buffers and peak | Energy/hour, temperature, throttling | Capture/codec components |
| Contribution | Per-role CPU/GPU, processes, I/O, wakeups | Reserved/active/scratch/checkpoint memory | Power cap, battery/charging, thermal stop | Contributor daemon/runtime separately |

Desktop runs include the declared game workload on the named 8 GiB reference
machine and report game frame-time/latency impact as well as client use. Mobile
reports include foreground/background state, wakeups, bytes, charging,
metering/roaming, battery, thermal, and free storage. Mobile contribution must
stop as soon as any configured constraint fails and is never counted as 24/7
durable capacity.

## Carrier and protocol overhead

| Metric | Definition | Initial gate | Current evidence |
| --- | --- | --- | --- |
| Useful payload bytes | Authorized inner semantic payload delivered | Report per lane/object; no cross-lane summing | Synthetic envelopes only |
| Wire bytes | All path wrappers, padding, carrier encoding, retransmits, FEC, probes, handshakes, ACKs, standby and discovery attribution | Report p50/p95/p99 and total by component; budget `Unset` per carrier/lane | No carrier |
| Protocol overhead | `wire bytes - useful payload bytes`, with retry/control attribution | Must fit predeclared lane budget and resource ceilings | Unmeasured |
| Delivery amplification | Total copies/bytes sent per one authenticated applied event/object block | Predeclared per route/failover policy; no unbounded fanout | No routing |
| Queue cost | Envelopes/bytes/retained replay state and CPU per accepted/rejected/ambiguous claim | Must remain within configured hard counts/bytes/work and fail before expensive work | Isolated replay ceilings exist |
| Anti-amplification | Output before return-routability/address validation | Must remain within the reviewed transport's ceiling and cause zero victim fanout | No network test |

Padding and privacy overhead are not optimized away by weakening the selected
privacy class. Reports distinguish cold handshake, steady state, path change,
carrier failover, one-recipient behavior, and failure/retry storms.

## Storage proof, retrieval, and repair

| Metric | Workload | Initial target / invariant | Current evidence |
| --- | --- | --- | --- |
| Personal 1:1 admission | 1 GiB-day independently assigned, audited contribution | Admits at most **1 GiB-day actual provider footprint**, with replication and audit/repair headroom shown/charged once | In-memory matching tests only |
| Reconstruction | Every supported `(k,n)` profile and sampled valid combinations | Every valid sampled `k` reconstructs/authenticates identical inner ciphertext; `k-1` never verifies | No shard pipeline |
| Correlated-loss tolerance | Remove each declared tolerated loss set and `n-k` holders | Reconstruction succeeds within profile; `n-k+1` may fail only with explicit authenticated unrecoverable state | Simulation absent |
| Audit/possession | Committed unpredictable challenges plus actual timed retrieval | Maximum audit age, false-pass target, throughput/latency and conflict assumptions are `Unset` per profile | No cryptographic audit |
| Repair start/completion | Cross safety/emergency thresholds under declared loss/churn | Predeclared start/completion SLO and headroom must pass; critical repair never consumes protected control/audio | No repair service |
| Drain/migration | Refuse new work, migrate/close eligible leases, crash/retry | Completes by declared deadline without unsupported slash or lost authorized data | No contributor/storage daemon |
| Large file | At least 1 GiB encrypted object through pause, restart/network change, carrier switch, resume and verification | Bit-identical authorized result; corrupt/missing/reordered chunks recover or fail explicitly; no plaintext carrier/server artifact | No file transfer |

Report logical bytes separately from padded inner ciphertext, encoded/provider
bytes, replication/erasure overhead, local packing buffer, audit reads, repair
scratch/IOPS/egress/CPU, reserve, retained metadata, retrieval percentiles,
failure domains, freshness, and confidence. No durability label follows from a
receipt or sampled proof alone.

## Participating relay and bandwidth scale

| Metric | Definition/workload | Initial gate | Current evidence |
| --- | --- | --- | --- |
| Relay amplification | Total cooperative relay egress divided by delivered useful payload; undefined at zero payload | Report per lane/path/cohort; threshold `Unset` before workload | Deterministic accounting only |
| Useful supply | Reachable, correct, compatible measured delivery after availability/diversity discounts | Never substitute offers/accounts/node count | Lower-bound model only |
| Cohort scale positivity | Joining cohort's useful-supply delta vs demand plus padding/hops/retry/FEC/standby/probe/discovery/churn overhead | `LCB(delta useful supply) > UCB(delta demand + delta overhead)` and lane SLO passes | Simulation absent |
| Slow-hop behavior | Direct, one-hop, selected multi-hop and standby paths with one bottleneck | Report bottleneck and retire/derate; never sum hop rates | No forwarding layer |
| Stage relay load | 1,000 listeners/eight publishers | Each ingress/edge remains at or below **70% sustained egress** with bounded authenticated fanout/topology | Simulation absent |
| Pause/share protection | Saturated household link plus foreground/control/audio | Donated work derates/sheds before protected floors regress and stops by declared pause deadline | No share controller |

Supply, demand, and overhead are reported per lane and resource unit. Unused
disk cannot offset audio bandwidth, and unlike quantities are never summed.

## Compute queue, staging, and checkpoints

All compute performance targets are per exact compatibility/runtime class and
remain `Unset` until a versioned synthetic fixed-runner workload is accepted.

| Metric | Required report/gate | Current evidence |
| --- | --- | --- |
| Queue age | p50/p95/p99 by spot/reserved class, accepted/rejected/expired jobs, deadline success and confidence interval | Local coordinator only; no scheduler network |
| Useful supply/demand | Saturation-calibrated `C_supply[r]`, same-unit `D_compute[r]`, and only calibrated same-unit `H_compute[r]`; every unconverted CPU/GPU/RAM/VRAM/disk/link/power/process bottleneck reported separately | No calibrated units |
| Staging | Artifact bytes, verification, locality, cache hit, ingress, time, scratch and rejection-before-expensive-work | No artifact plane |
| Checkpoint | Pause time, serialized bytes, frequency, overhead, restart time, compatibility and complete runner/runtime/driver/application/RNG/data/topology/schema state | Rust command journal is not an application checkpoint |
| Verification | Verifier CPU/GPU/bytes/time, redundancy, disagreement/retry, false-accept target, plaintext-recipient count and deadline | In-memory fixed-runner decisions only |
| Failure recovery | Kill/partition/replace at staging, execution, checkpoint, validation and settlement boundaries | Resume only from complete authenticated compatible checkpoint; no duplicate result/reward/refund | No distributed runner |

Dropping expensive jobs or incompatible providers cannot make a cohort pass.
Offers, idle time, benchmarks, self-created demand, claimed runtime, invalid
output, or incomplete checkpoints add zero useful supply.

The workload-safety moratorium permits only local synthetic/narrow reviewed
fixed-runner fixtures. It forbids external anonymous job intake,
requester-supplied or arbitrary code, private AI work, and training/fine-
tuning. These tables are not authorization to run such workloads.

## Network and cooperative scale

Every 1k/10k/100k run precommits topology, `0%`/`10%`/`30%`/`70%`
contributor rates, asymmetric upload, reachability/backbone dependence,
NAT/mobile/malicious/Sybil cases, churn/correlated failures, room and object
popularity, media mix, resource offers, compute mix, liability/redemption
waves, lane/profile SLOs, constants, and seeds.

| Scale metric | Initial target / invariant | Current evidence |
| --- | --- | --- |
| Per-topic degree | p99 degree at most predeclared `D_hi` | No overlay simulation |
| Steady room traffic | Normalized p95 changes by at most **20% from 10k to 100k** with subscriptions/offers held constant | No simulation |
| Discovery lookup | Messages below `C * ceil(log2 N)` for predeclared `C` | No DHT implementation |
| Event delivery | At least **99.9%** within predeclared SLO under every tolerated trace and stated honest-overlay assumptions; zero unauthorized/corrupt apply | No simulation |
| Durability | No `durable` stripe falls below `k` under a tolerated trace; critical repair meets its SLO | No storage network |
| Hot-object swarm | First 100 completed fetches are warm-up; among the remaining 9,900 opted-in fetchers, at least **90%** of bytes come from non-origin peers and original/project-origin egress is at most **32 full-object equivalents**; p95 completion meets predeclared SLO | No swarm |
| Global growth isolation | Unrelated population growth does not increase steady per-topic degree/traffic beyond bounded discovery work | No overlay |
| Recipient scaling | Delivering to `R` recipients reports expected `O(R)` authenticated deliveries plus bounded redundancy and bounded sender degree; unavoidable aggregate work remains `Theta(R)` | No overlay |

Reports publish p50/p95/p99 latency/queue, loss, duplicates, convergence,
confidence intervals, raw and estimated-useful supply, demand, overhead, net
margin, relay amplification, cohort deltas, storage health, and same-unit
compute headroom. Rejected hard work and lost messages remain visible.

## Platform test matrix and delivery order

| Promotion stage | Required performance evidence before support | Current status |
| --- | --- | --- |
| 1. Linux desktop | Installed release build; cold/warm start; idle/message/voice/stream resource budgets; 8 GiB beside-game run; Wayland/X11 capture/shortcut capability labels; packaging/update/recovery/accessibility suites | Experimental synthetic boundary/frozen v1 and isolated v2/v3 fixtures, headless GTK4 control, offscreen Qt/QML pre-probe, and internal staging only; no displayed GUI, package lifecycle, device, accessibility, native-service, or accepted benchmark result |
| 2. GrapheneOS/no-Google | All shared-core budgets plus signed no-Google APK; physical supported-Pixel runs; UnifiedPush/foreground/manual modes; Doze/force-stop/reboot/profile/VPN tests; wakeups/battery/thermal/bytes | No cross-target job configured or run |
| 3. Broader Android | Preserve Graphene/no-Google results; add API/OEM/device matrix, optional FCM, vendor background/power behavior and each distribution path | No app/device result |
| 4. Apple iOS/macOS | Native signed builds; APNs/PushKit/CallKit and manual/foreground modes; suspend/terminate/network/media/secure-storage/battery tests; macOS package/notarization/update/capture | No cross-target job configured or run; no app/device result |
| Later Windows | Installed signed packaging, 8 GiB beside-game run, shortcuts/capture/secure-storage/resource suites | No client |

A future manually invoked, one-shot, aggregate-capped, disposable, and
nonblocking probe may execute, but no later platform is called supported before
the earlier promotion gates pass. It cannot become recurring CI. An ABI type-
check is not an install, launch, background, device, media, accessibility, or
performance test.

## Regression and release gates

A candidate fails its performance gate when any of the following is true:

- a predeclared hard target or confidence-bound decision rule fails;
- an accepted resource ceiling is exceeded, or an `Unset` budget remains for a
  feature being promoted;
- tail latency/resource use improves only by dropping, rejecting, timing out,
  or relabeling difficult valid traffic/work outside the declared policy;
- instrumentation cannot distinguish queue/network/crypto/apply or capture/
  encode/transit/decode/playout spans;
- an impairment, platform, assistive-technology, privacy route, failure,
  accepted job, or contributor cohort required by the workload was skipped;
- capacity is inferred from users/offers or unlike resource units are summed;
- protected control/audio, safety, export, or local operation regresses under
  optional contribution, repair, extensions, or capacity-federation loss; or
- the report omits raw data, environment, failures, seeds, confidence method,
  or exact current limitations.

An intentional budget change requires a measured ADR, updated platform/
feature matrix, and user-visible consequence analysis. Independent security,
correctness, privacy, accessibility, durability, and interoperability gates
still apply even when every performance budget passes.

The crypto-economic moratorium permits only specifications, valueless local
vectors and deterministic simulation; it forbids live tokens, wallets,
rewards, auctions, validators and value-bearing reservations. Performance
results do not lift it. The workload-safety moratorium is independent and is
not lifted by throughput, isolation, checkpoint, or verifier measurements.
