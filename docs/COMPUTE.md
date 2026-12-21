# Cooperative compute

Wobbegong's long-term compute model is BOINC-like useful service: an explicitly
opted-in contributor runs a narrowly reviewed workload under declared resource
and data rules, independent parties validate the result, and only verified
delivery can become eligible for future settlement. Idle hardware, benchmark
claims, offers, heartbeats, and self-created demand earn nothing.

The current repository implements a deterministic fixed-runner admission and
validation state machine plus a separate local contributor-control model and
durable one-shot control CLI. The CLI records explicit operator consent,
resource caps, pause/drain/stop state, and replay watermarks only. It does not
execute workloads, isolate or launch a process, schedule a GPU cluster, accept
Internet jobs, train AI models, issue valuable credits, or prove arbitrary
computation correct.

## Active gates

Two independent moratoria apply:

- The workload-safety moratorium prohibits external anonymous job intake,
  requester-supplied or arbitrary code, private AI work, and training or
  fine-tuning. Current fixtures may use only local synthetic data and narrow
  reviewed fixed runners/parsers.
- The crypto-economic moratorium prohibits a live token, wallet, reward,
  validator network, auction, slashing contract, bridge, or value-bearing/public
  market. Current receipts and permits are valueless test artifacts.

Lifting one moratorium does not lift the other. A later ADR must name the exact
new workload and settlement capabilities and the completed review gates.

## Evaluation of optional computing

**Recommendation for LATER-02** — Keep execution disabled. The current
controls can record a choice to contribute. They cannot enforce that
choice against a running job or independently establish its result.
Installing, linking or running a router gives no consent to compute.

| Question | Evidence and limit |
| --- | --- |
| Can the operator refuse or stop? | The [local controller checks](../crates/contributor-control/tests/adversarial.rs) passed for every lifecycle mode, rejection of reused consent and revocation from active, paused and draining states. No worker exists to stop. |
| Can a job exceed its share? | The fourth check rejected policy values beyond the CPU, memory, disk and egress ceilings. A policy rejection gives no measurement of OS enforcement, shared-device contention or cleanup after a crash. |
| Can an independent party detect an incorrect result? | The [verification fixture](../crates/work-verification/src/lib.rs) supplies synthetic votes and a predetermined output commitment. Agreement between those votes cannot demonstrate correctness. |
| Can it be removed without affecting chat? | The Linux daemon’s build and runtime dependency graph, including all daemon features, excludes the contributor controller, service and work verifier. Keep their state, enrollment and stop controls separate. |

The smallest useful follow-up would have one reviewed, immutable
operation on a fixed local synthetic input with an independently
calculated answer. For example, counting the four values in the sequence
`0, 1, 1, 3, 3, 3` must return `1, 2, 0, 3`. A verifier must reject a
wrong count even when every simulated worker agrees. The example is a
review case only. There is no approved implementation or parser.

Before reconsidering, require independent review of that exact operation
and parser, external limits on all resources, no network or account
access, and a local stop that demonstrably removes the running process
and releases its resources by a declared deadline. Repeat after restart
with stale consent and an interrupted job. Any resumed work without
fresh consent or any impact on messaging rules out a pilot. This
evaluation grants no execution authority.

## Current local contributor control

`wobbegong-contributor-service` is deliberately separate from every messaging
client. Its one-shot `wobbegong-contributor` CLI starts `Off` and supports only
`init`, `status`, `activate`, `pause`, `resume`, `drain`, `complete-drain`, and
`stop`. Activation requires all CPU, memory, disk, and egress capacity/floor/cap
values plus four separately named acknowledgements. There is no bundled yes,
implicit initialization, background daemon, stdin protocol, listener, job
schema, runner, scheduler, wallet, or reward command.

The bounded deterministic journal is local and unanchored. It detects complete
corruption, repairs only a physically incomplete final frame on a mutation open,
and replays every retained command through a fresh controller. Read-only status
never repairs state. Local checksums cannot detect replacement with an older
internally valid journal, so a later workload integration would still require
external freshness, authoritative host reconciliation, and fail-closed startup.
No such workload integration exists.

State lives in a contributor-specific directory rather than the messaging
client's directory. POSIX builds enforce owner-only artifacts, no-follow opens,
descriptor identity, and single-link files. Windows rejects reparse points and
deny-shares open lock/journal/staging handles. Safe standard-library metadata at
the current MSRV cannot detect a Windows hard-link alias that predates opening,
and Windows directory-entry flushing is weaker; neither limitation can enable
work because all execution and intake capabilities remain literal `false`.

## Roles and authority

| Role | Authority | Forbidden authority |
| --- | --- | --- |
| Requester | Funds one declared task and supplies permitted inputs | Choosing unreviewed code, validator outcome, or host policy |
| Scheduler | Matches a compatible funded task to an eligible offer | Minting value, weakening the manifest, or bypassing physical reservations |
| Runtime-policy authority | Approves exact runner/parser versions and isolation profile | Treating a requester signature as runtime approval |
| Contributor | Explicitly offers bounded compatible resources and may accept work | Claiming credit for offers, benchmarks, or unverified output |
| Application verifier | Checks a result under a task-specific policy | Reading unrelated task data or voting on its own conflicting output |
| Accounting/clearing plane | May settle one final verified receipt after its own finality gates | Reinterpreting provisional work fields as final or ordering messages |
| Host operator | Pauses, drains, or wipes eligible scratch on its machine | Being silently enrolled or subjected to a hidden remote preservation hold |

An operator, device, process, or failure-domain bucket performing conflicting
provider, scheduler, verifier, and funding roles must be discounted or excluded
according to the task's declared fault model. Many keys do not create many
independent parties.

## Work-unit manifest

Every accepted task needs one canonical, signed, immutable
`WorkUnitManifest`. The eventual machine-readable schema must bind at least:

- manifest and application/protocol version;
- requester, independent funding source, scheduler, intended beneficiary, and
  federation/domain scope;
- exact reviewed runner/parser identity, artifact digests, configuration, and
  runtime-policy generation;
- workload class and compatible CPU architecture, instruction features, GPU
  vendor/model/API, RAM, VRAM, disk, accelerator topology, and driver/runtime
  requirements;
- maximum CPU/GPU time, wall time, RAM/VRAM, scratch and retained disk, process/
  thread count, IOPS, power/thermal budget, ingress, egress, connections, and
  destination policy;
- input commitments, sizes, encryption recipients, allowed plaintext readers,
  staging location, retention, and deletion rules;
- output and complete checkpoint schemas, maximum sizes, canonical parsers, and
  acceptance predicates;
- redundancy/copy count, verifier policy, fault assumptions, deadline,
  cancellation, retry, and ambiguity rules;
- pause/drain/checkpoint behavior and whether migration is valid; and
- exact service unit, maximum funded units, and terminal horizon.

Unknown critical fields, missing bounds, incompatible dimensions, or a runner
not approved by the independent runtime-policy authority fail before assignment.
No free-form command line, container image, URL, script, model, plugin, or
requester-supplied executable can hide in an optional field.

## Offers and physical admission

A `ComputeOffer` is a short-lived compatibility hint, not capacity or work
evidence. It declares only the resources, runtime profiles, schedule, data-
privacy classes, network policy, and local constraints the operator explicitly
offers. Positive scheduling relies on current measured/observed availability,
not the contributor's claimed benchmark alone.

One installation-wide `InstallationResourceLedger` owns the physical ceilings
for CPU, GPU, RAM, VRAM, disk, IOPS, ingress/egress, power, processes,
connections, and overlapping work. A specialized provider compute ledger must
reserve a projection of that root; it may not maintain a second independent
counter. Admission remains closed after startup or restart until an
authoritative host scan reconciles existing files, processes, devices, sockets,
and outstanding assignments.

Reservations use half-open time windows, checked arithmetic, conservative
headroom, and one-use IDs. Unknown external consumption reduces available
capacity. A successful local reservation proves only that cooperating software
did not overbook its reconciled ledger; it does not prove that a hostile machine
reported real hardware or kept its promise.

## Two-phase scheduling and data locality

Scheduling has two distinct phases:

1. **Plan.** Filter for exact runtime/resource/data-policy compatibility,
   locality, deadline, fault-domain constraints, funding, and current physical
   headroom. Estimate staging, checkpoint, validation, and return traffic in the
   same dimensions as the offer.
2. **Commit.** Durably bind one manifest, funding allocation, installation
   reservation, provider, scheduler, beneficiary, verifier policy, and
   authenticated admission time before exposing an assignment or releasing
   inputs.

The current `WorkCoordinatorStore` uses a permanent prepared-intent slot before
calling a verifier that may consume funding or capacity. An indeterminate call
leaves the exact intent blocking fresh mutation until recovery resolves it. A
missing or malformed intent is never interpreted as no assignment.

Data-local scheduling should prefer a compatible worker already authorized to
access the needed encrypted input, or move an explicitly authorized task copy
under a job-local key. Locality is an optimization, not permission to broaden
the plaintext recipient set.

## Runtime isolation

A runner allowlist is not a sandbox. Before any nonlocal pilot, the runtime must
be independently reviewed and enforce:

- an immutable verified runner and dependency closure;
- unprivileged process identity and a minimal read-only host view;
- separate input, scratch, checkpoint, and output mounts with exact quotas;
- no host devices, sockets, credentials, home directory, clipboard, keyring,
  container daemon, or metadata service unless the manifest explicitly needs a
  narrowly brokered capability;
- default-deny network access with destination, protocol, connection, byte,
  packet, DNS, and time limits;
- CPU/GPU/RAM/VRAM/IOPS/process/power/wall-time enforcement outside the guest;
- deterministic termination and cleanup after cancellation, failure, or expiry;
- bounded logs that exclude secrets and task plaintext; and
- a separately protected monitor able to stop the runner when any bound fails.

Virtualization, containers, WASM, seccomp, namespaces, cgroups, GPU partitioning,
and hardware isolation are candidate mechanisms, not interchangeable security
claims. GPU drivers and accelerators substantially enlarge the host attack
surface and require their own supported-version and reset behavior.

## Task privacy and recipient fanout

“Anonymous compute” is not a valid blanket label. At minimum, document what the
requester, scheduler, worker, verifier, storage/staging provider, network
observer, and clearing participants learn.

Each task declares one privacy class and exact plaintext recipients:

- **public deterministic:** inputs and result may be public, but identities and
  network metadata can still leak;
- **selected-worker plaintext:** only named selected workers receive a job-local
  input key;
- **selected-worker-and-verifier plaintext:** workers and the exact verifier set
  can decrypt the fields required for validation; or
- **cryptographically verifiable special case:** a reviewed application-specific
  proof or trusted-execution profile exposes only its declared outputs and trust
  assumptions.

The current workload-safety moratorium permits only local synthetic fixtures.
It specifically blocks private AI data and training/fine-tuning. General fully
private arbitrary computation is not promised.

Task ciphertext uses unrelated job-local identifiers and keys. The clearing
plane receives only the minimum one-use receipt and settlement commitments; it
must not receive filenames, room IDs, content locators, prompts, datasets,
models, detailed outputs, or worker network locations.

## Checkpoints and retries

A checkpoint is complete only if its application-specific schema contains all
state needed to resume without duplicating accepted work, skipping validation,
reusing an AEAD nonce, or silently changing the result. It binds:

- manifest/application/runtime version and task/assignment generation;
- processed input ranges and deterministic ordering state;
- random seeds and nondeterminism policy;
- model/optimizer or other algorithm state when the workload class permits it;
- output-so-far and integrity commitments;
- resource counters and remaining ceilings;
- authenticated creation time, provider, and runner identity; and
- encryption recipients, retention, and terminal expiry.

A partial file, process memory snapshot, or application-defined “percent done”
is not automatically a valid checkpoint. The canonical parser rejects missing,
extra, reordered, oversized, incompatible, or rollbacked state. Resume creates
one descendant execution attempt under the original funded ceiling.

## Validation and evidence

Validation is application-specific. A result is accepted only when an immutable
`ComputeVerificationPolicy` defines the verifier roster or selection rule,
quorum, tolerated malicious/unavailable buckets, conflict exclusions, canonical
output parser, comparison/proof rule, and maximum false-accept probability.

Independent verifier votes bind the complete manifest, assignment, provider
evidence, output/checkpoint commitment, measured units, authenticated time,
authority epoch, and terminal decision. Votes for different outputs never mix.
Accepting votes cannot exceed provider evidence or the funded allocation.

Redundant execution is not automatically useful validation. Correlated runner
bugs, shared libraries, copied results, verifier/provider collusion, and
nondeterministic output need explicit controls. A task that cannot define a
meaningful independent check remains unsupported.

## Evidence and settlement boundary

The current `wobbegong-work-verification` crate can produce an
`EarnedWorkPermit`/`EarnedWorkReceipt` only after its injected verifiers accept
an independently funded, physically reserved, fixed-runner assignment and an
identical conflict-filtered result quorum. The receipt is provisional local
evidence, not money and not directly mintable.

The valueless M0 capacity-bank adapter can map one complete recovered receipt to
one reviewed typed legacy-economics command. It durably claims a separate source
nullifier and outer intent, but a production path still needs a concrete
producer-store recovery policy, one coordinator spanning producer/physical/
economic state, reviewed cryptography, permissioned finality, and an externally
authenticated complete-state anchor.

Future settlement may pay exactly one of requester escrow or a pre-funded
public-service pool after the service-specific proof passes. The same receipt
cannot also earn a second system reward. Idle capacity, offers, rejected work,
self-funded demand, and replayed evidence yield zero.

## Pause, drain, cancel, and failure

Contribution starts `Off`. The user chooses workload classes, schedules, power,
thermal, network, storage, and concurrency ceilings before enabling it.

- **Pause now** rejects new work and terminates or crash-safely checkpoints
  active work within a published deadline. Afterward no donated process,
  reservation, socket, transfer, or serving task remains active.
- **Drain** rejects new work while completing or policy-authorized-migrating
  eligible obligations, then releases every reservation cleanly.
- **Cancel** follows the manifest's authorization and deterministic funding,
  checkpoint, cleanup, and evidence rules. It cannot be used to duplicate a
  refund or erase already accepted provider exposure.
- **Host constraint failure** stops the task when CPU/GPU/RAM/disk/network/
  power/thermal bounds cannot be maintained. Only predeclared locked value or a
  bounded bond may be at risk after the required evidence and appeal process.

The host operator always retains practical control of their machine. Software
cannot force a root user to preserve bytes or continue work, and no requester
may impose a hidden preservation hold.

## Supported and unsupported workload classes

During the workload-safety moratorium, the only permitted modeled workload
class is a local synthetic fixed-runner fixture with synthetic data and no
arbitrary egress. No runner or execution sandbox exists in this repository;
the current Rust crate models admission and verification state only.

Candidate post-review classes include deterministic rendering/encoding,
content-independent integrity transforms, explicitly public scientific batch
work, and narrowly specified application kernels with bounded canonical output.
Each requires its own ADR, isolation profile, verifier, vectors, and measured
resource model.

Unsupported classes include:

- arbitrary shell, container, VM, WASM, script, plugin, model, or URL supplied
  by a requester;
- private AI work, training, or fine-tuning under the active workload-safety
  moratorium;
- workloads requiring unrestricted Internet or host filesystem/device access;
- tasks with no independent correctness check;
- tightly synchronous low-latency work split across unreliable WAN workers;
- indefinite services disguised as batch jobs; and
- jobs whose worst-case resource, checkpoint, output, or recipient fanout is
  not bounded before acceptance.

Banking credits for months cannot bank physical compute. A future balance is a
best-effort ability to bid; actual execution still requires compatible online
providers, funding, physical reservations, data policy, and deadline capacity.

## Required schemas and tests

Before a remote compute pilot, publish versioned machine-readable schemas for
`ProviderComputeLedger`, `ProviderComputeReservation`, `ComputeRuntimePolicy`,
`ComputeVerificationPolicy`, `WorkUnitManifest`, `ComputeOffer`,
`ComputeAssignment`, `ComputeEvidence`, `ValidationRecord`, and the complete
application-specific checkpoint formats.

Required tests include:

- manifest/parser fuzzing and cross-version canonical vectors;
- crash at every admission, funding, reservation, checkpoint, vote, settlement,
  cancel, and refund boundary;
- stale backup, replay, duplicate vote, mixed output, beneficiary substitution,
  self-funding, and correlated verifier/provider attacks;
- CPU/GPU/RAM/VRAM/disk/IOPS/network/process/power escape and exhaustion tests;
- malicious input/output/archive/model fixtures and log/secret leakage checks;
- pause/drain/cancel deadlines and complete cleanup; and
- calibrated useful-work supply, staging/checkpoint/validation overhead, queue
  latency, deadline, and failure behavior by exact compatibility class.

See [the architecture](ARCHITECTURE.md),
[cooperative-capacity specification](COOPERATIVE_CAPACITY.md),
[cryptography requirements](CRYPTOGRAPHY.md), and [roadmap](ROADMAP.md).
