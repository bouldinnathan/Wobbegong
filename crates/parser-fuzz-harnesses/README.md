# Parser fuzz harnesses

This private crate exposes compile-checked, engine-agnostic `fuzz_one_*(&[u8])`
entry points for three existing public parsers:

- `RecyclingCommand::decode_canonical`;
- `RelayRecoveryTip::from_canonical_bytes`; and
- `LedgerRecoveryTip::from_canonical_bytes`.

Each entry point returns normally when its parser rejects an input. If a parser
accepts, the harness asserts that the public encoder reproduces the input bytes
exactly. The crate uses no unsafe code and adds no new direct third-party
dependency; its direct dependencies are the three existing workspace crates.
The harness intentionally panics when an accepted value fails that canonical
round trip; any panic raised by the parser or encoder also propagates to the
fuzz engine and must be retained as a finding.

The test suite supplies a deterministic smoke corpus: the committed legacy
recycling vectors, every prefix, one-byte-at-a-time mutations, explicit
domain/length boundary shapes, valid recovery tips produced by the public
stores, and a small pinned xorshift byte stream. These tests make the harnesses
compile and catch basic regressions. They are **not** evidence that a
coverage-guided fuzz engine, sanitizer, instrumentation, minimizer, sustained
campaign, or corpus-coverage analysis has run.

## Recommended engine limits

Keep ordinary coverage campaigns small and fast, and run maximum-size boundary
work as separate, scheduled campaigns. The following are conservative starting
guardrails for one worker; they are not measured capacity guarantees:

| Target | Parser ceiling | Engine `max_len` for ceiling + 1 | Worker RSS limit | Per-input timeout |
| --- | ---: | ---: | ---: | ---: |
| recycling command | 8 MiB command | 8,388,609 bytes | 512 MiB | 10 s |
| ledger recovery tip | 64 MiB snapshot | 67,108,922 bytes | 2,048 MiB | 30 s |
| relay recovery tip | 256 MiB snapshot | 268,435,504 bytes | 8,192 MiB | 120 s |

The ledger value includes its 57-byte domain/generation/length envelope plus
one byte; the relay value includes its 47-byte envelope plus one byte. For
libFuzzer these columns map to `-max_len`, `-rss_limit_mb`, and `-timeout`.
Translate them to equivalent hard per-worker limits for another engine, and
also enforce a host/container memory ceiling so concurrent workers cannot turn
individual limits into host-wide exhaustion.

Use stages rather than beginning every campaign at the hard ceiling:

1. continuously fuzz up to 64 KiB with a 2-second timeout;
2. promote retained corpus entries through 1 MiB and then 8 MiB tiers;
3. run recycling at 8 MiB - 1, 8 MiB, and 8 MiB + 1;
4. run ledger snapshots near 16, 32, and 64 MiB, including the exact ceiling
   and ceiling + 1 declared-length cases; and
5. run relay snapshots near 64, 128, and 256 MiB in isolated, low-concurrency
   workers, again including exact and over-limit declared-length cases.

Measure peak RSS and execution time at each stage before increasing worker
count. Treat an engine OOM or timeout as a finding to reproduce and minimize,
not as permission to silently raise a limit. The deterministic smoke corpus
does **not** establish parser amplification safety, bounded live memory,
algorithmic-complexity safety, or acceptable near-limit latency; those claims
require sustained instrumented campaigns and reviewed measurements.

All inputs are local synthetic test material. This crate runs no external job,
executes no requester-supplied workload, creates no valuable credit, and lifts
neither the workload-safety nor crypto-economic moratorium. It grants no native
platform support or promotion: delivery remains Linux desktop, then
GrapheneOS/no-Google, broader Android, and Apple.
