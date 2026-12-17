# Native pickle cleanup comparison

This standalone fixture compares published vodozemac 0.10.0 with the exact
[local cleanup patch](../../third_party/VODOZEMAC_PATCH.md). It is excluded from
the production workspace and is not installed. Only this fixture enables
vodozemac's low-level API to build authenticated malformed test inputs.

On Linux/glibc with a C compiler, Rust, Python 3.11+ and the locked dependencies:

```sh
cargo fetch --locked --manifest-path testing/pickle_cleanup/Cargo.toml
python3 scripts/run_pickle_cleanup_probe.py --offline
python3 scripts/run_pickle_cleanup_probe.py --offline --root-ratchet
```

The runner validates source provenance, builds with release optimization level 3
under a private temporary directory,
and sets `LD_PRELOAD` only for fifteen isolated fixture processes. Its C observer
looks for one fixed **public, nonsecret** marker in live allocations immediately
before glibc deallocation. It bounds scans to 1 MiB and emits only a count, never
allocation contents. No credentials, user messages or actual account data are
used. The observer does not run inside the endpoint, cargo, compiler or services.

For each build, the fixture exercises account and session restoration, malformed
JSON, authenticated invalid CBC padding, bad MAC, wrong key and truncated input.
Successful restores compare identity/session state and exact repickled ciphertext.
The original JSON/padding failures must retain the marker; patched cases must not.
All remaining cases must have zero marker-bearing deallocations. A fifteenth
process exchanges encrypted messages in both directions across the two builds.
Missing observer output, a missing baseline reproduction, unexpected output, a
failed assertion or any patched marker count refuses the campaign.

The JSON report records actual counts and artifact/source hashes. Sources are
checked before and after execution. Temporary build artifacts are removed; retain
the report if evidence is needed. Other fixture dependencies match the production
lockfile's versions, sources and checksums. CI configuration does not establish
that CI ran, and this experiment neither proves universal secret erasure nor
independent implementation interoperability. Production promotion remains disabled.
