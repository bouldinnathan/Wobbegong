# Agent map

Read [AGENTS.md](../AGENTS.md) for boundaries and
[the delivery plan](PRIVATE_ALPHA_PLAN.md) for the product path. Run
`python3 task.py` for current progress; `python3 task.py next` selects the
first active item. Keep work on a `wip/<work>` branch from `dev`.

## Current E2E application

| Path | Purpose |
| --- | --- |
| `crates/wbg-crypto` | Identity, X3DH, ratchets, group keys, media encryption. |
| `crates/wbg-dht` | Encrypted subkeys and signed monotonic writes. |
| `crates/wbg-vault` | SQLCipher local state and encrypted block storage. |
| `crates/wbg-overlay` | Sealed envelopes, onion routes, relay transport. |
| `crates/wbg-daemon` | Local IPC, application state, CLI and desktop entry. |
| `clients/wobbegong-secure` | Browser UI and loopback capability gateway. |
| `crates/wbg-e2e-tests` | Deliberate live multi-node integration tests. |

The old `secure-*` crates and GTK candidates remain for targeted regressions
and historical context. The local plaintext prototype is
`clients/wobbegong-local`; its API stays on numeric IPv4 loopback.

## Find and check a change

Search with `rg`, then read a narrow line range. Outline a large Rust file
before opening it:

```sh
rg -n '^\s*(pub(\([a-z]+\))? )?(async )?(fn|struct|enum|trait|impl|mod) ' FILE
```

Use the focused commands in [TESTING.md](TESTING.md). Rust builds share
`target/`. Run deterministic independent checks in parallel only when they
do not share state or timing assumptions. The development worker ceiling is
80% of available compute; VM campaigns occur for specific bugs or transition
reviews. `task.py` stores short progress notes and no evidence receipts.
