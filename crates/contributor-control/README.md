# Contributor control-plane model

`wobbegong-contributor-control` is an isolated, local-only state model for an
eventual shared-compute contributor control plane. It starts off, requires a
fresh explicit consent record before activation, preserves foreground resource
floors, and models pause, resume, drain, and stop transitions.

It is not a runner, scheduler, sandbox, daemon, host scanner, reservation
ledger, network service, wallet, or settlement implementation. It accepts no
workload, opens no socket, starts no process, reads no task data, and creates no
economic value. An `Active` snapshot means only that the local model has valid
consent and a bounded policy; it does not mean that work can execute.

Both independent moratoria are hard-coded active:

- the workload-safety moratorium prohibits external anonymous jobs,
  requester-supplied or arbitrary code, private AI work, training, and
  fine-tuning;
- the crypto-economic moratorium prohibits live tokens, wallets, rewards,
  auctions, settlement, and other value-bearing paths.

The resource policy records observed local CPU, memory, disk, and egress
capacity, a protected foreground floor for every donated dimension, and a
contribution cap that must fit entirely below that floor. These are caller-
supplied control-plane facts, not native OS observations or enforcement.

The controller is intentionally in-memory and non-cloneable. Its consent and
policy replay watermarks survive stop/drain transitions within one instance,
but not process restart; a future durable integration must define and review a
crash-safe checkpoint format before treating either watermark as an authority.
