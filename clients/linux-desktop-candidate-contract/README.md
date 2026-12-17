# Experimental Linux desktop candidate contract

[`contract.v1.json`](contract.v1.json) freezes the candidate-neutral functional
surface required by proposed
[`ADR 0013`](../../docs/adrs/0013-linux-desktop-client-and-ffi-strategy.md).
It gives every serious Linux framework candidate and the GTK4/gtk-rs control
the same six-section local synthetic assignment. It also freezes the seven
boundary-safety invariants, candidate-path vocabulary, evidence-output classes,
platform order, and both active moratoria.

This is a fixture contract, not an API, wire or storage schema, candidate
implementation, benchmark plan, performance result, framework decision,
installer, or Linux-support claim. It authorizes no real identity, message,
network peer, value, external workload, requester-supplied code, or private
model. The current v1/v2/v3 child-boundary fixtures cover only a small subset
of this contract and must not be relabeled as a complete candidate.

A path is active for measurement only after its implementation produces every
named evidence class and a reviewed ADR-0013 collection-ready predeclaration
binds those artifacts at a real clean tracked Git `HEAD`. At least three
materially different serious candidates plus the GTK control are required;
omitting another listed path requires a reproducible hard-gate failure.

Validate the canonical contract without writing bytecode into the source tree:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 \
  scripts/validate_linux_desktop_candidate_contract.py
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest \
  scripts/test_linux_desktop_candidate_contract.py
```

No GrapheneOS, broader Android, or Apple implementation is present here. Their
names occur only in the immutable delivery-order policy. The crypto-economic
and workload-safety moratoria remain independently active.

## Supplemental synthetic call trace

[`call-controls.v1.json`](call-controls.v1.json) defines ten fixed operations,
arguments and expected owned views for begin/end, mute, playback mute, fixture
device selection and preview indication. Start from a fresh unlocked synthetic
session with no call. The trace ends without a retained call or preview timer.
No GUI labels, native device names, paths, frames or user data occur in it.

The GTK Rust candidate's actual-widget test replays these rows and decodes its
rendered labels independently. Other candidates must supply their own adapters.
This supplements the frozen v3 trace and leaves `contract.v1.json` unchanged;
it does not complete the six-section contract or native media/portal evidence.
