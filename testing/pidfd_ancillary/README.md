# Linux pidfd ancillary qualification harness

This excluded Rust 1.91 harness exercises the safe public interface of
`wobbegong-linux-pidfd-ancillary` against the native Linux kernel. It is not a
product runtime, broker, authorization gate, or production enable path.

The harness covers successful per-message credentials and pidfd receipt,
connection-only peer pidfds, nonblocking retry, payload truncation cleanup,
injected `SCM_RIGHTS` including Linux's 253-descriptor maximum, sender
forwarding and exit, pidfd allocation exhaustion, and concurrent exec/fd-count
restoration. The exec race uses a post-exec descriptor inventory rather than a
parent-only census. User/PID namespace probes observe an ancestor sender as PID
zero and prove safe refusal, while a namespace-local `ns_last_pid` control
forces numeric PID reuse and proves the stale pidfd remains bound to the exited
sender.

A one-byte packet proves that an empty caller buffer refuses without consuming
the queued message. A pre-consume forwarding control retains the connection
peer pidfd, then proves that the queued parent packet and forwarded child packet
carry distinct per-message pidfds while the connection peer identity remains
unchanged. Boundary tests additionally cover genuinely misaligned byte storage,
checked arithmetic overflow, and an exact descriptor census for every control
refusal category.

The boundary tests separately induce a real non-restarting-signal `EINTR`, use
a deliberately short test-only receive buffer to observe real `MSG_CTRUNC` and
exact cleanup, and record whether the native kernel rejects an unknown
`SOL_SOCKET` cmsg at send time (the current kernel returns `EINVAL`) or permits
the receiver to refuse it. Parser-only malformed layouts and kernel-impossible
duplicate attachments remain deterministic model evidence.

The Python matrix runner records the exact compiler commits and current
OS/kernel bounds. Every timed command runs in a new session; a Linux subreaper
timeout probe verifies process-group identity, TERM/KILL cleanup, descendant
reaping, and an empty terminal group. Retained command output is bounded and
redacted, and no runtime or release authority is inferred.
