# Native file chooser transport

This Rust-only component opens one parented `OpenFile` portal request. It sends
at most one local `PathBuf` through a native channel, then retains the original
portal owner until cancellation, owner loss or the caller's original deadline.
Selection does not read a file or authorize sending it.

The caller must obtain the parent from its actual live window, continuously
revalidate the original model operation and window, discard selection on any
refusal, and retain its cleanup slot until the transport worker is terminal.
Parent syntax validation does not prove window ownership. A queued path is not
a current-owner check or a terminal receipt.

Requests use a private connection and random derived handle. Refusal attempts
`Close` only against that handle on the original unique owner; foreign returned
handles are never cleanup authority. Explicit connection close is bounded to
one second. `CleanupUnconfirmed` reports failure of that connection close;
successful connection close does not prove a portal dialog was rolled back.
Cancellation and expiry otherwise return the fixed `Unavailable` category.

Local tests cover URI byte/length validation, response shape, required parent,
and pre-connection cancellation/expiry. `examples/picker_probe.rs` is a bounded,
fixed-output private-bus probe, guarded by `WBG_PRIVATE_PICKER_PROBE=1`.
Graphical chooser and Tauri worker/window/UI integration remain separate work.
