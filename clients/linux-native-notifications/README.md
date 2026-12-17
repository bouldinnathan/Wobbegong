# Native notification transport

Rust-only transport for a fixed, content-free synthetic notification. It is not
a core authorization API. Tauri integration is implemented. Its displayed Mako post/cancel/click and
explicit authorization workflow passes on a disposable Arch guest; broader
lifetime and accessibility coverage remains open.

`receive_action` binds the original unique daemon owner, notification ID and
30-second deadline. It accepts only the matching default action once, rejects
owner loss and cancellation, and closes only the original owner's notice.
The returned `ActionReceipt` retains the connection and original deadline.
Call `check_current` before delivery and again after waiting for the worker,
immediately before publication; also validate the native window and session.
Refusal is sticky. Consume the receipt with `close` to perform bounded cleanup.
Failures do not imply rollback of an already posted notification.

Pinned Rust 1.91 formatting, three state tests, strict all-target Clippy and the
native probe build passed. The exact probe passed ten isolated D-Bus fixture
cases, including forged actions, owner changes, cancellation, expiry and timeout.
Evidence is retained in `target/step09-shared-trace-20261025/native-notifications-v1/`.
These checks establish protocol behavior, not graphical notification-daemon,
Tauri integration, accessibility or production acceptance.
