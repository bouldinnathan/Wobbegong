# Private-alpha data, backup and deletion instructions

These instructions describe the approved scope and current readiness. They do
not make the unfinished recovery or account-deletion workflow available to
testers. Until the entry point, deletion controls and human-admission checks
are complete, use synthetic data in disposable test profiles only; do not rely
on this build as the only copy of an account or as a way to erase all copies.

## Data to protect

Treat the private profile configuration, encrypted local repository, system
Secret Service entries used for repository wrapping and its authenticated store
anchor, and any exported recovery material as persistent account data. The
repository can hold encrypted messages, identity/device history, tombstones,
and local state. Attachments, previews, indexes, caches, logs, crash reports,
filesystem snapshots and OS backups may create additional copies or metadata.
Do not assume that encrypting the database also encrypts every file, log, cache
or backup on the device. Keep the user profile and backups access-controlled
and include the system keyring in the custody plan; the database by itself may
not be usable for recovery.

## Backup and recovery

The approved v1 recovery method is a source-authorized device-to-device
ceremony onto a fresh target. Keep an unlocked recovery-capable source device
available, verify the target through the displayed one-use offer/confirmation,
and select only the history to transfer. The source decrypts and re-encrypts
that history for the target; session ratchets, counters, replay windows and
writer epochs are recreated. Keep the source device until the target confirms
the account binding and the selected history has been checked.

Do not copy the database, keyring files or profile directory to another device
and call that a supported backup. No portable offline export, passphrase,
cloud, guardian or escrow fallback is approved. The recovery UI and full user
workflow are not yet accepted, so testers must not treat recovery as available
until that workflow and its admission checks pass. Losing every
recovery-capable device currently means the account cannot be recovered.

## Deletion

Account shutdown, deletion of this device's local profile, and deletion of an
owned message or attachment are different actions. The current private-alpha
build has no accepted account-wide deletion workflow. Do not claim that
removing a local profile deletes the account or its remote copies, and do not
manually remove database/keyring files as a substitute for a supported deletion
action.

When an account-wide control is admitted, it must ask for explicit owner
confirmation, identify affected devices and copies, and show completion
separately for each scope. It must not infer deletion from inactivity or from
contributing no storage.

The approved owned-content deletion semantics require an authorized device to
request deletion with the account's deletion capability. Endpoints erase local
plaintext, indexes, previews, cached content and the per-object content key,
while retaining the minimum authenticated tombstone needed to stop stale
recovery copies from resurrecting the item. Display `local_erased`,
`remote_requested`, `backend_confirmed`, `expiry_pending` and `irreversible` as
distinct states. A remote request is not a global-erasure promise: recipients
may have copied plaintext, and screenshots, independent backups, malicious
clients and unavailable providers may retain copies.

Remote-copy expiry and orphaned-account cleanup need a separately reviewed
trigger, grace period and deletion authority; no lifetime is selected here.
This document does not claim that the account-wide workflow, recovery UI,
deletion propagation or human-admission gates are complete.
