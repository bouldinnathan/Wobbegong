# `wbg-vault`

Headless-safe `SQLCipher` 4 endpoint state vault and an isolated quota-bounded
ciphertext `BlockStore`.

## Capabilities

- **`VaultDb` (`vault.db` + `vault.salt`)**: Derives a 256-bit key via `Argon2id`
  (`m_cost = 19456 KiB`, `t_cost = 2`, `p_cost = 1`, `Zeroizing<[u8; 32]>`) and
  applies `PRAGMA key = "x'<64-hex>'"` before any schema check, with zero GNOME
  Keyring / desktop D-Bus dependency.
- **Typed E2EE Endpoint Persistence**: Covers `local_account` (with monotonic
  `local_seq_floor`), `prekeys` (with atomic `consume_one_time_prekey`), `contacts`
  (with constant-time `safety_code` verification), `dm_sessions`, `spaces`,
  `channels`, `sender_keys`, `messages` (honest 4-stage `ReceiptState`), `reactions`,
  anti-resurrection `tombstones`, retryable `outbox_journal`, and restart-persistent
  `dht_records` / `dht_subkeys`.
- **Isolated `BlockStore` (`blocks.db`)**: Stores only opaque encrypted chunks keyed
  by `(blob_cid: [u8; 32], chunk_index: u32)` under hard `max_total_bytes` and
  `max_chunk_bytes` (`66_000` default) ceilings, with zero access to `VaultDb` or
  `MediaKey`s.

## Local device identity

The regular client creates the first device in the same transaction as
the account and prekeys. On older vaults, the first authenticated unlock
creates the missing `local_device_identity` table and its row together.
Offline verification never initializes a device. If the table exists,
both paths require the stored signing seed to reproduce a public key
whose binding to the account verifies. A missing row or invalid signature
stops activation.

The local device ID is the hex-encoded Ed25519 public key. The account
signs a versioned statement containing the account ID and device key.
This checks local consistency only. Anyone with the account secret could
sign a new binding, and a full database copy includes both secrets.
This record grants no authority to send, enroll peers or restore a backup.
See [DAY-06 and DAY-10](../../docs/PROJECT_PLAN.md#day--1-everyday-messages-on-linux).

## Local permission for linked devices

The original vault records the active device keys in SQLCipher. A separate
private file, `device-links.local`, holds 32 random bytes without account
IDs, device IDs or key material. On Unix the stored digest also binds
the marker and database inode numbers. A normal restart keeps that match.
Replacing the database or copying the files to another directory can break
it. The owner rotates the marker when approving a new key, withdrawing an
active link or stopping shared history. The marker is synced before the
database transaction commits. An interruption can pause existing links.

Missing or mismatched permission pauses history exports, new chat grants
and incoming linked chat copies. Older approvals without this binding
start paused. [Review paused links](../../clients/wobbegong-secure/README.md#check-a-device-list-after-restoring-a-backup)
on the original desktop. The marker cannot detect a full filesystem
rollback that preserves both files and their identities, or defend against
someone with the original account secret. Other contacts enforce their
own inbox expiry and received revocations.

### Independent Linux permission storage

The [Linux development option](../../clients/wobbegong-secure/README.md#keep-permissions-on-a-separate-linux-filesystem)
reads `WBG_DEVICE_PERMISSION_DIR` when opening a disk vault. SQLCipher
keeps independent random filenames for owner approvals and contact
sessions. Each file holds a random 32-byte value. The permission digest
binds that value to the existing local marker and file identities.
Access changes replace and sync the separate value before committing
the database. The local marker stays stable after enrollment. A restored
database with the old digest cannot resume delivery or authorize history.

The directory must be owned by the database owner, mode 0700, on a
different filesystem. The implementation uses Linux `openat2` and
`/proc/self/fd` to keep the directory pinned during replacement. A
different filesystem ID alone cannot establish independent backups.
Restoring the permission storage too can undo a withdrawal. While the
storage is missing, normal changes to enrolled permissions fail.
The [Linux retirement command](../../clients/wobbegong-secure/README.md#retire-lost-permission-storage)
advances the local marker, then records retirement and withdraws the
selected role’s grants in one database transaction. Owner withdrawals
retain notice targets. Hosted sessions retain replay checks and discard
sealed retries. A signed withdrawal can still arrive while retired.
The next explicit grant requires private storage on another filesystem
and a new random value. Unenrolled vaults keep the local-only default.

To exercise both roles, set `WBG_DEVICE_PERMISSION_DIR` to a **nonexistent**
test directory under a private scratch directory on a filesystem other
than `TMPDIR`. Run `cargo test -p wbg-daemon --lib --features android-inbox-lab -- device_storage_retirement_ends_links_and_hosted_sessions_without_the_disk --ignored`.
The test creates and moves its own directory to simulate disk loss.
Discard the scratch directory afterward.

### Verify permissions for one Linux boot

The [boot-scoped option](../../clients/wobbegong-secure/README.md#limit-linked-permissions-to-one-linux-boot)
keeps one permission record per role on a private tmpfs. The slot stores
a random salt and a digest of that salt and the Linux boot ID. After a
boot change, only an explicit permission change can create a fresh slot.
Missing files during the same boot cannot silently create a new grant.

In a disposable Linux shell, set `TMPDIR` to private scratch space on
disk and use a separate tmpfs for the test records. Run

```sh
unset WBG_DEVICE_PERMISSION_DIR WBG_DEVICE_PERMISSION_TPM
export WBG_DEVICE_PERMISSION_BOOT_DIR="$(mktemp -d "${XDG_RUNTIME_DIR:?}/wbg-test.XXXXXXXX")"
cargo test -p wbg-vault --lib -- --ignored device_link_boot_permissions_pause_after_reboot_and_restore
cargo test -p wbg-daemon --lib -- device_inbox_contact_rollback_cannot_retry_a_revoked_copy
```

The owner test substitutes a different boot ID while retaining the old
files. The contact test restores the database in place during the same
boot. Discard both test directories afterward.

### Verify single-disk protection with a software TPM

The [single-disk Linux option](../../clients/wobbegong-secure/README.md#protect-linked-permissions-on-a-single-linux-disk)
uses the kernel TPM resource manager. Each permission change extends
one dedicated SHA-256 NV index with 32 fresh random bytes. The client
checks the resulting digest before committing the vault transaction.
A failed commit can pause other grants for that role. A failed first
enrollment can consume an allocation. Ordinary reads and text delivery
do not extend it. Replaying the disk alone cannot restore an old digest.

Use a disposable Linux guest with **no physical TPM**. Start a fresh
`swtpm chardev --vtpm-proxy --tpm2` instance with guest-local state
outside both test images. Grant the unprivileged test user access to
its resource manager. Use [tpm2_nvdefine](https://tpm2-tools.readthedocs.io/en/latest/man/tpm2_nvdefine.1/)
to provision two unused indices on this virtual device only. Run in
a private scratch directory. Never clear or replace an existing index.

```sh
(
  set -eu
  umask 077
  test "$(readlink -f /sys/class/tpm/tpm0)" = /sys/devices/virtual/tpm/tpm0
  for role in link peer; do
    case "$role" in
      link) index=0x01810001 ;;
      peer) index=0x01810002 ;;
    esac
    policy=$(mktemp)
    printf 'WBG0-%s-v1' "$role" > "$policy"
    head -c 20 /dev/urandom >> "$policy"
    tpm2_nvdefine -T device:/dev/tpmrm0 "$index" -C o -s 32 -g sha256 \
      -a 'nt=extend|authread|authwrite|no_da' -L "$policy"
    unlink "$policy"
  done
)
```

The public policy field labels the role and allocation. Policy
authorization is disabled. Index authorization uses an empty password.
Any process with access to this TPM can read or advance the digest.
The client checks the public name, role, index, flags and size before
use. It never defines or deletes an index. Keep the software TPM state
independent of the disk image. A snapshot of both can undo revocation.

After both commands succeed, unset `WBG_DEVICE_PERMISSION_DIR`, export
`WBG_DEVICE_PERMISSION_TPM=0x01810001,0x01810002` and run only the
volume test below. It uses one role per test image on the shared guest.
At `disconnect-tpm`, stop the test emulator and wait for `/dev/tpmrm0`
to disappear. At `reconnect-tpm`, restart it with the same state and
restore the test user's access. Acknowledge each step as below. Keep
the TPM running through both disk restores. Discard its state afterward.

### Verify a complete Linux volume restore

Use a disposable guest and two empty, private, file-backed ext4 volumes.
Mount them as `owner` and `contact` under `WBG_DEVICE_RESTORE_LAB`. Put
`WBG_DEVICE_PERMISSION_DIR` on a third filesystem in an empty mode 0700
directory or use the software TPM procedure above. Keep the test binary,
working directory and `TMPDIR` outside both images. Run the test as the
unprivileged owner of the test directories. A separate operator controls
the scratch images and the software TPM if used.

```sh
cargo test -p wbg-daemon --lib --features android-inbox-lab -- \
  device_inbox_independent_volume_restore --ignored --nocapture --test-threads=1
```

At each `volume-check` prompt the test has closed both vaults. Complete
the named operation, then enter the exact step name and press Return.

| Step | Operator action |
| --- | --- |
| `snapshot-both` | Unmount both images, save byte-for-byte copies and remount the originals. |
| `restore-owner` | Unmount the owner image, restore its saved bytes, compare against the copy and remount. Keep the contact current. |
| `restore-contact` | Repeat for the contact image, keeping the recovered owner current. |

Leave the permission storage untouched during restores. The test verifies database and
marker contents and inode numbers, signed revocation recovery, rejection
of a sealed retry, preservation of the ordinary outbox and delivery to a
fresh device without duplication. Unmount and discard the scratch images,
snapshots and test permissions afterward.

See [`../../docs/WBG_E2E_SPEC.md`](../../docs/WBG_E2E_SPEC.md).
