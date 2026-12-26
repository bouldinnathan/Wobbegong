# `wbg-daemon` (`wbgd` & `wbg`)

Headless end-to-end encrypted Wobbegong node daemon (`wbgd`), library handle (`DaemonHandle`), and local CLI driver (`wbg`).

## Limit incoming requests

In a development build, unlock your account and run `wbg requests` or
`wbg requests limits` to see your current limits and blocked senders.
These commands set the defaults and show the resulting settings.

```sh
wbg requests limits 10 50
wbg requests
```

The first number covers the last hour and the second covers the last
24 hours. Both limits apply across all senders. Each accepts 0 through
1,000. Set either to zero to stop unsolicited first contacts and invitations
to new spaces. Existing conversations, membership updates and personal
invitations stay available.

Use `wbg requests block ACCOUNT_ID` to decline new requests from one sender,
including personal invitations. Replace `ACCOUNT_ID` with their full
`WBG0:` account ID. For a saved contact, use `contact_id` from
`wbg contacts list`. To reverse this, use `wbg requests unblock ACCOUNT_ID`
with an ID from `blocked_senders`. The vault can hold 256 sender blocks.
Counts and blocks stay local. Blocking requests leaves existing conversations
and router connections in place.

The local API uses `GET /api/v1/account/request-limits` to read settings.
Send a `POST` to the same path with both `hourly` and `daily`, or just
`block_account` or `unblock_account`. Both methods return `hourly`, `daily`
and `blocked_senders` for the unlocked account.

## Delete a received DM from this vault

In development builds after v0.1.4, use `wbg dm list CONTACT_ID` in
a private terminal to find the message ID. Review the account, sender
and timestamps before typing `DELETE`. Press Enter to cancel.

```sh
wbg delete-for-me MESSAGE_ID
```

The command [removes a received DM locally](../../docs/PRIVACY.md#delete-for-me).
The sender keeps their copy. The separate `wbg delete MESSAGE_ID`
command requests deletion of a message you sent or a post in a Space
you own.

## Review a Space before joining

In development builds after v0.1.4, unlock the client and run
`wbg spaces list`. Pending invitations appear under `invitations` and
active memberships under `spaces`. Replace `SPACE_ID` with a pending
invitation’s `space_id`.

```sh
wbg spaces join --pending SPACE_ID --review
```

Review alone leaves the invitation pending. To proceed, run
`wbg spaces join --pending SPACE_ID`. For a code sent separately, run
`wbg spaces join` and paste it at the hidden prompt. This keeps the code
out of your shell history. Check the full owner ID, membership count and
rules. If the owner added house rules, the terminal displays them
separately and asks you to type `agree`. Type `join` to accept the
Space rules and enter, or press Enter to cancel.

To include [fixed house rules](../../docs/PRIVACY.md#before-joining-a-space)
when creating a new Space, choose a UTF-8 text file of up to 2,048 bytes.
Leave out secrets. People who receive an invitation can read the text.

```sh
wbg spaces create "Reef Research" --rules-file ./house-rules.txt
```

Use the updated client and daemon on all participating devices. Omit
`--rules-file` to create a Space without additional house rules.

Use `wbg spaces dismiss SPACE_ID` and type `dismiss` to remove the
invitation locally. Only the owner can remove you from their roster.
After joining, `wbg spaces rules SPACE_ID` shows the rules and any recorded
acceptance time. [What the recipient controls](../../docs/PRIVACY.md#before-joining-a-space)

If the review warns about [an older Space](../../docs/PRIVACY.md#older-spaces-and-missed-updates),
members may miss removals. If another active Space already uses the same
network record, joining is blocked. You can still dismiss the offer and
ask the owner to create a replacement with an updated build.

Members can run `wbg spaces remove-local SPACE_ID` to
[remove a Space from this vault](../../docs/PRIVACY.md#remove-a-space-from-this-vault).
Check the name, ID, owner and channel count. Press Enter to cancel.
Typing `REMOVE` deletes local channel history and keys. The command
requires an interactive terminal. Contact the owner separately to leave
their roster.

## Export your Space posts

With your vault unlocked, run `wbg spaces list` and replace `SPACE_ID`
below. Choose a new filename. The output is **unencrypted** and remains
readable after you lock the vault or remove the Space.

```sh
wbg spaces export-mine SPACE_ID --output my-posts.json --consent
```

The command refuses to overwrite a file. It prints counts and saves
only [eligible text and timestamps](../../docs/PRIVACY.md#save-your-own-space-posts)
in chronological order. `omitted_unconfirmed` counts posts attributed to
you without a local record of authorship. You cannot restore a Space
from this personal copy.

## Router forwarding limits

In development builds, both `wbgd --relay` and managed routers limit
forwarded envelopes to 1 MiB/s per daemon and 768 KiB/s per link. These
limits apply independently of account request limits. Other network
traffic can increase total bandwidth use. See the
[router limits and exposure notes](../../docs/ROUTER_LINKS.md#resource-limits-and-remaining-risks).

## Measure a profile’s disk use

In a development build, open **Account and Vault → Check profile disk use**.
For the running client or router, use the matching profile with the CLI.

```sh
wbg storage usage
```

The command reports bytes in the current data directory. Media includes
the block database and its overhead. The vault includes message history
and SQLite sidecars. Mailboxes, router directory data and other files are
listed separately. Named profiles under `profiles/` are excluded. Select
one explicitly with `wbg --profile NAME storage usage`.

The desktop default of 256 MiB limits encrypted media blocks only.
Changing the media limit does not limit the whole profile. Use
`wbg status` to see the current media allowance and reservations.

On Linux, `allocated` is true. The report uses allocated disk blocks,
including folders, and counts hard links once. On platforms reporting
`allocated` as false, the numbers are file lengths. Files may change during
measurement. If `complete` is false, the result is partial. Unreadable items,
links, filesystem boundaries or the scan budget can cause this. The scanner
stops after 100,000 entries, 16 levels or two seconds between checks.
It never reads file contents. Only one scan runs at a time, on request.

## Test a day with the original desktop powered off

Run [the offline day test](tests/offline_day.py) as an unprivileged user
inside a disposable x86-64 Linux guest. It creates four nested Linux VMs
with separate disks for the original desktop, linked profile, contact
and pinned router. Their Ethernet frames travel over private socket pairs.
The coordinator passes invitation and device handoffs over dedicated
virtio ports. No VM needs a host interface or an Internet connection.
The test uses the daemon and foreground inbox directly. It does not
exercise a phone, optical scanning or background notifications.

Use a trusted local checkout, a static BusyBox, Python 3.11 or later, GNU cpio,
QEMU with KVM access, `mkfs.ext4` and a readable Linux kernel with
virtio PCI, block, network, console and ext4 built in. Allow 4 GiB of
memory and 2 GiB of scratch space. Keep the outer guest running.
The experimental remote feature is for this isolated test only.

```sh
cargo test --locked -p wbg-daemon --lib --features experimental-remote \
  --no-run --message-format=json >target/offline-build.jsonl
runner=$(python3 -c 'import json
print(next(row["executable"] for row in map(json.loads, open("target/offline-build.jsonl"))
           if row.get("executable") and row["target"]["name"] == "wbg_daemon"))')
python3 crates/wbg-daemon/tests/offline_day.py --runner "$runner" \
  --kernel "$TEST_KERNEL" --rehearse
```

Set `TEST_KERNEL` to the kernel image before running the example.
For the short boot permission check, replace `--rehearse` with
`--boot-permissions`. It boots a single 768 MiB guest twice from
one disposable disk without a TPM. A vault reopen must keep the
approval. A cold boot must pause the link and prevent release of a
queued copy while preserving the ordinary outbox entry. After fresh
approval, only the new copy should be ready to send.

The rehearsal uses a 15-second wait. The driver checks clock agreement
at boot and allows four seconds for each signed handoff. The app
rejects a request issued ahead of the approving guest’s clock.
Repeat with `--full-day` in place
of `--rehearse` to wait 86,400 seconds after both owner VMs shut down
and the contact queues a message. Each run creates fresh accounts.
Do not suspend or reset the outer guest. Keep the coordinator running
until it reports the result. An interrupted run must start over.

The driver checks the pinned route, compares safety codes, imports a
selected chat and requires matching 24 hours + 15 minutes consent.
It checks guest shutdown events and process exits, measures elapsed
time with a monotonic clock and checks the guest send and reply times
against the signed deadline. The linked device must recover the queued
message, receive a new one and confirm a reply before the original boots.
Both desktops must then show each expected text exactly once and clear
their ordinary and linked receipt queues. Only the final
`24-hour delivery passed` result verifies the long run.

## Architecture & Security Boundaries

- **Strict Numeric IPv4 Loopback IPC (`127.0.0.1` ONLY)**:
  - `DaemonHandle::spawn` and `wbgd --ipc-addr` strictly require `127.0.0.1:<port>` and reject `0.0.0.0`, LAN addresses, `127.0.0.2`, and IPv6 addresses.
  - Writes `<data-dir>/daemon-ipc.json` atomically with `0600` permissions on Unix (`{"api_url": "http://127.0.0.1:<port>", "capability": "<64-hex>"}`) and removes it on clean shutdown.
  - Every `/api/v1/*` request containing `?` (or `%3f`) or lacking a valid `X-Wbg-Capability` header (verified via `subtle::ConstantTimeEq`) immediately returns `401 Unauthorized`.
- **Headless-Safe Encrypted Storage (`SQLCipher` 4 + Isolated `BlockStore`)**:
  - Account keys, X3DH prekeys, Double Ratchet sessions, Space epoch keys, `SenderKey` states, messages, reactions, tombstones, and outbox journal entries live inside `VaultDb` (`Argon2id` + `SQLCipher` 4, zero desktop keyring dependency).
  - Media attachments are encrypted into `<= 64 KiB` chunks via `wbg_crypto::encrypt_media` before leaving the endpoint or entering the isolated `BlockStore`.
- **Zero-Knowledge DHT & Blind Onion Relay**:
  - `wbgd --relay` hosts opaque `SealedEnvelope` onion routes (`SafetyRoute` + `PrivateRoute`), zero-knowledge `DhtEngine` subkeys, and ciphertext-only `BlockStore` chunks without needing a `VaultDb` or possessing endpoint keys.
- **Consent-Gated Link Previews**:
  - `POST /api/v1/embeds/unfurl` requires `user_consented: true` and an unlocked vault before network work. It blocks loopback, private and link-local targets. Locking the vault ends pending link previews and YouTube eligibility checks.
