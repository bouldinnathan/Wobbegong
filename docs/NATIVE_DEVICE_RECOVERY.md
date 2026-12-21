# Recover a device-bound Linux account

Wobbegong's opt-in native recovery command works with device-bound Linux
profiles backed by SQLCipher and the Linux keyring. It accepts native profile
configurations. Existing browser client accounts use their WBG0 vaults.

From a trusted Linux checkout with the source build prerequisites, GTK 4.14+
development files, and `pkg-config`, install the recovery command, profile
launcher, and GTK renderer on each machine. Run this as the desktop user.

```sh
python3 -B scripts/install_linux.py --native-recovery-tools --recovery-menu &&
  export PATH="${WBG_NATIVE_RECOVERY_PREFIX:-$HOME/.local/wobbegong-native-recovery}/bin:$PATH"
```

Repeat the command from an updated checkout to reinstall. To remove the tools,
run `python3 -B scripts/install_linux.py --native-recovery-tools --uninstall`.
The full native profile installer includes the recovery tools. After upgrading
to it, use `--native-profile-tools` for reinstall or removal. Either install
accepts `--recovery-menu`. Omit that flag to skip adding a shortcut.
Uninstall removes the matching shortcut and leaves your profile in place.
Keep the native profile and its keyring on the trusted device so it can approve
recovery later.

## Start from the applications menu

Open **Wobbegong Native Profile Recovery** in your trusted Wayland session.
The same prompts are available from a private terminal.

```sh
wobbegong-device-recovery desktop-select
```

1. Lock or close the regular profile window. On the trusted device, enter
   the full path to the native `profile.conf`. Choose the slot for your
   account. When only one slot is available, press Enter to select it.
2. On a fresh replacement, type `new`. Paste the **independently authorized**
   SHA-256 for the installed native renderer. Stop if you do not have it.
   The menu finds the installed renderer and the current Wayland socket.
   It prepares `~/.wobbegong-recovery/profile.conf` without replacing an
   existing profile. To reopen this profile later, type `resume`.
   For a replacement prepared elsewhere, enter its full configuration path.
3. On each device, type `yes` only if you trust the current desktop to
   display private account details. Pressing Enter at this prompt cancels.
   [Create the offer and review the transfer](#recover-an-account-in-the-desktop-window).
   The trusted device must still approve the replacement.

This source installation supports device-bound native Linux accounts.
It cannot import a browser vault, unlock a lost account with a pairing code
or restore history from a device you no longer control.

## Configure profiles manually

Use the native desktop launcher's private profile configuration with file
permissions `0600`. The trusted device needs an `open-existing` slot for its
first-device vault. The replacement needs an `open-recovered` slot for a fresh
vault with an independent keyring handle. The examples use slot 1 and assume
each device already has its corresponding configuration at the supplied path.
For a new trusted device, see [first-device setup](NATIVE_PROFILE_LAUNCHER.md#create-the-first-device-in-a-new-native-profile).

## Prepare a fresh replacement profile

Skip this manual step if you used `new` in the menu. To choose a separate
directory for another replacement, use the installed launcher.
Have the installed renderer's independently authorized SHA-256 and the
absolute path of your Wayland socket ready. The launcher checks the authorized
digest and the selected desktop trust before writing the configuration. Review
the [renderer and desktop authorization steps](NATIVE_PROFILE_LAUNCHER.md#build-and-explicit-authority).

```sh
recovery_tools="${WBG_NATIVE_RECOVERY_PREFIX:-$HOME/.local/wobbegong-native-recovery}/bin"
recovery_renderer=$(readlink -e -- "$recovery_tools/wobbegong-encrypted-profile-client") &&
  printf '%s' 'Authorized renderer SHA-256: ' &&
  IFS= read -r recovery_renderer_digest &&
  printf '%s' 'Wayland socket path: ' &&
  IFS= read -r recovery_wayland &&
  recovery_profile_dir=$(mktemp -d "$HOME/.wobbegong-recovery.XXXXXXXX") &&
  recovery_config="$recovery_profile_dir/profile.conf" &&
  "$recovery_tools/wobbegong-native-profile-launcher" \
    --prepare-recovery-profile "$recovery_config" \
    --client "$recovery_renderer" --wayland "$recovery_wayland" \
    --database "$recovery_profile_dir/vault.db" \
    --authorize-client-sha256 "$recovery_renderer_digest" \
    --trust-configured-wayland-desktop &&
  printf 'Replacement configuration %s\n' "$recovery_config"
```

The replacement command creates its database and keyring custody when you
run `new-offer`. After recovery, use the same configuration to select the
replacement profile in the native renderer.

## Recover an account in the desktop window

Install or update the recovery tools with the source installer above. Use the
trusted device's native profile and the freshly prepared replacement profile.
On a trusted device using the authenticated native client, unlock the selected
profile and choose **Open account recovery**. The regular profile closes
before recovery opens. If you already opened the recovery window from
the menu, continue at step 1. For the explicit terminal command below,
first lock or close the regular profile window.

All entry points check that `WAYLAND_DISPLAY` names the socket saved in the
profile before opening the window. A relative name such as `wayland-0`
uses `XDG_RUNTIME_DIR`. A missing or different display, a socket symlink
or an inherited `WAYLAND_SOCKET` descriptor stops recovery. Open a terminal
in the configured desktop session and try again. You still need to trust
that desktop and its compositor.

```sh
printf '%s' 'Absolute profile configuration path: '
IFS= read -r recovery_config
printf '%s' 'Profile slot (1-4): '
IFS= read -r recovery_slot
wobbegong-device-recovery --config "$recovery_config" --slot "$recovery_slot" \
  desktop --trust-configured-wayland-desktop
```

1. On the replacement, choose a new file and select **Create and save
   offer**. Give the file to the trusted device and share the full device ID
   through a separate trusted channel. **Copy replacement device ID** copies
   the full value. **Save pending offer again** writes the same offer if the
   first save was interrupted.
2. On the trusted device, choose **Trusted device** if the window offers both
   roles. Open the offer. For account-only recovery, select **Review offer**.
   To transfer message history, expand **Include selected message history**,
   select **Load saved conversations**, and check the conversations to include.
   To limit the transfer by receipt date, enter dates in `YYYY-MM-DD` format.
   The window includes both dates in UTC. Leave both date fields blank to
   include all saved dates for the chosen conversations. Use **Enter
   conversation IDs** for a conversation you already know by its ID, then select
   **Review offer**.
3. Paste the device ID received separately, choose a new file, and select
   **Approve and save sealed transfer**. Give the sealed file and the copied
   account code to the replacement through separate channels.
4. On the replacement, choose the sealed file and select **Review sealed
   transfer**. Check the account summary and the number of messages. Enter
   the account code received from the trusted device and select **Confirm and
   recover account**. The window reports the imported messages and deletion
   records.

After recovery, open the replacement profile in the regular native client.
Grant recovery authority separately if the replacement should be able to
approve future recoveries.

On disposable Ubuntu Wayland, the installed window at `5b6254f` recovered a
test account using separate native profiles. It refused a mismatched device
ID, an existing output file, and an incorrect account code. When the
transfer on disk changed after review, confirmation used the exact retained
bytes. The replacement reopened as the expected device with zero imported
messages. The terminal recovery and revocation check also passed.

At `2a0f3df`, the installed picker loaded a saved conversation and restored
the message at the last five-minute interval of the chosen UTC day. It
rejected an inverted date range. The reopened replacement vault contained
exactly that recovery record. It excluded the following day's message and a
same-day message from an unselected conversation.

## Create and approve an offer from the terminal

On the replacement, enter its configuration path and create an offer.

```sh
printf '%s' 'Replacement profile configuration: '
IFS= read -r recovery_config
recovery_files=$(mktemp -d) &&
  wobbegong-device-recovery --config "$recovery_config" --slot 1 new-offer \
    > "$recovery_files/offer.cbor" &&
  printf 'Offer file %s\n' "$recovery_files/offer.cbor"
```

Give the trusted device the offer file and the replacement device ID printed
by the command. Use a channel you already trust. `resume-offer` on the
replacement reconstructs the same offer if its first display is interrupted.
An offer lives for up to 15 minutes. Use a fresh replacement vault and keyring
handle when starting over after expiry.

On the trusted device, open the profile's keyring and run the following.
Enter the device ID from the replacement directly. The command writes a
sealed transfer file and prints the account code separately.

```sh
printf '%s' 'Trusted profile configuration: '
IFS= read -r recovery_config
printf '%s' 'Received offer file: '
IFS= read -r recovery_offer
printf '%s' 'Replacement device ID: '
IFS= read -r recovery_device
recovery_files=$(mktemp -d) &&
  wobbegong-device-recovery --config "$recovery_config" --slot 1 source-review \
    < "$recovery_offer" &&
  wobbegong-device-recovery --config "$recovery_config" --slot 1 approve \
    --device "$recovery_device" < "$recovery_offer" > "$recovery_files/transfer.wbg" &&
  printf 'Sealed transfer file %s\n' "$recovery_files/transfer.wbg"
```

Give the replacement the sealed file. Compare the account code directly with
the trusted device through a separate trusted channel. The offer transfers
account access by default. To request retained DM history, supply the same
`--history FROM_BUCKET THROUGH_BUCKET DM_ID ...` arguments to `source-review`
and `approve`. These are the source's five-minute Unix receipt buckets and
64-digit hexadecimal conversation IDs. Message history transfer is best effort.
If writing the transfer was interrupted, repeat `approve` with the original
offer, device ID, and history selection to obtain the same sealed bytes while
the replacement device remains authorized.

## Review and confirm on the replacement

On the replacement, use the same `recovery_config` variable from the first
block. Enter the location of the received transfer and the independently
confirmed account code. Also enter the SHA-256 value printed by the review.
Confirmation checks the same sealed bytes before installing the account.

```sh
printf '%s' 'Received sealed transfer file: '
IFS= read -r recovery_transfer
wobbegong-device-recovery --config "$recovery_config" --slot 1 review \
  < "$recovery_transfer" &&
  {
    printf '%s' 'Account code from the trusted device: '
    IFS= read -r recovery_code &&
      printf '%s' 'SHA-256 from the replacement review: ' &&
      IFS= read -r recovery_digest &&
      wobbegong-device-recovery --config "$recovery_config" --slot 1 confirm \
        --account-code "$recovery_code" --review-sha256 "$recovery_digest" < "$recovery_transfer"
  }
```

Check the installed account with `wobbegong-device-recovery --config
"$recovery_config" --slot 1 status`. Do this first if confirmation was
interrupted. The replacement is an ordinary device with fresh session keys.
The installed launcher starts the renderer locked. Interactive authentication
uses the [separate launcher candidate](NATIVE_PROFILE_LAUNCHER.md#authentication-boundary).
Grant recovery authority separately on each device.

## Grant recovery authority to the replacement

An ordinary recovered device can request recovery authority after it has
reopened the account. On that device, use its existing `recovery_config`.
The command saves a signed request and waits for the approved grant.

```sh
authority_files=$(mktemp -d) &&
  printf 'Share the request at %s when the command displays your device ID.\n' \
    "$authority_files/authority-offer.cbor" &&
  wobbegong-device-recovery --config "$recovery_config" --slot 1 request-authority \
    --offer-file "$authority_files/authority-offer.cbor"
```

On a trusted recovery-capable device, enter the recipient's device ID and open the
received signed request from a private channel. This separate approval
authorizes that device to recover the account.

```sh
printf '%s' 'Trusted recovery-capable profile configuration: '
IFS= read -r recovery_config
printf '%s' 'Received authority request file: '
IFS= read -r authority_request
printf '%s' 'Replacement device ID you approved: '
IFS= read -r recovery_device
authority_files=$(mktemp -d) &&
  wobbegong-device-recovery --config "$recovery_config" --slot 1 approve-authority \
    --device "$recovery_device" < "$authority_request" > "$authority_files/authority-grant.wbg" &&
  printf 'Sealed grant file %s\n' "$authority_files/authority-grant.wbg"
```

Send that sealed grant to the replacement. In its waiting terminal, enter
the grant file's absolute path, then enter the SHA-256 value shown by the
review to confirm the exact file. The request expires within 15 minutes.
If the terminal closes or the request expires, use a fresh request and have
the trusted device approve it again. After confirmation and restart, the
replacement can use `source-review` and `approve` for another device.

## Revoke a lost device

### Revoke from the desktop

On a recovery-capable Linux profile, unlock Wobbegong and choose **Open
account recovery → Manage devices → Load signed device list**. The list
shows other active devices. Use **Copy device ID** and compare the full ID
with the one you recorded for the lost device.

Choose **Review revocation** on that row. Check the device shown and choose
**Revoke device** to commit. If the signed device list changes before
confirmation, reload and review it again.

The window confirms the local commit. Use
[encrypted delivery](#encrypt-a-revocation-for-a-verified-contact) to send
the signed update to verified contacts. The change takes effect on each
contact device as it applies the update.

With the optional private QUIC tools installed, choose your configured file
in **Private delivery path or index (optional)**. Confirm with **Revoke and
queue notices**. Each verified active contact device in that configuration
gets one encrypted notice, even when the device has several paths. To queue
delivery for a device already revoked, reload the list and choose **Queue
private notices** on that device's row. The status reports how many
configured devices have a saved notice. The
[retry timer](#run-the-paired-recovery-path-as-a-linux-user-service) can
resume delivery after the recovery window closes.

On disposable Ubuntu Wayland, `ba78c8a` refused a profile without recovery
authority, left the roster unchanged when the user canceled, and committed
only the confirmed device. Reopening the vault through the CLI returned the
same roster with that device marked revoked.

### Revoke from the terminal

On the trusted recovery-capable device, run these commands from the same shell as the
trusted-device setup. Compare the lost device's recorded ID to the signed
device list before entering it. This permanently revokes that ID.

```sh
wobbegong-device-recovery --config "$recovery_config" --slot 1 devices &&
  {
    printf '%s' 'Lost device ID: '
    IFS= read -r lost_device &&
      revocation_dir=$(mktemp -d) &&
      wobbegong-device-recovery --config "$recovery_config" --slot 1 revoke \
        --device "$lost_device" > "$revocation_dir/signed-history.cbor" &&
      printf 'Signed history file %s\n' "$revocation_dir/signed-history.cbor"
  }
```

The command commits the revocation locally. On each contact device, applying
the signed history updates that contact's existing verified account pin.
Send the file privately since it includes the account's public device history.
Contacts that have yet to apply the update may still recognize the old
device. The revocation takes effect separately on each contact device and
cannot erase copies already on the lost device.

On a contact device with the original account already verified, run this
block and enter the full account code you previously compared with the
account owner.

```sh
printf '%s' 'Your profile configuration: '
IFS= read -r recovery_config
printf '%s' 'Confirmed account code of your contact: '
IFS= read -r recovery_code
printf '%s' 'Lost device ID: '
IFS= read -r lost_device
printf '%s' 'Received signed history file: '
IFS= read -r revocation_file
wobbegong-device-recovery --config "$recovery_config" --slot 1 apply-revocation \
  --account-code "$recovery_code" --device "$lost_device" < "$revocation_file"
```

The command reports application on this device. Reapplying the same current
file leaves the pin in place. Senders can share the same signed history with
other verified contacts.

### Encrypt a revocation for a verified contact

After committing a revocation, use `export-revocation` to encrypt the signed
history for one active device in your saved verified contact record. The
contact can use `devices --include-account-key` to identify their public key
and device ID. An export uses the local signed history and that saved pin.
Use the opened profile's slot number in each command. With `--request-receipt`,
the exporter keeps the exact encrypted notice in the vault until its receipt
is verified. If you lose the file or need to retry, repeat the export with
the same contact, recipient device, and lost device. It writes the same
bytes while that notice is pending, including after a restart.

```sh
(
  set -eu
  printf '%s' 'Your profile configuration: '; IFS= read -r recovery_config
  printf '%s' 'Your profile slot: '; IFS= read -r recovery_slot
  printf '%s' 'Verified contact public key: '; IFS= read -r contact_key
  printf '%s' 'Contact device ID: '; IFS= read -r contact_device
  printf '%s' 'Lost device ID: '; IFS= read -r lost_device
  revocation_dir=$(mktemp -d)
  wobbegong-device-recovery --config "$recovery_config" --slot "$recovery_slot" export-revocation \
    --contact-key "$contact_key" --contact-device "$contact_device" --lost-device "$lost_device" \
    --request-receipt > "$revocation_dir/notice.wbg"
  printf 'Encrypted revocation file %s\n' "$revocation_dir/notice.wbg"
)
```

Deliver the encrypted notice to that device. The receiver checks the signed
history against its existing verified account record and applies the update
without re-entering account or device IDs. It returns an encrypted receipt
after applying the notice or finding the exact update already applied.

```sh
(
  set -eu
  printf '%s' 'Your profile configuration: '; IFS= read -r recovery_config
  printf '%s' 'Your profile slot: '; IFS= read -r recovery_slot
  printf '%s' 'Received encrypted notice: '; IFS= read -r revocation_file
  revocation_dir=$(mktemp -d)
  wobbegong-device-recovery --config "$recovery_config" --slot "$recovery_slot" receive-revocation \
    --receipt < "$revocation_file" > "$revocation_dir/receipt.wbg"
  printf 'Encrypted receipt file %s\n' "$revocation_dir/receipt.wbg"
)
```

Return the receipt to the device that exported the notice. On that device,
keep the exact file you sent and use it to verify the receipt.

```sh
(
  set -eu
  printf '%s' 'Your profile configuration: '; IFS= read -r recovery_config
  printf '%s' 'Your profile slot: '; IFS= read -r recovery_slot
  printf '%s' 'Verified contact public key: '; IFS= read -r contact_key
  printf '%s' 'Contact device ID: '; IFS= read -r contact_device
  printf '%s' 'Original encrypted notice: '; IFS= read -r revocation_file
  printf '%s' 'Received encrypted receipt: '; IFS= read -r receipt_file
  digest=$(sha256sum < "$revocation_file")
  wobbegong-device-recovery --config "$recovery_config" --slot "$recovery_slot" confirm-revocation \
    --contact-key "$contact_key" --contact-device "$contact_device" \
    --notice-sha256 "${digest%% *}" < "$receipt_file"
)
```

Verification confirms application by that one contact device and removes the
matching pending entry. If the receipt is lost, send the same notice again
so the contact can return a fresh receipt. A contact that already has a newer
signed version of the same history can return a receipt for the revocation
while keeping its newer record.

Run `pending-revocations` to see the notice hashes and target devices in the
opened vault. Each vault holds up to 32 pending notices. Use `cancel-revocation`
with the same `--contact-key`, `--contact-device`, and `--lost-device` values
to discard a local retry entry. Cancellation leaves the signed revocation in
your account history. A vault with pending entries requires a build with this
outbox support. For notices exported without `--request-receipt`, use
`receive-revocation` without `--receipt`. The experimental private path below
can schedule delivery of pending notices.

### Deliver a revocation over experimental private QUIC

The opt-in Linux build can deliver a staged notice and return its application
receipt over one explicitly provisioned private path. Both devices must have
verified each other. The sending vault keeps the exact notice across a failed
connection. The recipient applies it before returning the receipt. The sender
verifies the receipt against the chosen contact device and clears its pending
entry.

From the trusted Linux checkout, install the recovery tools with the private
network option.

```sh
python3 -B scripts/install_linux.py --native-recovery-tools --private-recovery-quic &&
  wbg_quic_recovery="${WBG_NATIVE_RECOVERY_PREFIX:-$HOME/.local/wobbegong-native-recovery}/bin/wobbegong-device-recovery"
```

Use `--native-profile-tools --private-recovery-quic` if you installed the
full set of native account tools. The private commands are available after
installation. Listening starts only when you run a receiver.

On each device, keep a private directory containing `own.der`, `own-key.der`,
`peer-ca.der`, and `peer.der`. Use the dedicated transport certificates from the
[private QUIC setup](../crates/carrier-quic/README.md). Keep each private key on
its own device with mode `0600`. In that directory, create a file named
`path.conf` in the following order, replacing the example values. Choose two
random 32-byte route handles, then swap inbound and outbound on the other
device. The peer address uses a numeric private IP and a UDP port. A receiver
can use a peer port of zero when it needs only the sender's IP.
The local port is the listener's port. Outgoing connections use an ephemeral
port on the same local IP so both commands can run on the same device.

```text
wobbegong.private-revocation-path.v1
local=192.168.1.20:42000
peer=192.168.1.21:42000
contact_key=VERIFIED_CONTACT_PUBLIC_KEY_HEX
contact_device=VERIFIED_CONTACT_DEVICE_ID_HEX
inbound_route=32_RANDOM_BYTES_IN_HEX
outbound_route=OTHER_32_RANDOM_BYTES_IN_HEX
```

On the recipient device start the listener. It stays on the same bound socket
for successive deliveries from the configured peer. It opens the native vault
after the complete notice arrives and locks it before returning the receipt.
Press Ctrl+C to stop it, or send SIGTERM. An active exchange can finish before
the listener exits.

```sh
(
  set -eu
  printf '%s' 'Your profile configuration: '; IFS= read -r recovery_config
  printf '%s' 'Your profile slot: '; IFS= read -r recovery_slot
  printf '%s' 'Absolute path to your path.conf: '; IFS= read -r path_config
  "${wbg_quic_recovery:?Build the experimental recovery command first}" \
    --config "$recovery_config" --slot "$recovery_slot" \
    serve-revocations-over-quic --path-config "$path_config"
)
```

Run this command on the device that committed the revocation while the
recipient is listening.

```sh
(
  set -eu
  printf '%s' 'Your profile configuration: '; IFS= read -r recovery_config
  printf '%s' 'Your profile slot: '; IFS= read -r recovery_slot
  printf '%s' 'Absolute path to your path.conf: '; IFS= read -r path_config
  printf '%s' 'Lost device ID: '; IFS= read -r lost_device
  "${wbg_quic_recovery:?Build the experimental recovery command first}" \
    --config "$recovery_config" --slot "$recovery_slot" \
    send-revocation-over-quic --path-config "$path_config" --lost-device "$lost_device"
)
```

If the exchange fails, use `pending-revocations` to inspect the saved notice.
Check that the recipient is listening and repeat the sender command for a
manual retry. For a listener that exits after a single exchange, replace
`serve-revocations-over-quic` with `receive-revocation-over-quic`.
For scheduled retries of queued notices on this private path, run the following
command on the sender.

```sh
(
  set -eu
  printf '%s' 'Your profile configuration: '; IFS= read -r recovery_config
  printf '%s' 'Your profile slot: '; IFS= read -r recovery_slot
  printf '%s' 'Absolute path to your path.conf: '; IFS= read -r path_config
  "${wbg_quic_recovery:?Build the experimental recovery command first}" \
    --config "$recovery_config" --slot "$recovery_slot" \
    retry-revocations-over-quic --path-config "$path_config"
)
```

The scheduler saves the reservation before dialing. It starts with a 30-second
delay before the next attempt, doubles the delay, and caps it at five minutes.
Closing the process preserves the next eligible time and the eight-attempt
budget for each notice. Running the same command again resumes that schedule.
Use `--once` to take at most one due attempt, for example from a user timer.
It reports the persisted due time when waiting. The vault locks between
attempts. Manual retry or cancellation remains available after the automatic
budget is used. The receiving device must start a listener for delivery.

### Retry across configured private paths

On the sender, create an index with one absolute path to a configured
`path.conf` per line. Use a distinct pair of route handles for each path.
Keep each recipient device's preferred path before its standby paths.

```text
wobbegong.private-revocation-paths.v1
path=/absolute/path/to/primary/path.conf
path=/absolute/path/to/standby/path.conf
```

Pass the index to the scheduled retry command above for `--path-config`.
It accepts up to 64 paths, with up to eight for each verified contact device.
The first attempt uses that device's first eligible path. Each subsequent
attempt uses its next path, cycling through the configured order on the
saved retry schedule. The same sealed notice and attempt budget follow it
across paths and restarts. A notice with no eligible path stays in the
vault without using an attempt. Each receiver listens on its own configured
path. Network discovery and public deployment remain open.

On a headless sender, queue a signed revocation for the verified devices
in the same path file or index without opening a network connection.

```sh
(
  set -eu
  printf '%s' 'Your profile configuration: '; IFS= read -r recovery_config
  printf '%s' 'Your profile slot: '; IFS= read -r recovery_slot
  printf '%s' 'Absolute path to your path file or index: '; IFS= read -r path_config
  printf '%s' 'Revoked device ID: '; IFS= read -r lost_device
  "${wbg_quic_recovery:?Build the experimental recovery command first}" \
    --config "$recovery_config" --slot "$recovery_slot" \
    queue-revocation-over-quic --path-config "$path_config" --lost-device "$lost_device"
)
```

If some devices cannot be queued, the command reports a partial result and
exits with an error. Notices already saved stay queued with their original
ciphertext. After correcting the configuration, use a path file or index for
the remaining devices. Each verified application receipt clears its own
notice.

### Deliver queued notices from the signed-in native profile

Install the full native tools with private QUIC enabled.

```sh
python3 -B scripts/install_linux.py --native-profile-tools --private-recovery-quic
```

Append `--private-revocation-slot 1 --private-revocation-paths /absolute/path/to/paths.conf`
to the authenticated profile launcher invocation. Use the slot and the same
path file or index you used to queue the notice.
[Authenticated launcher setup](NATIVE_PROFILE_LAUNCHER.md#explicit-authenticated-existing-profile-mode)

Unlock that slot to start delivery. The authenticated owner reserves each
attempt in the vault before dialing and clears the queued notice after it
verifies the receipt. The current unlock ends when the user locks or leaves
the profile, and queued notices remain available to the next unlock or
the optional user timer. The recipient uses the configured private listener.

### Receive notices in the signed-in native profile

On the recipient, append these flags to the authenticated profile launcher
invocation:

```text
--private-revocation-receiver-slot 1 --private-revocation-receiver-path /absolute/path/to/path.conf
```

Use the recipient's selected slot and its single pinned private path file,
not a sender path index. If the same
launcher also sends notices, put its delivery flags before these receiver flags.
[Authenticated launcher setup](NATIVE_PROFILE_LAUNCHER.md#explicit-authenticated-existing-profile-mode)

The listener binds only after that slot unlocks. The original native owner
applies incoming notices in its vault; a receipt is sent only after the signed
history update commits. Locking, changing the selected profile, or detaching
stops the listener. Unlocking the configured slot starts it again. A configured
path does not unlock a profile or discover peers. The sender and recipient
must still provision matching private addresses, certificates, route handles,
and verified contact devices as described above.

### Qualify live receiving in the signed-in native profile

For A-03, live discovery means that the authenticated recipient listens on its
explicitly configured, pinned private path after the selected profile unlocks.
It does not search for peers or vault files. Use a fresh revocation that has not
already reached the recipient, and record the sender's exact signed-history
digest and the earlier digest of its history pinned by the recipient.

1. Start the installed recipient launcher with the configured path and sign in
   to its selected slot. Confirm that the native profile owns the vault, the
   private listener is ready, and a second vault opener is refused. No separate
   headless recovery listener should hold that vault.
2. Deliver the fresh encrypted notice on that path. While the original native
   owner stays unlocked and usable, confirm that the recipient applies the
   revocation, records the sender's exact signed history, and marks the lost
   device revoked. The sender must verify the device-signed application receipt
   before clearing the matching pending notice. A transport exchange alone is
   insufficient.
3. Deliver a freshly sealed copy of the already-applied revocation. The
   recipient should keep the same signed history and return an authenticated
   already-applied receipt. Send a stale or foreign notice on a separately
   provisioned test path; it must leave that history unchanged and must not
   clear the sender's pending notice. A mismatched peer certificate, address,
   route, or verified contact device must not be admitted through the
   configured path.
4. Lock the selected profile, confirm that the listener stops and the vault is
   released, then detach and close the launcher with checked orderly completion.
   Reopen the profile and confirm the exact signed history and revoked device
   remain. Repeat delivery after a new sign-in to check the listener's return.

Record the exact candidate commit and installed package digest, the two guest
environments, the signed-history digest before and after, receipt verification,
pending-queue state, lock/detach result, and any failed or untested case in one
bounded result. Use only synthetic identities; keep private keys, route handles,
configuration paths, and vault contents out of shared logs.

### Run the paired recovery path as a Linux user service

From the checkout, run this block on each participating machine with a
running systemd user session and the private recovery tools in their default
installation directory. Use the profile configuration and path file for
this machine. A retry worker can use a path index. If you also run the
receiver on that machine, use a separate route name for its single path
file. The route name is a local label such as `laptop`. The user session's
Secret Service keyring must be available when a notice is due or arrives.

```sh
wbg_recovery_route=$(
  set -eu
  printf '%s' 'Local route name (lowercase letters, digits, hyphens): ' >&2
  IFS= read -r route
  case "$route" in ''|*[!a-z0-9-]*) exit 1 ;; esac
  printf '%s' 'Absolute profile configuration path: ' >&2
  IFS= read -r profile
  printf '%s' 'Profile slot (1-4): ' >&2
  IFS= read -r slot
  printf '%s' 'Absolute path to path.conf or a sender retry index: ' >&2
  IFS= read -r path_config
  user_config=$(systemd-path user-configuration)
  umask 077
  mkdir -p "$user_config/wobbegong/private-recovery"
  python3 -B - "$user_config/wobbegong/private-recovery/$route.env" \
    "$profile" "$slot" "$path_config" <<'PY'
from pathlib import Path
from tempfile import NamedTemporaryFile
import json
import sys

destination, profile, slot, path = sys.argv[1:]
for value in (profile, path):
    if not Path(value).is_absolute() or not Path(value).is_file():
        sys.exit("Use absolute paths to the existing profile and path files.")
    if any(ord(character) < 32 for character in value):
        sys.exit("Use paths without control characters.")
if slot not in ("1", "2", "3", "4"):
    sys.exit("Choose a profile slot from 1 to 4.")
with NamedTemporaryFile(mode="w", dir=Path(destination).parent, delete=False, encoding="utf-8") as file:
    for key, value in (("PROFILE", profile), ("SLOT", slot), ("PATH", path)):
        file.write(f"WBG_RECOVERY_{key}={json.dumps(value, ensure_ascii=False)}\n")
Path(file.name).replace(destination)
PY
  for unit in \
    wobbegong-revocation-receiver@.service \
    wobbegong-revocation-retry@.service \
    wobbegong-revocation-retry@.timer
  do
    install -D -m 0644 "packaging/wobbegong-secure-linux/$unit" "$user_config/systemd/user/$unit"
  done
  systemctl --user daemon-reload
  printf '%s\n' "$route"
)
```

Stop any foreground listener for this path. On the recipient, start the
receiver and have systemd bring it back when the user session starts.

```sh
systemctl --user enable --now "wobbegong-revocation-receiver@${wbg_recovery_route:?Configure the route first}.service"
```

On the sender, enable the retry timer. It checks for new notices about a
minute after a worker exits. It also checks when the user session starts.
The worker uses the same profile slot and path file or index used to queue
the notice. If another process holds the vault open, delivery can resume
once the worker can open it. A running worker follows the stored retry
schedule and exits when delivery finishes or the attempt budget is used.

```sh
systemctl --user enable --now "wobbegong-revocation-retry@${wbg_recovery_route:?Configure the route first}.timer"
```

To try delivery immediately, run the retry service once.

```sh
systemctl --user start "wobbegong-revocation-retry@${wbg_recovery_route:?Configure the route first}.service"
```

Use `journalctl --user -u UNIT` with the receiver or retry service to see its
result. Before removing the tools, disable the enabled receiver and timer
with `systemctl --user disable --now UNIT` and stop any active retry service.
The profile, route configuration, and pending notices stay in place when a
service stops.

The private QUIC path passed a cross-guest acceptance check on disposable
Ubuntu and Manjaro. Each guest created its own native vault and transport keys.
Ubuntu recovered and revoked a replacement device. An attempt with the
Manjaro listener offline left the notice pending after Ubuntu reopened its
vault. The next attempt returned an authenticated application receipt and
cleared the pending entry. Manjaro reopened its vault and held the exact signed
history with that device revoked.

The same two guests also verified scheduled delivery. A fresh Ubuntu process
kept the exact notice and honored the saved due time after an offline attempt.
After Manjaro was listening, Ubuntu verified the application receipt and cleared
the entry. A running scheduler also retried after an offline attempt and got an
authenticated receipt for a revocation Manjaro had already applied.

At `64b064b`, the Ubuntu native recovery check opened the recipient vault
from a separate command between deliveries. Across Ubuntu and Manjaro, a
standing listener returned verified receipts for two freshly sealed copies
of an already-applied revocation on the same socket. Ubuntu cleared both
pending entries. The listener closed the socket on SIGTERM, and Manjaro
reopened the exact signed history with the lost device still revoked.

At `4a1c3cc`, the opt-in source installer and recovery check passed on
disposable Ubuntu. Systemd user listeners ran on Ubuntu and Manjaro using the
same installed recovery executable. Ubuntu's retry unit kept its notice while
Manjaro was offline and cleared it after authenticating the receipt. Ubuntu's
listener held its own socket throughout. Stopping both listeners released their
sockets, and Manjaro reopened the exact revoked history.

At `984221c`, Ubuntu and Manjaro ran the same recovery executable. An
unmatched index left a notice queued. For a fresh revocation, the configured
primary stayed offline and the notice remained byte-for-byte unchanged after
the failed attempt. A new Ubuntu process honored the saved due time and then
selected the pinned standby. Ubuntu verified the application receipt and
cleared the queue. Manjaro reopened the exact signed history and confirmed the
device was revoked.

At `476a66c`, the Ubuntu Wayland window revoked a synthetic device and
queued an encrypted notice for the verified recipient in an index with
two configured devices. The other device could not be queued. Reopening
the source vault and using both queue controls retained the exact pending
notice. The installed user timer started the worker after the window closed.
The same recovery executable applied the revocation on Manjaro. Ubuntu
verified its receipt and cleared the entry, and Manjaro reopened the exact
signed history with the device revoked.

At `2d73430`, the full native profile installer with private QUIC built and
installed both the profile launcher and recovery command on disposable
Ubuntu. The installed launcher prepared a private replacement configuration.
The installed recovery command retained the same pending notice across two
queue requests that each reported an unmatched target.

At `79b2215`, the full native installer on disposable Ubuntu exposed the
authenticated launcher's private delivery options. The owner fixture at
`0cc77d9` delivered a queued notice with the original Ubuntu native
controller holding the vault. A second opener was refused. The original
controller stayed unlocked with the same idle deadline, verified Manjaro's
receipt, and left an empty queue on reopen. Manjaro reopened the exact
signed history. This check exercised native custody and the sender, with
the configured listener on the receiving guest.

At `c2e3559`, the installed Arch Wayland launcher kept a queued notice pending
before sign-in. After graphical authentication, it verified the application
receipt while the original profile still held the vault exclusively. Locking
the profile left the outbox empty. The configured Ubuntu listener applied the
revocation, and reopening its vault confirmed the exact signed history and the
revoked device. The launcher exited with status 1 after **Lock selected profile**,
before the probe could click **Detach and close**.

At `a59e3ee945f8a619b91dc57693da666630175930`, a clean build from the
checked source ran on disposable Arch Wayland against the pinned Ubuntu
receiver. The graphical client verified a
queued revocation receipt while the vault was open; reopening Arch showed no
pending revocations. **Lock selected profile** released the vault while the
launcher stayed alive, and **Detach and close** exited 0 with joined cleanup.
Ubuntu logged the matching authenticated delivery and reopened the exact signed
history (`c707480f9c5a883bb50ba39a7cd0a71d61c24300a7c643629de6af143814e37e`) with the
lost device revoked. The initial notice had applied to a recipient verified
against its earlier signed history; this final delivery was an authenticated
already-applied replay. This was a synthetic two-guest result before live
receiving and exact candidate qualification.

### A-03 bounded candidate result

The exact repaired source commit
`9129f7a3473d0bbf3502261825056dabc2afe243` was imported on disposable
Arch Wayland and Ubuntu from the same pack of committed source (SHA-256
`a50222a5d13dd60f7e2992265a88617dc28d1bda967a9032572d7b7eaf39b8d3`).
Both clean checkouts passed Git connectivity checks. The opt-in full native
source installer with private QUIC built all eight executables on each guest;
all installed bytes matched their build outputs and installer checksums. The
installed manifest SHA-256 is
`ea4cbae101d1ea3d59826da54bbd4ba0626a156b485a0a71678c04483cc90853`
on Arch and
`231015bcfbc40254174a37d634e61034478ed5a566e93415b05670ee3072dd0f`
on Ubuntu. Ubuntu required `libpam0g-dev` to build from source and a fresh
unlocked GNOME keyring to create synthetic vaults.

The repaired installed Ubuntu recovery command passed its account-only CLI
roundtrip and a fresh selected-history transfer. The replacement imported one
selected DM event and readback matched its canonical SHA-256
`8a21f86591cf137fc25d16c5d69063c56d6ad511f0a922872a497c97f9982a3b`,
recovered capability, catalog, and nonce. On Arch, the installed authenticated
launcher held the recipient vault exclusively while listening on the pinned
path. A signed notice from a foreign issuer returned no verified receipt and
left its sender's queue at one; Arch kept its earlier pinned history
`61ae64c5e44a7211c929314360454d3ea1402db80d680a678ac23f42f33cec5a`
and stayed unlocked and listening. After Lock and reauthentication, the same
launcher received a fresh valid lost-device revocation. The sender verified
the application receipt and cleared its queue; Arch reopened the exact signed
update
`89caa01b464d5d07ec298a96dedcd55ea646ecd30afd1c388ab56b9b27911840`
with the newly lost device revoked. Direct **Detach and close** from the
unlocked profile exited 0 and released the listener and vault.

The earlier candidate exposed a foreign-notice path that fenced the native
owner and closed the launcher. The repaired candidate returns a receipt-free,
transaction-free refusal for invalid inbound notice validation; local custody,
storage, and commit failures still fence. The incomplete-frame Lock check and
already-applied replay passed on the earlier candidate but were not repeated
after this narrow repair. A direct live stale notice was not injected; the
foreign notice supplied the live authorization refusal. These are synthetic
guest results for the manually configured opt-in native tools. Network review,
ordinary distributable packaging, and human release admission remain under
A-04, A-05, and A-06 respectively.
Synthetic accounts, services, keyrings, route material, and test listeners were
removed from both guests. Six nonsecret evidence files per guest remain at
`~/wbg-a03-public-evidence-20261205/`; the qualification summary
SHA-256 is
`de6498a3b5fd86302d49e8375119c18ffc411cad766742d89aaec143dd4d5cd5`
on Arch and
`88f0be4883c55845cac68379cc6572adf6d1cdfcc9b88c3ef30a09b087dbf0c3`
on Ubuntu.
