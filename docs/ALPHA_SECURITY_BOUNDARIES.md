# Alpha network and local security boundaries

This is the bounded A-04 source review for the Linux Alpha development line.
It defines the connections and listeners that the current candidate may use.
It is not the exact-build admission review in A-06, an external independent
cryptography review, or permission to promote `main`.
The reviewed code is the A-04 integration at `6a2a826` on the working branch;
later closeout changes update documentation and the progress board only.

## Admitted paths

| Build or component | Allowed connection and listener | Authority and content boundary |
| --- | --- | --- |
| Ordinary `wbg-daemon` and `wobbegong` (default) | Numeric `127.0.0.1` for control, UI, overlay listeners, and overlay peers. There is no default public bootstrap relay. A saved loopback relay may reconnect after unlock. | The daemon capability is stored in the selected owner's vault directory. A browser obtains a UI session through an owner-issued, short-lived pairing code. The browser still needs the vault passphrase to unlock. DMs are Double Ratchet ciphertext inside sealed overlay envelopes; no plaintext network fallback was found in this path. |
| Ordinary `wbg-daemon` and `wobbegong` with `--allow-pinned-remote-relays` | Opt-in non-loopback overlay listener (`--listen-addr`), relay advertisement (`--relay-advertise-addr` with `--relay`), and explicitly `#KEY`-pinned remote relays (`--bootstrap-relay HOST:PORT#KEY`, `peers connect`, saved pins). Local control/IPC and browser UI remain strictly numeric `127.0.0.1`. | Bare/TOFU non-loopback addresses are rejected at startup and runtime; wrong-key pins are rejected; unpinned/foreign gossip and route-discovered remote relays are never auto-dialed. Multiple explicitly pinned remote relays are supported for route refresh and failover. Public handle publication remains off by default (`--publish-public-handles`). `experimental-remote` remains disabled. |
| Native recovery with `experimental-private-network` | Each explicitly configured numeric private or loopback IP path leads to an exact pinned peer certificate. It is an opt-in source installation. | Mutual TLS 1.3 and the exact certificate pin guard bounded, canonical sealed revocation and receipt submissions. This does not carry ordinary WBG0 DMs or provide automatic peer discovery. |
| `experimental-remote` WBG0 overlay | Disposable guest tests only. The feature can bind and dial remote TCP addresses and must not be put in an invited user's build. | A checked relay hop-key pin is needed to authenticate a selected relay. A bare relay address is trust on first use. This feature has no general public relay admission. The daemon does not enable the overlay's generic QUIC helper. |
| Optional Python UI gateway | A trusted single-user local test workstation only. | Its initial loopback page grants a browser session, so it is excluded from shared-host and invited builds. |

Ordinary builds default to loopback-only and therefore cannot deliver a DM
between devices on different hosts unless explicitly started with
`--allow-pinned-remote-relays` and operator-pinned `HOST:PORT#KEY` relays.
Passing a disposable cross-VM test does not by itself grant human-distribution
admission; A-06 records the exact candidate review and owner decision.

## Local authority and residual limits

### Linux v0.1.1

The v0.1.1 public Linux packages select pinned remote mode with additional
discovery disabled. The bare binaries and private test profile retain their
existing defaults. A paired user may request a preview of a specific relay
host (recommended TCP 19410) before saving a public key. This exchanges only
the ephemeral bootstrap proof. It exposes the connecting IP and timing to the
host. It does not bind a tunnel, import advertised relays or persist trust.
Acceptance uses a new connection pinned to the exact previewed key. Compare
fingerprints independently to authenticate first use. A changed saved key
blocks admission until the operator verifies it and the user removes the old
record. Keep public routing disabled pending the separate network review.

For a local Linux desktop launch, a private temporary file hands the selected
browser a one-use, 45-second ticket. The dedicated POST route accepts only a
top-level file-origin navigation with that secret. The file is removed after
redemption or expiry during normal operation. The gateway still requires a
session cookie, the vault still needs a passphrase, and headless or additional
browsers still require an owner-issued code. An unclean shutdown can leave an
inert file. The trusted single-user limitation below still applies.

The ordinary Rust desktop and headless UI gateway binds numeric IPv4 loopback.
Its browser session requires owner pairing through private daemon IPC, and
API requests also require a
session cookie and the UI request header. Host and Origin checks, a strict
content security policy, and query-string refusal narrow browser attack paths.
The vault still requires its passphrase. On Unix, owner and mode checks protect
the local daemon capability file and vault directory.

HTTP cookies are scoped to a host, not a TCP port. A browser visiting a hostile
service on another `127.0.0.1` port can send its Wobbegong session cookie to
that service, which could replay it to the UI gateway. Owner pairing closes
unauthenticated initial access but does not close this cross-port cookie risk.
The current browser gateway is therefore admitted only on a trusted
single-user Linux desktop or an equivalently isolated browser/loopback
environment. It is not a shared-host control interface. Windows custom-path
ACL behavior has not been qualified for this Alpha candidate.

## Discovery and relay metadata

Private contact-directory records use a random secret, and verified DM route
records derive their lookup secret from verified peers' keys. Public handle
lookup is different: the lookup key and decryption capability are derived from
the guessable `user@domain` string. A handle claim can reveal the canonical
handle, alias, identity descriptor and prekey bundle, current route and relay
hints, and a timestamp to anyone who knows or guesses the handle. Its relay
record contains owner and writer keys, an ID, sequence, and ciphertext.
Operators can correlate requests for the same record with IP addresses and
times, even if they never guess the name. Private invitations and verified
DM routes are separate. Neither requires publishing a handle.

### Public handles in development builds

Publication starts off. Launching a client with `--publish-public-handles`
allows renewal on its connected, pinned home router. In development builds
after v0.1.4 you must also select a home when creating the account or under
**Mesh and routers → Home relay**. A connected fallback or bootstrap router
never becomes the public directory just because it carries messages. Run
`wbg handles` to check `home_selected` and `publishing`. Those fields describe
your settings. A router may be offline or unable to accept the claim.
Withdraw before switching homes if you want to retire the previous address.
Withdrawal retries use the original tracked destinations even when no home
is selected. General replication
skips these records. A remote lookup requires a live connection to the
approved router for that address. Typing a handle cannot approve a remote
connection. An explicitly entered loopback address also works for local
testing. Managed groups disable public discovery.

Updated clients reject cards at 24 hours and timestamps more than five
minutes in the future. The unlocked publisher attempts renewal every 12
hours and when the route changes. Readers remember the signing key and
sequence in their vault. An old cached answer cannot stand in for a live
lookup. Verify the identity independently before trusting a new contact.

In **Account and Vault → Public handle**, choose **Withdraw**, or run
`wbg handles withdraw`. This stops renewal across restarts, even with the
launch flag. The client replaces each tracked card with a newer signed
withdrawal containing the address, identity and timestamp, with no alias,
prekey, route or router hints. It remembers up to 64 distinct address and
pinned-router pairs. It refuses further destinations at capacity. Check
`wbg handles` for pending acknowledgments. Reconnect the original approved
router and use `wbg handles retry` if necessary. To opt back in, launch with
the flag and confirm `wbg handles publish`.

Removing the launch flag only stops renewal. Withdrawal cannot erase a
copy held by an operator, an existing contact or an untracked destination
from an older version. Older clients may still accept an old card. Updated
readers stop accepting that card when its original timestamp expires.

Relays and adjacent peers can observe network addresses, timing, packet
sizes, and routing adjacency despite sealed content. A two-relay route can
fall back to the recipient's entry relay when an independent relay is not
available, so the present path has no guaranteed two-hop privacy floor.
The router directory stores at most 16,384 rows and 64 MiB of encoded
data, with limits of 1,024 rows and 4 MiB per writer. Empty registrations
expire after an hour. Populated records have a 30-day lease. These limits
cover directory data, including withdrawals, and exclude database overhead.
Public relay hosting and public WBG0 connections remain closed.

## Review result

The A-04 fixes remove the desktop's unauthenticated session bootstrap,
require explicit publication of guessable public handle claims, and prove
possession of an advertised overlay hop key during bootstrap. Focused
adversarial checks cover the changed boundaries. The allowed Alpha surface
is the Linux loopback client and the separately opted-in, pinned private
recovery path above. A-05 must verify the exact packaged candidate; A-06
must make the owner admission decision and cannot treat this review as a
public-network permit.

Source areas inspected: [daemon defaults and validation](../crates/wbg-daemon/src/config.rs),
[DM routing](../crates/wbg-daemon/src/service.rs),
[overlay bootstrap and path](../crates/wbg-overlay/src/envelope.rs),
[browser and owner IPC](../crates/wbg-daemon/src/ipc.rs),
[handle derivation](../crates/wbg-dht/src/records.rs), and
[native pinned QUIC](../crates/carrier-quic/src/private_path.rs).

On the combined Linux source, `cargo check -p wbg-daemon --all-targets` passed.
Focused Rust tests passed for initial UI access refusal and pairing, default
public-handle nonpublication, and refusal to republish an old cached handle
claim to a new relay. The isolated bootstrap tests passed forged-key, forged-role,
and forged-gossip rejection, plus pinned TCP and QUIC bootstrap checks. The
Python launcher test passed opt-in attach and reuse refusal. Formatting,
documentation links, and the task board validator passed. An independent
read-only source review found no further defect in these changed boundaries.
