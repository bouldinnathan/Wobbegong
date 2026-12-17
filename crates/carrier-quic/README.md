# Wobbegong private QUIC path

The default crate builds the pinned Quinn profile without opening a socket.
The `experimental-private-network` feature adds one explicit direct path on
private or loopback addresses. Each side uses a dedicated TLS 1.3 transport
credential and matches the peer's exact certificate against an operator-supplied
pin. The listener also checks the peer IP and validates its UDP return path.
The path disables early data and restricts streams, datagrams, and buffering.

The connection exchanges opaque canonical `SealedSubmission` values on the
provisioned routes and checks expiry. A positive transport response reports
intake at the peer's carrier. Endpoint authentication, application receipts,
durable delivery, failover, and release admission require separate integration.
Direct peers can observe each other's IP addresses and traffic sizes and timing.

The ignored `private_guest_path` case is for two disposable systems. Build it
with `--features experimental-private-network`. Provision a dedicated leaf
with the `wobbegong-quic.invalid` SAN, client and server TLS usage, and its private
PKCS#8 key on each guest. In each guest's private credential directory, install
the local `own.der` and `own-key.der` and the other guest's public `peer-ca.der`
and `peer.der`. For the negative case, install `wrong-peer.der`, a different
leaf signed by the same peer CA. Use fresh test credentials for this check.

Run the case with `--ignored --exact private_guest_path --nocapture`. Set
`WBG_QUIC_TEST_LOCAL` and `WBG_QUIC_TEST_PEER` to the explicit private sockets
and `WBG_QUIC_TEST_CREDENTIALS` to the credential directory. Run `listen`
and `dial` as `WBG_QUIC_TEST_MODE` for the exchange. Run `listen-rejection`
and `reject-server` for the wrong-pin case. Wait for `PINNED_QUIC_LISTEN_READY`
from the listener before dialing.
