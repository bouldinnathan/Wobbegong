# Wobbegong carrier API

This crate defines the versioned, transport-neutral boundary presented to a
carrier process. A carrier sees only random operation and route handles, a
coarse lane and expiry, and exact canonical ciphertext bytes. It has no API for
plaintext, keys, contacts, rooms, logical messages, database paths, or compute.

Carrier receipts are transport evidence only. They can never represent an E2EE
recipient-device acknowledgement.

