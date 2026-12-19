# Private router lists for development

Most people can leave the host blank and review a nearby router once.
An administrator can preconfigure trusted routers for a group that wants
automatic connections from first unlock. The development client supports
a local list. There is no public directory, default signing key or online
update service.

## Configure a client

1. Verify each operator and the router's full address and public key through
   a channel you trust. Confirm that the private TCP endpoint is reachable.
2. Provision the directory signer's Ed25519 public key separately in
   `router-directory.pub` in the chosen client data directory. Use unpadded
   base64url and an optional line ending. Keep the private signing key off
   the client. A list cannot authorize its own signer.
3. Put the signed document in `router-directory.json` in the same directory.
   Both files must be regular files owned by the account running the client.
   On Linux use mode 0600. Replace files atomically when updating them.
4. Start the development client, leave the host blank and unlock the vault.
   **Mesh** shows the connection state. Automatic mode can try two authorized
   routers at once and rotates through other candidates on failure. A key
   mismatch stops admission. A directory connection never becomes a saved
   key without an explicit selection.

A saved or explicitly configured router takes precedence, even during an
outage. **Only routers I choose** and **Offline** disable the list. The
client rechecks recommendations every few seconds and before admission.
Replacing the list withdraws removed temporary connections. Revoking a
directory entry does not override a separate manual approval.

## Signed document

The following example shows the format. Placeholder values are not valid
keys or signatures.

```json
{
  "directory": {
    "issued_at": 1800000000,
    "expires_at": 1800003600,
    "routers": [
      {"operator": "site-a", "pin": "192.168.1.50:19410#ROUTER_PUBLIC_KEY"}
    ]
  },
  "signature": "DIRECTORY_SIGNATURE"
}
```

Sign the ASCII bytes `wbg.v1.router-directory`, one zero byte, then the
compact UTF-8 JSON of the inner `directory` object in the field order
shown above, without whitespace or a trailing newline. Use Ed25519 and
unpadded base64url for the signature and router keys.

- Use Unix seconds. The list must be current and valid for at most 24 hours.
- Limit the file to 4096 bytes and one to eight entries. Each entry needs
  a unique operator ID, private IPv4 endpoint with port and public key.
  Operator IDs contain 1–32 lowercase ASCII letters, digits or hyphens.
- Check operator independence yourself. Distinct names or keys cannot
  establish ownership. Deliver replacements before expiry and remove
  revoked entries promptly. There is no instant remote revocation or
  protection against replay of a still-valid older list by a local writer.

This controls initial router selection. It does not restrict mesh membership,
isolate an organization or authorize public internet routing.
