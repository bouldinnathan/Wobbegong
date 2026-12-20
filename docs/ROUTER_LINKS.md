# Send direct messages through two Wobbegong routers

These commands apply to the development build after Linux v0.1.2. Update both
routers and clients before using them. The desktop clients can stay on their own routers.
Only one router needs to accept a connection from the other. Keep the network
on a trusted LAN or VPN during the trial.

Suppose Alice runs the first router. Bob selects Alice’s router as his
upstream during setup and checks Alice’s fingerprint. Bob’s router opens the
connection to Alice’s, normally on TCP 19410. Bob can be behind NAT. He
doesn't need a port forward, a second upstream or another account.

1. Bob runs this on his router and shares the result with Alice through a
   channel they already trust.

   ```sh
   wbg router fingerprint
   ```

2. Alice runs these commands on her router as the user who installed it.
   She compares the fingerprint with Bob’s before answering **yes**.
   Pressing Enter skips a request.

   ```sh
   wbg router links
   wbg router approve
   wbg router links
   ```

3. Run `wbg router links` on both computers. Alice should see an **incoming**
   link marked **connected** and **approved**. Bob should see **outgoing**
   and **return forwarding available**. Exchange a DM in each direction.
   A delivery receipt confirms that the recipient received it. If Bob’s
   router goes offline, queued messages can retry when it reconnects.

## If a message is still pending

Open **Mesh → Network diagnostics** on the sending client. A queued DM
is waiting on this device. A DM waiting for confirmation may already have
arrived. Ask the recipient whether they saw it before resending. Pending
messages retry automatically. A forwarding check only describes a path.

| What you see | Next step |
| --- | --- |
| Awaiting approval | Alice compares Bob’s fingerprint and approves the incoming router. |
| Update the incoming router | Bob updates and restarts his router, then verifies the saved upstream. |
| Update the upstream router | Alice updates and restarts her router. Keep the existing pins. |
| Return check timed out | Check the upstream service and its port, then run `wbg router links` again. |
| No permitted route | Check both links, network mode and approvals. Leave strict mode enabled if you require two routers. |

Bob can use a hostname and a different port to reach Alice’s router while
Alice uses its local address. Forwarding uses the live connection to the
verified router. A changed key needs a separate identity check.

## Withdraw approval

The approval is specific to the router address and identity. It survives a
restart. If the address or key changes, verify the new fingerprint with Bob,
revoke the old approval and approve the new connection. To withdraw approval
even when Bob is offline, run this on Alice’s router.

```sh
wbg router revoke
```

This stops forwarding back over the incoming router link. It does not ban
the other operator, remove their upstream setting or close unrelated client
connections. A missing entry can mean the other router is offline, has an
older build or has not selected this router as its pinned upstream. Check
`systemctl --user status wobbegong-router.service` on each host. Leave the
browser control port on loopback.

For a custom installation, put `--data-dir /path/to/router-state` before
`router` in each command. For unattended administration, `approve` and
`revoke` accept an exact, independently verified `SHA256:…` fingerprint.
