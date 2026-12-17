# Shareable contact invitation file

An invitation file packages the existing canonical signed invite and complete
signed identity history for one local file selection. It adds no signature,
verification, clock, contact authorization or reuse permission. The ordinary
history import, invite verification, expiry/direction checks, account-key
comparison and atomic contact pinning remain required.

Create a file from already exported public artifacts:

```sh
python3 scripts/contact_invitation.py --invite invite.cbor --history history.cbor --output contact.wbg-invite
```

The tool does not issue invitations or authenticate its inputs. It preserves
their exact bytes, creates a new private file and refuses to overwrite a path.
In the client, choose **Import contact**, then **Choose invitation file**. A
packaged file supplies both inputs. Separate canonical invite and history files
remain supported. File contents never bypass the comparison prompt.

## Presentation format version 1

This is a local file container, not a new signed statement or network schema.
All integers are unsigned, big-endian. There are no names, paths, URLs, optional
fields, compression, padding or trailing bytes.

| Bytes | Contents |
| --- | --- |
| 0–11 | Literal `WBG-INVITE`, followed by byte 0 and version byte 1 |
| 12–15 | Canonical invite length, 1–512 bytes |
| 16–19 | Complete canonical history length, within the existing history-import limit |
| 20 onward | Exact invite bytes, followed by exact history bytes |

Readers validate the total length before allocating input buffers. The GUI pins
one regular file, retains at most the existing invite allowance and streams the
history through the existing 32 KiB chunk allowance. In-place changes remain
untrusted and must pass the original core checks; selecting a file is not proof
of authenticity. Reopening a replaced path is not part of the read flow.

Ordinary native issuance/export, end-to-end signed/replayed/expired invite
acceptance and displayed GUI acceptance remain separate work. This presentation
does not make human testing or production sending ready.

The feature-only first-device lifecycle controller now provides
`issue_fresh_contact_invitation_file_v1(direction)` to compose a freshly signed
invite and authenticated public history under one original source/time scope.
It returns bounded bytes without writing a path or granting GUI publication.
Controlled-queue signature and lifetime tests cover the composition. An isolated
Ubuntu GNOME Secret Service campaign also passes actual issuance for both
directions, matching authenticated history, expiry/direction refusal and lock
cancellation, with no persistent repository change. This exposed and fixed a
missing first-device history dispatch. Ordinary GUI export/publication and the
complete one-use invitation/comparison workflow remain unaccepted.

`prepare_contact_invitation_file_v1(direction)` returns a retained
`NativeContactInvitationFileV1` for consumers that need to keep the invitation
before using it. `check` and `with_bytes` preserve the original source, epoch,
idle ceiling and work deadline. Byte consumption is checked before and after
the callback. Source loss, expiry or a caught callback panic permanently refuses
further consumption; refused checks clear the retained bytes. This cannot recall
copies or filesystem effects already made by a callback. Core publication,
memory accounting and filesystem authority must still be joined by the ordinary
GUI export path; this native result does not provide those permissions.
