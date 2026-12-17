//! Fixed public invitation composition under one original lifecycle/time scope.
use super::{
    CanonicalIdentityHistoryV2, CatalogueRead, ExpiringContactInviteV1, Future,
    NativeLifecycleControllerV1, NativeLifecycleErrorV1, Response, SnapshotQuery, poll_fn,
};
use crate::integration_evidence::{
    MAX_CONTACT_INVITE_BYTES_V1, encode_canonical_contact_invite_v1,
    native_contact_prompt::invite_time::ContactTime,
};
use wobbegong_secure_identity::InviteDirectionV1;
use wobbegong_secure_identity_wire::device_bound::MAX_IDENTITY_HISTORY_BYTES_V2;
use zeroize::{Zeroize, Zeroizing};

const MAGIC: &[u8; 12] = b"WBG-INVITE\0\x01";
const HEADER: usize = 20;

/// Retained public invitation bytes under their original native source and clock.
/// This is not a core publication permit, contact verification or file-write grant.
pub struct NativeContactInvitationFileV1 {
    read: CatalogueRead,
    time: ContactTime,
    bytes: Zeroizing<Vec<u8>>,
    failed: bool,
}

impl NativeContactInvitationFileV1 {
    fn current(&mut self) -> Result<(), NativeLifecycleErrorV1> {
        self.read.check_invite_owner()?;
        self.time
            .check()
            .map_err(|_| NativeLifecycleErrorV1::Interrupted)?;
        self.read.check_invite_owner()
    }

    /// Check the original source, epoch, idle ceiling and work deadline.
    /// Failure is sticky and clears the retained bytes.
    /// # Errors
    /// Refuses source/owner/clock loss or a previous failed consumption.
    pub fn check(&mut self) -> Result<(), NativeLifecycleErrorV1> {
        if self.failed || self.current().is_err() {
            self.failed = true;
            self.bytes.zeroize();
            return Err(NativeLifecycleErrorV1::Interrupted);
        }
        Ok(())
    }

    /// Borrow bytes synchronously, checking validity before and after consumption.
    /// A caught callback panic leaves this result permanently refused. Copies or
    /// external effects made by the callback cannot be recalled; callers must
    /// separately enforce core publication and filesystem authority.
    /// # Errors
    /// Refuses stale input or source/clock loss during consumption.
    pub fn with_bytes<T>(
        &mut self,
        consume: impl FnOnce(&[u8]) -> T,
    ) -> Result<T, NativeLifecycleErrorV1> {
        self.check()?;
        self.failed = true;
        let value = consume(&self.bytes);
        if self.current().is_err() {
            self.bytes.zeroize();
            return Err(NativeLifecycleErrorV1::Interrupted);
        }
        self.failed = false;
        Ok(value)
    }

    fn into_bytes(mut self) -> Result<Zeroizing<Vec<u8>>, NativeLifecycleErrorV1> {
        self.check()?;
        Ok(std::mem::take(&mut self.bytes))
    }
}

fn encode(
    invite: &ExpiringContactInviteV1,
    history: &CanonicalIdentityHistoryV2,
) -> Result<Zeroizing<Vec<u8>>, NativeLifecycleErrorV1> {
    if invite.identity_root() != history.current_manifest().manifest().identity_root() {
        return Err(NativeLifecycleErrorV1::Interrupted);
    }
    let canonical = encode_canonical_contact_invite_v1(invite);
    let invitation = canonical.as_bytes();
    let history = history.as_bytes();
    if invitation.is_empty()
        || invitation.len() > MAX_CONTACT_INVITE_BYTES_V1
        || history.is_empty()
        || history.len() > MAX_IDENTITY_HISTORY_BYTES_V2
    {
        return Err(NativeLifecycleErrorV1::Interrupted);
    }
    let total = HEADER
        .checked_add(invitation.len())
        .and_then(|n| n.checked_add(history.len()))
        .ok_or(NativeLifecycleErrorV1::Interrupted)?;
    let mut bytes = Zeroizing::new(Vec::new());
    bytes
        .try_reserve_exact(total)
        .map_err(|_| NativeLifecycleErrorV1::Interrupted)?;
    if bytes.capacity() != total {
        return Err(NativeLifecycleErrorV1::Interrupted);
    }
    bytes.extend_from_slice(MAGIC);
    for length in [invitation.len(), history.len()] {
        bytes.extend_from_slice(
            &u32::try_from(length)
                .map_err(|_| NativeLifecycleErrorV1::Interrupted)?
                .to_be_bytes(),
        );
    }
    bytes.extend_from_slice(invitation);
    bytes.extend_from_slice(history);
    Ok(bytes)
}

impl NativeLifecycleControllerV1 {
    /// Issue a fresh root-signed invitation file with complete public history.
    ///
    /// Both native reads retain the original source revision, revocation epoch,
    /// idle/work deadlines and OS-time checks captured before returning this
    /// future. No new allowance starts between reads. Signature, exact direction,
    /// expiry and matching identity root are checked before returning bytes.
    /// No path, key, caller clock, signing callback or synthetic result enters.
    ///
    /// This does not write a file, publish a GUI view, verify a contact, mark an
    /// invite consumed, renew idle time or send traffic. Returned public copies
    /// still require ordinary output fencing and clearing. Recovered-device
    /// facades intentionally expose no root-invitation method.
    /// ```compile_fail
    /// use wobbegong_secure_endpoint::integration_evidence::NativeRecoveredLifecycleControllerV1;
    /// use wobbegong_secure_identity::InviteDirectionV1;
    /// fn no_root_export(owner: &NativeRecoveredLifecycleControllerV1) {
    ///     let _ = owner.issue_fresh_contact_invitation_file_v1(InviteDirectionV1::Offer);
    /// }
    /// ```
    /// # Errors
    /// Original source/clock/custody loss, cancellation, exhausted queue, mismatched
    /// response/history or allocation/size failure. Failed work is not restarted.
    pub fn issue_fresh_contact_invitation_file_v1(
        &self,
        direction: InviteDirectionV1,
    ) -> impl Future<Output = Result<Zeroizing<Vec<u8>>, NativeLifecycleErrorV1>> + use<> {
        let prepared = self.prepare_contact_invitation_file_v1(direction);
        async move { prepared.await?.into_bytes() }
    }

    /// Prepare a retained invitation file with original source/time checks.
    /// Admission is captured now, not when the returned future is first polled.
    /// No file is written and no core/GUI publication authority is granted.
    /// # Errors
    /// Refuses any issuance, history, source, clock, custody or allocation failure.
    pub fn prepare_contact_invitation_file_v1(
        &self,
        direction: InviteDirectionV1,
    ) -> impl Future<Output = Result<NativeContactInvitationFileV1, NativeLifecycleErrorV1>> + use<>
    {
        let preparation = (|| {
            let read = CatalogueRead::new(self)?;
            read.check_invite_owner()?;
            let time = ContactTime::new(read.deadline.into_std())
                .map_err(|_| NativeLifecycleErrorV1::Interrupted)?;
            Ok::<_, NativeLifecycleErrorV1>((read, time))
        })();
        async move {
            let (read, mut time) = preparation?;
            let request = time
                .invitation(direction)
                .map_err(|_| NativeLifecycleErrorV1::Interrupted)?;
            let (invite, history) = {
                let mut work = std::pin::pin!(async {
                    let Response::ContactInvite(invite) = read
                        .clone()
                        .execute_snapshot(SnapshotQuery::FreshInvite(request))
                        .await?
                    else {
                        return Err(NativeLifecycleErrorV1::Stopped);
                    };
                    let Response::History(history) = read
                        .clone()
                        .execute_snapshot(SnapshotQuery::InvitationHistory)
                        .await?
                    else {
                        return Err(NativeLifecycleErrorV1::Stopped);
                    };
                    Ok((invite, history))
                });
                poll_fn(|cx| {
                    read.check_invite_owner()?;
                    time.check()
                        .map_err(|_| NativeLifecycleErrorV1::Interrupted)?;
                    let result = work.as_mut().poll(cx);
                    time.check()
                        .map_err(|_| NativeLifecycleErrorV1::Interrupted)?;
                    read.check_invite_owner()?;
                    result
                })
                .await?
            };
            time.check_issued(&invite, request)
                .map_err(|_| NativeLifecycleErrorV1::Interrupted)?;
            read.check_invite_owner()?;
            let bytes = encode(&invite, &history)?;
            time.check_issued(&invite, request)
                .map_err(|_| NativeLifecycleErrorV1::Interrupted)?;
            read.check_invite_owner()?;
            Ok(NativeContactInvitationFileV1 {
                read,
                time,
                bytes,
                failed: false,
            })
        }
    }
}
