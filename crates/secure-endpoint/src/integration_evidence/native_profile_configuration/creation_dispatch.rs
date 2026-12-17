//! Fixed native admission for an original pending creation request.
use super::super::{LOST, Result, config, timely};
use super::{NativeProfileCreationConsentViewV1, NativeProfileCreationIntentV1};
use crate::integration_evidence::{
    NativeAuthenticationAttemptServiceV1, NativeAuthenticationHostOutcomeV1,
    NativeAuthenticationHostProgressV1, NativeAuthenticationHostV1, NativeLogindGuardV1,
    NativePromptCreationConsentV1,
};
use sha2::{Digest, Sha256};
use std::{
    fmt,
    time::{Duration, Instant},
};
use wobbegong_secure_client_session::{LinuxClientExecutableV1, TrustedDesktopWaylandV1};
use zeroize::Zeroizing;

type Membership = ([u8; 32], u32, Zeroizing<String>);

// A completed native operation cannot discard an outstanding native observation.
// Private generic plumbing permits lifetime tests; the only production caller
// passes the fixed logind observation, never a public provider or synthetic grant.
async fn finish_observed<T>(
    result: Result<T>,
    observation: impl std::future::Future<Output = Result<Membership>>,
    expected: &Membership,
) -> Result<T> {
    if observation.await? != *expected {
        return Err(LOST);
    }
    result
}

fn scope(seed: &[u8; 32], client: &[u8; 32], member: &Membership) -> Zeroizing<[u8; 32]> {
    let mut digest = Sha256::new();
    digest.update(b"org.wobbegong.profile-create-native-admission.v1\0");
    digest.update(seed);
    digest.update(client);
    digest.update(member.0);
    digest.update(member.1.to_be_bytes());
    digest.update((member.2.len() as u64).to_be_bytes());
    digest.update(member.2.as_bytes());
    Zeroizing::new(digest.finalize().into())
}

// Cancel the actual retained source and host on error, unwind or a dropped
// borrowed observation. Their callers retain both cleanup owners for joining.
struct Guard<'a> {
    source: &'a mut NativeLogindGuardV1,
    host: &'a mut NativeAuthenticationHostV1,
    armed: bool,
}
impl Drop for Guard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.host.begin_cleanup();
            self.source.revoke_and_stop();
        }
    }
}
impl Guard<'_> {
    async fn observe(
        &mut self,
        desktop: &TrustedDesktopWaylandV1,
        deadline: Instant,
    ) -> Result<Membership> {
        timely(deadline)?;
        self.host.check_liveness().map_err(|_| LOST)?;
        let member = tokio::time::timeout_at(
            tokio::time::Instant::from_std(deadline),
            self.source.observe_creation_host(self.host, desktop),
        )
        .await
        .map_err(|_| LOST)?
        .map_err(|_| LOST)?;
        timely(deadline)?;
        self.host.check_liveness().map_err(|_| LOST)?;
        (member.1)().map_err(|_| LOST)?;
        Ok(member.0)
    }
}

/// Retained, non-cloneable result of the fixed creation admission sequence.
/// Holds the original configuration, sealed authorized client, native source
/// identity and typed creation receipt. It grants no native mutation through a
/// public getter, callback or supplied success flag. Native commit composition
/// must retain all these checks; this type alone is not a completed account.
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::NativeProfileCreationAdmissionV1;
/// let forged = NativeProfileCreationAdmissionV1 {};
/// ```
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::NativeProfileCreationAdmissionV1;
/// fn duplicate(v: NativeProfileCreationAdmissionV1) { let _ = v.clone(); }
/// ```
pub struct NativeProfileCreationAdmissionV1 {
    intent: NativeProfileCreationIntentV1,
    receipt: Option<NativePromptCreationConsentV1>,
    description: NativeProfileCreationConsentViewV1,
    member: Membership,
    scope: Zeroizing<[u8; 32]>,
    desktop: TrustedDesktopWaylandV1,
    // Retain the exact immutable admitted client bytes through the operation.
    _client: LinuxClientExecutableV1,
}
impl fmt::Debug for NativeProfileCreationAdmissionV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeProfileCreationAdmissionV1([REDACTED])")
    }
}
impl NativeProfileCreationAdmissionV1 {
    /// Consume this admission in the fixed native `CreateNew` operation. Original
    /// configuration, source, account, client and receipt cannot be replaced.
    /// A native source/pidfd fence and original receipt guard every future poll;
    /// same-source membership is also refreshed until completion. Publication
    /// preserves the existing recovery-before-genesis and locked-success rules.
    ///
    /// Cancellation/error requests source and host cleanup, retaining uncertain
    /// storage/configuration for explicit reconciliation. Never retry genesis on
    /// an error: it may follow durable creation or publication.
    /// # Errors
    /// Any expired/revoked request, source/host/receipt loss or native uncertainty.
    pub async fn commit(
        mut self,
        source: &mut NativeLogindGuardV1,
        host: &mut NativeAuthenticationHostV1,
    ) -> Result<super::super::NativeProfileConfigurationV1> {
        self.check_current(source, host).await?;
        let mut guard = Guard {
            source,
            host,
            armed: true,
        };
        // Transfer the earlier receipt ceiling to native work once; subsequent
        // projections may only check it, never extend this captured deadline.
        let deadline = self.intent.deadline.min(
            self.receipt
                .as_mut()
                .ok_or(LOST)?
                .check_for(&self.scope, &self.member.2, &self.description)
                .map_err(|_| LOST)?,
        );
        let (member, source_fence) = tokio::time::timeout_at(
            tokio::time::Instant::from_std(deadline),
            guard
                .source
                .observe_creation_host(guard.host, &self.desktop),
        )
        .await
        .map_err(|_| LOST)?
        .map_err(|_| LOST)?;
        if member != self.member {
            return Err(LOST);
        }
        self.intent.check_current()?;
        let owner = self.intent.owner.take().ok_or(LOST)?;
        let receipt = self.receipt.as_mut().ok_or(LOST)?;
        let check = |receipt: &mut NativePromptCreationConsentV1| -> Result<()> {
            timely(deadline)?;
            source_fence().map_err(|_| LOST)?;
            receipt
                .check_for(&self.scope, &self.member.2, &self.description)
                .map_err(|_| LOST)?;
            timely(deadline)
        };
        check(receipt)?;
        let operation = owner.apply(
            self.intent.slot,
            super::super::NativeProfileConfigurationOperationV1::CreateNew,
            deadline,
        );
        tokio::pin!(operation);
        let result = {
            use std::{
                future::{Future, poll_fn},
                task::Poll,
            };
            let guarded = poll_fn(|cx| {
                if let Err(error) = check(receipt) {
                    return Poll::Ready(Err(error));
                }
                let result = operation.as_mut().poll(cx);
                if let Err(error) = check(receipt) {
                    return Poll::Ready(Err(error));
                }
                result
            });
            tokio::pin!(guarded);
            loop {
                let observe = guard.observe(&self.desktop, deadline);
                tokio::pin!(observe);
                tokio::select! {
                    biased;
                    observed = &mut observe => {
                        if observed? != self.member { return Err(LOST); }
                        // No query is outstanding in this interval. The fixed
                        // source/pidfd/receipt fence still guards every poll.
                        tokio::select! {
                            result = &mut guarded => break result,
                            () = tokio::time::sleep(Duration::from_millis(50)) => (),
                        }
                    }
                    result = &mut guarded => {
                        // Drain the exact in-flight membership query before
                        // success. Dropping it would revoke the source/host.
                        break finish_observed(result, observe, &self.member).await;
                    }
                }
            }
        }?;
        if guard.observe(&self.desktop, deadline).await? != self.member {
            return Err(LOST);
        }
        check(receipt)?;
        guard.armed = false;
        Ok(result)
    }
    /// Revalidate exact configuration, same native source/host/account and receipt.
    /// Failure irreversibly cancels this admission and requests source/host cleanup.
    /// # Errors
    /// Expiry, cancellation, changed identity/configuration, source or host loss.
    pub fn check_current<'a>(
        &'a mut self,
        source: &'a mut NativeLogindGuardV1,
        host: &'a mut NativeAuthenticationHostV1,
    ) -> impl std::future::Future<Output = Result<()>> + 'a {
        // Construct both guards before returning the future: even unpolled
        // cancellation invalidates the original intent and requests cleanup.
        struct IntentGuard<'a> {
            admission: &'a mut NativeProfileCreationAdmissionV1,
            armed: bool,
        }
        impl Drop for IntentGuard<'_> {
            fn drop(&mut self) {
                if self.armed {
                    self.admission.cancel();
                }
            }
        }
        let mut owner = IntentGuard {
            admission: self,
            armed: true,
        };
        let mut guard = Guard {
            source,
            host,
            armed: true,
        };
        async move {
            owner.admission.intent.check_current()?;
            let observed = guard
                .observe(&owner.admission.desktop, owner.admission.intent.deadline)
                .await?;
            if observed != owner.admission.member {
                return Err(LOST);
            }
            owner
                .admission
                .receipt
                .as_mut()
                .ok_or(LOST)?
                .check_for(
                    &owner.admission.scope,
                    &owner.admission.member.2,
                    &owner.admission.description,
                )
                .map_err(|_| LOST)?;
            owner.admission.intent.check_current()?;
            guard.armed = false;
            owner.armed = false;
            // Capture whole Drop guards, not separate fields of this async
            // block; their destructors must also run for an unpolled future.
            drop(guard);
            drop(owner);
            Ok(())
        }
    }
    /// Retire the original request and its receipt. No storage is created/deleted.
    pub fn cancel(&mut self) {
        self.intent.cancel();
        self.receipt = None;
        self.scope.fill(0);
    }
}

impl NativeProfileCreationIntentV1 {
    /// Run fixed creation admission under the original request deadline. Stages
    /// the configured client against an independently authorized digest; verifies
    /// the actual host on the configured desktop through the genuine logind
    /// adapter; consumes a real persistent attempt debit before prompting; and
    /// accepts only the exact creation-purpose receipt after prompt retirement.
    /// No caller account, context, receipt, callback or authorization Boolean enters.
    ///
    /// Keep the source's controller/LocalSet alive, and retain source and host for
    /// cleanup even on cancellation. This prepares admission, not native genesis.
    /// # Errors
    /// Any original-owner, executable, source, account, debit, prompt or clock loss.
    pub async fn authenticate_creation(
        mut self,
        authorized_client_digest: [u8; 32],
        source: &mut NativeLogindGuardV1,
        host: &mut NativeAuthenticationHostV1,
        service: NativeAuthenticationAttemptServiceV1,
    ) -> Result<NativeProfileCreationAdmissionV1> {
        let mut guard = Guard {
            source,
            host,
            armed: true,
        };
        self.check_current()?;
        if authorized_client_digest == [0; 32] {
            return Err(LOST);
        }
        let configuration =
            config::parse(&self.owner.as_ref().ok_or(LOST)?.snapshot.bytes).map_err(|()| LOST)?;
        let client = LinuxClientExecutableV1::stage_authorized_local_build(
            config::open_regular(&configuration.client).map_err(|()| LOST)?,
            authorized_client_digest,
        )
        .map_err(|_| LOST)?;
        let desktop = TrustedDesktopWaylandV1::new(&configuration.desktop).map_err(|_| LOST)?;
        self.check_current()?;
        let member = guard.observe(&desktop, self.deadline).await?;
        let context = scope(&self.context, &authorized_client_digest, &member);
        let description = self.consent_description()?;
        let mut debit = service
            .begin_debit(*context, self.deadline)
            .map_err(|_| LOST)?;
        loop {
            self.check_current()?;
            if guard.observe(&desktop, self.deadline).await? != member {
                return Err(LOST);
            }
            self.check_current()?;
            if let Some(receipt) = debit.poll_debit().map_err(|_| LOST)? {
                receipt
                    .consume_matching(&context, member.1)
                    .map_err(|_| LOST)?;
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        drop(debit);
        self.check_current()?;
        if guard.observe(&desktop, self.deadline).await? != member {
            return Err(LOST);
        }
        guard
            .host
            .begin_creation_request(*context, &member.2, self.deadline, description.clone())
            .map_err(|_| LOST)?;
        let mut receipt = loop {
            self.check_current()?;
            if guard.observe(&desktop, self.deadline).await? != member {
                return Err(LOST);
            }
            self.check_current()?;
            match guard.host.poll_once().map_err(|_| LOST)? {
                NativeAuthenticationHostProgressV1::Pending => (),
                NativeAuthenticationHostProgressV1::Finished => {
                    match guard.host.take_outcome().map_err(|_| LOST)? {
                        Some(NativeAuthenticationHostOutcomeV1::CreationConsented(receipt)) => {
                            break receipt;
                        }
                        _ => return Err(LOST),
                    }
                }
                _ => return Err(LOST),
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        };
        if guard.observe(&desktop, self.deadline).await? != member {
            return Err(LOST);
        }
        receipt
            .check_for(&context, &member.2, &description)
            .map_err(|_| LOST)?;
        self.check_current()?;
        guard.armed = false;
        Ok(NativeProfileCreationAdmissionV1 {
            intent: self,
            receipt: Some(receipt),
            description,
            member,
            scope: context,
            desktop,
            _client: client,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        future::{Future, poll_fn},
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        task::Poll,
    };

    struct ObservationDrop(Arc<AtomicBool>);
    impl Drop for ObservationDrop {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    fn membership() -> Membership {
        ([3; 32], 1000, Zeroizing::new("fixture".into()))
    }

    #[tokio::test(flavor = "current_thread")]
    async fn native_completion_waits_for_exact_outstanding_membership() {
        let expected = membership();
        let dropped = Arc::new(AtomicBool::new(false));
        let probe = ObservationDrop(dropped.clone());
        let (sender, receiver) = tokio::sync::oneshot::channel();
        let observation = async move {
            let _probe = probe;
            receiver.await.map_err(|_| LOST)
        };
        let mut completing = Box::pin(finish_observed(Ok(7), observation, &expected));
        assert!(poll_fn(|cx| Poll::Ready(completing.as_mut().poll(cx).is_pending())).await);
        assert!(!dropped.load(Ordering::SeqCst));
        assert!(sender.send(membership()).is_ok());
        assert_eq!(completing.await.unwrap(), 7);
        assert!(dropped.load(Ordering::SeqCst));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn native_completion_refuses_changed_or_failed_membership_and_native_failure() {
        let expected = membership();
        for changed in [
            ([4; 32], 1000, Zeroizing::new("fixture".into())),
            ([3; 32], 1001, Zeroizing::new("fixture".into())),
            ([3; 32], 1000, Zeroizing::new("other".into())),
        ] {
            assert!(
                finish_observed(Ok(()), std::future::ready(Ok(changed)), &expected)
                    .await
                    .is_err()
            );
        }
        assert!(
            finish_observed(Ok(()), std::future::ready(Err(LOST)), &expected)
                .await
                .is_err()
        );
        assert!(
            finish_observed::<()>(Err(LOST), std::future::ready(Ok(membership())), &expected)
                .await
                .is_err()
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn cancelled_completion_retires_outstanding_observation_without_success() {
        let expected = membership();
        let dropped = Arc::new(AtomicBool::new(false));
        let probe = ObservationDrop(dropped.clone());
        let observation = async move {
            let _probe = probe;
            std::future::pending::<Result<Membership>>().await
        };
        let mut completing = Box::pin(finish_observed(Ok(()), observation, &expected));
        assert!(poll_fn(|cx| Poll::Ready(completing.as_mut().poll(cx).is_pending())).await);
        drop(completing);
        assert!(dropped.load(Ordering::SeqCst));
    }
    #[test]
    fn creation_admission_scope_binds_request_client_source_uid_and_exact_account() {
        let member = ([3; 32], 1000, Zeroizing::new("fixture".into()));
        let original = scope(&[1; 32], &[2; 32], &member);
        for changed in [
            scope(&[9; 32], &[2; 32], &member),
            scope(&[1; 32], &[9; 32], &member),
            scope(
                &[1; 32],
                &[2; 32],
                &([9; 32], 1000, Zeroizing::new("fixture".into())),
            ),
            scope(
                &[1; 32],
                &[2; 32],
                &([3; 32], 1001, Zeroizing::new("fixture".into())),
            ),
            scope(
                &[1; 32],
                &[2; 32],
                &([3; 32], 1000, Zeroizing::new("Fixture".into())),
            ),
        ] {
            assert_ne!(*original, *changed);
        }
    }
}
