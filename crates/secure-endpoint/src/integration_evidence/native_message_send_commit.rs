//! Fresh original event/time at cryptographic preparation and every effect edge.
use super::{LOST, Phase, PreparedSend, Result};
use crate::integration_evidence::{
    ClientStoredDraftSendV1, EvidenceStorageKeys, RouteKem,
    owned_dm::{OwnedSender, Preparation, PreparedOwnedDm},
};
use crate::{EndpointError, EventId, ExpiryBucket};
use hpke::kem::Kem;
use wobbegong_secure_repository::{RepositoryContractModel, StoreAnchor};

impl PreparedSend {
    // Recheck the original guard on EVERY poll of the commit, including after
    // asynchronous custody/backend waits. A late failure remains uncertain.
    pub(in crate::integration_evidence) async fn during_effect<F: std::future::Future>(
        guard: Option<&Self>,
        operation: F,
    ) -> Result<F::Output> {
        let mut operation = std::pin::pin!(operation);
        std::future::poll_fn(|cx| {
            if let Some(guard) = guard {
                guard.check_effect()?;
            }
            let result = operation.as_mut().poll(cx);
            if let Some(guard) = guard {
                guard.check_effect()?;
            }
            result.map(Ok)
        })
        .await
    }

    pub(in crate::integration_evidence) fn prepare(
        &self,
        model: &RepositoryContractModel,
        expected: StoreAnchor,
        keys: &EvidenceStorageKeys<'_>,
        sender: &OwnedSender<'_>,
        route: &<RouteKem as Kem>::PrivateKey,
    ) -> std::result::Result<PreparedOwnedDm, EndpointError> {
        let refused = || EndpointError::AuthorizationRejected;
        let result = (|| {
            self.check().map_err(|_| refused())?;
            if self.phase.replace(Phase::Preparing) != Phase::Attempted {
                return Err(refused());
            }
            let source = self.origin.source().map_err(|_| refused())?;
            let prepared = self
                .work
                .try_borrow()
                .map_err(|_| refused())?
                .with_context(source.resources, &self.charge, |event, current| {
                    Ok((|| {
                        let context = ClientStoredDraftSendV1::new(
                            EventId::from_bytes(*event),
                            ExpiryBucket::new(current)?,
                        )?;
                        Preparation::StoredDraft {
                            draft: source.draft,
                            context: &context,
                        }
                        .prepare(model, expected, keys, sender, route)
                    })())
                })
                .map_err(|_| refused())??;
            let expiry = prepared.minimum_expiry().ok_or_else(refused)?;
            self.receipt.set(Some(
                super::outcome::PreparedReceipt::capture(&prepared).ok_or_else(refused)?,
            ));
            self.expiry.set(Some(expiry));
            self.phase.set(Phase::Prepared);
            self.check_effect().map_err(|_| refused())?;
            Ok(prepared)
        })();
        if result.is_err() {
            self.cancelled.set(true);
        }
        result
    }

    pub(in crate::integration_evidence) fn check_effect(&self) -> Result<()> {
        self.check_freshness(false)
    }

    // The retired preparation cannot start or continue an effect. Only the
    // fixed receipt/output guard may retain original freshness after cleanup.
    pub(super) fn check_outcome_context(&self) -> Result<()> {
        self.check_freshness(true)
    }

    fn check_freshness(&self, outcome: bool) -> Result<()> {
        let result = (|| {
            self.check()?;
            if self.phase.get() != Phase::Prepared
                && !(outcome && self.phase.get() == Phase::Outcome)
            {
                return Err(LOST);
            }
            let expiry = self.expiry.get().ok_or(LOST)?;
            let source = self.origin.source()?;
            let live = self
                .work
                .try_borrow()
                .map_err(|_| LOST)?
                .with_context(source.resources, &self.charge, |_, now| Ok(now < expiry))
                .map_err(|_| LOST)?;
            if !live {
                return Err(LOST);
            }
            self.check()
        })();
        if result.is_err() {
            self.cancelled.set(true);
        }
        result
    }
}
