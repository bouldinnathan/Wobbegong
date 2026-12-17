//! Fixed single-message file ingress; private expected context never enters IPC.

use super::{
    Binding, Command, NativeLifecycleControllerV1, NativeLifecycleErrorV1,
    NativeRecoveredLifecycleControllerV1, Response, Session,
};
use crate::integration_evidence::owned_receive::QueuedOwnedIncoming;
use crate::integration_evidence::owned_received_ack::QueuedOwnedReceivedAck;
use crate::integration_evidence::{
    OwnedIncomingOutcomeV1, OwnedIncomingRequestV1, OwnedReceivedAckOutcomeV1,
    OwnedReceivedAckRequestV1,
};

pub(in super::super) enum QueuedFileImport {
    Dm(Box<QueuedOwnedIncoming>),
    Ack(Box<QueuedOwnedReceivedAck>),
}

impl Binding {
    pub(in super::super) async fn import_file(
        &mut self,
        session: &mut Session,
        request: QueuedFileImport,
    ) -> Result<Response, NativeLifecycleErrorV1> {
        let proxy = self
            .proxy
            .as_mut()
            .ok_or(NativeLifecycleErrorV1::NotReady)?;
        if proxy.is_terminal() {
            return Err(NativeLifecycleErrorV1::NotReady);
        }
        let result = match request {
            QueuedFileImport::Dm(queued) => {
                let request = queued.borrow();
                match session {
                    Session::First(owner) => {
                        Box::pin(owner.import_file_and_commit_dm_v1(&request, proxy))
                            .await
                            .map_err(NativeLifecycleErrorV1::Session)
                    }
                    Session::Recovered(owner) => {
                        Box::pin(owner.import_file_and_commit_dm_v1(&request, proxy))
                            .await
                            .map_err(NativeLifecycleErrorV1::RecoveredSession)
                    }
                }
                .map(|receipt| Response::ReceivedDm(Box::new(receipt)))
            }
            QueuedFileImport::Ack(queued) => {
                let request = queued.borrow();
                match session {
                    Session::First(owner) => {
                        Box::pin(owner.import_file_and_commit_ack_v1(&request, proxy))
                            .await
                            .map_err(NativeLifecycleErrorV1::Session)
                    }
                    Session::Recovered(owner) => {
                        Box::pin(owner.import_file_and_commit_ack_v1(&request, proxy))
                            .await
                            .map_err(NativeLifecycleErrorV1::RecoveredSession)
                    }
                }
                .map(|receipt| Response::ReceivedAck(Box::new(receipt)))
            }
        };
        if proxy.is_terminal() {
            self.revoke();
        }
        result
    }
}

impl NativeLifecycleControllerV1 {
    /// Imports one sealed DM through the attached file worker and native atomic
    /// receive. The endpoint authenticates expected context and ciphertext,
    /// requires an exact worker readback, and rechecks custody before commit.
    /// Worker staging/dispositions cannot authenticate a message or create ACK
    /// credit. No plaintext, implicit unlock, idle renewal or automatic retry.
    ///
    /// The request's current bucket supplies trusted coarse transport time.
    /// This is not physical-file parsing/writing or an atomic multi-message
    /// import. Keep the external managed cleanup observer/runtime driven.
    /// # Errors
    /// Refuses absent/stopped workers, unauthenticated/substituted bytes, lost
    /// custody and stale/locked/cancelled work. A late refusal may follow a
    /// committed receive: reopen and reconcile the exact original input.
    pub async fn import_file_and_commit_dm_v1(
        &self,
        request: &OwnedIncomingRequestV1<'_>,
    ) -> Result<OwnedIncomingOutcomeV1, NativeLifecycleErrorV1> {
        match self
            .request(Command::ImportFile(QueuedFileImport::Dm(Box::new(
                QueuedOwnedIncoming::copy_request(request),
            ))))
            .await?
        {
            Response::ReceivedDm(receipt) => Ok(*receipt),
            _ => Err(NativeLifecycleErrorV1::Stopped),
        }
    }

    /// Imports one sealed signed ACK with the same exact-input/custody/lifecycle
    /// checks as DM import. Only the authenticated endpoint transaction can
    /// apply one original recipient credit. No ACK loop or durability claim.
    /// # Errors
    /// Refuses unavailable, stale, unauthenticated or substituted input and
    /// custody/worker failure. A late refusal does not prove rollback.
    pub async fn import_file_and_commit_ack_v1(
        &self,
        request: &OwnedReceivedAckRequestV1<'_>,
    ) -> Result<OwnedReceivedAckOutcomeV1, NativeLifecycleErrorV1> {
        match self
            .request(Command::ImportFile(QueuedFileImport::Ack(Box::new(
                QueuedOwnedReceivedAck::copy_request(request),
            ))))
            .await?
        {
            Response::ReceivedAck(receipt) => Ok(*receipt),
            _ => Err(NativeLifecycleErrorV1::Stopped),
        }
    }
}

impl NativeRecoveredLifecycleControllerV1 {
    /// Ordinary-device file DM import using the same native atomic receive and
    /// lifecycle boundary. No root authority, unlock or worker replacement.
    /// # Errors
    /// Refuses stale/locked work, untrusted input, worker/custody failure.
    pub async fn import_file_and_commit_dm_v1(
        &self,
        request: &OwnedIncomingRequestV1<'_>,
    ) -> Result<OwnedIncomingOutcomeV1, NativeLifecycleErrorV1> {
        self.inner.import_file_and_commit_dm_v1(request).await
    }

    /// Ordinary-device file ACK import; recipient credit comes only from the
    /// authenticated atomic endpoint transaction, never a worker disposition.
    /// # Errors
    /// Refuses stale/locked work, untrusted input, worker/custody failure.
    pub async fn import_file_and_commit_ack_v1(
        &self,
        request: &OwnedReceivedAckRequestV1<'_>,
    ) -> Result<OwnedReceivedAckOutcomeV1, NativeLifecycleErrorV1> {
        self.inner.import_file_and_commit_ack_v1(request).await
    }
}
