//! Typed in-process startup observation, never renderer/display authorization.
use super::NativeLogindErrorV1;
use std::fmt::{Debug, Formatter};
use tokio::sync::oneshot;

type Result<T> = std::result::Result<T, NativeLogindErrorV1>;

/// Fresh single-use rendezvous for one continuously supervised attachment.
///
/// The trusted embedding owns the other channel end. It must observe the SAME
/// renderer's setup; this channel cannot authenticate a display, private view,
/// human or native operation. Never expose either endpoint to untrusted plugins,
/// network peers, logs or a production enable path.
pub struct NativeRendererStartupRequestV1 {
    request: oneshot::Sender<NativeRendererStartupNotificationV1>,
}

impl NativeRendererStartupRequestV1 {
    /// Create a fresh in-process rendezvous, with no peer or private payload.
    ///
    /// Pass the request to `drive_owned_attachment_with_renderer_startup` and
    /// await the receiver alongside that driver. Only after current membership
    /// and encrypted-core validation does the driver issue a one-use notification.
    /// Dropping the receiver before consuming its notification cancels startup.
    #[must_use]
    pub fn channel() -> (Self, oneshot::Receiver<NativeRendererStartupNotificationV1>) {
        let (request, receive) = oneshot::channel();
        (Self { request }, receive)
    }
}

impl Debug for NativeRendererStartupRequestV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("NativeRendererStartupRequestV1([redacted])")
    }
}

/// A one-use way to report trusted caller-observed renderer setup.
///
/// Created only by the live driver after its encrypted-core checks. It is NOT
/// authenticated readiness, native/display authority or continued-liveness proof.
/// Dropping this value without reporting closes its original startup attempt.
pub struct NativeRendererStartupNotificationV1 {
    completion: oneshot::Sender<()>,
}

impl NativeRendererStartupNotificationV1 {
    /// Queue completion of the original renderer startup attempt, once.
    ///
    /// Success means ONLY queued: the driver must still consume it under its
    /// original deadline and current child/lifecycle/core checks. A queued report
    /// can subsequently be rejected, including after a lock or an unobserved
    /// timeout. It is not an acknowledgement or permission. Keep driving the same
    /// supervisor afterward; reporting never finishes or disarms supervision.
    /// # Errors
    /// The original receiver has already been retired; no retry/fallback exists.
    pub fn report_complete(self) -> Result<()> {
        self.completion
            .send(())
            .map_err(|()| NativeLogindErrorV1::SourceLost)
    }
}

impl Debug for NativeRendererStartupNotificationV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("NativeRendererStartupNotificationV1([redacted])")
    }
}

pub(super) enum RendererStartup {
    Automatic,
    Requested(NativeRendererStartupRequestV1),
    Awaiting(oneshot::Receiver<()>),
    Reported,
    Completed,
    #[cfg(feature = "native-linux-renderer-startup-evidence")]
    PeerPending,
    #[cfg(feature = "native-linux-renderer-startup-evidence")]
    PeerAccepted,
    #[cfg(feature = "native-linux-renderer-startup-evidence")]
    PeerCompleted,
}

impl RendererStartup {
    pub(super) fn deferred(&self) -> bool {
        matches!(self, Self::Requested(_))
    }

    pub(super) fn check_requester(&self) -> Result<()> {
        if matches!(self, Self::Requested(request) if request.request.is_closed()) {
            return Err(NativeLogindErrorV1::SourceLost);
        }
        Ok(())
    }

    // Observe abandonment BEFORE further protocol work. A successfully sent
    // unit is retained as timing input only; it cannot retire the clock here.
    pub(super) fn before_protocol(&mut self) -> Result<()> {
        self.check_requester()?;
        if let Self::Awaiting(receive) = self {
            match receive.try_recv() {
                Ok(()) => *self = Self::Reported,
                Err(oneshot::error::TryRecvError::Empty) => (),
                Err(oneshot::error::TryRecvError::Closed) => {
                    return Err(NativeLogindErrorV1::SourceLost);
                }
            }
        }
        Ok(())
    }

    // Call only behind current membership/child/encrypted-core checks. No
    // arbitrary caller callback runs here, and no completion restarts a clock.
    pub(super) fn encrypted(&mut self) -> Result<bool> {
        match self {
            #[cfg(feature = "native-linux-renderer-startup-evidence")]
            Self::PeerPending | Self::PeerAccepted | Self::PeerCompleted => Ok(false),
            Self::Automatic | Self::Completed | Self::Awaiting(_) => Ok(false),
            Self::Requested(_) => {
                let Self::Requested(request) = std::mem::replace(self, Self::Completed) else {
                    return Err(NativeLogindErrorV1::SourceLost);
                };
                let (completion, receive) = oneshot::channel();
                request
                    .request
                    .send(NativeRendererStartupNotificationV1 { completion })
                    .map_err(|_| NativeLogindErrorV1::SourceLost)?;
                *self = Self::Awaiting(receive);
                Ok(false)
            }
            Self::Reported => {
                *self = Self::Completed;
                Ok(true)
            }
        }
    }

    #[cfg(feature = "native-linux-renderer-startup-evidence")]
    pub(super) fn peer_pending(&self) -> bool {
        matches!(self, Self::PeerPending)
    }

    #[cfg(feature = "native-linux-renderer-startup-evidence")]
    pub(super) fn peer_accepted(&mut self) -> Result<()> {
        if !self.peer_pending() {
            return Err(NativeLogindErrorV1::SourceLost);
        }
        *self = Self::PeerAccepted;
        Ok(())
    }

    // The caller has just observed actual Encrypted attachment progress. This
    // bookkeeping cannot cause completion or replace its checked wire drainage.
    #[cfg(feature = "native-linux-renderer-startup-evidence")]
    pub(super) fn peer_encrypted(&mut self) -> bool {
        if matches!(self, Self::PeerAccepted) {
            *self = Self::PeerCompleted;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reporting_is_one_use_queueing_not_completion() {
        let (request, mut receive) = NativeRendererStartupRequestV1::channel();
        assert_eq!(
            format!("{request:?}"),
            "NativeRendererStartupRequestV1([redacted])"
        );
        let mut state = RendererStartup::Requested(request);
        assert!(state.deferred());
        state.before_protocol().unwrap();
        assert!(matches!(
            receive.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        assert_eq!(state.encrypted(), Ok(false));
        let notification = receive.try_recv().unwrap();
        assert_eq!(
            format!("{notification:?}"),
            "NativeRendererStartupNotificationV1([redacted])"
        );
        drop(receive); // Normal consumed receiver destruction is not cancellation.
        notification.report_complete().unwrap();
        state.before_protocol().unwrap();
        assert!(matches!(state, RendererStartup::Reported));
        assert_eq!(state.encrypted(), Ok(true));
        state.before_protocol().unwrap();
        assert_eq!(state.encrypted(), Ok(false));
    }

    #[test]
    fn abandonment_before_delivery_or_after_buffering_refuses() {
        for issue in [false, true] {
            let (request, receive) = NativeRendererStartupRequestV1::channel();
            let mut state = RendererStartup::Requested(request);
            if issue {
                assert_eq!(state.encrypted(), Ok(false));
            }
            drop(receive);
            assert_eq!(
                state.before_protocol(),
                Err(NativeLogindErrorV1::SourceLost)
            );
        }
    }

    #[test]
    fn dropping_consumed_notification_refuses_before_protocol() {
        let (request, mut receive) = NativeRendererStartupRequestV1::channel();
        let mut state = RendererStartup::Requested(request);
        state.encrypted().unwrap();
        drop(receive.try_recv().unwrap());
        assert_eq!(
            state.before_protocol(),
            Err(NativeLogindErrorV1::SourceLost)
        );
    }

    #[test]
    fn stale_notification_cannot_complete_a_different_request() {
        let (old, mut receive_old) = NativeRendererStartupRequestV1::channel();
        let mut old = RendererStartup::Requested(old);
        old.encrypted().unwrap();
        let stale = receive_old.try_recv().unwrap();
        drop(old);
        let (new, mut receive_new) = NativeRendererStartupRequestV1::channel();
        let mut new = RendererStartup::Requested(new);
        new.encrypted().unwrap();
        assert_eq!(
            stale.report_complete(),
            Err(NativeLogindErrorV1::SourceLost)
        );
        new.before_protocol().unwrap();
        assert_eq!(new.encrypted(), Ok(false));
        receive_new.try_recv().unwrap().report_complete().unwrap();
        new.before_protocol().unwrap();
        assert_eq!(new.encrypted(), Ok(true));
    }

    #[test]
    fn buffered_report_is_discarded_with_its_state_and_automatic_has_no_completion() {
        let (request, mut receive) = NativeRendererStartupRequestV1::channel();
        let mut state = RendererStartup::Requested(request);
        state.encrypted().unwrap();
        receive.try_recv().unwrap().report_complete().unwrap();
        drop(state);
        let mut automatic = RendererStartup::Automatic;
        assert!(!automatic.deferred());
        automatic.before_protocol().unwrap();
        assert_eq!(automatic.encrypted(), Ok(false));
    }

    #[cfg(feature = "native-linux-renderer-startup-evidence")]
    #[test]
    fn peer_acceptance_is_only_pending_and_completes_once() {
        let mut state = RendererStartup::PeerPending;
        assert!(state.peer_pending());
        assert!(!state.peer_encrypted());
        assert!(matches!(state, RendererStartup::PeerPending));
        assert_eq!(state.peer_accepted(), Ok(()));
        assert!(!state.peer_pending());
        assert!(matches!(state, RendererStartup::PeerAccepted));
        assert_eq!(state.peer_accepted(), Err(NativeLogindErrorV1::SourceLost));
        assert!(matches!(state, RendererStartup::PeerAccepted));
        assert!(state.peer_encrypted());
        assert!(matches!(state, RendererStartup::PeerCompleted));
        assert_eq!(state.peer_accepted(), Err(NativeLogindErrorV1::SourceLost));
        assert!(!state.peer_encrypted());
        assert!(matches!(state, RendererStartup::PeerCompleted));
    }

    #[cfg(feature = "native-linux-renderer-startup-evidence")]
    #[test]
    fn legacy_startup_modes_cannot_accept_peer_completion() {
        let (request, _request_receiver) = NativeRendererStartupRequestV1::channel();
        let (_completion, completion_receiver) = oneshot::channel();
        for mut state in [
            RendererStartup::Automatic,
            RendererStartup::Requested(request),
            RendererStartup::Awaiting(completion_receiver),
            RendererStartup::Reported,
            RendererStartup::Completed,
        ] {
            let original = std::mem::discriminant(&state);
            assert!(!state.peer_pending());
            assert_eq!(state.peer_accepted(), Err(NativeLogindErrorV1::SourceLost));
            assert!(!state.peer_encrypted());
            assert_eq!(std::mem::discriminant(&state), original);
        }
    }

    #[cfg(feature = "native-linux-renderer-startup-evidence")]
    #[test]
    fn legacy_encrypted_does_not_consume_peer_states() {
        for mut state in [
            RendererStartup::PeerPending,
            RendererStartup::PeerAccepted,
            RendererStartup::PeerCompleted,
        ] {
            let original = std::mem::discriminant(&state);
            let pending = matches!(state, RendererStartup::PeerPending);
            state.before_protocol().unwrap();
            assert_eq!(state.encrypted(), Ok(false));
            assert!(!state.deferred());
            assert_eq!(state.peer_pending(), pending);
            assert_eq!(std::mem::discriminant(&state), original);
        }
    }
}
