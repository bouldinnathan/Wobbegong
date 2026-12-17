//! Bounded client correlation for generic resource-release controls.
//!
//! A queued release is only a peer request. This owner neither asserts that the
//! reference was issued nor treats a receipt as native deletion or authority.

use super::{
    BufferClassV1, CONTROL_NS, ControlDispositionV1, LinuxRequestClientV1, PeerRequestEventV1,
    ProtocolQueueResultV1, RECEIPTS, ReferenceKindV1, RequestClientErrorV1, Result, State,
    StorageErrorV1, UntrustedControlRequestV1, UntrustedControlV1, UntrustedReferenceV1,
    encode_control_into_v1, encoded_control_len_v1,
};

pub(super) struct ResourceReceipt {
    pub(super) number: u64,
    pub(super) deadline: u64,
    pub(super) kind: ReferenceKindV1,
}

impl State {
    pub(super) fn apply_resource_receipt(
        &mut self,
        number: u64,
        disposition: ControlDispositionV1,
    ) -> Result<PeerRequestEventV1> {
        let index = self
            .resource_receipts
            .iter()
            .position(|receipt| {
                receipt
                    .as_ref()
                    .is_some_and(|receipt| receipt.number == number)
            })
            .ok_or(RequestClientErrorV1)?;
        let receipt = self.resource_receipts[index]
            .take()
            .ok_or(RequestClientErrorV1)?;
        Ok(PeerRequestEventV1::ResourceReleaseReceipt {
            control_number: receipt.number,
            resource_kind: receipt.kind,
            disposition,
        })
    }
}

impl LinuxRequestClientV1 {
    /// Queue release of one borrowed resource reference for peer adjudication.
    ///
    /// This method does not assert that the reference was issued. A queued record
    /// is not a peer receipt, native deletion, profile switch or authority grant.
    /// Backpressure preserves the control number and queues no receipt metadata.
    ///
    /// # Errors
    /// Request references require terminal acknowledgment. Invalid reference kind,
    /// owner/deadline/sequence, codec or storage loss closes the whole client owner.
    pub fn release_resource(
        &mut self,
        resource: &UntrustedReferenceV1<'_>,
    ) -> Result<ProtocolQueueResultV1> {
        self.run(|state| {
            if resource.kind() == ReferenceKindV1::Request {
                return Err(RequestClientErrorV1);
            }
            if state.views.prepared_control().is_some()
                || state.views.pending_controls() + state.control_receipts() >= RECEIPTS
            {
                return Ok(ProtocolQueueResultV1::Backpressure);
            }
            let Some(receipt_index) = state.resource_receipts.iter().position(Option::is_none)
            else {
                return Ok(ProtocolQueueResultV1::Backpressure);
            };
            let number = state.next_control.ok_or(RequestClientErrorV1)?;
            let now = state
                .protocol
                .current_time()
                .map_err(|_| RequestClientErrorV1)?;
            let deadline = now.checked_add(CONTROL_NS).ok_or(RequestClientErrorV1)?;
            let control = UntrustedControlRequestV1::new(
                &state.attachment,
                number,
                UntrustedControlV1::ReleaseResource {
                    resource: UntrustedReferenceV1::new(resource.kind(), resource.opaque())
                        .map_err(|_| RequestClientErrorV1)?,
                },
            )
            .map_err(|_| RequestClientErrorV1)?;
            let length = encoded_control_len_v1(&control).map_err(|_| RequestClientErrorV1)?;
            let bytes = match state
                .storage
                .capture(BufferClassV1::Control, length, |bytes| {
                    encode_control_into_v1(&control, bytes)
                        .map(|_| ())
                        .map_err(|_| StorageErrorV1::Unavailable)
                }) {
                Ok(bytes) => bytes,
                Err(StorageErrorV1::Capacity) => {
                    return Ok(ProtocolQueueResultV1::Backpressure);
                }
                Err(_) => return Err(RequestClientErrorV1),
            };
            let queued = state
                .storage
                .with_bytes(&bytes, |bytes| {
                    Ok(state.protocol.queue_retained_control(bytes, deadline))
                })
                .map_err(|_| RequestClientErrorV1)?
                .map_err(|_| RequestClientErrorV1)?;
            if queued != ProtocolQueueResultV1::Queued {
                return Ok(queued);
            }
            state.resource_receipts[receipt_index] = Some(ResourceReceipt {
                number,
                deadline,
                kind: resource.kind(),
            });
            state.next_control = number.checked_add(1);
            Ok(ProtocolQueueResultV1::Queued)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{ATTACHMENT, fixture, next_event, send_response};
    use super::super::{ControlKindV1, UntrustedResponseV1};
    use super::*;
    use contract::response::UntrustedResponseEnvelopeV1;
    use std::time::{Duration, Instant};

    fn receipt(number: u64, kind: ControlKindV1) -> UntrustedResponseEnvelopeV1<'static> {
        UntrustedResponseEnvelopeV1::new(
            &ATTACHMENT,
            UntrustedResponseV1::ControlReceipt {
                control_number: number,
                control: kind,
                disposition: ControlDispositionV1::NoCurrentTarget,
            },
        )
        .unwrap()
    }

    #[test]
    fn resource_receipt_is_exact_once_and_never_a_native_fact() {
        let (pool, mut peer, mut client) = fixture(true);
        let reference = UntrustedReferenceV1::new(ReferenceKindV1::Profile, &[0x39; 16]).unwrap();
        assert_eq!(
            client.release_resource(&reference),
            Ok(ProtocolQueueResultV1::Queued)
        );
        assert_eq!(client.counts().unwrap().retirement_receipts, 1);
        send_response(
            &mut peer,
            &mut client,
            &receipt(1, ControlKindV1::ReleaseResource),
        );
        assert!(matches!(
            next_event(&mut peer, &mut client),
            PeerRequestEventV1::ResourceReleaseReceipt {
                control_number: 1,
                resource_kind: ReferenceKindV1::Profile,
                disposition: ControlDispositionV1::NoCurrentTarget,
            }
        ));
        assert_eq!(client.counts().unwrap().retirement_receipts, 0);
        send_response(
            &mut peer,
            &mut client,
            &receipt(1, ControlKindV1::ReleaseResource),
        );
        let began = Instant::now();
        loop {
            assert!(began.elapsed() < Duration::from_secs(4));
            peer.poll_once().unwrap();
            if client
                .with_next_event(|_| panic!("replayed receipt became event"))
                .is_err()
            {
                break;
            }
        }
        assert!(client.is_closed());
        assert_eq!(pool.test_usage(), (0, 0));
    }

    #[test]
    fn resource_receipt_wrong_kind_or_number_closes_without_callback() {
        for (number, kind) in [
            (2, ControlKindV1::ReleaseResource),
            (1, ControlKindV1::AcknowledgeTerminal),
            (1, ControlKindV1::ReleaseView),
        ] {
            let (pool, mut peer, mut client) = fixture(true);
            let reference =
                UntrustedReferenceV1::new(ReferenceKindV1::Profile, &[0x39; 16]).unwrap();
            assert_eq!(
                client.release_resource(&reference),
                Ok(ProtocolQueueResultV1::Queued)
            );
            send_response(&mut peer, &mut client, &receipt(number, kind));
            let began = Instant::now();
            loop {
                assert!(began.elapsed() < Duration::from_secs(4));
                peer.poll_once().unwrap();
                if client
                    .with_next_event(|_| panic!("mismatched receipt became event"))
                    .is_err()
                {
                    break;
                }
            }
            assert!(client.is_closed());
            assert_eq!(pool.test_usage(), (0, 0));
        }
    }

    #[test]
    fn resource_release_not_ready_request_kind_and_expiry_preserve_boundaries() {
        let (pool, _peer, mut client) = fixture(false);
        let reference = UntrustedReferenceV1::new(ReferenceKindV1::Profile, &[0x39; 16]).unwrap();
        assert_eq!(
            client.release_resource(&reference),
            Ok(ProtocolQueueResultV1::NotReady)
        );
        assert_eq!(client.state.as_ref().unwrap().next_control, Some(1));
        assert_eq!(client.counts().unwrap().retirement_receipts, 0);
        let invalid = UntrustedReferenceV1::new(ReferenceKindV1::Request, &[0x39; 16]).unwrap();
        assert!(client.release_resource(&invalid).is_err());
        assert!(client.is_closed());
        assert_eq!(pool.test_usage(), (0, 0));
        let (pool, _peer, mut client) = fixture(true);
        assert_eq!(
            client.release_resource(&reference),
            Ok(ProtocolQueueResultV1::Queued)
        );
        client.state.as_mut().unwrap().resource_receipts[0]
            .as_mut()
            .unwrap()
            .deadline = 0;
        assert!(client.poll_once().is_err());
        assert!(client.is_closed());
        assert_eq!(pool.test_usage(), (0, 0));
    }
}
