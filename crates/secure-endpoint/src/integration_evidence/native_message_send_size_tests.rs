// Concrete adapter bounds and controlled queue inspection, never native acceptance.
use super::*;
use crate::integration_evidence::first_device::native_custody::lifecycle::send_queue;

#[test]
fn complete_send_adapter_and_both_native_future_values_fit_original_charge() {
    let bytes = send_queue::backing_bytes(
        send_queue::operation_bytes(),
        send_queue::native_operation_bytes(),
    )
    .unwrap();
    assert!(bytes <= 32 * 1024, "actual adapter bytes: {bytes}");
    assert!(send_queue::backing_bytes(usize::MAX, 0).is_none());
    assert!(send_queue::backing_bytes(0, usize::MAX).is_none());
}

impl Manual {
    pub(in crate::integration_evidence) fn take_receipt_read(&mut self) -> Request {
        let request = self.receiver.try_recv().unwrap();
        assert!(matches!(request.command, Command::ReadDeliveryReceipt(_)));
        request
    }

    pub(in crate::integration_evidence) fn authenticate_receipt_page(
        &self,
        scan: crate::integration_evidence::client_dm_commit_evidence::ClientDeliveryReceiptScanV1,
    ) -> crate::integration_evidence::client_dm_commit_evidence::ClientDeliveryReceiptScanV1 {
        use crate::integration_evidence::{owned_dm::OwnedSender, tests::storage_keys};
        let model = self.populated.as_ref().unwrap();
        let keys = storage_keys();
        let mut session = NativeFirstDeviceSessionV1::locked();
        session
            .roles
            .unlock(model, model.anchor(), Some(&keys))
            .unwrap();
        let current = session.roles.unlocked.as_ref().unwrap();
        let sender = OwnedSender {
            account: &current.roles.olm,
            authorization: &current.roles.authorization,
            history: &current.history,
            device: current.roles.device,
        };
        scan.read_page(model, model.anchor(), &sender, &keys)
            .unwrap()
    }

    // Real restored sender, authenticated route and encrypted transaction. The
    // controlled peer signer authorizes a generated public prekey for this test;
    // this is encryption/queue evidence, not peer decryption or native custody.
    #[allow(clippy::too_many_lines)] // One explicit real-crypto fixture setup; no runtime provider.
    pub(in crate::integration_evidence) fn prepare_stored_send(
        &mut self,
        shared: &PreparedSend,
    ) -> crate::integration_evidence::owned_dm::PreparedOwnedDm {
        use crate::integration_evidence::{
            OlmOneTimePrekeyBundleV1, OwnedRouteAcceptRequestV1, OwnedRouteQueryV1,
            RouteBundlePeerV1,
            device_bound_history::read_pinned_root_history,
            olm_one_time_prekey_authorization_statement,
            owned_dm::OwnedSender,
            seal_route_bundle_for_evidence_v1,
            tests::{signing, storage_keys},
        };
        use crate::{ExpiryBucket, Lane, OpaqueRouteHandle, RecipientRoute, RouteDirection};
        use ed25519_dalek::Signer;
        let model = self.populated.as_mut().unwrap();
        let keys = storage_keys();
        let peer = shared.test_peer().unwrap();
        let history = read_pinned_root_history(model, model.anchor(), peer, &keys).unwrap();
        let manifest = history.current_manifest().manifest();
        let (device, record) = manifest.devices().next().unwrap();
        let credentials = record.credential().keys();
        let seed = [21, 41]
            .into_iter()
            .find(|seed| signing(*seed).verifying_key().to_bytes() == peer.to_bytes())
            .unwrap();
        let signer = signing(seed + 2);
        let (_, now, _) = shared.test_context().unwrap();
        let current = ExpiryBucket::new(now).unwrap();
        let expiry = ExpiryBucket::new(now + 60_000).unwrap();
        let mut prekeys = vodozemac::olm::Account::new();
        prekeys.generate_one_time_keys(1);
        let key = prekeys
            .one_time_keys()
            .into_values()
            .next()
            .unwrap()
            .to_bytes();
        let statement = olm_one_time_prekey_authorization_statement(
            peer,
            *device,
            manifest.generation(),
            manifest.manifest_hash(),
            credentials.olm_curve25519(),
            key,
            expiry,
        )
        .unwrap();
        let bundle = OlmOneTimePrekeyBundleV1::from_signed_parts(
            peer,
            *device,
            manifest.generation(),
            manifest.manifest_hash(),
            credentials.olm_curve25519(),
            key,
            expiry,
            signer.sign(&statement).to_bytes(),
        )
        .unwrap();
        let route = RecipientRoute::from_parts(
            *device,
            credentials.route_prekey_x25519(),
            1,
            RouteDirection::Outbound,
            OpaqueRouteHandle::from_bytes([0x51; 32]),
            Lane::Standard,
            expiry,
        )
        .unwrap();
        let mut session = NativeFirstDeviceSessionV1::locked();
        session
            .roles
            .unlock(model, model.anchor(), Some(&keys))
            .unwrap();
        let local = session.roles.identity_history().unwrap();
        let recipient = RouteBundlePeerV1::from_pinned_root(
            local.current_manifest().manifest().identity_root(),
            local,
            session.roles.local_device().unwrap(),
        )
        .unwrap();
        let encoded = seal_route_bundle_for_evidence_v1(
            &history,
            *device,
            &signer,
            &recipient,
            &route,
            Some(&bundle),
            current,
        )
        .unwrap();
        let query =
            OwnedRouteQueryV1::from_pinned_root(peer, *device, RouteDirection::Outbound, current)
                .unwrap();
        let request = OwnedRouteAcceptRequestV1::new(query, encoded.as_bytes()).unwrap();
        let anchor = model.anchor();
        session
            .roles
            .accept_route_bundle_v1(model, anchor, &request, &keys)
            .unwrap();
        let current = session.roles.unlocked.as_ref().unwrap();
        let sender = OwnedSender {
            account: &current.roles.olm,
            authorization: &current.roles.authorization,
            history: &current.history,
            device: current.roles.device,
        };
        let prepared = shared
            .prepare(model, model.anchor(), &keys, &sender, &current.roles.route)
            .unwrap();
        shared.check_effect().unwrap();
        prepared
    }

    pub(in crate::integration_evidence) fn commit_stored_send(
        &mut self,
        prepared: crate::integration_evidence::owned_dm::PreparedOwnedDm,
    ) -> crate::integration_evidence::ClientDmCommitEvidenceV1 {
        let mut prepared = crate::integration_evidence::owned_dm::DmOutput::Client
            .prepare(prepared)
            .unwrap();
        let transaction = prepared.take_transaction().unwrap();
        let model = self.populated.as_mut().unwrap();
        let before = model.anchor().generation().get();
        let commit = model.transact(transaction).unwrap();
        assert_eq!(model.anchor().generation().get(), before + 1);
        prepared
            .finish(Some(commit))
            .unwrap()
            .into_client()
            .unwrap()
    }

    pub(in crate::integration_evidence) fn take_stored_send(
        &mut self,
        ceiling: Instant,
    ) -> Request {
        let request = self.receiver.try_recv().unwrap();
        assert!(matches!(request.command, Command::CommitStoredDraft(_)));
        assert_eq!((request.revision, request.epoch), (3, 7));
        assert!(request.deadline <= ceiling && request.deadline > Instant::now());
        request
    }

    pub(in crate::integration_evidence) fn refuse_missing_send_route(&self, shared: &PreparedSend) {
        use crate::integration_evidence::{owned_dm::OwnedSender, tests::storage_keys};
        let model = self.populated.as_ref().unwrap();
        let before = model.anchor();
        let keys = storage_keys();
        let mut session = NativeFirstDeviceSessionV1::locked();
        session.roles.unlock(model, before, Some(&keys)).unwrap();
        let current = session.roles.unlocked.as_ref().unwrap();
        let sender = OwnedSender {
            account: &current.roles.olm,
            authorization: &current.roles.authorization,
            history: &current.history,
            device: current.roles.device,
        };
        assert!(
            shared
                .prepare(model, before, &keys, &sender, &current.roles.route)
                .is_err()
        );
        assert_eq!(model.anchor(), before);
        assert!(shared.check().is_err());
        assert!(
            shared
                .prepare(model, before, &keys, &sender, &current.roles.route)
                .is_err()
        );
        assert_eq!(model.anchor(), before);
    }
}
