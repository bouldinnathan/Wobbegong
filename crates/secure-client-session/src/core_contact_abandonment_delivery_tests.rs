//! Encrypted core pipes with synthetic completed unlock/native restrictions.
#[path = "core_contact_abandonment_confirmation_tests.rs"]
mod confirmation_tests;
use super::*;
use crate::{CoreContactAbandonmentDataChargeV1, CoreContactAbandonmentResourcesV1};

struct Prepared {
    intake: CoreContactAbandonmentPreviewHandoffV1,
    source: Page,
    resources: CoreContactAbandonmentResourcesV1,
    data: Option<CoreContactAbandonmentDataChargeV1>,
    operation: [u8; 16],
    name: [u8; 16],
}
impl Prepared {
    fn new(f: &mut Fixture, charge: bool) -> Self {
        let mut intake = install_preparation(f);
        let (source, operation) = prepared_source(f);
        accept_preparation(f, 5, &operation);
        let mut resources = take_preparation(f, &mut intake)
            .reserve_native_resources()
            .unwrap();
        let data = charge.then(|| resources.take_data_charge().unwrap());
        let name = resources
            .with_preview_references(|name, original| {
                assert!(original.opaque().eq(&operation));
                *name.opaque()
            })
            .unwrap();
        Self {
            intake,
            source,
            resources,
            data,
            operation,
            name,
        }
    }
    fn reference(&self) -> UntrustedReferenceV1<'_> {
        UntrustedReferenceV1::new(ReferenceKindV1::Intent, &self.name).unwrap()
    }
    fn view(&self) -> UntrustedViewV1<'_> {
        UntrustedViewV1::ContactAbandonmentPreview {
            intent: self.reference(),
            operation: UntrustedReferenceV1::new(
                ReferenceKindV1::ContactOperation,
                &self.operation,
            )
            .unwrap(),
            peer_identity: &[17; 32],
        }
    }
    fn stage(&self, f: &mut Fixture, failed: &Rc<Cell<bool>>) {
        let guards = preview_guards(&self.resources, failed);
        f.core
            .record_owned_abandonment_preview(&self.resources, &self.view(), guards)
            .unwrap();
    }
}
fn preview_guards(
    resources: &CoreContactAbandonmentResourcesV1,
    failed: &Rc<Cell<bool>>,
) -> [channel::TlsOutputConstraintV1; 4] {
    std::array::from_fn(|_| {
        let core = resources.reserve_output_fence().unwrap();
        let failed = Rc::clone(failed);
        channel::TlsOutputConstraintV1::new(move || {
            core.check_current()
                .map_err(|_| channel::TlsChannelErrorV1)?;
            if failed.get() {
                return Err(channel::TlsChannelErrorV1);
            }
            Ok(())
        })
    })
}
fn preview_ready(f: &mut Fixture) {
    assert!(matches!(
        next_event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Terminal {
            request_number: 5,
            command: CommandKindV1::PrepareContactAbandonment,
            completion: CompletionV1::Succeeded,
            effect: EffectDispositionV1::NotApplicable,
            refusal: None,
        }
    ));
    assert!(matches!(
        next_event(&mut f.core, &mut f.client),
        PeerRequestEventV1::View(PeerViewEventV1::Ready {
            request_number: 5,
            kind: ViewKindV1::ContactAbandonmentPreview
        })
    ));
}
fn preview_delivered(f: &mut Fixture, prepared: &Prepared) {
    assert_eq!(f.client.consume_view(5), Ok(ViewControlResultV1::Queued));
    assert!(matches!(
        next_event(&mut f.core, &mut f.client),
        PeerRequestEventV1::View(PeerViewEventV1::Available {
            request_number: 5,
            kind: ViewKindV1::ContactAbandonmentPreview
        })
    ));
    f.client
        .with_peer_view(5, |view| {
            let UntrustedViewV1::ContactAbandonmentPreview {
                intent,
                operation,
                peer_identity,
            } = view
            else {
                panic!("wrong abandonment preview family");
            };
            assert!(intent.opaque().eq(&prepared.name));
            assert!(operation.opaque().eq(&prepared.operation));
            assert!((*peer_identity).eq(&[17; 32]));
        })
        .unwrap()
        .unwrap();
}

#[test]
fn abandonment_preview_publication_ack_release_and_non_recycled_intent() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, 0);
    let mut prepared = Prepared::new(&mut f, true);
    let original = prepared.resources.remaining().unwrap();
    prepared.stage(&mut f, &Rc::new(Cell::new(false)));
    assert!(prepared.resources.remaining().unwrap() <= original);
    assert!(
        !prepared
            .resources
            .is_published_intent(&prepared.reference())
            .unwrap()
    );
    preview_ready(&mut f);
    f.client.release_resource(&prepared.reference()).unwrap();
    assert!(matches!(
        next_event(&mut f.core, &mut f.client),
        PeerRequestEventV1::ResourceReleaseReceipt {
            disposition: ControlDispositionV1::NoCurrentTarget,
            ..
        }
    ));
    preview_delivered(&mut f, &prepared);
    assert!(
        prepared
            .resources
            .is_published_intent(&prepared.reference())
            .unwrap()
    );
    f.ack(5);
    assert!(
        prepared
            .resources
            .is_published_intent(&prepared.reference())
            .unwrap()
    );
    release(
        &mut f.core,
        &mut f.client,
        ReferenceKindV1::Intent,
        &prepared.name,
    );
    bounded(|| {
        f.core.poll_once().unwrap();
        !prepared.resources.is_core_current().unwrap()
    });
    assert!(
        !f.core
            .state
            .as_ref()
            .unwrap()
            .abandonment_reference(ReferenceKindV1::Intent, &prepared.name)
    );
    accept_preparation(&mut f, 6, &prepared.operation);
    let next = take_preparation(&mut f, &mut prepared.intake)
        .reserve_native_resources()
        .unwrap();
    assert!(
        next.with_preview_references(|name, _| !name.opaque().eq(&prepared.name))
            .unwrap()
    );
    next.refuse_unavailable().unwrap();
    terminal(&mut f, 6, RefusalV1::Unavailable);
    prepared.source.reservation.check_current().unwrap();
    prepared
        .resources
        .check_data_charge(prepared.data.as_ref().unwrap())
        .unwrap_err();
    f.core.close();
    drop(prepared);
    f.finish();
}

#[test]
fn abandonment_preview_fences_are_precharged_bounded_and_survive_actual_owner_drop() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, 0);
    let prepared = Prepared::new(&mut f, true);
    let before = f.pool.test_usage().0;
    let fences: [_; 4] =
        std::array::from_fn(|_| prepared.resources.reserve_output_fence().unwrap());
    assert!(f.pool.test_usage().0 >= before + 4 * fences[0].backing_limit());
    assert!(prepared.resources.reserve_output_fence().is_err());
    let [first, second, third, last] = fences;
    drop((first, second, third));
    assert!(prepared.resources.reserve_output_fence().is_err());
    assert_eq!(
        format!("{last:?}"),
        "CoreContactAbandonmentOutputFenceV1([redacted])"
    );
    last.check_current().unwrap();
    drop(prepared);
    assert!(last.check_current().is_err());
    f.core.close();
    assert!(f.pool.test_usage().0 >= last.backing_limit());
    drop(last);
    f.finish();
}

#[test]
fn abandonment_preview_refuses_wrong_names_family_backing_guards_and_repeated_completion() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for case in 0..6 {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, 0);
        let prepared = Prepared::new(&mut f, case != 3);
        let guards = preview_guards(&prepared.resources, &Rc::new(Cell::new(case == 4)));
        let view = if case == 2 {
            UntrustedViewV1::ContactComparison {
                intent: prepared.reference(),
                safety_code: &[17; 32],
            }
        } else {
            UntrustedViewV1::ContactAbandonmentPreview {
                intent: UntrustedReferenceV1::new(
                    ReferenceKindV1::Intent,
                    if case == 0 { &[9; 16] } else { &prepared.name },
                )
                .unwrap(),
                operation: UntrustedReferenceV1::new(
                    ReferenceKindV1::ContactOperation,
                    if case == 1 {
                        &[8; 16]
                    } else {
                        &prepared.operation
                    },
                )
                .unwrap(),
                peer_identity: &[17; 32],
            }
        };
        let result = f
            .core
            .record_owned_abandonment_preview(&prepared.resources, &view, guards);
        if case == 5 {
            result.unwrap();
            let repeated = std::array::from_fn(|_| channel::TlsOutputConstraintV1::new(|| Ok(())));
            assert!(
                f.core
                    .record_owned_abandonment_preview(&prepared.resources, &view, repeated)
                    .is_err()
            );
        } else {
            assert!(result.is_err());
        }
        assert!(f.core.is_closed());
        drop(prepared);
        f.finish();
    }
}

#[test]
fn abandonment_preview_guard_loss_closes_each_output_phase() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for phase in 0..4 {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, 0);
        let prepared = Prepared::new(&mut f, true);
        let failed = Rc::new(Cell::new(false));
        prepared.stage(&mut f, &failed);
        if phase == 1 {
            let _ = next_event(&mut f.core, &mut f.client);
        }
        if phase >= 2 {
            preview_ready(&mut f);
        }
        if phase == 3 {
            preview_delivered(&mut f, &prepared);
        }
        failed.set(true);
        assert!(f.core.poll_once().is_err());
        assert!(prepared.resources.check_current().is_err());
        drop(prepared);
        f.finish();
    }
}

#[test]
fn abandonment_preview_exhausted_completion_cannot_partly_publish() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, 0);
    let prepared = Prepared::new(&mut f, true);
    let guards = preview_guards(&prepared.resources, &Rc::new(Cell::new(false)));
    let mut charges = Vec::new();
    while let Ok(charge) = f
        .core
        .state
        .as_mut()
        .unwrap()
        .storage
        .charge_core_work_metadata(512)
    {
        charges.push(charge);
    }
    prepared.resources.check_current().unwrap();
    assert!(
        f.core
            .record_owned_abandonment_preview(&prepared.resources, &prepared.view(), guards)
            .is_err()
    );
    assert!(f.core.is_closed());
    drop((prepared, charges));
    f.finish();
}

#[test]
fn abandonment_preview_discard_before_delivery_retires_without_publishing() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for release in [false, true] {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, 0);
        let prepared = Prepared::new(&mut f, true);
        prepared.stage(&mut f, &Rc::new(Cell::new(false)));
        preview_ready(&mut f);
        if release {
            assert_eq!(f.client.release_view(5), Ok(ViewControlResultV1::Queued));
            assert!(matches!(
                next_event(&mut f.core, &mut f.client),
                PeerRequestEventV1::View(PeerViewEventV1::Released {
                    request_number: 5,
                    ..
                })
            ));
        } else {
            f.ack(5);
        }
        bounded(|| {
            f.core.poll_once().unwrap();
            let _ = f.client.with_next_event(|v| v).unwrap();
            !prepared.resources.is_core_current().unwrap()
        });
        assert!(
            !f.core
                .state
                .as_ref()
                .unwrap()
                .abandonment_reference(ReferenceKindV1::Intent, &prepared.name)
        );
        f.core.close();
        drop(prepared);
        f.finish();
    }
}

#[test]
fn abandonment_preview_reference_borrow_unwind_revokes_existing_fences() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, 0);
    let prepared = Prepared::new(&mut f, true);
    let fence = prepared.resources.reserve_output_fence().unwrap();
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = prepared
                .resources
                .with_preview_references(|_, _| panic!("controlled preview unwind"));
        }))
        .is_err()
    );
    assert!(fence.check_current().is_err());
    assert!(
        prepared
            .resources
            .with_preview_references(|_, _| ())
            .is_err()
    );
    assert!(f.core.poll_once().is_err());
    drop((prepared, fence));
    f.finish();
}
