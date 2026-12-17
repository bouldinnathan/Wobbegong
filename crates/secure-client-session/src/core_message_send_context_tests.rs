// Actual encrypted intake/preview ownership with the existing controlled unlock
// fixture. No native queue, cryptographic send, consent or delivery is asserted.
use super::*;

#[test]
fn clock_loss_brackets_context_output_and_preserves_dispatch_uncertainty() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for attempted in [false, true] {
        for after_callback in [false, true] {
            let (_files, registry) = registry(&[0]);
            let mut f = Fixture::new(&registry, true, 0);
            let mut drafts = f.core.install_message_draft_handoff(&f.catalogue).unwrap();
            let mut intake = f.core.install_message_send_handoff(&drafts).unwrap();
            let (draft, resources, name) = prepared(&mut f, &mut drafts, true);
            accept(&mut f, 6, &name);
            let mut work = take(&mut f, &mut intake);
            let charge = work.reserve_native_data().unwrap();
            if attempted {
                work.begin_dispatch_attempt(&resources, &charge).unwrap();
            }
            if !after_callback {
                work.invalidate_context_clock_for_test();
            }
            let called = std::cell::Cell::new(false);
            assert!(
                work.with_context(&resources, &charge, |_, _| {
                    called.set(true);
                    work.invalidate_context_clock_for_test();
                    Ok(7)
                })
                .is_err()
            );
            assert_eq!(called.get(), after_callback);
            assert!(
                work.with_context::<()>(&resources, &charge, |_, _| {
                    panic!("clock loss must not permit a retry")
                })
                .is_err()
            );
            assert!(work.begin_dispatch_attempt(&resources, &charge).is_err());
            drop(work);
            refused(&mut f, 6, attempted);
            f.core.close();
            drop((charge, draft, resources, intake, drafts));
            f.finish();
        }
    }
}

#[test]
fn derived_context_is_stable_exactly_charged_and_does_not_mark_an_effect() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    let mut drafts = f.core.install_message_draft_handoff(&f.catalogue).unwrap();
    let mut intake = f.core.install_message_send_handoff(&drafts).unwrap();
    let (draft, resources, name) = prepared(&mut f, &mut drafts, true);
    accept(&mut f, 6, &name);
    let mut work = take(&mut f, &mut intake);
    let charge = work.reserve_native_data().unwrap();
    let before = f.pool.test_usage();
    let remaining = work.remaining().unwrap();
    let (event, time) = work
        .with_context(&resources, &charge, |id, now| Ok((*id, now)))
        .unwrap();
    assert_ne!(event, [0; 32]);
    assert!(time > 0);
    acknowledge(&mut f.core, &mut f.client, 5);
    work.with_context(&resources, &charge, |id, now| {
        assert_eq!(*id, event);
        assert!(now >= time);
        Ok(())
    })
    .unwrap();
    assert!(work.remaining().unwrap() <= remaining);
    assert!(f.pool.test_usage().0 <= before.0);
    work.refuse_unavailable().unwrap();
    refused(&mut f, 6, false);
    f.core.close();
    drop((charge, draft, resources, intake, drafts));
    f.finish();
}

#[test]
fn foreign_resources_or_charge_never_enter_the_context_callback() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1]);
    let mut a = Fixture::new(&registry, true, 0);
    let mut b = Fixture::new(&registry, true, 1);
    let mut ad = a.core.install_message_draft_handoff(&a.catalogue).unwrap();
    let mut bd = b.core.install_message_draft_handoff(&b.catalogue).unwrap();
    let mut ah = a.core.install_message_send_handoff(&ad).unwrap();
    let mut bh = b.core.install_message_send_handoff(&bd).unwrap();
    let (aw, ar, an) = prepared(&mut a, &mut ad, true);
    let (bw, br, bn) = prepared(&mut b, &mut bd, true);
    accept(&mut a, 6, &an);
    accept(&mut b, 6, &bn);
    let mut sa = take(&mut a, &mut ah);
    let mut sb = take(&mut b, &mut bh);
    let ac = sa.reserve_native_data().unwrap();
    let bc = sb.reserve_native_data().unwrap();
    assert!(
        sa.with_context::<()>(&br, &ac, |_, _| panic!("foreign draft admitted"))
            .is_err()
    );
    assert!(
        sa.with_context::<()>(&ar, &bc, |_, _| panic!("foreign charge admitted"))
            .is_err()
    );
    let ae = sa.with_context(&ar, &ac, |id, _| Ok(*id)).unwrap();
    let be = sb.with_context(&br, &bc, |id, _| Ok(*id)).unwrap();
    assert_ne!(ae, be);
    sa.refuse_unavailable().unwrap();
    sb.refuse_unavailable().unwrap();
    refused(&mut a, 6, false);
    refused(&mut b, 6, false);
    a.core.close();
    b.core.close();
    drop((ac, bc, aw, ar, bw, br, ah, bh, ad, bd));
    a.finish();
    b.finish();
}

#[test]
fn callback_failure_or_reentrancy_permanently_refuses_without_retry() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for attempted in [false, true] {
        for failure in 0..3 {
            let (_files, registry) = registry(&[0]);
            let mut f = Fixture::new(&registry, true, 0);
            let mut drafts = f.core.install_message_draft_handoff(&f.catalogue).unwrap();
            let mut intake = f.core.install_message_send_handoff(&drafts).unwrap();
            let (draft, resources, name) = prepared(&mut f, &mut drafts, true);
            accept(&mut f, 6, &name);
            let mut work = take(&mut f, &mut intake);
            let charge = work.reserve_native_data().unwrap();
            if attempted {
                work.begin_dispatch_attempt(&resources, &charge).unwrap();
            }
            let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                work.with_context::<()>(&resources, &charge, |_, _| {
                    assert!(failure != 2, "controlled callback unwind");
                    if failure == 1 {
                        assert!(
                            work.with_context::<()>(&resources, &charge, |_, _| panic!(
                                "nested callback"
                            ))
                            .is_err()
                        );
                        Ok(()) // Swallowing the inner error must not revive the outer work.
                    } else {
                        Err(CoreSessionErrorV1)
                    }
                })
            }));
            if failure == 2 {
                assert!(caught.is_err());
            } else {
                assert!(caught.unwrap().is_err());
            }
            assert!(
                work.with_context::<()>(&resources, &charge, |_, _| panic!("retried callback"))
                    .is_err()
            );
            assert!(work.begin_dispatch_attempt(&resources, &charge).is_err());
            drop(work);
            refused(&mut f, 6, attempted);
            f.core.close();
            drop((charge, draft, resources, intake, drafts));
            f.finish();
        }
    }
}

#[test]
fn source_loss_during_context_read_cannot_return_a_value_or_mark_dispatch() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for cancel in [false, true] {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, true, 0);
        let mut drafts = f.core.install_message_draft_handoff(&f.catalogue).unwrap();
        let mut intake = f.core.install_message_send_handoff(&drafts).unwrap();
        let (draft, resources, name) = prepared(&mut f, &mut drafts, true);
        accept(&mut f, 6, &name);
        let mut work = take(&mut f, &mut intake);
        let charge = work.reserve_native_data().unwrap();
        assert!(
            work.with_context(&resources, &charge, |_, _| {
                let state = f.core.state.as_mut().unwrap();
                if cancel {
                    state.cancel_send_handoff();
                } else {
                    state
                        .release_draft_reference(ReferenceKindV1::Draft, &name)
                        .unwrap();
                }
                Ok(7)
            })
            .is_err()
        );
        assert!(work.begin_dispatch_attempt(&resources, &charge).is_err());
        drop(work);
        refused(&mut f, 6, false);
        f.core.close();
        drop((charge, draft, resources, intake, drafts));
        f.finish();
    }
}
