//! Original native accounting through actual drain; no synthetic native success.
use super::*;

#[test]
fn exact_native_draft_charge_survives_drain_without_restoring_draft_apis() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    let mut p = prepare(&mut f, None);
    let data = p.draft.as_mut().unwrap().reserve_native_data().unwrap();
    let original = p
        .work
        .with_context(p.resources(), &p.charge, |id, _| Ok(*id))
        .unwrap();
    p.work
        .check_draft_native_data(p.draft.as_ref().unwrap(), p.resources(), &data)
        .unwrap();
    p.begin(&mut f).unwrap();
    p.work
        .check_draft_native_data(p.draft.as_ref().unwrap(), p.resources(), &data)
        .unwrap();
    p.drain(&mut f);
    p.work
        .check_draft_native_data(p.draft.as_ref().unwrap(), p.resources(), &data)
        .unwrap();
    assert!(p.draft.as_ref().unwrap().check_native_data(&data).is_err());
    assert!(p.draft.as_ref().unwrap().with_inputs(|_, _| ()).is_err());
    assert!(p.draft.as_mut().unwrap().reserve_native_data().is_err());
    assert!(p.resources().with_references(|_, _| ()).is_err());
    p.work
        .with_context(p.resources(), &p.charge, |id, _| {
            assert_eq!(id, &original);
            Ok(())
        })
        .unwrap();
    p.work.refuse_unavailable().unwrap();
    refused(&mut f, 6, false);
    f.core.close();
    drop((data, p.draft, p.resources, p.charge, p.intake, p.drafts));
    f.finish();
}

#[test]
fn foreign_draft_work_resources_and_charge_refuse_before_and_after_drain() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1]);
    let mut a = Fixture::new(&registry, true, 0);
    let mut b = Fixture::new(&registry, true, 1);
    let mut pa = prepare(&mut a, None);
    let mut pb = prepare(&mut b, None);
    let da = pa.draft.as_mut().unwrap().reserve_native_data().unwrap();
    let db = pb.draft.as_mut().unwrap().reserve_native_data().unwrap();
    for drained in [false, true] {
        if drained {
            pa.begin(&mut a).unwrap();
            pa.drain(&mut a);
        }
        assert!(
            pa.work
                .check_draft_native_data(pb.draft.as_ref().unwrap(), pa.resources(), &da)
                .is_err()
        );
        assert!(
            pa.work
                .check_draft_native_data(pa.draft.as_ref().unwrap(), pb.resources(), &da)
                .is_err()
        );
        assert!(
            pa.work
                .check_draft_native_data(pa.draft.as_ref().unwrap(), pa.resources(), &db)
                .is_err()
        );
        pa.work
            .check_draft_native_data(pa.draft.as_ref().unwrap(), pa.resources(), &da)
            .unwrap();
    }
    a.core.close();
    b.core.close();
    drop((pa, pb, da, db));
    a.finish();
    b.finish();
}

#[test]
fn retained_native_charge_cannot_replace_dropped_original_resources_or_work() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for lose_resources in [false, true] {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, true, 0);
        let mut p = prepare(&mut f, None);
        let data = p.draft.as_mut().unwrap().reserve_native_data().unwrap();
        p.begin(&mut f).unwrap();
        p.drain(&mut f);
        if lose_resources {
            drop(p.resources.take());
        } else {
            drop(p.draft.take());
        }
        assert!(p.work.check_current().is_err());
        assert!(p.work.check_retired_output().is_err());
        // Holding the original charge keeps accounting, never a missing owner.
        assert_eq!(data.backing_limit(), 32 * 1024);
        f.core.close();
        drop((p, data));
        f.finish();
    }
}
