//! Generated local identities and public-only trust exchange in one test process.
//! These fixtures establish neither launched-child provenance nor native authority.
use super::*;
use crate::{SecureClientTlsPairV1, TlsChannelErrorV1, TlsLaneV1, TlsQueueResultV1};
use std::format;

const ATTACHMENT: [u8; 16] = [0x73; 16];
const LANES: [TlsLaneV1; 2] = [TlsLaneV1::Control, TlsLaneV1::Data];
const ROLES: [LocalRole; 2] = [LocalRole::Core, LocalRole::Gui];

fn public_copy(identity: &LocalTlsIdentityV1) -> TlsPublicIdentityV1 {
    let public = identity.public_identity();
    TlsPublicIdentityV1::new(public.root_der(), public.leaf_der()).unwrap()
}

fn transfer(
    from: &mut SecureClientTlsPairV1,
    to: &mut SecureClientTlsPairV1,
    lane: TlsLaneV1,
    fragment: usize,
) -> core::result::Result<usize, TlsChannelErrorV1> {
    let mut bytes = [0; 4096];
    let mut total = 0;
    for _ in 0..128 {
        let count = from.drain_tls(lane, &mut bytes)?;
        if count == 0 {
            return Ok(total);
        }
        total += count;
        assert!(total <= 262_144, "bounded TLS fixture output exceeded");
        for chunk in bytes[..count].chunks(fragment) {
            let mut used = 0;
            while used < chunk.len() {
                let count = to.ingest_tls(lane, &chunk[used..])?;
                assert!(
                    count > 0 && count <= chunk.len() - used,
                    "TLS fixture stalled"
                );
                used += count;
            }
        }
    }
    panic!("TLS fixture transfer exceeded bound");
}

fn pump(
    core: &mut SecureClientTlsPairV1,
    gui: &mut SecureClientTlsPairV1,
    fragment: usize,
) -> core::result::Result<(), TlsChannelErrorV1> {
    for _ in 0..128 {
        let mut progress = 0;
        for lane in LANES {
            progress += transfer(gui, core, lane, fragment)?;
            progress += transfer(core, gui, lane, fragment)?;
        }
        if progress == 0 {
            return if core.is_paired() && gui.is_paired() {
                Ok(())
            } else {
                Err(TlsChannelErrorV1)
            };
        }
    }
    panic!("TLS fixture pairing exceeded bound");
}

fn pair(
    core: LocalTlsIdentityV1,
    gui: LocalTlsIdentityV1,
) -> (SecureClientTlsPairV1, SecureClientTlsPairV1) {
    let core_public = public_copy(&core);
    let gui_public = public_copy(&gui);
    (
        SecureClientTlsPairV1::core(core.bind_peer(gui_public).unwrap(), ATTACHMENT).unwrap(),
        SecureClientTlsPairV1::gui(gui.bind_peer(core_public).unwrap(), ATTACHMENT).unwrap(),
    )
}

fn refused(mut core: SecureClientTlsPairV1, mut gui: SecureClientTlsPairV1) {
    assert!(pump(&mut core, &mut gui, 37).is_err());
    assert!(!core.is_paired() && !gui.is_paired());
    for peer in [&mut core, &mut gui] {
        for lane in LANES {
            assert!(!matches!(peer.take_application(lane), Ok(Some(_))));
        }
    }
}

#[test]
fn reciprocal_independent_ca_material_exchanges_both_lanes_and_directions() {
    for fragment in [1, 17, 4096] {
        let core = LocalTlsIdentityV1::core().unwrap();
        let gui = LocalTlsIdentityV1::gui().unwrap();
        assert!(
            !core
                .public_identity()
                .root_der()
                .eq(gui.public_identity().root_der()),
            "independent roots unexpectedly equal"
        );
        assert!(
            !core
                .public_identity()
                .leaf_der()
                .eq(gui.public_identity().leaf_der()),
            "independent leaves unexpectedly equal"
        );
        let (mut core, mut gui) = pair(core, gui);
        pump(&mut core, &mut gui, fragment).unwrap();
        for lane in LANES {
            for from_core in [false, true] {
                let payload = b"public synthetic local-identity exchange";
                let queued = if from_core {
                    core.queue_application(lane, payload)
                } else {
                    gui.queue_application(lane, payload)
                };
                assert_eq!(queued, Ok(TlsQueueResultV1::Queued));
                pump(&mut core, &mut gui, fragment).unwrap();
                let receiver = if from_core { &mut gui } else { &mut core };
                let record = receiver.take_application(lane).unwrap().unwrap();
                assert!(record.as_bytes().eq(payload), "synthetic payload changed");
                assert!(receiver.take_application(lane).unwrap().is_none());
            }
        }
    }
}

#[test]
fn reciprocal_public_copies_survive_source_identity_consumption() {
    let core = LocalTlsIdentityV1::core().unwrap();
    let gui = LocalTlsIdentityV1::gui().unwrap();
    let core_public = public_copy(&core);
    let gui_public = public_copy(&gui);
    let core_material = core.bind_peer(gui_public).unwrap();
    // The original core identity is consumed before GUI material is constructed.
    let gui_material = gui.bind_peer(core_public).unwrap();
    let mut core = SecureClientTlsPairV1::core(core_material, ATTACHMENT).unwrap();
    let mut gui = SecureClientTlsPairV1::gui(gui_material, ATTACHMENT).unwrap();
    pump(&mut core, &mut gui, 23).unwrap();
}

#[test]
fn swapped_generated_roles_refuse_during_real_tls() {
    let (core, gui) = pair(
        LocalTlsIdentityV1::gui().unwrap(),
        LocalTlsIdentityV1::core().unwrap(),
    );
    // Both role-specific EKUs and the server DNS SAN differ: not an EKU-only oracle.
    refused(core, gui);
}

#[test]
fn wrong_public_root_refuses_in_either_verification_direction() {
    for corrupt_core_trust in [false, true] {
        let core = LocalTlsIdentityV1::core().unwrap();
        let gui = LocalTlsIdentityV1::gui().unwrap();
        let other = LocalTlsIdentityV1::gui().unwrap();
        let mut core_public = public_copy(&core);
        let mut gui_public = public_copy(&gui);
        let wrong = if corrupt_core_trust {
            &mut gui_public
        } else {
            &mut core_public
        };
        *wrong =
            TlsPublicIdentityV1::new(other.public_identity().root_der(), wrong.leaf_der()).unwrap();
        let core =
            SecureClientTlsPairV1::core(core.bind_peer(gui_public).unwrap(), ATTACHMENT).unwrap();
        let gui =
            SecureClientTlsPairV1::gui(gui.bind_peer(core_public).unwrap(), ATTACHMENT).unwrap();
        refused(core, gui);
    }
}

#[test]
fn wrong_public_leaf_refuses_with_correct_peer_root_in_either_direction() {
    for corrupt_core_trust in [false, true] {
        let core = LocalTlsIdentityV1::core().unwrap();
        let gui = LocalTlsIdentityV1::gui().unwrap();
        let other = LocalTlsIdentityV1::gui().unwrap();
        let mut core_public = public_copy(&core);
        let mut gui_public = public_copy(&gui);
        let wrong = if corrupt_core_trust {
            &mut gui_public
        } else {
            &mut core_public
        };
        *wrong =
            TlsPublicIdentityV1::new(wrong.root_der(), other.public_identity().leaf_der()).unwrap();
        let core =
            SecureClientTlsPairV1::core(core.bind_peer(gui_public).unwrap(), ATTACHMENT).unwrap();
        let gui =
            SecureClientTlsPairV1::gui(gui.bind_peer(core_public).unwrap(), ATTACHMENT).unwrap();
        refused(core, gui);
    }
}

#[test]
fn local_leaf_cannot_be_its_own_peer() {
    for role in ROLES {
        let local = LocalTlsIdentityV1::new(role).unwrap();
        let own_public = public_copy(&local);
        assert!(matches!(local.bind_peer(own_public), Err(TlsIssuerErrorV1)));
    }
}

#[test]
fn public_shapes_have_exact_independent_bounds_and_no_x509_claim() {
    for root_size in [1, 4096] {
        for leaf_size in [1, 4096] {
            let public =
                TlsPublicIdentityV1::new(&vec![1; root_size], &vec![2; leaf_size]).unwrap();
            assert_eq!(public.root_der().len(), root_size);
            assert_eq!(public.leaf_der().len(), leaf_size);
        }
    }
    for invalid_size in [0, 4097] {
        assert!(TlsPublicIdentityV1::new(&vec![1; invalid_size], &[2]).is_err());
        assert!(TlsPublicIdentityV1::new(&[1], &vec![2; invalid_size]).is_err());
    }
    for size in [1, 4096] {
        assert!(TlsPublicIdentityV1::new(&vec![1; size], &vec![1; size]).is_err());
    }
    let malformed = TlsPublicIdentityV1::new(&[1], &[2]).unwrap();
    let material = LocalTlsIdentityV1::core()
        .unwrap()
        .bind_peer(malformed)
        .unwrap();
    assert!(SecureClientTlsPairV1::core(material, ATTACHMENT).is_err());
}

#[test]
fn public_wrapper_copies_both_inputs_and_retains_no_input_alias() {
    let mut root = vec![1, 2, 3];
    let mut leaf = vec![4, 5, 6];
    let public = TlsPublicIdentityV1::new(&root, &leaf).unwrap();
    assert_ne!(public.root_der().as_ptr(), root.as_ptr());
    assert_ne!(public.leaf_der().as_ptr(), leaf.as_ptr());
    root.fill(7);
    leaf.fill(8);
    drop(root);
    drop(leaf);
    assert!(public.root_der().eq(&[1, 2, 3]), "copied root changed");
    assert!(public.leaf_der().eq(&[4, 5, 6]), "copied leaf changed");
}

#[test]
fn local_generated_public_certificates_fit_existing_tls_material_limits() {
    for role in ROLES {
        let local = LocalTlsIdentityV1::new(role).unwrap();
        let public = local.public_identity();
        assert!((1..=4096).contains(&public.root_der().len()));
        assert!((1..=4096).contains(&public.leaf_der().len()));
        assert!(
            !public.root_der().eq(public.leaf_der()),
            "root and leaf equal"
        );
        assert!((1..=4096).contains(&local.key.len()));
    }
}

#[test]
fn private_key_generation_faults_never_return_partial_identity() {
    let now = i64::try_from(unix_time().unwrap().as_secs()).unwrap();
    for role in ROLES {
        for failed_index in 0..2 {
            let mut draws = 0;
            let result = issue_local_at(now, role, || {
                let index = draws;
                draws += 1;
                if index == failed_index {
                    Err(TlsIssuerErrorV1)
                } else {
                    fresh_key()
                }
            });
            assert!(matches!(result, Err(TlsIssuerErrorV1)));
            assert_eq!(draws, failed_index + 1);
        }
    }
}

#[test]
fn private_root_leaf_key_collision_refuses_for_each_role() {
    let now = i64::try_from(unix_time().unwrap().as_secs()).unwrap();
    for role in ROLES {
        let shared = fresh_key().unwrap();
        let mut draws = 0;
        let result = issue_local_at(now, role, || {
            draws += 1;
            let der = rustls::pki_types::PrivatePkcs8KeyDer::from(shared.serialized_der());
            KeyPair::from_pkcs8_der_and_sign_algo(&der, &PKCS_ED25519)
                .map(Zeroizing::new)
                .map_err(|_| TlsIssuerErrorV1)
        });
        assert!(matches!(result, Err(TlsIssuerErrorV1)));
        assert_eq!(draws, 2);
    }
}

#[test]
fn private_wrong_algorithm_refuses_at_either_key_position() {
    let now = i64::try_from(unix_time().unwrap().as_secs()).unwrap();
    for role in ROLES {
        for wrong_index in 0..2 {
            let mut draws = 0;
            let result = issue_local_at(now, role, || {
                let index = draws;
                draws += 1;
                if index == wrong_index {
                    KeyPair::generate()
                        .map(Zeroizing::new)
                        .map_err(|_| TlsIssuerErrorV1)
                } else {
                    fresh_key()
                }
            });
            assert!(matches!(result, Err(TlsIssuerErrorV1)));
            assert_eq!(draws, 2);
        }
    }
}

#[test]
fn private_invalid_clock_bounds_refuse_before_entropy() {
    for role in ROLES {
        for now in [i64::MIN, i64::MAX] {
            let mut draws = 0;
            let result = issue_local_at(now, role, || {
                draws += 1;
                fresh_key()
            });
            assert!(matches!(result, Err(TlsIssuerErrorV1)));
            assert_eq!(draws, 0);
        }
    }
}

#[test]
fn generated_expired_or_future_local_leaf_refuses_for_either_peer() {
    let now = i64::try_from(unix_time().unwrap().as_secs()).unwrap();
    for skew in [-3600, 3600] {
        for stale_core in [false, true] {
            let core_time = if stale_core { now + skew } else { now };
            let gui_time = if stale_core { now } else { now + skew };
            let core = issue_local_at(core_time, LocalRole::Core, fresh_key).unwrap();
            let gui = issue_local_at(gui_time, LocalRole::Gui, fresh_key).unwrap();
            let (core, gui) = pair(core, gui);
            refused(core, gui);
        }
    }
}

#[test]
fn local_and_public_identity_are_nonclone_noncopy_with_fixed_diagnostics() {
    macro_rules! not_implemented {
        ($type:ty, $bound:path) => {
            const _: fn() = || {
                trait AmbiguousIfImplemented<A> {
                    fn probe() {}
                }
                impl<T> AmbiguousIfImplemented<()> for T {}
                impl<T: $bound> AmbiguousIfImplemented<u8> for T {}
                let _ = <$type as AmbiguousIfImplemented<_>>::probe;
            };
        };
    }
    not_implemented!(LocalTlsIdentityV1, Clone);
    not_implemented!(LocalTlsIdentityV1, Copy);
    not_implemented!(TlsPublicIdentityV1, Clone);
    not_implemented!(TlsPublicIdentityV1, Copy);
    let local = LocalTlsIdentityV1::core().unwrap();
    assert_eq!(format!("{local:?}"), "LocalTlsIdentityV1([redacted])");
    assert_eq!(
        format!("{:?}", local.public_identity()),
        "TlsPublicIdentityV1([redacted])"
    );
    assert_eq!(format!("{TlsIssuerErrorV1:?}"), "TlsIssuerErrorV1");
    assert_eq!(
        format!("{TlsIssuerErrorV1}"),
        "secure client credential issuance unavailable"
    );
}
