//! Real generated TLS pairs and private issuance-fault tests; no native authority.
use super::*;
use crate::{SecureClientTlsPairV1, TlsChannelErrorV1, TlsLaneV1, TlsQueueResultV1};
use std::{format, vec::Vec};
use zeroize::Zeroize;

const LANES: [TlsLaneV1; 2] = [TlsLaneV1::Control, TlsLaneV1::Data];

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
        assert!(total <= 262_144, "bounded test TLS output exceeded");
        for chunk in bytes[..count].chunks(fragment) {
            let mut used = 0;
            while used < chunk.len() {
                let count = to.ingest_tls(lane, &chunk[used..])?;
                assert!(count > 0 && count <= chunk.len() - used, "test TLS stalled");
                used += count;
            }
        }
    }
    panic!("test TLS transfer exceeded bound");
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
            if core.is_paired() && gui.is_paired() {
                return Ok(());
            }
            return Err(TlsChannelErrorV1);
        }
    }
    panic!("test TLS pairing exceeded bound");
}
fn reject(
    core_material: TlsPeerMaterialV1,
    gui_material: TlsPeerMaterialV1,
    core_attachment: [u8; 16],
    gui_attachment: [u8; 16],
) {
    let core = SecureClientTlsPairV1::core(core_material, core_attachment);
    let gui = SecureClientTlsPairV1::gui(gui_material, gui_attachment);
    if let (Ok(mut core), Ok(mut gui)) = (core, gui) {
        assert!(pump(&mut core, &mut gui, 37).is_err());
        assert!(!core.is_paired() && !gui.is_paired());
        for pair in [&mut core, &mut gui] {
            for lane in LANES {
                assert!(!matches!(pair.take_application(lane), Ok(Some(_))));
            }
        }
    }
}

#[test]
fn fresh_os_generated_material_pairs_and_exchanges_both_lanes() {
    for fragment in [1, 17, 4096] {
        let (core, gui, attachment) = IssuedTlsMaterialV1::new().unwrap().into_parts();
        assert!(attachment != [0; 16], "zero attachment");
        let mut core = SecureClientTlsPairV1::core(core, attachment).unwrap();
        let mut gui = SecureClientTlsPairV1::gui(gui, attachment).unwrap();
        pump(&mut core, &mut gui, fragment).unwrap();
        for lane in LANES {
            for from_core in [false, true] {
                let payload = b"synthetic generated-credential TLS payload";
                let result = if from_core {
                    core.queue_application(lane, payload)
                } else {
                    gui.queue_application(lane, payload)
                };
                assert_eq!(result, Ok(TlsQueueResultV1::Queued));
                pump(&mut core, &mut gui, fragment).unwrap();
                let peer = if from_core { &mut gui } else { &mut core };
                let record = peer.take_application(lane).unwrap().unwrap();
                assert!(record.as_bytes().eq(payload), "synthetic payload mismatch");
                assert!(peer.take_application(lane).unwrap().is_none());
            }
        }
    }
}

#[test]
fn independent_issuances_cannot_pair_even_with_same_attachment() {
    let (core, _, attachment) = IssuedTlsMaterialV1::new().unwrap().into_parts();
    let (_, gui, _) = IssuedTlsMaterialV1::new().unwrap().into_parts();
    // Independent CA and exact-leaf pins both differ; not a pin-only oracle.
    reject(core, gui, attachment, attachment);
}

#[test]
fn generated_role_leaves_cannot_be_swapped() {
    let (core, gui, attachment) = IssuedTlsMaterialV1::new().unwrap().into_parts();
    reject(gui, core, attachment, attachment);
}

#[test]
fn correct_generated_material_does_not_override_attachment_pairing() {
    let (core, gui, attachment) = IssuedTlsMaterialV1::new().unwrap().into_parts();
    let mut changed = attachment;
    changed[0] ^= 1;
    if changed == [0; 16] {
        changed[1] = 1;
    }
    reject(core, gui, attachment, changed);
}

#[test]
fn expired_and_not_yet_valid_generated_certificates_refuse_real_tls() {
    let now = unix_seconds().unwrap();
    for skew in [-3600, 3600] {
        let (core, gui, attachment) = issue_at(now + skew, fresh_key, fill_attachment)
            .unwrap()
            .into_parts();
        reject(core, gui, attachment, attachment);
    }
}

#[test]
fn attachment_entropy_failure_and_zero_refuse_before_key_generation() {
    for partial in [false, true] {
        let mut draws = 0;
        let result = issue_at(
            unix_seconds().unwrap(),
            || {
                draws += 1;
                fresh_key()
            },
            |output| {
                if partial {
                    output[..8].fill(0x71);
                    Err(TlsIssuerErrorV1)
                } else {
                    Ok(())
                }
            },
        );
        assert!(matches!(result, Err(TlsIssuerErrorV1)));
        assert_eq!(draws, 0);
    }
}

#[test]
fn every_key_generation_failure_returns_no_partial_material() {
    for fail_at in 0..3 {
        let mut draws = 0;
        let result = issue_at(
            unix_seconds().unwrap(),
            || {
                let current = draws;
                draws += 1;
                if current == fail_at {
                    Err(TlsIssuerErrorV1)
                } else {
                    fresh_key()
                }
            },
            fill_attachment,
        );
        assert!(matches!(result, Err(TlsIssuerErrorV1)));
        assert_eq!(draws, fail_at + 1);
    }
}

#[test]
fn every_role_key_collision_is_rejected() {
    for collision in [(0, 1), (0, 2), (1, 2)] {
        let shared = fresh_key().unwrap();
        let der = Zeroizing::new(shared.serialize_der());
        let mut index = 0;
        let result = issue_at(
            unix_seconds().unwrap(),
            || {
                let current = index;
                index += 1;
                if current == collision.0 || current == collision.1 {
                    let pkcs8 = rustls::pki_types::PrivatePkcs8KeyDer::from(der.as_slice());
                    Ok(Zeroizing::new(
                        KeyPair::from_pkcs8_der_and_sign_algo(&pkcs8, &PKCS_ED25519)
                            .map_err(|_| TlsIssuerErrorV1)?,
                    ))
                } else {
                    fresh_key()
                }
            },
            fill_attachment,
        );
        assert!(matches!(result, Err(TlsIssuerErrorV1)));
        assert_eq!(index, 3);
    }
}

#[test]
fn a_different_algorithm_is_not_an_implicit_profile_change() {
    let result = issue_at(
        unix_seconds().unwrap(),
        || {
            Ok(Zeroizing::new(
                KeyPair::generate().map_err(|_| TlsIssuerErrorV1)?,
            ))
        },
        fill_attachment,
    );
    assert!(matches!(result, Err(TlsIssuerErrorV1)));
}

#[test]
fn exact_certificate_window_and_invalid_clock_bounds() {
    let now = unix_seconds().unwrap();
    let params = parameters(now, 1, "fixed synthetic label").unwrap();
    assert_eq!(params.not_before.unix_timestamp(), now - BACKDATE_SECONDS);
    assert_eq!(params.not_after.unix_timestamp(), now + CERTIFICATE_SECONDS);
    for invalid in [i64::MIN, i64::MAX] {
        let mut draws = 0;
        let result = issue_at(
            invalid,
            || {
                draws += 1;
                fresh_key()
            },
            fill_attachment,
        );
        assert!(matches!(result, Err(TlsIssuerErrorV1)));
        assert_eq!(draws, 0);
    }
}

#[test]
fn issuance_deadline_and_backward_clock_do_not_release_credentials() {
    let start = Duration::from_millis(100_900);
    assert!(complete_in_time(start, start, Duration::ZERO).is_ok());
    assert!(
        complete_in_time(
            start,
            start + Duration::from_millis(4999),
            Duration::from_millis(4999)
        )
        .is_ok()
    );
    for (before, after, elapsed) in [
        (start, Duration::from_secs(99), Duration::ZERO),
        // Do not floor sampled timestamps before comparing: both are second 100.
        (start, Duration::from_millis(100_100), Duration::ZERO),
        (
            start,
            start.checked_sub(Duration::from_nanos(1)).unwrap(),
            Duration::ZERO,
        ),
        (start, start + Duration::from_secs(5), Duration::ZERO),
        (start, start, Duration::from_secs(5)),
        (Duration::ZERO, Duration::MAX, Duration::ZERO),
        (Duration::MAX, Duration::ZERO, Duration::ZERO),
    ] {
        assert_eq!(
            complete_in_time(before, after, elapsed),
            Err(TlsIssuerErrorV1)
        );
    }
}

#[test]
fn owned_key_der_zeroization_does_not_claim_backend_erasure() {
    let mut key = fresh_key().unwrap();
    let mut exported = Zeroizing::new(key.serialize_der());
    assert!(!exported.is_empty());
    let length = exported.len();
    exported.as_mut_slice().zeroize();
    assert_eq!(exported.len(), length);
    assert!(exported.iter().all(|byte| *byte == 0));
    key.zeroize();
    assert!(key.serialize_der().iter().all(|byte| *byte == 0));
    // rcgen's backend signing object is deliberately not an erasure assertion.
}

#[test]
fn issuer_has_no_clone_copy_or_verbose_diagnostics() {
    macro_rules! not_implemented {
        ($bound:path) => {
            const _: fn() = || {
                trait AmbiguousIfImplemented<A> {
                    fn probe() {}
                }
                impl<T> AmbiguousIfImplemented<()> for T {}
                impl<T: $bound> AmbiguousIfImplemented<u8> for T {}
                let _ = <IssuedTlsMaterialV1 as AmbiguousIfImplemented<_>>::probe;
            };
        };
    }
    not_implemented!(Clone);
    not_implemented!(Copy);
    let material = IssuedTlsMaterialV1::new().unwrap();
    assert_eq!(format!("{material:?}"), "IssuedTlsMaterialV1([redacted])");
    assert_eq!(
        format!("{TlsIssuerErrorV1}"),
        "secure client credential issuance unavailable"
    );
    assert_eq!(format!("{TlsIssuerErrorV1:?}"), "TlsIssuerErrorV1");
    let mut attachments = Vec::new();
    for _ in 0..4 {
        let (_, _, attachment) = IssuedTlsMaterialV1::new().unwrap().into_parts();
        assert!(
            !attachments.contains(&attachment),
            "repeated random attachment"
        );
        attachments.push(attachment);
    }
}

#[cfg(all(target_os = "linux", feature = "linux-pipe-owner-evidence"))]
#[test]
fn generated_material_drives_actual_linux_control_and_data_pipes() {
    use crate::{LinuxPipeDescriptorsV1, LinuxPipeOwnerV1};
    use rustix::pipe::{PipeFlags, pipe_with};
    let (core, gui, attachment) = IssuedTlsMaterialV1::new().unwrap().into_parts();
    let flags = PipeFlags::NONBLOCK | PipeFlags::CLOEXEC;
    let (core_control_in, gui_control_out) = pipe_with(flags).unwrap();
    let (gui_control_in, core_control_out) = pipe_with(flags).unwrap();
    let (core_data_in, gui_data_out) = pipe_with(flags).unwrap();
    let (gui_data_in, core_data_out) = pipe_with(flags).unwrap();
    let mut core = LinuxPipeOwnerV1::core(
        core,
        attachment,
        LinuxPipeDescriptorsV1::new(
            core_control_in,
            core_control_out,
            core_data_in,
            core_data_out,
        )
        .unwrap(),
    )
    .unwrap();
    let mut gui = LinuxPipeOwnerV1::gui(
        gui,
        attachment,
        LinuxPipeDescriptorsV1::new(gui_control_in, gui_control_out, gui_data_in, gui_data_out)
            .unwrap(),
    )
    .unwrap();
    let started = Instant::now();
    for _ in 0..8192 {
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "generated pipe pair timed out"
        );
        let progressed = core.poll_once().unwrap() | gui.poll_once().unwrap();
        if core.is_paired().unwrap() && gui.is_paired().unwrap() {
            break;
        }
        if !progressed {
            std::thread::yield_now();
        }
    }
    assert!(core.is_paired().unwrap() && gui.is_paired().unwrap());
    for lane in LANES {
        let payload = b"synthetic actual-pipe generated-credential bytes";
        let queued = match lane {
            TlsLaneV1::Control => core.queue_control(payload),
            TlsLaneV1::Data => core.queue_data(payload),
        };
        assert_eq!(queued, Ok(TlsQueueResultV1::Queued));
        let started = Instant::now();
        let mut received = false;
        for _ in 0..8192 {
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "generated pipe receive timed out"
            );
            core.poll_once().unwrap();
            gui.poll_once().unwrap();
            received = gui
                .with_application(lane, |bytes, fence| {
                    fence.check_current()?;
                    assert!(bytes.eq(payload), "synthetic pipe payload mismatch");
                    Ok(())
                })
                .unwrap()
                .is_some();
            if received {
                break;
            }
            std::thread::yield_now();
        }
        assert!(received);
    }
}
