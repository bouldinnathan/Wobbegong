//! Bounded clock/correlation fixtures, not authenticated IPC or suspend evidence.

use super::*;
use std::{collections::VecDeque, format};

const ATTACHMENT: [u8; 16] = [0xa1; 16];
const IDENTITY: NamespaceIdentity = NamespaceIdentity {
    device: 11,
    inode: 12,
};

fn scope() -> UntrustedViewScopeV1 {
    UntrustedViewScopeV1::new(ATTACHMENT, [0xb2; 16], 7).unwrap()
}

fn timespec(nanos: u64) -> Timespec {
    Timespec {
        tv_sec: i64::try_from(nanos / NS_PER_SECOND).unwrap(),
        tv_nsec: i64::try_from(nanos % NS_PER_SECOND).unwrap(),
    }
}

fn sample(nanos: u64) -> ClockSample {
    ClockSample {
        before: IDENTITY,
        value: timespec(nanos),
        after: IDENTITY,
    }
}

fn scripted(samples: impl IntoIterator<Item = Result<ClockSample, ViewAgeErrorV1>>) -> ClockSource {
    ClockSource::Scripted {
        identity: IDENTITY,
        samples: samples.into_iter().collect(),
    }
}

fn clock(readings: &[u64]) -> LinuxViewAgeClockV1 {
    LinuxViewAgeClockV1::from_source(
        ATTACHMENT,
        scripted(readings.iter().map(|value| Ok(sample(*value)))),
    )
    .unwrap()
}

fn constant_clock(nanos: u64) -> LinuxViewAgeClockV1 {
    clock(&[nanos; 32])
}

fn client_view(clock: &mut LinuxViewAgeClockV1) -> ClientViewAgeV1 {
    let scope = scope();
    let pending = clock.begin_consume(&scope, 1).unwrap();
    let budget = UntrustedViewAgeBudgetV1::new(&scope, 1, 5_000).unwrap();
    // This is explicitly an untrusted synthetic budget, not core authorization.
    clock.accept_consumption(pending, &budget).unwrap()
}

#[test]
fn scope_and_budget_constructors_are_shape_only_and_closed() {
    for (attachment, token, generation) in [
        ([0; 16], [1; 16], 1),
        ([1; 16], [0; 16], 1),
        ([1; 16], [1; 16], 0),
    ] {
        assert!(UntrustedViewScopeV1::new(attachment, token, generation).is_err());
    }
    assert!(LinuxViewAgeClockV1::new([0; 16]).is_err());
    let mut attachment = [0; 16];
    attachment[15] = 1;
    let scope = UntrustedViewScopeV1::new(attachment, [0xff; 16], u64::MAX).unwrap();
    for (control, remaining) in [(0, 1), (1, 0), (1, 5_001), (1, u64::MAX)] {
        assert!(UntrustedViewAgeBudgetV1::new(&scope, control, remaining).is_err());
    }
    for remaining in [1, 4_999, 5_000] {
        let budget = UntrustedViewAgeBudgetV1::new(&scope, u64::MAX, remaining).unwrap();
        assert!(budget.attachment().eq(&attachment));
        assert!(budget.view_token().eq(&[0xff; 16]));
        assert_eq!(budget.projection_generation(), u64::MAX);
        assert_eq!(budget.control_number(), u64::MAX);
        assert_eq!(budget.remaining_age_ms(), remaining);
    }
}

#[test]
fn expiry_classification_preserves_the_original_floor_and_deadline() {
    for (elapsed, expected) in [
        (0, Some(5_000)),
        (1, Some(4_999)),
        (VIEW_LIFETIME_NS - NS_PER_MS, Some(1)),
        (VIEW_LIFETIME_NS - NS_PER_MS + 1, None),
        (VIEW_LIFETIME_NS, None),
        (VIEW_LIFETIME_NS + NS_PER_MS, None),
    ] {
        let mut clock = clock(&[0, 0, 0, elapsed, elapsed]);
        let view = client_view(&mut clock);
        let deadline = view.deadline;
        assert_eq!(clock.check_current_or_expired(&view), Ok(expected));
        assert_eq!(clock.check_current_or_expired(&view), Ok(expected));
        assert_eq!(view.deadline, deadline);
        assert!(!clock.is_closed());
    }
}

#[test]
fn expiry_classification_never_converts_binding_loss_into_expiry() {
    let mut owner = constant_clock(0);
    let view = client_view(&mut owner);
    let mut foreign = constant_clock(0);
    assert_eq!(foreign.check_current_or_expired(&view), Err(ViewAgeErrorV1));
    owner.invalidate().unwrap();
    assert_eq!(owner.check_current_or_expired(&view), Err(ViewAgeErrorV1));
    let view = client_view(&mut foreign);
    foreign.close();
    assert_eq!(foreign.check_current_or_expired(&view), Err(ViewAgeErrorV1));
}

#[test]
fn expiry_classification_fences_clock_faults_before_considering_elapsed_time() {
    let mut moved = sample(VIEW_LIFETIME_NS + 1);
    moved.after.inode += 1;
    for reading in [Err(ViewAgeErrorV1), Ok(moved), Ok(sample(0))] {
        let mut clock = constant_clock(NS_PER_MS);
        let view = client_view(&mut clock);
        clock.source = Some(scripted([reading]));
        assert_eq!(clock.check_current_or_expired(&view), Err(ViewAgeErrorV1));
        assert!(clock.is_closed());
    }
}

#[test]
fn timespec_conversion_checks_sign_shape_and_both_overflows() {
    for nanos in [0, 1, NS_PER_SECOND - 1, NS_PER_SECOND, u64::MAX] {
        assert_eq!(timespec_ns(timespec(nanos)), Ok(nanos));
    }
    for value in [
        Timespec {
            tv_sec: -1,
            tv_nsec: 0,
        },
        Timespec {
            tv_sec: 0,
            tv_nsec: -1,
        },
        Timespec {
            tv_sec: 0,
            tv_nsec: 1_000_000_000,
        },
        Timespec {
            tv_sec: i64::MAX,
            tv_nsec: 0,
        },
        Timespec {
            tv_sec: i64::try_from(u64::MAX / NS_PER_SECOND).unwrap(),
            tv_nsec: i64::try_from(u64::MAX % NS_PER_SECOND + 1).unwrap(),
        },
    ] {
        assert_eq!(timespec_ns(value), Err(ViewAgeErrorV1));
    }
}

#[test]
fn remaining_budget_floors_duration_without_rounding_samples() {
    let origin = 987_654_321;
    for (remaining, expected) in [
        (0, None),
        (1, None),
        (NS_PER_MS - 1, None),
        (NS_PER_MS, Some(1)),
        (NS_PER_MS + 1, Some(1)),
        (2 * NS_PER_MS - 1, Some(1)),
        (VIEW_LIFETIME_NS - 1, Some(4_999)),
        (VIEW_LIFETIME_NS, Some(5_000)),
        (VIEW_LIFETIME_NS + NS_PER_MS - 1, Some(5_000)),
        (VIEW_LIFETIME_NS + NS_PER_MS, None),
    ] {
        assert_eq!(
            whole_remaining_ms(origin + remaining, origin).ok(),
            expected
        );
    }
    assert!(whole_remaining_ms(origin - 1, origin).is_err());
    assert_eq!(whole_remaining_ms(u64::MAX, u64::MAX - NS_PER_MS), Ok(1));

    let captured = 100_000;
    let consumed = 100_900_000;
    let mut core = clock(&[captured, captured, consumed]);
    let view = core.capture_view(&scope()).unwrap();
    assert_eq!(view.deadline, captured + VIEW_LIFETIME_NS);
    assert_eq!(
        core.consume_core_view(view, 1).unwrap().remaining_age_ms(),
        4_899
    );
}

#[test]
fn core_expiry_and_submillisecond_refusals_do_not_close_a_healthy_clock() {
    for (elapsed, expected) in [
        (0, Some(5_000)),
        (1, Some(4_999)),
        (VIEW_LIFETIME_NS - NS_PER_MS, Some(1)),
        (VIEW_LIFETIME_NS - NS_PER_MS + 1, None),
        (VIEW_LIFETIME_NS - 1, None),
        (VIEW_LIFETIME_NS, None),
        (VIEW_LIFETIME_NS + 1, None),
    ] {
        let mut clock = clock(&[0, 0, elapsed, elapsed]);
        let view = clock.capture_view(&scope()).unwrap();
        let result = clock.consume_core_view(view, 1);
        assert_eq!(
            result.ok().map(|budget| budget.remaining_age_ms()),
            expected
        );
        assert!(!clock.is_closed());
        assert!(clock.capture_view(&scope()).is_ok());
    }
}

#[test]
fn client_acceptance_and_callback_use_the_original_start_boundary() {
    for (elapsed, accepted) in [
        (0, true),
        (NS_PER_MS, true),
        (4_999 * NS_PER_MS, true),
        (4_999 * NS_PER_MS + 1, false),
        (VIEW_LIFETIME_NS, false),
        (VIEW_LIFETIME_NS + 1, false),
    ] {
        let mut clock = clock(&[0, 0, elapsed, elapsed, VIEW_LIFETIME_NS]);
        let pending = clock.begin_consume(&scope(), 1).unwrap();
        let budget = UntrustedViewAgeBudgetV1::new(&scope(), 1, 5_000).unwrap();
        let result = clock.accept_consumption(pending, &budget);
        assert_eq!(result.is_ok(), accepted);
        if let Ok(view) = result {
            assert_eq!(view.deadline, VIEW_LIFETIME_NS);
            assert!(clock.check_current(&view).is_ok());
            assert!(clock.check_current(&view).is_err());
        }
        assert!(!clock.is_closed());
        assert!(clock.begin_consume(&scope(), 1).is_err());
    }
}

#[test]
fn one_millisecond_budget_accepts_only_a_full_millisecond_remaining() {
    for receipt_delay in [0, 1, NS_PER_MS] {
        let mut clock = clock(&[0, 0, receipt_delay]);
        let pending = clock.begin_consume(&scope(), 1).unwrap();
        let budget = UntrustedViewAgeBudgetV1::new(&scope(), 1, 1).unwrap();
        assert_eq!(
            clock.accept_consumption(pending, &budget).is_ok(),
            receipt_delay == 0
        );
    }
}

#[test]
fn every_budget_scope_field_and_control_must_match_the_pending_attempt() {
    for field in 0..4 {
        let mut clock = constant_clock(0);
        let pending = clock.begin_consume(&scope(), 11).unwrap();
        let alternate = UntrustedViewScopeV1::new(
            if field == 0 { [0xcc; 16] } else { ATTACHMENT },
            if field == 1 { [0xcc; 16] } else { [0xb2; 16] },
            if field == 2 { 8 } else { 7 },
        )
        .unwrap();
        let budget =
            UntrustedViewAgeBudgetV1::new(&alternate, if field == 3 { 12 } else { 11 }, 5_000)
                .unwrap();
        assert!(clock.accept_consumption(pending, &budget).is_err());
        assert!(!clock.is_closed());
        assert!(clock.begin_consume(&scope(), 11).is_err());
        assert!(clock.begin_consume(&scope(), 13).is_ok());
    }
}

#[test]
fn foreign_attachment_admission_does_not_consume_an_unrelated_control() {
    let mut clock = constant_clock(0);
    let foreign = UntrustedViewScopeV1::new([1; 16], [0xb2; 16], 7).unwrap();
    assert!(clock.capture_view(&foreign).is_err());
    assert!(clock.begin_consume(&foreign, 5).is_err());
    assert_eq!(clock.last_control, 0);
    assert!(clock.begin_consume(&scope(), 5).is_ok());
    assert!(!clock.is_closed());
}

#[test]
fn same_public_identifiers_do_not_transfer_private_clock_ownership() {
    let mut first = constant_clock(0);
    let mut second = constant_clock(0);
    assert_ne!(first.owner, second.owner);
    let core = first.capture_view(&scope()).unwrap();
    assert!(second.consume_core_view(core, 1).is_err());
    let pending = first.begin_consume(&scope(), 1).unwrap();
    let budget = UntrustedViewAgeBudgetV1::new(&scope(), 1, 5_000).unwrap();
    assert!(second.accept_consumption(pending, &budget).is_err());
    let pending = first.begin_consume(&scope(), 2).unwrap();
    let budget = UntrustedViewAgeBudgetV1::new(&scope(), 2, 5_000).unwrap();
    let client = first.accept_consumption(pending, &budget).unwrap();
    assert!(second.check_current(&client).is_err());
    assert!(first.check_current(&client).is_ok());
    assert!(!second.is_closed());
    assert_eq!(second.last_control, 0);
}

#[test]
fn invalidation_fences_all_three_window_types_and_keeps_control_high_water() {
    let mut clock = constant_clock(0);
    let core = clock.capture_view(&scope()).unwrap();
    let client = client_view(&mut clock);
    let pending = clock.begin_consume(&scope(), 2).unwrap();
    let budget = UntrustedViewAgeBudgetV1::new(&scope(), 2, 5_000).unwrap();
    let generation = clock.generation;
    clock.invalidate().unwrap();
    clock.invalidate().unwrap();
    assert_eq!(clock.generation, generation + 2);
    assert!(clock.consume_core_view(core, 3).is_err());
    assert!(clock.accept_consumption(pending, &budget).is_err());
    assert!(clock.check_current(&client).is_err());
    assert!(clock.begin_consume(&scope(), 2).is_err());
    assert!(clock.begin_consume(&scope(), 9).is_ok());
    assert!(clock.capture_view(&scope()).is_ok());
}

#[test]
fn dropped_pending_and_failed_acceptance_never_reset_control_numbers() {
    let mut clock = constant_clock(0);
    assert!(clock.begin_consume(&scope(), 0).is_err());
    {
        let _discarded_pending = clock.begin_consume(&scope(), 4).unwrap();
    }
    for control in [0, 1, 3, 4] {
        assert!(clock.begin_consume(&scope(), control).is_err());
    }
    let pending = clock.begin_consume(&scope(), 8).unwrap();
    let wrong = UntrustedViewAgeBudgetV1::new(&scope(), 9, 1).unwrap();
    assert!(clock.accept_consumption(pending, &wrong).is_err());
    clock.invalidate().unwrap();
    assert!(clock.begin_consume(&scope(), 8).is_err());
    assert!(clock.begin_consume(&scope(), 10).is_ok());
}

#[test]
fn zero_core_control_consumes_its_argument_without_poisoning_the_clock() {
    let mut clock = constant_clock(0);
    let view = clock.capture_view(&scope()).unwrap();
    assert!(clock.consume_core_view(view, 0).is_err());
    assert!(!clock.is_closed());
    let fresh = clock.capture_view(&scope()).unwrap();
    assert!(clock.consume_core_view(fresh, 1).is_ok());
}

#[test]
fn maximal_control_can_complete_once_but_cannot_wrap_or_reset() {
    let mut clock = constant_clock(0);
    let pending = clock.begin_consume(&scope(), u64::MAX).unwrap();
    let budget = UntrustedViewAgeBudgetV1::new(&scope(), u64::MAX, 5_000).unwrap();
    let client = clock.accept_consumption(pending, &budget).unwrap();
    assert!(clock.check_current(&client).is_ok());
    clock.invalidate().unwrap();
    assert_eq!(clock.last_control, u64::MAX);
    assert!(clock.begin_consume(&scope(), 1).is_err());
    assert!(clock.is_closed());
    assert!(clock.capture_view(&scope()).is_err());
}

#[test]
fn owner_allocation_and_generation_exhaustion_never_reuse_or_wrap() {
    let counter = AtomicU64::new(1);
    assert_eq!(allocate_owner(&counter), Ok(1));
    assert_eq!(allocate_owner(&counter), Ok(2));
    let exhausted = AtomicU64::new(u64::MAX - 1);
    assert_eq!(allocate_owner(&exhausted), Ok(u64::MAX - 1));
    for _ in 0..2 {
        assert_eq!(allocate_owner(&exhausted), Err(ViewAgeErrorV1));
        assert_eq!(exhausted.load(Ordering::Relaxed), u64::MAX);
    }
    let mut clock = constant_clock(0);
    clock.generation = u64::MAX - 1;
    clock.invalidate().unwrap();
    assert_eq!(clock.generation, u64::MAX);
    assert!(clock.invalidate().is_err());
    assert!(clock.is_closed());
    assert_eq!(clock.generation, u64::MAX);
    assert!(clock.invalidate().is_err());
}

#[test]
fn capture_and_client_deadline_overflows_permanently_close_the_owner() {
    let mut exact = constant_clock(u64::MAX - VIEW_LIFETIME_NS);
    assert_eq!(exact.capture_view(&scope()).unwrap().deadline, u64::MAX);
    let mut overflow = constant_clock(u64::MAX - VIEW_LIFETIME_NS + 1);
    assert!(overflow.capture_view(&scope()).is_err());
    assert!(overflow.is_closed());

    let mut exact = constant_clock(u64::MAX - NS_PER_MS);
    let pending = exact.begin_consume(&scope(), 1).unwrap();
    let budget = UntrustedViewAgeBudgetV1::new(&scope(), 1, 1).unwrap();
    assert_eq!(
        exact.accept_consumption(pending, &budget).unwrap().deadline,
        u64::MAX
    );
    let mut overflow = constant_clock(u64::MAX - NS_PER_MS + 1);
    let pending = overflow.begin_consume(&scope(), 1).unwrap();
    assert!(overflow.accept_consumption(pending, &budget).is_err());
    assert!(overflow.is_closed());
}

#[test]
fn equal_samples_are_valid_but_regression_and_source_exhaustion_are_terminal() {
    let mut equal = clock(&[9, 9, 9]);
    assert_eq!(equal.read_now(), Ok(9));
    assert_eq!(equal.read_now(), Ok(9));
    assert!(equal.read_now().is_err());
    assert!(equal.is_closed());
    let mut regressed = clock(&[10, 9, 11]);
    assert!(regressed.read_now().is_err());
    assert!(regressed.is_closed());
    assert!(regressed.read_now().is_err());
    assert_eq!(regressed.last_sample, Some(10));
}

#[test]
fn malformed_timespec_and_namespace_changes_close_without_a_fallback() {
    for fault in 0..6 {
        let mut failed = sample(0);
        match fault {
            0 => failed.value.tv_sec = -1,
            1 => failed.value.tv_nsec = 1_000_000_000,
            2 => failed.before.device += 1,
            3 => failed.before.inode += 1,
            4 => failed.after.device += 1,
            5 => failed.after.inode += 1,
            _ => unreachable!(),
        }
        let source = scripted([Ok(sample(0)), Ok(failed), Ok(sample(1))]);
        let mut clock = LinuxViewAgeClockV1::from_source(ATTACHMENT, source).unwrap();
        assert!(clock.capture_view(&scope()).is_err());
        assert!(clock.is_closed());
        assert!(clock.capture_view(&scope()).is_err());
    }
}

#[test]
fn invalid_initial_samples_never_construct_an_owner() {
    let mut mismatch = sample(0);
    mismatch.after.inode += 1;
    for result in [
        Err(ViewAgeErrorV1),
        Ok(mismatch),
        Ok(ClockSample {
            before: IDENTITY,
            value: Timespec {
                tv_sec: 0,
                tv_nsec: -1,
            },
            after: IDENTITY,
        }),
    ] {
        assert!(LinuxViewAgeClockV1::from_source(ATTACHMENT, scripted([result])).is_err());
    }
    assert!(LinuxViewAgeClockV1::from_source(ATTACHMENT, scripted([])).is_err());
}

#[test]
fn each_clock_read_entry_point_fails_closed() {
    // Construction, capture, begin, consume, accept, then callback check.
    for failure_index in 0..6 {
        let samples: VecDeque<_> = (0..7)
            .map(|index| {
                if index == failure_index {
                    Err(ViewAgeErrorV1)
                } else {
                    Ok(sample(0))
                }
            })
            .collect();
        let constructed = LinuxViewAgeClockV1::from_source(ATTACHMENT, scripted(samples));
        if failure_index == 0 {
            assert!(constructed.is_err());
            continue;
        }
        let mut clock = constructed.unwrap();
        let result = (|| {
            let core = clock.capture_view(&scope())?;
            let pending = clock.begin_consume(&scope(), 1)?;
            let budget = clock.consume_core_view(core, 1)?;
            let view = clock.accept_consumption(pending, &budget)?;
            clock.check_current(&view)
        })();
        assert!(result.is_err());
        assert!(clock.is_closed());
        assert!(clock.invalidate().is_err());
    }
}

#[test]
fn modeled_process_identity_loss_and_explicit_close_are_permanent() {
    let mut clock = constant_clock(0);
    let client = client_view(&mut clock);
    // Private mutation models identity loss; this fixture never forks or setns.
    clock.process_id = 0;
    assert!(clock.check_current(&client).is_err());
    assert!(clock.is_closed());
    clock.process_id = std::process::id();
    assert!(clock.capture_view(&scope()).is_err());

    let mut clock = constant_clock(0);
    let core = clock.capture_view(&scope()).unwrap();
    let pending = clock.begin_consume(&scope(), 1).unwrap();
    let budget = UntrustedViewAgeBudgetV1::new(&scope(), 1, 1).unwrap();
    clock.close();
    clock.close();
    assert!(clock.consume_core_view(core, 1).is_err());
    assert!(clock.accept_consumption(pending, &budget).is_err());
    assert!(clock.begin_consume(&scope(), 2).is_err());
    assert!(clock.invalidate().is_err());
}

#[test]
fn delayed_reply_cannot_replace_the_start_with_receipt_time() {
    let mut core = clock(&[0, 0, 2 * NS_PER_SECOND]);
    let mut client = clock(&[NS_PER_SECOND, NS_PER_SECOND, 4_500 * NS_PER_MS]);
    let view = core.capture_view(&scope()).unwrap();
    let pending = client.begin_consume(&scope(), 1).unwrap();
    let budget = core.consume_core_view(view, 1).unwrap();
    assert_eq!(budget.remaining_age_ms(), 3_000);
    let correct_deadline = NS_PER_SECOND + 3_000 * NS_PER_MS;
    let incorrect_receipt_deadline = 4_500 * NS_PER_MS + 3_000 * NS_PER_MS;
    assert!(correct_deadline < VIEW_LIFETIME_NS);
    assert!(incorrect_receipt_deadline > VIEW_LIFETIME_NS);
    assert!(client.accept_consumption(pending, &budget).is_err());
    assert!(client.begin_consume(&scope(), 1).is_err());
}

#[test]
fn bounded_same_rate_schedules_and_stable_offsets_are_conservative() {
    let mut schedules = 0;
    for captured in [0, 123_456] {
        for start_delay in [0, 1, NS_PER_MS - 1, 1_234_000] {
            for outbound in [0, 1, NS_PER_MS - 1, NS_PER_MS, VIEW_LIFETIME_NS] {
                for inbound in [0, 1, NS_PER_MS, VIEW_LIFETIME_NS] {
                    for (core_offset, client_offset) in [
                        (0, 0),
                        (500_123_456, 0),
                        (0, 900_987_654),
                        (500_123_456, 900_987_654),
                    ] {
                        schedules += 1;
                        let start = captured + start_delay;
                        let sampled = start + outbound;
                        let receipt = sampled + inbound;
                        let deadline = captured + VIEW_LIFETIME_NS;
                        let remaining = deadline.saturating_sub(sampled) / NS_PER_MS;
                        let mut core = clock(&[
                            core_offset + captured,
                            core_offset + captured,
                            core_offset + sampled,
                        ]);
                        let view = core.capture_view(&scope()).unwrap();
                        let result = core.consume_core_view(view, 1);
                        if remaining == 0 {
                            assert!(result.is_err());
                            continue;
                        }
                        let budget = result.unwrap();
                        assert_eq!(budget.remaining_age_ms(), remaining);
                        let local_deadline = client_offset + start + remaining * NS_PER_MS;
                        assert!(local_deadline - client_offset <= deadline);
                        let before = local_deadline
                            .saturating_sub(NS_PER_MS)
                            .max(client_offset + receipt);
                        let mut client = clock(&[
                            client_offset + start,
                            client_offset + start,
                            client_offset + receipt,
                            before,
                            local_deadline,
                        ]);
                        let pending = client.begin_consume(&scope(), 1).unwrap();
                        let accepted = client.accept_consumption(pending, &budget);
                        let can_accept = local_deadline
                            .checked_sub(client_offset + receipt)
                            .is_some_and(|left| left >= NS_PER_MS);
                        assert_eq!(accepted.is_ok(), can_accept);
                        if let Ok(view) = accepted {
                            assert_eq!(view.deadline, local_deadline);
                            assert!(client.check_current(&view).is_ok());
                            assert!(before - client_offset < deadline);
                            assert!(client.check_current(&view).is_err());
                        }
                    }
                }
            }
        }
    }
    assert_eq!(schedules, 640);
}

#[test]
fn clock_and_windows_are_nonclone_noncopy_and_thread_bound() {
    macro_rules! assert_absent {
        ($type:ty, $bound:path) => {{
            trait AmbiguousIfImplemented<A> {
                fn probe() {}
            }
            impl<T> AmbiguousIfImplemented<()> for T {}
            impl<T: $bound> AmbiguousIfImplemented<u8> for T {}
            let _ = <$type as AmbiguousIfImplemented<_>>::probe;
        }};
    }
    macro_rules! check_window {
        ($type:ty) => {
            assert_absent!($type, Clone);
            assert_absent!($type, Copy);
            assert_absent!($type, Send);
            assert_absent!($type, Sync);
        };
    }
    check_window!(LinuxViewAgeClockV1);
    check_window!(CoreViewAgeV1);
    check_window!(PendingViewConsumeV1);
    check_window!(ClientViewAgeV1);
    // By-value signatures plus absent Clone/Copy prevent retaining/reusing the
    // old argument after either a successful or failed consumption attempt.
    let _: fn(
        &mut LinuxViewAgeClockV1,
        CoreViewAgeV1,
        u64,
    ) -> Result<UntrustedViewAgeBudgetV1, ViewAgeErrorV1> = LinuxViewAgeClockV1::consume_core_view;
    let _: fn(
        &mut LinuxViewAgeClockV1,
        PendingViewConsumeV1,
        &UntrustedViewAgeBudgetV1,
    ) -> Result<ClientViewAgeV1, ViewAgeErrorV1> = LinuxViewAgeClockV1::accept_consumption;
}

#[test]
fn diagnostics_expose_only_fixed_labels() {
    let mut clock = constant_clock(9_876_543_210);
    let scope = scope();
    let core = clock.capture_view(&scope).unwrap();
    let pending = clock.begin_consume(&scope, 1).unwrap();
    let budget = UntrustedViewAgeBudgetV1::new(&scope, 1, 5_000).unwrap();
    let expected = [
        (format!("{scope:?}"), "UntrustedViewScopeV1([redacted])"),
        (
            format!("{budget:#?}"),
            "UntrustedViewAgeBudgetV1([redacted])",
        ),
        (format!("{core:?}"), "CoreViewAgeV1([redacted])"),
        (format!("{pending:#?}"), "PendingViewConsumeV1([redacted])"),
        (format!("{clock:?}"), "LinuxViewAgeClockV1([redacted])"),
    ];
    for (actual, expected) in expected {
        assert_eq!(actual, expected);
    }
    let client = clock.accept_consumption(pending, &budget).unwrap();
    assert_eq!(format!("{client:#?}"), "ClientViewAgeV1([redacted])");
    assert_eq!(
        format!("{ViewAgeErrorV1}"),
        "secure client view age unavailable"
    );
    assert_eq!(format!("{ViewAgeErrorV1:?}"), "ViewAgeErrorV1");
    assert!(std::error::Error::source(&ViewAgeErrorV1).is_none());
    clock.close();
    assert_eq!(format!("{clock:#?}"), "LinuxViewAgeClockV1([redacted])");
}

#[test]
fn live_local_boottime_namespace_roundtrip_has_no_opt_in_skip() {
    let mut core = LinuxViewAgeClockV1::new(ATTACHMENT).unwrap();
    let mut client = LinuxViewAgeClockV1::new(ATTACHMENT).unwrap();
    let captured = core.capture_view(&scope()).unwrap();
    let pending = client.begin_consume(&scope(), 1).unwrap();
    let budget = core.consume_core_view(captured, 1).unwrap();
    assert!((1..=5_000).contains(&budget.remaining_age_ms()));
    let view = client.accept_consumption(pending, &budget).unwrap();
    assert!((1..=5_000).contains(&client.check_current(&view).unwrap()));
    assert!(!core.is_closed());
    assert!(!client.is_closed());
    core.close();
    client.close();
    assert!(core.is_closed());
    assert!(client.is_closed());
}

#[test]
#[allow(
    clippy::used_underscore_binding,
    reason = "verify the descriptor retained solely to pin namespace lifetime"
)]
fn current_namespace_lookup_matches_the_retained_descriptor() {
    let pin = NamespacePin::open().unwrap();
    let held = fstat(&pin._fd).unwrap();
    assert!(
        pin.identity
            == NamespaceIdentity {
                device: held.st_dev,
                inode: held.st_ino
            }
    );
    for _ in 0..16 {
        assert!(NamespacePin::current_identity().unwrap() == pin.identity);
    }
}

#[test]
fn live_elapsed_expiry_is_not_suspend_or_scheduler_erasure_evidence() {
    let mut clock = LinuxViewAgeClockV1::new(ATTACHMENT).unwrap();
    let client = client_view(&mut clock);
    let core = clock.capture_view(&scope()).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(5_100));
    assert!(clock.check_current(&client).is_err());
    assert!(clock.consume_core_view(core, 1).is_err());
    assert!(!clock.is_closed());
}
