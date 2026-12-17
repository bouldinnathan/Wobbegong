// Portable encrypted bookkeeping and deliberately synthetic effect labels.
// No native draft, custody, transmission or successful send is asserted here.
use super::*;
use crate::{
    BufferClassV1, PeerRequestEventV1,
    core_session::{
        Candidate,
        tests::{ATTACHMENT, close_and_check, fixture, next_event, queue, request},
    },
};
use contract::{
    command::{UntrustedReferenceV1, UntrustedRequestV1},
    response::EffectDispositionV1,
};

#[test]
fn send_syntax_without_intake_is_unavailable_and_cannot_install_itself() {
    let (pool, mut core, mut client) = fixture();
    let name = [3; 16];
    queue(
        &mut core,
        &mut client,
        &UntrustedRequestV1::new(
            &ATTACHMENT,
            1,
            UntrustedCommandV1::SendDm {
                draft: UntrustedReferenceV1::new(ReferenceKindV1::Draft, &name).unwrap(),
            },
        )
        .unwrap(),
    );
    assert!(matches!(
        next_event(&mut core, &mut client),
        PeerRequestEventV1::Rejected {
            request_number: 1,
            command: CommandKindV1::SendDm,
            refusal: RefusalV1::Unavailable,
        }
    ));
    assert!(core.state.as_ref().unwrap().send_handoff.is_none());
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn send_retention_switch_does_not_admit_work_and_decoder_checks_original_number() {
    for retain in [false, true] {
        let (pool, mut core, mut client) = fixture();
        let state = core.state.as_mut().unwrap();
        // The storage retains its lazy slot table until this owner closes.
        // Establish that capacity before measuring the retained command copy.
        let first = state.storage.copy_from(BufferClassV1::Data, &[]).unwrap();
        let second = state.storage.copy_from(BufferClassV1::Data, &[]).unwrap();
        drop((first, second));
        let before = pool.test_usage();
        let name = [7; 16];
        let value = UntrustedRequestV1::new(
            &ATTACHMENT,
            1,
            UntrustedCommandV1::SendDm {
                draft: UntrustedReferenceV1::new(ReferenceKindV1::Draft, &name).unwrap(),
            },
        )
        .unwrap();
        let candidate = Candidate::capture(
            crate::IncomingProtocolV1::Command(value),
            &mut state.storage,
            false,
            false,
            false,
            false,
            false,
            false,
            retain,
            false,
            false,
            false,
            false,
        )
        .unwrap();
        let Candidate::Command { original, .. } = candidate else {
            panic!("command");
        };
        if let Some(original) = &original {
            assert!(retain);
            assert_eq!(*state.send_draft(original, Some(1)).unwrap(), name);
            assert!(state.send_draft(original, Some(2)).is_err());
            assert!(state.send_request_refusal(original).is_err());
            assert!(pool.test_usage().0 > before.0);
        } else {
            assert!(!retain);
            assert_eq!(pool.test_usage(), before);
        }
        assert!(state.command_unavailable(CommandKindV1::SendDm));
        drop(original);
        assert_eq!(pool.test_usage(), before);
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn send_uncertainty_is_request_owned_never_success_and_keeps_its_charge() {
    let (pool, mut core, mut client) = fixture();
    queue(
        &mut core,
        &mut client,
        &request(1, UntrustedCommandV1::ExportDiagnostics),
    );
    assert!(matches!(
        next_event(&mut core, &mut client),
        PeerRequestEventV1::Accepted { .. }
    ));
    let state = core.state.as_mut().unwrap();
    let before = pool.test_usage().0;
    let effect = Rc::new(DispatchEffect {
        attempted: Cell::new(false),
        committed: Cell::new(false),
        _memory: state
            .storage
            .charge_core_work_metadata(mem::size_of::<DispatchEffect>() + 512)
            .unwrap(),
    });
    let held = pool.test_usage().0;
    assert!(held > before);
    let index = state.index(1).unwrap();
    let r = state.requests[index].as_mut().unwrap();
    // Deliberate private fixture: exercise terminal effect mapping without
    // inventing a completed unlock or published native draft.
    r.command = CommandKindV1::SendDm;
    assert_eq!(r.effect(false).unwrap(), EffectDispositionV1::NotApplied);
    assert!(r.effect(true).is_err());
    r.send_dispatch_effect = Some(Rc::clone(&effect));
    assert_eq!(r.effect(false).unwrap(), EffectDispositionV1::NotApplied);
    effect.attempted.set(true);
    assert_eq!(r.effect(false).unwrap(), EffectDispositionV1::Indeterminate);
    assert!(r.effect(true).is_err());
    drop(effect);
    assert_eq!(pool.test_usage().0, held);
    state.cancel_send_handoff();
    let r = state.requests[index].as_ref().unwrap();
    assert_eq!(r.effect(false).unwrap(), EffectDispositionV1::Indeterminate);
    assert!(r.effect(true).is_err());
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn unrelated_original_command_cannot_be_decoded_as_a_send() {
    let (pool, mut core, mut client) = fixture();
    let state = core.state.as_mut().unwrap();
    let original = state
        .storage
        .copy_from(BufferClassV1::Data, b"not a command")
        .unwrap();
    assert!(state.send_draft(&original, None).is_err());
    drop(original);
    close_and_check(&pool, &mut core, &mut client);
}
