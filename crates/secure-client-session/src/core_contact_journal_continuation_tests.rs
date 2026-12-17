//! Real encrypted request pipes; completed unlock/native guards are synthetic.
#[path = "core_contact_abandonment_request_tests.rs"]
mod abandonment_tests;
use super::*;
use crate::CoreContactJournalDataChargeV1;

struct Fixture {
    pool: StoragePoolV1,
    core: LinuxCoreSessionV1,
    client: LinuxRequestClientV1,
    intake: CoreContactJournalHandoffV1,
    intent: CoreUnlockIntentV1,
    catalogue: CoreConversationListHandoffV1,
    selected: NativeProfileAttachmentV1,
}
struct Page {
    reservation: CoreContactJournalReservationV1,
    data: CoreContactJournalDataChargeV1,
}
impl Page {
    fn new(work: CoreContactJournalWorkV1) -> Self {
        let mut reservation = work.reserve_journal_resources().unwrap();
        let data = reservation.take_data_charge().unwrap();
        Self { reservation, data }
    }
}
impl Fixture {
    fn new(registry: &NativeProfileRegistryV1, index: usize) -> Self {
        let (pool, mut core, mut client) = intent_fixture(registry, true);
        let selected = select_index(&mut core, &mut client, index);
        let (intent, catalogue) = install(&mut core, &mut client, &selected);
        let intake = core.install_contact_journal_handoff(&catalogue).unwrap();
        Self {
            pool,
            core,
            client,
            intake,
            intent,
            catalogue,
            selected,
        }
    }
    fn first(&mut self) -> Page {
        accept(&mut self.core, &mut self.client, 4);
        Page::new(take(&mut self.core, &mut self.intake))
    }
    fn queue(&mut self, number: u64, cursor: Option<&[u8; 16]>) {
        queue(
            &mut self.core,
            &mut self.client,
            &request(
                number,
                UntrustedCommandV1::ListContactOperations {
                    cursor: cursor
                        .map(|c| UntrustedReferenceV1::new(ReferenceKindV1::Cursor, c).unwrap()),
                },
            ),
        );
    }
    fn next(&mut self, number: u64, cursor: &[u8; 16]) -> Page {
        self.queue(number, Some(cursor));
        assert!(matches!(next_event(&mut self.core, &mut self.client),
            PeerRequestEventV1::Accepted { request_number,
                command: CommandKindV1::ListContactOperations } if request_number == number));
        let work = take(&mut self.core, &mut self.intake);
        assert_eq!(work.is_continuation(), Ok(true));
        Page::new(work)
    }
    fn rejected(&mut self, number: u64, cursor: Option<&[u8; 16]>, refusal: RefusalV1) {
        self.queue(number, cursor);
        assert!(matches!(next_event(&mut self.core, &mut self.client),
            PeerRequestEventV1::Rejected { request_number, refusal: actual, .. }
                if request_number == number && actual == refusal));
    }
    fn stage(&mut self, page: &Page, count: usize, more: bool) -> Result<()> {
        let r = &page.reservation;
        let constraints = guards(r, &Rc::new(Cell::new(false)));
        r.with_reserved_references(|names, next| {
            let entries: Vec<_> = names
                .iter()
                .take(count)
                .enumerate()
                .map(|(index, name)| ContactOperationEntryV1 {
                    operation: UntrustedReferenceV1::new(name.kind(), name.opaque()).unwrap(),
                    ordinal: u8::try_from(index + 1).unwrap(),
                    peer_identity: &[17; 32],
                    phase: ContactOperationPhaseV1::Prepared,
                })
                .collect();
            self.core.record_owned_journal_completion(
                r,
                &UntrustedViewV1::ContactOperationList {
                    entries: ContactOperationEntriesV1::new(&entries).unwrap(),
                    cursor: more.then_some(next),
                },
                constraints,
            )
        })?
    }
    fn deliver(&mut self, number: u64) -> Vec<(ReferenceKindV1, [u8; 16])> {
        assert!(matches!(next_event(&mut self.core, &mut self.client),
            PeerRequestEventV1::Terminal { request_number, completion: CompletionV1::Succeeded, .. }
                if request_number == number));
        assert!(matches!(next_event(&mut self.core, &mut self.client),
            PeerRequestEventV1::View(PeerViewEventV1::Ready { request_number,
                kind: ViewKindV1::ContactOperationList }) if request_number == number));
        assert_eq!(
            self.client.consume_view(number),
            Ok(ViewControlResultV1::Queued)
        );
        assert!(matches!(next_event(&mut self.core, &mut self.client),
            PeerRequestEventV1::View(PeerViewEventV1::Available { request_number,
                kind: ViewKindV1::ContactOperationList }) if request_number == number));
        self.client
            .with_peer_view(number, |view| {
                let UntrustedViewV1::ContactOperationList { entries, cursor } = view else {
                    unreachable!()
                };
                let mut names: Vec<_> = (0..entries.len())
                    .map(|i| {
                        let entry = entries.get(i).unwrap();
                        (entry.operation.kind(), *entry.operation.opaque())
                    })
                    .collect();
                if let Some(cursor) = cursor {
                    names.push((cursor.kind(), *cursor.opaque()));
                }
                names
            })
            .unwrap()
            .unwrap()
    }
    fn release_operations(&mut self, names: &[(ReferenceKindV1, [u8; 16])]) {
        for (kind, name) in names {
            if *kind == ReferenceKindV1::ContactOperation {
                release(&mut self.core, &mut self.client, *kind, name);
            }
        }
    }
    fn ack(&mut self, number: u64) {
        acknowledge(&mut self.core, &mut self.client, number);
    }
    fn collected(&mut self, page: &Page) {
        bounded(|| {
            self.core.poll_once().unwrap();
            !page.reservation.is_core_current().unwrap()
        });
    }
    fn finish(mut self) {
        self.core.close();
        drop((self.intake, self.catalogue, self.intent, self.selected));
        close_and_check(&self.pool, &mut self.core, &mut self.client);
    }
}

#[test]
fn journal_three_pages_preserve_quota_exact_cursor_and_original_deadline() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, 0);
    let first = f.first();
    let original = first.reservation.remaining().unwrap();
    let old_guard = first.reservation.reserve_output_fence().unwrap();
    f.stage(&first, 32, true).unwrap();
    let names = f.deliver(4);
    let cursor = names.last().unwrap().1;
    assert_eq!(f.core.state.as_ref().unwrap().journal_reference_count(), 33);
    f.rejected(5, Some(&cursor), RefusalV1::Busy);
    f.release_operations(&names);
    f.ack(4);
    let second = f.next(6, &cursor);
    assert!(second.reservation.remaining().unwrap() <= original);
    f.rejected(7, Some(&cursor), RefusalV1::Stale);
    for _ in 0..3 {
        f.core.poll_once().unwrap();
    }
    first.reservation.check_current().unwrap();
    old_guard.check_current().unwrap();
    second
        .reservation
        .claim_continuation_from(&first.reservation)
        .unwrap();
    assert!(
        second
            .reservation
            .claim_continuation_from(&first.reservation)
            .is_err()
    );
    f.collected(&first);
    assert!(old_guard.check_current().is_err());
    second.reservation.check_current().unwrap();
    f.stage(&second, 32, true).unwrap();
    let next_names = f.deliver(6);
    assert!(
        next_names
            .iter()
            .all(|(_, n)| names.iter().all(|(_, old)| n != old))
    );
    assert_eq!(f.core.state.as_ref().unwrap().journal_reference_count(), 33);
    f.release_operations(&next_names);
    f.ack(6);
    let third = f.next(8, &next_names.last().unwrap().1);
    third
        .reservation
        .claim_continuation_from(&second.reservation)
        .unwrap();
    f.collected(&second);
    // Retired owners still hold their actual backing, without granting more live names.
    assert!(
        f.pool.test_usage().0
            >= first.data.backing_limit()
                + second.data.backing_limit()
                + third.data.backing_limit()
    );
    drop((first, second, old_guard));
    third.reservation.check_current().unwrap();
    assert!(third.reservation.remaining().unwrap() <= original);
    f.stage(&third, 1, false).unwrap();
    let last_names = f.deliver(8);
    assert_eq!(last_names.len(), 1);
    assert_eq!(f.core.state.as_ref().unwrap().journal_reference_count(), 1);
    f.release_operations(&last_names);
    f.ack(8);
    f.collected(&third);
    drop(third);
    f.finish();
}

#[test]
fn journal_two_slots_refuse_third_until_predecessor_ack_without_consuming_cursor() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, 0);
    let first = f.first();
    f.stage(&first, 32, true).unwrap();
    let names = f.deliver(4);
    f.release_operations(&names);
    let second = f.next(5, &names.last().unwrap().1);
    second
        .reservation
        .claim_continuation_from(&first.reservation)
        .unwrap();
    f.stage(&second, 32, true).unwrap();
    let names = f.deliver(5);
    f.release_operations(&names);
    let cursor = names.last().unwrap().1;
    f.rejected(6, Some(&cursor), RefusalV1::Busy);
    assert!(
        f.core
            .state
            .as_ref()
            .unwrap()
            .journal_reference(ReferenceKindV1::Cursor, &cursor)
    );
    f.ack(4);
    f.collected(&first);
    let third = f.next(7, &cursor);
    third
        .reservation
        .claim_continuation_from(&second.reservation)
        .unwrap();
    third.reservation.refuse_unavailable().unwrap();
    drop(third.data);
    refused(&mut f.core, &mut f.client, 7);
    f.ack(5);
    f.collected(&second);
    drop((first, second));
    f.finish();
}

#[test]
fn journal_success_requires_exact_native_predecessor_claim() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, 0);
    let first = f.first();
    assert!(
        first
            .reservation
            .claim_continuation_from(&first.reservation)
            .is_err()
    );
    f.stage(&first, 32, true).unwrap();
    let names = f.deliver(4);
    f.release_operations(&names);
    let next = f.next(5, &names.last().unwrap().1);
    assert!(f.stage(&next, 1, false).is_err());
    assert!(f.core.is_closed());
    drop((first, next));
    f.finish();
}

#[test]
fn journal_cursor_and_claim_refuse_equal_numbered_foreign_core() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1]);
    let mut a = Fixture::new(&registry, 0);
    let mut b = Fixture::new(&registry, 1);
    let first = a.first();
    let foreign = b.first();
    a.stage(&first, 32, true).unwrap();
    b.stage(&foreign, 32, true).unwrap();
    let names = a.deliver(4);
    let foreign_names = b.deliver(4);
    a.release_operations(&names);
    a.rejected(5, Some(&foreign_names.last().unwrap().1), RefusalV1::Stale);
    let next = a.next(6, &names.last().unwrap().1);
    assert!(
        next.reservation
            .claim_continuation_from(&foreign.reservation)
            .is_err()
    );
    next.reservation
        .claim_continuation_from(&first.reservation)
        .unwrap();
    next.reservation.refuse_unavailable().unwrap();
    drop(next.data);
    refused(&mut a.core, &mut a.client, 6);
    a.core.close();
    b.core.close();
    drop((first, foreign));
    a.finish();
    b.finish();
}

#[test]
fn journal_continuation_inherits_expiry_before_and_after_native_claim() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for claim in [false, true] {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, 0);
        accept(&mut f.core, &mut f.client, 4);
        let state = f.core.state.as_mut().unwrap();
        let i = state.index(4).unwrap();
        state.requests[i].as_mut().unwrap().work_deadline = state.check().unwrap() + 5_000_000_000;
        let first = Page::new(take(&mut f.core, &mut f.intake));
        f.stage(&first, 32, true).unwrap();
        let names = f.deliver(4);
        f.release_operations(&names);
        let next = f.next(5, &names.last().unwrap().1);
        if claim {
            next.reservation
                .claim_continuation_from(&first.reservation)
                .unwrap();
        }
        // Leave room for 32 real encrypted releases, then cross the same ceiling.
        thread::sleep(next.reservation.remaining().unwrap() + Duration::from_millis(5));
        assert!(next.reservation.check_current().is_err());
        assert!(first.reservation.check_current().is_err());
        assert!(f.core.poll_once().is_err());
        drop((first, next));
        f.finish();
    }
}

#[test]
fn journal_refused_transfer_retires_parent_without_reviving_consumed_cursor() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, 0);
    let first = f.first();
    f.stage(&first, 32, true).unwrap();
    let names = f.deliver(4);
    let cursor = names.last().unwrap().1;
    f.release_operations(&names);
    f.ack(4);
    let next = f.next(5, &cursor);
    first.reservation.check_current().unwrap();
    next.reservation.refuse_unavailable().unwrap();
    drop(next.data);
    refused(&mut f.core, &mut f.client, 5);
    f.collected(&first);
    f.rejected(6, Some(&cursor), RefusalV1::Stale);
    drop(first);
    f.finish();
}

#[test]
fn journal_continuation_budget_failure_releases_neither_existing_backing_nor_cursor() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, 0);
    let first = f.first();
    f.stage(&first, 32, true).unwrap();
    let names = f.deliver(4);
    f.release_operations(&names);
    f.queue(5, Some(&names.last().unwrap().1));
    assert!(matches!(
        next_event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Accepted {
            request_number: 5,
            ..
        }
    ));
    let work = take(&mut f.core, &mut f.intake);
    let mut charges = Vec::new();
    for size in [16 * 1024, 256] {
        while let Ok(charge) = f
            .core
            .state
            .as_mut()
            .unwrap()
            .storage
            .charge_core_work_metadata(size)
        {
            charges.push(charge);
        }
    }
    assert!(!charges.is_empty());
    assert!(work.reserve_journal_resources().is_err());
    assert!(f.core.poll_once().is_err());
    f.client.close();
    assert!(f.pool.test_usage().0 >= first.data.backing_limit());
    drop((charges, first));
    f.finish();
}

#[test]
fn journal_unpublished_and_released_cursor_names_never_authorize_continuation() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, 0);
    let first = f.first();
    let cursor = first
        .reservation
        .with_reserved_references(|_, cursor| *cursor.opaque())
        .unwrap();
    f.rejected(5, Some(&cursor), RefusalV1::Stale);
    f.stage(&first, 32, true).unwrap();
    let names = f.deliver(4);
    release(&mut f.core, &mut f.client, ReferenceKindV1::Cursor, &cursor);
    f.rejected(6, Some(&cursor), RefusalV1::Stale);
    f.release_operations(&names);
    f.ack(4);
    f.collected(&first);
    drop(first);
    f.finish();
}

#[test]
fn journal_routing_is_exact_non_consuming_and_cannot_restore_a_lost_source() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1]);
    let mut a = Fixture::new(&registry, 0);
    let mut b = Fixture::new(&registry, 1);
    let first = a.first();
    let foreign = b.first();
    a.stage(&first, 32, true).unwrap();
    b.stage(&foreign, 32, true).unwrap();
    let names = a.deliver(4);
    b.deliver(4);
    a.release_operations(&names);
    a.queue(5, Some(&names.last().unwrap().1));
    assert!(matches!(
        next_event(&mut a.core, &mut a.client),
        PeerRequestEventV1::Accepted {
            request_number: 5,
            ..
        }
    ));
    let work = take(&mut a.core, &mut a.intake);
    for _ in 0..2 {
        assert_eq!(work.is_continuation_of(&first.reservation), Ok(true));
        assert_eq!(work.is_continuation_of(&foreign.reservation), Ok(false));
    }
    b.core.close();
    assert!(work.is_continuation_of(&foreign.reservation).is_err());
    assert_eq!(work.is_continuation_of(&first.reservation), Ok(true));
    a.ack(4);
    let next = Page::new(work);
    next.reservation
        .claim_continuation_from(&first.reservation)
        .unwrap();
    a.collected(&first);
    next.reservation.refuse_unavailable().unwrap();
    drop(next.data);
    refused(&mut a.core, &mut a.client, 5);
    drop((first, foreign));
    a.finish();
    b.finish();
}
