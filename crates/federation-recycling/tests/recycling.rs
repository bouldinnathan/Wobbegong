use std::cell::{Cell, RefCell};
use std::mem::size_of;

use wobbegong_federation_recycling::*;

const fn bytes(tag: u8) -> [u8; 32] {
    [tag; 32]
}

const fn class(tag: u8) -> ResourceClassId {
    ResourceClassId::new(bytes(tag))
}

const fn position(tag: u8) -> PositionId {
    PositionId::new(bytes(tag))
}

const fn owner(tag: u8) -> OwnerCommitment {
    OwnerCommitment::new(bytes(tag))
}

const fn root(tag: u8) -> StateRoot {
    StateRoot::new(bytes(tag))
}

#[derive(Default)]
struct Hooks {
    contribution_calls: Cell<usize>,
    randomness_calls: Cell<usize>,
    reject_contribution: Cell<bool>,
    reject_randomness: Cell<bool>,
    reject_transfer: Cell<bool>,
    reject_lock: Cell<bool>,
    reject_release: Cell<bool>,
    reject_successor: Cell<bool>,
    events: RefCell<Vec<&'static str>>,
    randomness_bindings: RefCell<Vec<RandomnessBinding>>,
    successor_transitions: RefCell<Vec<SuccessorTransition>>,
}

impl VerificationHooks for Hooks {
    fn verify_contribution(&self, _contribution: &ContributionBinding) -> bool {
        self.events.borrow_mut().push("contribution");
        self.contribution_calls
            .set(self.contribution_calls.get() + 1);
        !self.reject_contribution.get()
    }

    fn verify_transfer(&self, _transfer: &TaxedTransfer, _input: PositionView) -> bool {
        self.events.borrow_mut().push("transfer");
        !self.reject_transfer.get()
    }

    fn verify_lock(&self, _request: &LockPosition, _position: PositionView) -> bool {
        self.events.borrow_mut().push("lock");
        !self.reject_lock.get()
    }

    fn verify_release(
        &self,
        _request: &ReleasePosition,
        _lock_request: &LockPosition,
        _lock: LockReceipt,
    ) -> bool {
        self.events.borrow_mut().push("release");
        !self.reject_release.get()
    }

    fn verify_randomness(
        &self,
        _randomness: &PublicRandomness,
        binding: &RandomnessBinding,
    ) -> bool {
        self.events.borrow_mut().push("randomness");
        self.randomness_calls.set(self.randomness_calls.get() + 1);
        self.randomness_bindings.borrow_mut().push(binding.clone());
        !self.reject_randomness.get()
    }

    fn verify_successor(&self, transition: &SuccessorTransition) -> bool {
        self.events.borrow_mut().push("successor");
        self.successor_transitions
            .borrow_mut()
            .push(transition.clone());
        !self.reject_successor.get()
    }
}

fn config(classes: &[(u8, Units, u16, Units)]) -> LedgerConfig {
    LedgerConfig {
        classes: classes
            .iter()
            .map(|(tag, supply, tax, epoch_cap)| ClassGenesis {
                resource_class: class(*tag),
                fixed_supply: *supply,
                transfer_tax_bps: *tax,
                max_reclaimed_units_per_epoch: *epoch_cap,
            })
            .collect(),
        limits: Limits::default(),
    }
}

fn ledger(supply: Units, tax_bps: u16, epoch_cap: Units) -> RecyclingLedger {
    RecyclingLedger::new(config(&[(1, supply, tax_bps, epoch_cap)]), root(1)).unwrap()
}

fn randomness(tag: u8, epoch: u64, words: Vec<u64>) -> PublicRandomness {
    PublicRandomness {
        randomness_id: RandomnessId::new(bytes(tag)),
        reclamation_epoch: epoch,
        words,
        evidence: vec![tag],
    }
}

fn reward_request(
    ledger: &RecyclingLedger,
    tag: u8,
    units: Units,
    output: u8,
    beneficiary: u8,
    beacon: Option<PublicRandomness>,
    next_root: u8,
) -> ContributionReward {
    ContributionReward {
        source_id: ContributionSourceId::new(bytes(tag)),
        compensation_source_id: CompensationSourceId::new(bytes(tag)),
        resource_class: class(1),
        units,
        output_position_id: position(output),
        beneficiary: owner(beneficiary),
        authorization_commitment: ContributionAuthorizationCommitment::new(bytes(tag)),
        verification_evidence: vec![tag],
        randomness: beacon,
        expected_state: ledger.state_point(),
        next_state_root: root(next_root),
    }
}

fn pay_from_pool(
    ledger: &mut RecyclingLedger,
    hooks: &Hooks,
    tag: u8,
    units: Units,
    output: u8,
    beneficiary: u8,
    next_root: u8,
) -> RewardReceipt {
    let request = reward_request(ledger, tag, units, output, beneficiary, None, next_root);
    ledger.reward_contribution(request, hooks).unwrap()
}

fn assert_supply(ledger: &RecyclingLedger, resource_class: ResourceClassId) {
    let snapshot = ledger.class_snapshot(resource_class).unwrap();
    assert_eq!(
        snapshot.pool_units + snapshot.positioned_units,
        snapshot.fixed_supply
    );
}

#[test]
fn genesis_and_transitions_conserve_each_resource_class_independently() {
    let hooks = Hooks::default();
    let mut ledger =
        RecyclingLedger::new(config(&[(1, 100, 100, 20), (2, 50, 200, 10)]), root(1)).unwrap();
    let first = reward_request(&ledger, 10, 40, 10, 10, None, 2);
    ledger.reward_contribution(first, &hooks).unwrap();
    let second = ContributionReward {
        source_id: ContributionSourceId::new(bytes(11)),
        compensation_source_id: CompensationSourceId::new(bytes(11)),
        resource_class: class(2),
        units: 20,
        output_position_id: position(11),
        beneficiary: owner(11),
        authorization_commitment: ContributionAuthorizationCommitment::new(bytes(11)),
        verification_evidence: vec![11],
        randomness: None,
        expected_state: ledger.state_point(),
        next_state_root: root(3),
    };
    ledger.reward_contribution(second, &hooks).unwrap();

    assert_supply(&ledger, class(1));
    assert_supply(&ledger, class(2));
    assert_eq!(ledger.class_snapshot(class(1)).unwrap().pool_units, 60);
    assert_eq!(ledger.class_snapshot(class(2)).unwrap().pool_units, 30);

    let before = ledger.state_point();
    let cross = TaxedTransfer {
        transfer_id: TransferId::new(bytes(20)),
        purpose: TransferPurpose::Ordinary,
        resource_class: class(1),
        input_position_id: position(11),
        output_position_id: position(12),
        beneficiary: owner(12),
        gross_units: 2,
        authorization_evidence: vec![],
        expected_state: before,
        next_state_root: root(4),
    };
    assert_eq!(
        ledger.taxed_transfer(cross, &hooks),
        Err(RecyclingError::CrossResourceOperation)
    );
    assert_eq!(ledger.state_point(), before);
}

#[test]
fn pool_is_drained_before_reclamation_and_earner_is_not_excluded() {
    let hooks = Hooks::default();
    let mut ledger = ledger(100, 100, 20);
    pay_from_pool(&mut ledger, &hooks, 10, 70, 10, 10, 2);
    pay_from_pool(&mut ledger, &hooks, 11, 20, 11, 11, 3);
    let request = reward_request(
        &ledger,
        12,
        15,
        12,
        10,
        Some(randomness(50, 1, vec![u64::MAX; 8])),
        4,
    );
    let receipt = ledger.reward_contribution(request, &hooks).unwrap();
    assert_eq!(receipt.pool_units, 10);
    assert_eq!(receipt.reclaimed_units, 5);
    assert_supply(&ledger, class(1));

    let bindings = hooks.randomness_bindings.borrow();
    let binding = bindings.last().unwrap();
    assert_eq!(binding.reward_units, 15);
    assert_eq!(binding.pool_units, 10);
    assert_eq!(binding.shortage_units, 5);
    assert_eq!(binding.beneficiary, owner(10));
    assert!(
        binding
            .candidates
            .iter()
            .any(|item| item.owner == owner(10))
    );
}

#[test]
fn terminal_locks_are_excluded_then_expire_atomically() {
    let hooks = Hooks::default();
    let mut ledger = ledger(2, 100, 2);
    pay_from_pool(&mut ledger, &hooks, 10, 1, 10, 10, 2);
    pay_from_pool(&mut ledger, &hooks, 11, 1, 11, 11, 3);
    let lock = LockPosition {
        lock_id: LockId::new(bytes(30)),
        obligation_id: ObligationId::new(bytes(30)),
        purpose_commitment: ObligationPurposeCommitment::new(bytes(30)),
        terminal_epoch: 2,
        resource_class: class(1),
        position_id: position(10),
        units: 1,
        authorization_evidence: vec![1],
        expected_state: ledger.state_point(),
        next_state_root: root(4),
    };
    ledger.lock_position(lock, &hooks).unwrap();

    let epoch_one = reward_request(
        &ledger,
        12,
        1,
        12,
        12,
        Some(randomness(40, 1, vec![u64::MAX])),
        5,
    );
    let first = ledger.reward_contribution(epoch_one, &hooks).unwrap();
    assert_eq!(first.reclaimed[0].former_owner, owner(11));
    assert_eq!(ledger.class_snapshot(class(1)).unwrap().locked_units, 1);

    let epoch_two = reward_request(&ledger, 13, 1, 13, 13, Some(randomness(41, 2, vec![0])), 6);
    let second = ledger.reward_contribution(epoch_two, &hooks).unwrap();
    assert_eq!(second.reclaimed[0].former_owner, owner(10));
    assert!(ledger.position(class(1), position(10)).is_none());
    assert_eq!(ledger.class_snapshot(class(1)).unwrap().locked_units, 0);
    // Fully reclaiming the just-expired position removes its live-state record.
    assert_eq!(ledger.retained_state_usage().records, 18);
    assert_supply(&ledger, class(1));
}

#[test]
fn failed_rejection_sampling_is_atomic_and_does_not_consume_ids() {
    let hooks = Hooks::default();
    let mut ledger = ledger(3, 100, 3);
    pay_from_pool(&mut ledger, &hooks, 10, 1, 10, 10, 2);
    pay_from_pool(&mut ledger, &hooks, 11, 2, 11, 11, 3);
    ledger
        .lock_position(
            LockPosition {
                lock_id: LockId::new(bytes(30)),
                obligation_id: ObligationId::new(bytes(30)),
                purpose_commitment: ObligationPurposeCommitment::new(bytes(30)),
                terminal_epoch: 1,
                resource_class: class(1),
                position_id: position(10),
                units: 1,
                authorization_evidence: vec![],
                expected_state: ledger.state_point(),
                next_state_root: root(4),
            },
            &hooks,
        )
        .unwrap();
    let before_state = ledger.state_point();
    let before_snapshot = ledger.class_snapshot(class(1)).unwrap();
    let before_usage = ledger.retained_state_usage();
    let randomness_calls = hooks.randomness_calls.get();
    let contribution_calls = hooks.contribution_calls.get();
    // For upper=3, word zero is rejected and no second word exists.
    let failed = reward_request(&ledger, 12, 1, 12, 12, Some(randomness(40, 1, vec![0])), 5);
    assert_eq!(
        ledger.reward_contribution(failed, &hooks),
        Err(RecyclingError::InsufficientRandomness)
    );
    assert_eq!(ledger.state_point(), before_state);
    assert_eq!(ledger.class_snapshot(class(1)).unwrap(), before_snapshot);
    assert_eq!(ledger.retained_state_usage(), before_usage);
    assert_eq!(hooks.randomness_calls.get(), randomness_calls);
    assert_eq!(hooks.contribution_calls.get(), contribution_calls);

    // The malformed stream failed before beacon authentication, so its
    // provisional identifiers remain unused; word 3 maps to rank 0.
    let retry = reward_request(&ledger, 12, 1, 12, 12, Some(randomness(40, 1, vec![3])), 5);
    let receipt = ledger.reward_contribution(retry, &hooks).unwrap();
    assert_eq!(receipt.reclaimed[0].former_owner, owner(10));
    assert_eq!(ledger.class_snapshot(class(1)).unwrap().locked_units, 0);
}

#[test]
fn source_and_randomness_replay_are_deterministic_and_one_use() {
    let hooks = Hooks::default();
    let mut ledger = ledger(2, 100, 2);
    pay_from_pool(&mut ledger, &hooks, 10, 2, 10, 10, 2);
    let request = reward_request(&ledger, 11, 1, 11, 11, Some(randomness(40, 1, vec![0])), 3);
    let receipt = ledger.reward_contribution(request.clone(), &hooks).unwrap();
    assert_eq!(
        ledger.reward_contribution(request.clone(), &hooks),
        Ok(receipt)
    );
    let mut conflict = request;
    conflict.units = 2;
    assert_eq!(
        ledger.reward_contribution(conflict, &hooks),
        Err(RecyclingError::RewardSourceConflict)
    );

    let reused_randomness =
        reward_request(&ledger, 12, 1, 12, 12, Some(randomness(40, 1, vec![0])), 4);
    assert_eq!(
        ledger.reward_contribution(reused_randomness, &hooks),
        Err(RecyclingError::RandomnessAlreadyUsed)
    );
}

#[test]
fn ceiling_tax_cannot_be_reduced_by_splitting_and_zero_net_fails() {
    let hooks = Hooks::default();
    let mut whole = ledger(300, 100, 20);
    pay_from_pool(&mut whole, &hooks, 10, 300, 10, 10, 2);
    let whole_transfer = TaxedTransfer {
        transfer_id: TransferId::new(bytes(20)),
        purpose: TransferPurpose::Ordinary,
        resource_class: class(1),
        input_position_id: position(10),
        output_position_id: position(20),
        beneficiary: owner(20),
        gross_units: 100,
        authorization_evidence: vec![],
        expected_state: whole.state_point(),
        next_state_root: root(3),
    };
    assert_eq!(
        whole
            .taxed_transfer(whole_transfer, &hooks)
            .unwrap()
            .tax_units,
        1
    );

    let mut split = ledger(300, 100, 20);
    pay_from_pool(&mut split, &hooks, 10, 300, 10, 10, 2);
    for (transfer_tag, output_tag, next_root) in [(20, 20, 3), (21, 21, 4)] {
        let request = TaxedTransfer {
            transfer_id: TransferId::new(bytes(transfer_tag)),
            purpose: TransferPurpose::Ordinary,
            resource_class: class(1),
            input_position_id: position(10),
            output_position_id: position(output_tag),
            beneficiary: owner(output_tag),
            gross_units: 50,
            authorization_evidence: vec![],
            expected_state: split.state_point(),
            next_state_root: root(next_root),
        };
        assert_eq!(split.taxed_transfer(request, &hooks).unwrap().tax_units, 1);
    }
    assert_eq!(whole.class_snapshot(class(1)).unwrap().pool_units, 1);
    assert_eq!(split.class_snapshot(class(1)).unwrap().pool_units, 2);

    let before = whole.state_point();
    let zero_net = TaxedTransfer {
        transfer_id: TransferId::new(bytes(22)),
        purpose: TransferPurpose::Ordinary,
        resource_class: class(1),
        input_position_id: position(10),
        output_position_id: position(22),
        beneficiary: owner(22),
        gross_units: 1,
        authorization_evidence: vec![],
        expected_state: before,
        next_state_root: root(4),
    };
    assert_eq!(
        whole.taxed_transfer(zero_net, &hooks),
        Err(RecyclingError::ZeroNetTransfer)
    );
    assert_eq!(whole.state_point(), before);
}

#[test]
fn epoch_cap_and_dual_compensation_fail_closed() {
    let hooks = Hooks::default();
    let mut ledger = ledger(3, 100, 1);
    pay_from_pool(&mut ledger, &hooks, 10, 3, 10, 10, 2);
    let first = reward_request(&ledger, 11, 1, 11, 11, Some(randomness(40, 1, vec![3])), 3);
    ledger.reward_contribution(first, &hooks).unwrap();
    let before = ledger.state_point();
    let capped = reward_request(&ledger, 12, 1, 12, 12, Some(randomness(41, 1, vec![0])), 4);
    assert_eq!(
        ledger.reward_contribution(capped, &hooks),
        Err(RecyclingError::ReclamationEpochLimit)
    );
    assert_eq!(ledger.state_point(), before);

    let direct_source = CompensationSourceId::new(bytes(50));
    let direct = TaxedTransfer {
        transfer_id: TransferId::new(bytes(20)),
        purpose: TransferPurpose::DirectService(direct_source),
        resource_class: class(1),
        input_position_id: position(10),
        output_position_id: position(20),
        beneficiary: owner(20),
        gross_units: 2,
        authorization_evidence: vec![],
        expected_state: ledger.state_point(),
        next_state_root: root(5),
    };
    ledger.taxed_transfer(direct, &hooks).unwrap();
    let mut duplicate = reward_request(&ledger, 13, 1, 13, 13, None, 6);
    duplicate.compensation_source_id = direct_source;
    assert_eq!(
        ledger.reward_contribution(duplicate, &hooks),
        Err(RecyclingError::CompensationAlreadyUsed)
    );
}

#[test]
fn retained_caps_fail_before_verification_and_consumed_ids_stay_tombstoned() {
    let hooks = Hooks::default();
    let mut tiny_config = config(&[(1, 10, 100, 2)]);
    tiny_config.limits.max_retained_records = 3;
    let mut tiny = RecyclingLedger::new(tiny_config, root(1)).unwrap();
    let blocked = reward_request(&tiny, 10, 1, 10, 10, None, 2);
    assert_eq!(
        tiny.reward_contribution(blocked, &hooks),
        Err(RecyclingError::RetainedStateLimit)
    );
    assert_eq!(hooks.contribution_calls.get(), 0);
    assert_eq!(tiny.state_point().revision, 0);

    let hooks = Hooks::default();
    let mut ledger = ledger(10, 100, 2);
    pay_from_pool(&mut ledger, &hooks, 10, 10, 10, 10, 2);
    ledger
        .taxed_transfer(
            TaxedTransfer {
                transfer_id: TransferId::new(bytes(20)),
                purpose: TransferPurpose::Ordinary,
                resource_class: class(1),
                input_position_id: position(10),
                output_position_id: position(20),
                beneficiary: owner(20),
                gross_units: 10,
                authorization_evidence: vec![],
                expected_state: ledger.state_point(),
                next_state_root: root(3),
            },
            &hooks,
        )
        .unwrap();
    assert!(ledger.position(class(1), position(10)).is_none());
    let reuse = reward_request(&ledger, 11, 1, 10, 11, None, 4);
    assert_eq!(
        ledger.reward_contribution(reuse, &hooks),
        Err(RecyclingError::OutputPositionAlreadyExists)
    );
}

#[test]
fn net_zero_recycling_remains_live_at_the_position_cap() {
    let hooks = Hooks::default();
    let mut bounded = config(&[(1, 1, 100, 1)]);
    bounded.limits.max_positions = 1;
    let mut ledger = RecyclingLedger::new(bounded, root(1)).unwrap();
    pay_from_pool(&mut ledger, &hooks, 10, 1, 10, 10, 2);
    let replacement = reward_request(&ledger, 11, 1, 11, 11, Some(randomness(40, 1, vec![0])), 3);
    ledger.reward_contribution(replacement, &hooks).unwrap();
    assert!(ledger.position(class(1), position(10)).is_none());
    assert_eq!(ledger.position(class(1), position(11)).unwrap().units, 1);
    assert_supply(&ledger, class(1));
}

#[test]
fn successor_gate_rejects_reward_and_transfer_without_mutation() {
    let hooks = Hooks::default();
    let mut ledger = ledger(10, 100, 2);
    let reward = reward_request(&ledger, 10, 10, 10, 10, None, 2);
    hooks.reject_successor.set(true);
    assert_eq!(
        ledger.reward_contribution(reward.clone(), &hooks),
        Err(RecyclingError::VerificationFailed("successor"))
    );
    assert_eq!(ledger.state_point().revision, 0);
    hooks.reject_successor.set(false);
    ledger.reward_contribution(reward, &hooks).unwrap();

    let transfer = TaxedTransfer {
        transfer_id: TransferId::new(bytes(20)),
        purpose: TransferPurpose::Ordinary,
        resource_class: class(1),
        input_position_id: position(10),
        output_position_id: position(20),
        beneficiary: owner(20),
        gross_units: 2,
        authorization_evidence: vec![],
        expected_state: ledger.state_point(),
        next_state_root: root(3),
    };
    let before = ledger.state_point();
    hooks.reject_successor.set(true);
    assert_eq!(
        ledger.taxed_transfer(transfer.clone(), &hooks),
        Err(RecyclingError::VerificationFailed("successor"))
    );
    assert_eq!(ledger.state_point(), before);
    assert!(ledger.position(class(1), position(20)).is_none());
    hooks.reject_successor.set(false);
    ledger.taxed_transfer(transfer, &hooks).unwrap();

    let transitions = hooks.successor_transitions.borrow();
    assert!(
        transitions
            .iter()
            .any(|item| matches!(item, SuccessorTransition::Reward { .. }))
    );
    assert!(
        transitions
            .iter()
            .any(|item| matches!(item, SuccessorTransition::Transfer { .. }))
    );
}

#[test]
fn successor_gate_covers_lock_release_and_exact_release_retry() {
    let hooks = Hooks::default();
    let mut ledger = ledger(10, 100, 2);
    pay_from_pool(&mut ledger, &hooks, 10, 10, 10, 10, 2);
    let lock = LockPosition {
        lock_id: LockId::new(bytes(30)),
        obligation_id: ObligationId::new(bytes(30)),
        purpose_commitment: ObligationPurposeCommitment::new(bytes(30)),
        terminal_epoch: 2,
        resource_class: class(1),
        position_id: position(10),
        units: 2,
        authorization_evidence: vec![],
        expected_state: ledger.state_point(),
        next_state_root: root(3),
    };
    let before = ledger.state_point();
    hooks.reject_successor.set(true);
    assert_eq!(
        ledger.lock_position(lock.clone(), &hooks),
        Err(RecyclingError::VerificationFailed("successor"))
    );
    assert_eq!(ledger.state_point(), before);
    assert_eq!(
        ledger
            .position(class(1), position(10))
            .unwrap()
            .locked_units,
        0
    );
    hooks.reject_successor.set(false);
    ledger.lock_position(lock, &hooks).unwrap();

    let release = ReleasePosition {
        release_id: ReleaseId::new(bytes(40)),
        lock_id: LockId::new(bytes(30)),
        authorization_evidence: vec![],
        expected_state: ledger.state_point(),
        next_state_root: root(4),
    };
    let before = ledger.state_point();
    hooks.reject_successor.set(true);
    assert_eq!(
        ledger.release_position(release.clone(), &hooks),
        Err(RecyclingError::VerificationFailed("successor"))
    );
    assert_eq!(ledger.state_point(), before);
    assert_eq!(
        ledger
            .position(class(1), position(10))
            .unwrap()
            .locked_units,
        2
    );
    hooks.reject_successor.set(false);
    let receipt = ledger.release_position(release.clone(), &hooks).unwrap();
    let calls = hooks.successor_transitions.borrow().len();
    hooks.reject_successor.set(true);
    assert_eq!(ledger.release_position(release, &hooks), Ok(receipt));
    assert_eq!(hooks.successor_transitions.borrow().len(), calls);

    let transitions = hooks.successor_transitions.borrow();
    assert!(
        transitions
            .iter()
            .any(|item| matches!(item, SuccessorTransition::Lock { .. }))
    );
    assert!(
        transitions
            .iter()
            .any(|item| matches!(item, SuccessorTransition::Release { .. }))
    );
}

#[test]
fn reward_hook_rejections_are_atomic_and_randomness_is_last() {
    let hooks = Hooks::default();
    let mut ledger = ledger(1, 100, 1);
    pay_from_pool(&mut ledger, &hooks, 10, 1, 10, 10, 2);
    hooks.events.borrow_mut().clear();
    let request = reward_request(&ledger, 11, 1, 11, 11, Some(randomness(40, 1, vec![0])), 3);
    let state = ledger.state_point();
    let snapshot = ledger.class_snapshot(class(1)).unwrap();
    let usage = ledger.retained_state_usage();

    hooks.reject_contribution.set(true);
    assert_eq!(
        ledger.reward_contribution(request.clone(), &hooks),
        Err(RecyclingError::VerificationFailed("contribution"))
    );
    assert_eq!(&*hooks.events.borrow(), &["contribution"]);
    assert_eq!(ledger.state_point(), state);
    assert_eq!(ledger.class_snapshot(class(1)).unwrap(), snapshot);
    assert_eq!(ledger.retained_state_usage(), usage);

    hooks.reject_contribution.set(false);
    hooks.reject_successor.set(true);
    hooks.events.borrow_mut().clear();
    assert_eq!(
        ledger.reward_contribution(request.clone(), &hooks),
        Err(RecyclingError::VerificationFailed("successor"))
    );
    assert_eq!(&*hooks.events.borrow(), &["contribution", "successor"]);
    assert_eq!(ledger.state_point(), state);

    hooks.reject_successor.set(false);
    hooks.reject_randomness.set(true);
    hooks.events.borrow_mut().clear();
    assert_eq!(
        ledger.reward_contribution(request.clone(), &hooks),
        Err(RecyclingError::VerificationFailed("randomness"))
    );
    assert_eq!(
        &*hooks.events.borrow(),
        &["contribution", "successor", "randomness"]
    );
    assert_eq!(ledger.state_point(), state);
    assert_eq!(ledger.class_snapshot(class(1)).unwrap(), snapshot);
    assert_eq!(ledger.retained_state_usage(), usage);

    hooks.reject_randomness.set(false);
    hooks.events.borrow_mut().clear();
    ledger.reward_contribution(request, &hooks).unwrap();
    assert_eq!(
        &*hooks.events.borrow(),
        &["contribution", "successor", "randomness"]
    );
}

#[test]
fn transfer_authorization_rejection_exact_retry_and_conflict_are_atomic() {
    let hooks = Hooks::default();
    let mut ledger = ledger(10, 100, 2);
    pay_from_pool(&mut ledger, &hooks, 10, 10, 10, 10, 2);
    let request = TaxedTransfer {
        transfer_id: TransferId::new(bytes(20)),
        purpose: TransferPurpose::Ordinary,
        resource_class: class(1),
        input_position_id: position(10),
        output_position_id: position(20),
        beneficiary: owner(20),
        gross_units: 2,
        authorization_evidence: vec![20],
        expected_state: ledger.state_point(),
        next_state_root: root(3),
    };
    let state = ledger.state_point();
    let snapshot = ledger.class_snapshot(class(1)).unwrap();
    hooks.reject_transfer.set(true);
    assert_eq!(
        ledger.taxed_transfer(request.clone(), &hooks),
        Err(RecyclingError::VerificationFailed("transfer"))
    );
    assert_eq!(ledger.state_point(), state);
    assert_eq!(ledger.class_snapshot(class(1)).unwrap(), snapshot);
    assert!(ledger.position(class(1), position(20)).is_none());

    hooks.reject_transfer.set(false);
    let receipt = ledger.taxed_transfer(request.clone(), &hooks).unwrap();
    hooks.events.borrow_mut().clear();
    hooks.reject_transfer.set(true);
    assert_eq!(ledger.taxed_transfer(request.clone(), &hooks), Ok(receipt));
    assert!(hooks.events.borrow().is_empty());

    let mut conflict = request;
    conflict.gross_units = 3;
    assert_eq!(
        ledger.taxed_transfer(conflict, &hooks),
        Err(RecyclingError::TransferIdConflict)
    );
    assert!(hooks.events.borrow().is_empty());
}

#[test]
fn lock_and_release_authorization_rejection_retry_and_conflict_are_atomic() {
    let hooks = Hooks::default();
    let mut ledger = ledger(10, 100, 2);
    pay_from_pool(&mut ledger, &hooks, 10, 10, 10, 10, 2);
    let lock = LockPosition {
        lock_id: LockId::new(bytes(30)),
        obligation_id: ObligationId::new(bytes(30)),
        purpose_commitment: ObligationPurposeCommitment::new(bytes(30)),
        terminal_epoch: 2,
        resource_class: class(1),
        position_id: position(10),
        units: 2,
        authorization_evidence: vec![30],
        expected_state: ledger.state_point(),
        next_state_root: root(3),
    };
    let state = ledger.state_point();
    hooks.reject_lock.set(true);
    assert_eq!(
        ledger.lock_position(lock.clone(), &hooks),
        Err(RecyclingError::VerificationFailed("lock"))
    );
    assert_eq!(ledger.state_point(), state);
    assert_eq!(
        ledger
            .position(class(1), position(10))
            .unwrap()
            .locked_units,
        0
    );
    hooks.reject_lock.set(false);
    let lock_receipt = ledger.lock_position(lock.clone(), &hooks).unwrap();
    hooks.events.borrow_mut().clear();
    hooks.reject_lock.set(true);
    assert_eq!(ledger.lock_position(lock.clone(), &hooks), Ok(lock_receipt));
    assert!(hooks.events.borrow().is_empty());
    let mut lock_conflict = lock;
    lock_conflict.units = 3;
    assert_eq!(
        ledger.lock_position(lock_conflict, &hooks),
        Err(RecyclingError::LockIdConflict)
    );

    let release = ReleasePosition {
        release_id: ReleaseId::new(bytes(40)),
        lock_id: LockId::new(bytes(30)),
        authorization_evidence: vec![40],
        expected_state: ledger.state_point(),
        next_state_root: root(4),
    };
    let state = ledger.state_point();
    hooks.reject_release.set(true);
    assert_eq!(
        ledger.release_position(release.clone(), &hooks),
        Err(RecyclingError::VerificationFailed("release"))
    );
    assert_eq!(ledger.state_point(), state);
    assert_eq!(
        ledger
            .position(class(1), position(10))
            .unwrap()
            .locked_units,
        2
    );
    hooks.reject_release.set(false);
    let release_receipt = ledger.release_position(release.clone(), &hooks).unwrap();
    hooks.events.borrow_mut().clear();
    hooks.reject_release.set(true);
    assert_eq!(
        ledger.release_position(release.clone(), &hooks),
        Ok(release_receipt)
    );
    assert!(hooks.events.borrow().is_empty());
    let mut release_conflict = release;
    release_conflict.authorization_evidence.push(1);
    assert_eq!(
        ledger.release_position(release_conflict, &hooks),
        Err(RecyclingError::ReleaseIdConflict)
    );
}

#[test]
fn reclamation_epoch_regression_fails_before_hooks_without_mutation() {
    let hooks = Hooks::default();
    let mut ledger = ledger(2, 100, 2);
    pay_from_pool(&mut ledger, &hooks, 10, 2, 10, 10, 2);
    let epoch_two = reward_request(&ledger, 11, 1, 11, 11, Some(randomness(40, 2, vec![0])), 3);
    ledger.reward_contribution(epoch_two, &hooks).unwrap();
    hooks.events.borrow_mut().clear();
    let state = ledger.state_point();
    let snapshot = ledger.class_snapshot(class(1)).unwrap();
    let regressed = reward_request(&ledger, 12, 1, 12, 12, Some(randomness(41, 1, vec![0])), 4);
    assert_eq!(
        ledger.reward_contribution(regressed, &hooks),
        Err(RecyclingError::ReclamationEpochRegressed)
    );
    assert_eq!(ledger.state_point(), state);
    assert_eq!(ledger.class_snapshot(class(1)).unwrap(), snapshot);
    assert!(hooks.events.borrow().is_empty());
}

#[test]
fn position_tombstones_are_global_across_resource_classes() {
    let hooks = Hooks::default();
    let mut ledger =
        RecyclingLedger::new(config(&[(1, 2, 100, 1), (2, 2, 100, 1)]), root(1)).unwrap();
    pay_from_pool(&mut ledger, &hooks, 10, 2, 10, 10, 2);
    ledger
        .taxed_transfer(
            TaxedTransfer {
                transfer_id: TransferId::new(bytes(20)),
                purpose: TransferPurpose::Ordinary,
                resource_class: class(1),
                input_position_id: position(10),
                output_position_id: position(20),
                beneficiary: owner(20),
                gross_units: 2,
                authorization_evidence: vec![],
                expected_state: ledger.state_point(),
                next_state_root: root(3),
            },
            &hooks,
        )
        .unwrap();
    assert!(ledger.position(class(1), position(10)).is_none());
    let class_two_reward = ContributionReward {
        source_id: ContributionSourceId::new(bytes(30)),
        compensation_source_id: CompensationSourceId::new(bytes(30)),
        resource_class: class(2),
        units: 1,
        output_position_id: position(10),
        beneficiary: owner(30),
        authorization_commitment: ContributionAuthorizationCommitment::new(bytes(30)),
        verification_evidence: vec![],
        randomness: None,
        expected_state: ledger.state_point(),
        next_state_root: root(4),
    };
    let state = ledger.state_point();
    assert_eq!(
        ledger.reward_contribution(class_two_reward, &hooks),
        Err(RecyclingError::OutputPositionAlreadyExists)
    );
    assert_eq!(ledger.state_point(), state);
    assert_eq!(ledger.class_snapshot(class(2)).unwrap().pool_units, 2);
}

#[test]
fn compensation_sources_cannot_cross_reward_and_direct_transfer_paths() {
    let hooks = Hooks::default();
    let mut ledger = ledger(10, 100, 2);
    pay_from_pool(&mut ledger, &hooks, 10, 10, 10, 10, 2);
    let reward_source = CompensationSourceId::new(bytes(10));
    let reverse = TaxedTransfer {
        transfer_id: TransferId::new(bytes(20)),
        purpose: TransferPurpose::DirectService(reward_source),
        resource_class: class(1),
        input_position_id: position(10),
        output_position_id: position(20),
        beneficiary: owner(20),
        gross_units: 2,
        authorization_evidence: vec![],
        expected_state: ledger.state_point(),
        next_state_root: root(3),
    };
    assert_eq!(
        ledger.taxed_transfer(reverse, &hooks),
        Err(RecyclingError::CompensationAlreadyUsed)
    );

    let direct_source = CompensationSourceId::new(bytes(50));
    let direct = TaxedTransfer {
        transfer_id: TransferId::new(bytes(21)),
        purpose: TransferPurpose::DirectService(direct_source),
        resource_class: class(1),
        input_position_id: position(10),
        output_position_id: position(21),
        beneficiary: owner(21),
        gross_units: 2,
        authorization_evidence: vec![],
        expected_state: ledger.state_point(),
        next_state_root: root(4),
    };
    ledger.taxed_transfer(direct, &hooks).unwrap();
    let mut duplicate = reward_request(&ledger, 30, 1, 30, 30, None, 5);
    duplicate.compensation_source_id = direct_source;
    let state = ledger.state_point();
    assert_eq!(
        ledger.reward_contribution(duplicate, &hooks),
        Err(RecyclingError::CompensationAlreadyUsed)
    );
    assert_eq!(ledger.state_point(), state);
}

#[test]
fn retained_variable_bytes_accept_exact_boundary_and_preserve_retry() {
    let hooks = Hooks::default();
    let random_reward_bytes = 1 + 1 + size_of::<u64>() + size_of::<ReclaimedPortion>();
    let exact_limit = 1 + random_reward_bytes;
    let mut bounded = config(&[(1, 1, 100, 1)]);
    bounded.limits.max_retained_variable_bytes = u64::try_from(exact_limit).unwrap();
    let mut ledger = RecyclingLedger::new(bounded, root(1)).unwrap();
    pay_from_pool(&mut ledger, &hooks, 10, 1, 10, 10, 2);
    let request = reward_request(&ledger, 11, 1, 11, 11, Some(randomness(40, 1, vec![0])), 3);
    let receipt = ledger.reward_contribution(request.clone(), &hooks).unwrap();
    assert_eq!(
        ledger.retained_state_usage().variable_bytes,
        u64::try_from(exact_limit).unwrap()
    );

    let calls = hooks.contribution_calls.get();
    assert_eq!(ledger.reward_contribution(request, &hooks), Ok(receipt));
    assert_eq!(hooks.contribution_calls.get(), calls);
    let over_limit = reward_request(&ledger, 12, 1, 12, 12, Some(randomness(41, 2, vec![0])), 4);
    assert_eq!(
        ledger.reward_contribution(over_limit, &hooks),
        Err(RecyclingError::RetainedStateLimit)
    );
    assert_eq!(hooks.contribution_calls.get(), calls);
}

#[test]
fn deterministic_multi_draw_matches_unit_model_and_conserves_supply() {
    let hooks = Hooks::default();
    let mut ledger = ledger(12, 100, 12);
    pay_from_pool(&mut ledger, &hooks, 20, 3, 10, 10, 2);
    pay_from_pool(&mut ledger, &hooks, 21, 4, 11, 11, 3);
    pay_from_pool(&mut ledger, &hooks, 22, 5, 12, 12, 4);
    let request = reward_request(
        &ledger,
        23,
        4,
        13,
        13,
        Some(randomness(40, 1, vec![12, 12, 18, 12])),
        5,
    );
    let receipt = ledger.reward_contribution(request, &hooks).unwrap();
    assert_eq!(
        receipt.reclaimed,
        vec![
            ReclaimedPortion {
                position_id: position(10),
                former_owner: owner(10),
                units: 2,
            },
            ReclaimedPortion {
                position_id: position(11),
                former_owner: owner(11),
                units: 1,
            },
            ReclaimedPortion {
                position_id: position(12),
                former_owner: owner(12),
                units: 1,
            },
        ]
    );
    assert_eq!(ledger.position(class(1), position(10)).unwrap().units, 1);
    assert_eq!(ledger.position(class(1), position(11)).unwrap().units, 3);
    assert_eq!(ledger.position(class(1), position(12)).unwrap().units, 4);
    assert_eq!(ledger.position(class(1), position(13)).unwrap().units, 4);
    assert_supply(&ledger, class(1));
}
