//! Opt-in native custody opening of synthetic same-library sealed packages.
//! This is not native export, filesystem, file-worker, network or sender-auth evidence.

use super::*;
use crate::integration_evidence::{
    EncodedEncryptedFilePackageV1, MAX_FILE_PACKAGE_BYTES_V1, NativeFilePackageOpenRequestV1,
    OpenedEncryptedFilePackageV1, seal_encrypted_file_package_for_evidence_v1,
};

const READY: &str = "native-file-package.ready";

#[cfg(feature = "native-linux-file-io-evidence")]
#[path = "native_file_package_io_tests.rs"]
mod physical_tests;

struct PackageCase {
    base: ReceivedCase,
    dm: Packet,
}

impl PackageCase {
    async fn new(root: &Path, id: u16, kind: Kind) -> Self {
        let base = Box::pin(ReceivedCase::new(root, id, kind)).await;
        // Both the genuine signed ACK and this later DM remain unapplied at the
        // receiver until their opened candidates cross the normal receive API.
        let dm = base.fixture.send(173, false).await;
        Self { base, dm }
    }

    fn package(&self, source: Source) -> EncodedEncryptedFilePackageV1 {
        let (submission, route) = match source {
            Source::Dm => (&self.dm.submission, &self.dm.route),
            Source::Ack => (
                self.base.ack.queued.submission(),
                &self.base.ack.input.route,
            ),
        };
        checked(seal_encrypted_file_package_for_evidence_v1(
            std::slice::from_ref(submission),
            route,
            checked(ExpiryBucket::new(800)),
        ))
    }

    fn route(&self, source: Source) -> &RecipientRoute {
        match source {
            Source::Dm => &self.dm.route,
            Source::Ack => &self.base.ack.input.route,
        }
    }

    fn expected(&self, source: Source) -> &SealedSubmission {
        match source {
            Source::Dm => &self.dm.submission,
            Source::Ack => self.base.ack.queued.submission(),
        }
    }
}

#[derive(Clone, Copy)]
enum Source {
    Dm,
    Ack,
}

enum Snapshot {
    Dm(Box<Stored>),
    Ack(Box<ReceivedStored>),
}

enum Outcome {
    Dm(OwnedIncomingOutcomeV1),
    Ack(OwnedReceivedAckOutcomeV1),
}

impl Outcome {
    fn duplicate(&self) -> bool {
        match self {
            Self::Dm(value) => value.is_duplicate(),
            Self::Ack(value) => value.is_duplicate(),
        }
    }

    fn same(&self, retry: &Self) {
        match (self, retry) {
            (Self::Dm(first), Self::Dm(retry)) => same_outcome(first, retry),
            (Self::Ack(first), Self::Ack(retry)) => same_received(first, retry),
            _ => panic!("native file package returned a different receipt kind"),
        }
    }
}

async fn snapshot(case: &PackageCase, source: Source) -> Snapshot {
    match source {
        Source::Dm => Snapshot::Dm(Box::new(case.base.fixture.receiver.stored(&case.dm).await)),
        Source::Ack => Snapshot::Ack(Box::new(case.base.read(&case.base.ack).await)),
    }
}

fn unchanged_snapshot(before: &Snapshot, after: &Snapshot) {
    match (before, after) {
        (Snapshot::Dm(before), Snapshot::Dm(after)) => unchanged(before, after),
        (Snapshot::Ack(before), Snapshot::Ack(after)) => same_received_store(before, after),
        _ => panic!("native file package compared a different store kind"),
    }
}

fn exact_candidate<'a>(
    opened: &'a OpenedEncryptedFilePackageV1,
    expected: &SealedSubmission,
) -> &'a SealedSubmission {
    assert_eq!(opened.submissions().len(), 1);
    let actual = &opened.submissions()[0];
    assert!(
        actual.eq(expected),
        "native file package changed an opaque candidate field"
    );
    actual
}

async fn open(
    controller: &Controller,
    package: &EncodedEncryptedFilePackageV1,
    route: &RecipientRoute,
) -> Result<OpenedEncryptedFilePackageV1, NativeLifecycleErrorV1> {
    let request = checked(NativeFilePackageOpenRequestV1::new(
        package.as_bytes(),
        route,
        checked(ExpiryBucket::new(800)),
        MAX_FILE_PACKAGE_BYTES_V1,
    ));
    match controller {
        Controller::First(owner) => owner.open_file_package_v1(&request).await,
        Controller::Recovered(owner) => owner.open_file_package_v1(&request).await,
    }
}

async fn apply(
    controller: &Controller,
    case: &PackageCase,
    source: Source,
    candidate: &SealedSubmission,
) -> Result<Outcome, NativeLifecycleErrorV1> {
    match source {
        Source::Dm => {
            let request = checked(OwnedIncomingRequestV1::new(
                ConversationId::from_bytes([41; 32]),
                case.dm.peer,
                case.dm.sender,
                checked(ExpiryBucket::new(800)),
                &case.dm.route,
                candidate.durable_operation_id(),
                candidate.ciphertext().as_bytes(),
            ));
            match controller {
                Controller::First(owner) => owner.receive_and_commit_dm_v1(&request).await,
                Controller::Recovered(owner) => owner.receive_and_commit_dm_v1(&request).await,
            }
            .map(Outcome::Dm)
        }
        Source::Ack => {
            let input = &case.base.ack.input;
            let request = checked(OwnedReceivedAckRequestV1::new(
                input.conversation,
                input.peer,
                input.sender,
                checked(ExpiryBucket::new(800)),
                &input.route,
                candidate.durable_operation_id(),
                candidate.ciphertext().as_bytes(),
            ));
            match controller {
                Controller::First(owner) => owner.receive_and_commit_ack_v1(&request).await,
                Controller::Recovered(owner) => owner.receive_and_commit_ack_v1(&request).await,
            }
            .map(Outcome::Ack)
        }
    }
}

async fn start(local: &LocalSet, party: &Party) -> (Controller, NativeLifecycleObserverV1) {
    let (controller, observation) = Controller::new(local, party.kind);
    observation.observe(NativeLifecycleObservationV1::Active);
    tokio::task::yield_now().await;
    checked(timeout(BOUND, controller.unlock(party)).await);
    (controller, observation)
}

async fn stop(controller: Controller, party: &Party) {
    checked(timeout(BOUND, controller.shutdown()).await);
    incoming_released(party.id).await;
}

async fn opened(
    controller: &Controller,
    case: &PackageCase,
    source: Source,
    package: &EncodedEncryptedFilePackageV1,
) -> OpenedEncryptedFilePackageV1 {
    checked(checked(
        timeout(BOUND, open(controller, package, case.route(source))).await,
    ))
}

async fn applied(
    controller: &Controller,
    case: &PackageCase,
    source: Source,
    candidate: &SealedSubmission,
) -> Outcome {
    checked(checked(
        timeout(BOUND, apply(controller, case, source, candidate)).await,
    ))
}

async fn open_only(
    local: &LocalSet,
    case: &PackageCase,
    source: Source,
    package: &EncodedEncryptedFilePackageV1,
) {
    let before = snapshot(case, source).await;
    let (controller, _observation) = start(local, &case.base.fixture.receiver).await;
    let value = opened(&controller, case, source, package).await;
    exact_candidate(&value, case.expected(source));
    stop(controller, &case.base.fixture.receiver).await;
    // Direct repository observation occurs only after the native owner closes.
    unchanged_snapshot(&before, &snapshot(case, source).await);
}

fn advanced(
    source: Source,
    before: &Snapshot,
    after: &Snapshot,
    outcome: &Outcome,
    case: &PackageCase,
) {
    match (source, before, after, outcome) {
        (Source::Dm, Snapshot::Dm(before), Snapshot::Dm(after), Outcome::Dm(outcome)) => {
            advanced_once(before, after, false);
            receipt_matches(outcome, after, &case.dm);
        }
        (Source::Ack, Snapshot::Ack(before), Snapshot::Ack(after), Outcome::Ack(outcome)) => {
            advanced_received(before, after);
            received_matches(outcome, after, &case.base.ack);
        }
        _ => panic!("native file package advanced a different store kind"),
    }
}

async fn source_roundtrip(
    local: &LocalSet,
    case: &PackageCase,
    source: Source,
    package: &EncodedEncryptedFilePackageV1,
) {
    open_only(local, case, source, package).await;
    let before = snapshot(case, source).await;
    let (controller, _observation) = start(local, &case.base.fixture.receiver).await;
    let first_open = opened(&controller, case, source, package).await;
    let first = applied(
        &controller,
        case,
        source,
        exact_candidate(&first_open, case.expected(source)),
    )
    .await;
    assert!(!first.duplicate());

    // Reopen the original bytes and retry through the same custodied owner.
    let repeated_open = opened(&controller, case, source, package).await;
    first.same(
        &applied(
            &controller,
            case,
            source,
            exact_candidate(&repeated_open, case.expected(source)),
        )
        .await,
    );
    stop(controller, &case.base.fixture.receiver).await;
    let settled = snapshot(case, source).await;
    advanced(source, &before, &settled, &first, case);

    // Reopened native custody must return the same candidate and exact receipt.
    let (controller, _observation) = start(local, &case.base.fixture.receiver).await;
    let reopened = opened(&controller, case, source, package).await;
    first.same(
        &applied(
            &controller,
            case,
            source,
            exact_candidate(&reopened, case.expected(source)),
        )
        .await,
    );
    stop(controller, &case.base.fixture.receiver).await;
    unchanged_snapshot(&settled, &snapshot(case, source).await);
}

async fn roundtrip(root: &Path, id: u16, kind: Kind, local: &LocalSet) {
    let case = Box::pin(PackageCase::new(root, id, kind)).await;
    let ack_package = case.package(Source::Ack);
    let dm_package = case.package(Source::Dm);
    source_roundtrip(local, &case, Source::Ack, &ack_package).await;
    source_roundtrip(local, &case, Source::Dm, &dm_package).await;
    let settled = case.base.read(&case.base.ack).await;
    case.base
        .assert_original_retries(&case.base.ack, &settled)
        .await;
    case.base.fixture.released().await;
}

fn assert_fenced(controller: &Controller) {
    match controller {
        Controller::First(owner) => assert_eq!(owner.state(), FirstDeviceUnlockStateV1::Fenced),
        Controller::Recovered(owner) => {
            assert_eq!(owner.state(), RecoveredDeviceUnlockStateV1::Fenced);
        }
    }
}

async fn lock_cut(root: &Path, id: u16, kind: Kind, point: Point, local: &LocalSet) {
    let case = Box::pin(PackageCase::new(root, id, kind)).await;
    let package = case.package(Source::Dm);
    let before = snapshot(&case, Source::Dm).await;
    let (controller, observation) = start(local, &case.base.fixture.receiver).await;
    let (guard, mut reached) = recovery_faults::arm(point);
    let mut pending = Box::pin(open(&controller, &package, case.route(Source::Dm)));
    tokio::select! {
        value = &mut reached => checked(value),
        _ = &mut pending => panic!("native file package missed cancellation cut"),
        () = sleep(Duration::from_secs(5)) => panic!("native file package open did not reach cut"),
    }
    observation.lock();
    assert!(matches!(
        checked(timeout(BOUND, pending).await),
        Err(NativeLifecycleErrorV1::Interrupted)
    ));
    drop(guard);
    incoming_released(case.base.fixture.receiver.id).await;
    assert_fenced(&controller);
    // Lock is neither an implicit unlock nor a fallback package-open authority.
    assert!(
        checked(timeout(BOUND, open(&controller, &package, case.route(Source::Dm))).await).is_err()
    );
    stop(controller, &case.base.fixture.receiver).await;
    unchanged_snapshot(&before, &snapshot(&case, Source::Dm).await);
    case.base.fixture.released().await;
}

#[test]
fn native_file_package_roundtrip() {
    if std::env::var_os("WOBBEGONG_RUN_NATIVE_FILE_PACKAGE_TEST").as_deref()
        != Some(OsStr::new("1"))
    {
        return;
    }
    let root = test_root(READY).expect("explicit private native file package campaign required");
    let executor = checked(
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build(),
    );
    let local = LocalSet::new();
    local.block_on(&executor, async {
        Box::pin(roundtrip(&root, 4600, Kind::First, &local)).await;
        Box::pin(roundtrip(&root, 4620, Kind::Recovered, &local)).await;
        for (id, kind, point) in [
            (4640, Kind::First, Point::PackageOpenBegun),
            (4650, Kind::First, Point::PackageOpenPrepared),
            (4660, Kind::First, Point::PackageOpenChecked),
            (4670, Kind::Recovered, Point::PackageOpenBegun),
            (4680, Kind::Recovered, Point::PackageOpenPrepared),
            (4690, Kind::Recovered, Point::PackageOpenChecked),
        ] {
            lock_cut(&root, id, kind, point, &local).await;
        }
    });
    complete(&root, READY, b"native-file-package-v1:4:8:6\n");
}
