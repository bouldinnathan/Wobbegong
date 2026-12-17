//! Local bounded-file evidence, not native contact or GTK acceptance.
use super::*;
use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

struct Root(PathBuf);
impl Root {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "wobbegong-contact-input-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn file(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, bytes).unwrap();
        path
    }
}
impl Drop for Root {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn package(invite: &[u8], history: &[u8]) -> Vec<u8> {
    let mut bytes = INVITATION_MAGIC.to_vec();
    bytes.extend_from_slice(&u32::try_from(invite.len()).unwrap().to_be_bytes());
    bytes.extend_from_slice(&u32::try_from(history.len()).unwrap().to_be_bytes());
    bytes.extend_from_slice(invite);
    bytes.extend_from_slice(history);
    bytes
}

#[test]
fn invitation_file_matches_packager_vector_and_streams_with_existing_bound() {
    assert_eq!(
        package(b"invite", b"history"),
        b"WBG-INVITE\0\x01\0\0\0\x06\0\0\0\x07invitehistory"
    );
    let root = Root::new();
    let history = vec![7; MAX_HISTORY_IMPORT_BYTES_V1];
    let invite = vec![9; MAX_INVITE_BYTES_V1];
    let path = root.file("contact.wbg-invite", &package(&invite, &history));
    let mut input = Input::new();
    input.select(Pick::Invite, &path).unwrap();
    assert!(input.ready());
    assert_eq!(input.invite().unwrap(), invite);
    assert_eq!(input.total().unwrap(), history.len());
    // Replacing the pathname never changes the pinned source.
    fs::rename(&path, root.0.join("held")).unwrap();
    root.file("contact.wbg-invite", b"replacement");
    while input.offset().unwrap() < history.len() {
        input.prepare_chunk().unwrap();
        let offset = input.offset().unwrap();
        let chunk = input.chunk().unwrap();
        assert_eq!(chunk, &history[offset..offset + chunk.len()]);
        assert!(input.invite().unwrap().len() + chunk.len() <= Input::MAX_BYTES);
        let pointer = chunk.as_ptr();
        input.prepare_chunk().unwrap();
        assert_eq!(input.chunk().unwrap().as_ptr(), pointer);
        input.advance().unwrap();
    }
    assert!(input.prepare_chunk().is_err());
}

#[test]
fn actual_python_packager_output_enters_the_existing_bounded_input() {
    let root = Root::new();
    let invite = root.file("invite", b"public synthetic invite");
    let history = vec![7; MAX_HISTORY_CHUNK_BYTES_V1 + 1];
    let history_path = root.file("history", &history);
    let output = root.0.join("contact.wbg-invite");
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/contact_invitation.py");
    let result = std::process::Command::new("python3")
        .arg("-B")
        .arg(script)
        .arg("--invite")
        .arg(invite)
        .arg("--history")
        .arg(history_path)
        .arg("--output")
        .arg(&output)
        .output()
        .unwrap();
    assert!(result.status.success());
    let mut input = Input::new();
    input.select(Pick::Invite, &output).unwrap();
    assert!(input.ready());
    assert_eq!(input.invite().unwrap(), b"public synthetic invite");
    while input.offset().unwrap() < history.len() {
        input.prepare_chunk().unwrap();
        let start = input.offset().unwrap();
        assert_eq!(
            input.chunk().unwrap(),
            &history[start..start + input.chunk().unwrap().len()]
        );
        input.advance().unwrap();
    }
}

#[test]
fn malformed_invitation_headers_lengths_and_trailing_bytes_do_not_install_inputs() {
    let root = Root::new();
    let good = package(b"invite", b"history");
    let mut cases = vec![good[..19].to_vec(), good[..good.len() - 1].to_vec()];
    let mut trailing = good.clone();
    trailing.push(0);
    cases.push(trailing);
    let mut version = good.clone();
    version[11] = 2;
    cases.push(version);
    for (range, lengths) in [
        (12..16, [0, 513, u32::MAX]),
        (
            16..20,
            [
                0,
                u32::try_from(MAX_HISTORY_IMPORT_BYTES_V1 + 1).unwrap(),
                u32::MAX,
            ],
        ),
    ] {
        for length in lengths {
            let mut bad = good.clone();
            bad[range.clone()].copy_from_slice(&length.to_be_bytes());
            cases.push(bad);
        }
    }
    for bytes in cases {
        let mut input = Input::new();
        assert!(
            input
                .select(Pick::Invite, &root.file("bad", &bytes))
                .is_err()
        );
        assert!(input.missing(Pick::Invite) && input.missing(Pick::History));
    }
}

#[test]
fn packaged_history_cannot_replace_selected_history_or_accept_growth() {
    let root = Root::new();
    let bytes = package(b"invite", b"history");
    let path = root.file("package", &bytes);
    let mut input = Input::new();
    input
        .select(Pick::History, &root.file("history", b"original"))
        .unwrap();
    assert!(input.select(Pick::Invite, &path).is_err());
    assert!(input.missing(Pick::Invite));
    input.prepare_chunk().unwrap();
    assert_eq!(input.chunk().unwrap(), b"original");
    for changed in [
        bytes[..bytes.len() - 1].to_vec(),
        [bytes.as_slice(), b"extra"].concat(),
    ] {
        fs::write(&path, &bytes).unwrap();
        let mut input = Input::new();
        input.select(Pick::Invite, &path).unwrap();
        fs::write(&path, changed).unwrap();
        assert!(input.prepare_chunk().is_err());
        assert_eq!(input.offset().unwrap(), 0);
        assert!(input.chunk().is_err());
    }
}

#[test]
fn packaged_selection_starts_original_history_upload_without_contact_authority() {
    use super::super::{Action, Contents, Kind, UntrustedCommandV1};
    let root = Root::new();
    let mut value = Contents::new();
    value.input_action(Action::Import).unwrap();
    value.input_action(Action::ChooseInvite).unwrap();
    value
        .picked(
            Pick::Invite,
            Some(&root.file("invite", &package(b"invite", b"history"))),
        )
        .unwrap();
    assert!(!value.can(Action::ChooseHistory));
    assert!(!value.can(Action::Confirm));
    assert!(!value.may_have_effect());
    value.input_action(Action::Compare).unwrap();
    value.prepare_contact_command(Kind::ImportBegin).unwrap();
    assert!(matches!(
        value.contact_command(Kind::ImportBegin).unwrap(),
        UntrustedCommandV1::BeginHistoryImport { total_bytes: 7 }
    ));
    assert!(!value.can(Action::Confirm));
}

#[test]
fn bounded_regular_files_only_and_no_replacement_selection() {
    let root = Root::new();
    for (pick, limit) in [
        (Pick::Invite, MAX_INVITE_BYTES_V1),
        (Pick::History, MAX_HISTORY_IMPORT_BYTES_V1),
    ] {
        for size in [0, limit + 1] {
            let path = root.file("bad", &vec![1; size]);
            assert!(Input::new().select(pick, &path).is_err());
        }
        let path = root.file("good", &vec![1; limit]);
        let mut input = Input::new();
        input.select(pick, &path).unwrap();
        assert!(input.select(pick, &path).is_err());
        assert!(Input::new().select(pick, &root.0).is_err());
        assert!(Input::new().select(pick, Path::new("relative")).is_err());
        let link = root.0.join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(Input::new().select(pick, &link).is_err());
        fs::remove_file(link).unwrap();
    }
    let fifo = root.0.join("fifo");
    rustix::fs::mkfifoat(rustix::fs::CWD, &fifo, Mode::RUSR | Mode::WUSR).unwrap();
    assert!(Input::new().select(Pick::History, &fifo).is_err());
}

#[test]
fn upload_streams_one_chunk_and_keeps_it_exact_under_backpressure() {
    let root = Root::new();
    let bytes = vec![7; MAX_HISTORY_IMPORT_BYTES_V1];
    let mut input = Input::new();
    input
        .select(Pick::History, &root.file("history", &bytes))
        .unwrap();
    input
        .select(Pick::Invite, &root.file("invite", b"signed invite"))
        .unwrap();
    assert!(input.ready());
    assert_eq!(input.invite().unwrap(), b"signed invite");
    let mut received = 0;
    while received < bytes.len() {
        input.prepare_chunk().unwrap();
        let pointer = input.chunk().unwrap().as_ptr();
        let length = input.chunk().unwrap().len();
        for _ in 0..4 {
            input.prepare_chunk().unwrap();
            assert_eq!(input.chunk().unwrap().as_ptr(), pointer);
            assert_eq!(input.offset().unwrap(), received);
            assert!(input.chunk().unwrap().len() <= MAX_HISTORY_CHUNK_BYTES_V1);
            assert_eq!(input.chunk().unwrap(), &bytes[received..received + length]);
        }
        input.advance().unwrap();
        received += length;
        assert!(input.chunk().is_err());
    }
    assert_eq!(input.offset().unwrap(), input.total().unwrap());
    assert!(input.prepare_chunk().is_err());
    assert!(input.advance().is_err());
}

#[test]
fn replacement_path_is_never_reopened_and_invite_is_copied_once() {
    let root = Root::new();
    let path = root.file("history", b"original history");
    let invite = root.file("invite", b"original invite");
    let mut input = Input::new();
    input.select(Pick::History, &path).unwrap();
    input.select(Pick::Invite, &invite).unwrap();
    fs::rename(&path, root.0.join("held")).unwrap();
    root.file("history", b"replacement");
    fs::write(invite, b"changed invite").unwrap();
    input.prepare_chunk().unwrap();
    assert_eq!(input.chunk().unwrap(), b"original history");
    assert_eq!(input.invite().unwrap(), b"original invite");
}

#[test]
fn short_or_growing_open_history_refuses_without_advancing() {
    let root = Root::new();
    for changed in [&b"x"[..], &b"more than original"[..]] {
        let path = root.file("history", b"original");
        let mut input = Input::new();
        input.select(Pick::History, &path).unwrap();
        fs::write(&path, changed).unwrap();
        assert!(input.prepare_chunk().is_err());
        assert_eq!(input.offset().unwrap(), 0);
        assert!(input.chunk().is_err());
    }
}

#[test]
fn every_upload_step_checks_exact_progress_and_retires_before_the_next_command() {
    use super::super::{
        Action, Contents, Kind, Phase, ReferenceKindV1, UntrustedCommandV1, UntrustedReferenceV1,
        UntrustedViewV1,
    };
    let root = Root::new();
    let mut value = Contents::new();
    value.input_action(Action::Import).unwrap();
    for (pick, action, path) in [
        (
            Pick::Invite,
            Action::ChooseInvite,
            root.file("invite", b"invite"),
        ),
        (
            Pick::History,
            Action::ChooseHistory,
            root.file("history", &vec![9; MAX_HISTORY_CHUNK_BYTES_V1 + 1]),
        ),
    ] {
        value.input_action(action).unwrap();
        value.picked(pick, Some(&path)).unwrap();
    }
    value.input_action(Action::Compare).unwrap();
    let candidate_bytes = [3; 16];
    let total = u32::try_from(MAX_HISTORY_CHUNK_BYTES_V1 + 1).unwrap();
    for (kind, received, complete) in [
        (Kind::ImportBegin, 0, false),
        (
            Kind::ImportAppend,
            u32::try_from(MAX_HISTORY_CHUNK_BYTES_V1).unwrap(),
            false,
        ),
        (Kind::ImportAppend, total, false),
        (Kind::ImportFinish, total, true),
    ] {
        assert!(value.phase == Phase::Queue && value.after.as_ref().unwrap().kind == kind);
        value.prepare_contact_command(kind).unwrap();
        let command = value.contact_command(kind).unwrap();
        match command {
            UntrustedCommandV1::AppendHistoryImport { offset, bytes, .. } => {
                assert_eq!(offset + u32::try_from(bytes.len()).unwrap(), received);
                assert!(bytes.iter().all(|byte| *byte == 9));
            }
            UntrustedCommandV1::BeginHistoryImport { total_bytes } => {
                assert_eq!(total_bytes, total);
            }
            UntrustedCommandV1::FinishHistoryImport { .. } => (),
            _ => panic!("unexpected command"),
        }
        value.kind = kind;
        value.phase = Phase::Available;
        let view = |received_bytes, total_bytes, complete| UntrustedViewV1::HistoryImport {
            candidate: UntrustedReferenceV1::new(
                ReferenceKindV1::HistoryCandidate,
                &candidate_bytes,
            )
            .unwrap(),
            received_bytes,
            total_bytes,
            complete,
        };
        assert!(
            value
                .validate(&view(received, total + 1, complete))
                .is_err()
        );
        assert!(
            value
                .validate(&view(received + 1, total, complete))
                .is_err()
        );
        assert!(value.validate(&view(received, total, !complete)).is_err());
        if kind != Kind::ImportBegin {
            let bad_bytes = [4; 16];
            let wrong = UntrustedViewV1::HistoryImport {
                candidate: UntrustedReferenceV1::new(ReferenceKindV1::HistoryCandidate, &bad_bytes)
                    .unwrap(),
                received_bytes: received,
                total_bytes: total,
                complete,
            };
            assert!(value.validate(&wrong).is_err());
        }
        value.capture(&view(received, total, complete)).unwrap();
        value.phase = Phase::Visible;
        value.upload_next().unwrap();
        assert!(value.phase == Phase::Retire);
        assert!(!value.can(Action::Confirm) && !value.may_have_effect());
        // Actual peer ACK is exercised separately by the protocol; this local
        // simulation only verifies that the model cannot skip its retirement.
        value.phase = Phase::Queue;
    }
    assert!(value.after.as_ref().unwrap().kind == Kind::Comparison);
    assert!(matches!(
        value.contact_command(Kind::Comparison).unwrap(),
        UntrustedCommandV1::VerifyContact {
            invite: b"invite",
            ..
        }
    ));
}
