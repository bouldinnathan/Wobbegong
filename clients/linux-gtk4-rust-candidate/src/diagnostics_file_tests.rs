use super::*;
use crate::model::{Action, Model};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);
struct Root(std::path::PathBuf);
impl Root {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "wbg-diagnostics-file-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }
}
impl Drop for Root {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}
fn export() -> DiagnosticsExport {
    let mut model = Model::new().unwrap();
    for action in [Action::Create, Action::Approve, Action::Unlock] {
        model.dispatch(action).unwrap();
    }
    model
        .diagnostics_export(model.diagnostics_context().unwrap())
        .unwrap()
}

#[test]
fn publishes_exact_redacted_bytes_with_private_permissions() {
    let root = Root::new();
    let target = root.0.join("diagnostics.txt");
    let export = export();
    let staged = Staged::prepare(&target, &export).unwrap();
    assert_eq!(std::fs::read_dir(&root.0).unwrap().count(), 0);
    assert_eq!(
        staged.publish(|| true).map(Published::sync),
        Ok(Durability::Durable)
    );
    assert_eq!(std::fs::read(&target).unwrap(), export.as_bytes());
    assert_eq!(
        std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn cancellation_or_drop_leaves_no_destination_or_staging_name() {
    let root = Root::new();
    let target = root.0.join("cancelled.txt");
    assert_eq!(
        Staged::prepare(&target, &export())
            .unwrap()
            .publish(|| false)
            .map(Published::sync),
        Err(Failure::Refused)
    );
    drop(Staged::prepare(&target, &export()).unwrap());
    assert_eq!(std::fs::read_dir(&root.0).unwrap().count(), 0);
}

#[test]
fn late_existing_file_or_symlink_is_never_replaced() {
    let root = Root::new();
    let target = root.0.join("existing.txt");
    let staged = Staged::prepare(&target, &export()).unwrap();
    std::fs::write(&target, b"keep").unwrap();
    assert_eq!(
        staged.publish(|| true).map(Published::sync),
        Err(Failure::DestinationExists)
    );
    assert_eq!(std::fs::read(&target).unwrap(), b"keep");
    let link = root.0.join("link.txt");
    let staged = Staged::prepare(&link, &export()).unwrap();
    symlink(&target, &link).unwrap();
    assert_eq!(
        staged.publish(|| true).map(Published::sync),
        Err(Failure::DestinationExists)
    );
    assert_eq!(std::fs::read(&target).unwrap(), b"keep");
    assert_eq!(std::fs::read_dir(&root.0).unwrap().count(), 2);
}

#[test]
fn invalid_paths_and_symlink_ancestors_are_refused() {
    let root = Root::new();
    let link = root.0.join("link");
    symlink(&root.0, &link).unwrap();
    for path in [
        Path::new("relative").to_owned(),
        root.0.join("../outside"),
        root.0.join("./dot"),
        link.join("file"),
    ] {
        assert!(matches!(
            Staged::prepare(&path, &export()),
            Err(Failure::InvalidDestination)
        ));
    }
    assert_eq!(std::fs::read_dir(&root.0).unwrap().count(), 1);
}

#[test]
fn replacing_parent_path_cannot_redirect_staged_publication() {
    let root = Root::new();
    let parent = root.0.join("chosen");
    std::fs::create_dir(&parent).unwrap();
    let bytes = export();
    let staged = Staged::prepare(&parent.join("report"), &bytes).unwrap();
    let moved = root.0.join("moved");
    std::fs::rename(&parent, &moved).unwrap();
    std::fs::create_dir(&parent).unwrap();
    assert_eq!(
        staged.publish(|| true).map(Published::sync),
        Ok(Durability::Durable)
    );
    assert!(!parent.join("report").exists());
    assert_eq!(
        std::fs::read(moved.join("report")).unwrap(),
        bytes.as_bytes()
    );
}

#[test]
fn process_death_discards_unpublished_inode() {
    const KEY: &str = "WBG_DIAGNOSTICS_STAGING_CHILD";
    if let Some(root) = std::env::var_os(KEY) {
        let root = std::path::PathBuf::from(root);
        let _staged = Staged::prepare(&root.join("report"), &export()).unwrap();
        std::fs::write(root.join("ready"), b"staged").unwrap();
        loop {
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
    }
    let root = Root::new();
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "diagnostics_file::tests::process_death_discards_unpublished_inode",
        ])
        .env(KEY, &root.0)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let end = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !root.0.join("ready").exists() && std::time::Instant::now() < end {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let ready = root.0.join("ready").exists();
    if child.try_wait().unwrap().is_none() {
        child.kill().unwrap();
    }
    assert!(!child.wait().unwrap().success());
    assert!(ready, "child did not reach unnamed staging");
    std::fs::remove_file(root.0.join("ready")).unwrap();
    assert_eq!(std::fs::read_dir(&root.0).unwrap().count(), 0);
}
