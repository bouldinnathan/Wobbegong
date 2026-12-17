//! Explicit private-bus fixture only; synthetic secrets, never the desktop bus.
use super::super::owner_service;
use super::*;
use oo7::Secret;
use std::{
    collections::HashMap,
    io::{BufRead, Read, Write as _},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::PathBuf,
};

pub(super) fn fixture_root() -> PathBuf {
    assert_eq!(std::env::var("WOBBEGONG_OWNER_FIXTURE").unwrap(), "1");
    let address = std::env::var("DBUS_SESSION_BUS_ADDRESS").unwrap();
    assert!(address.starts_with("unix:abstract=wbg-product-owner-"));
    let root = PathBuf::from(std::env::var_os("WOBBEGONG_OWNER_FIXTURE_ROOT").unwrap());
    let m = root.symlink_metadata().unwrap();
    assert!(m.is_dir() && !m.file_type().is_symlink());
    assert_eq!(m.mode() & 0o777, 0o700);
    assert_eq!(m.uid(), nix::unistd::Uid::effective().as_raw());
    assert_eq!(
        m.dev(),
        std::env::var("WOBBEGONG_OWNER_FIXTURE_DEV")
            .unwrap()
            .parse::<u64>()
            .unwrap()
    );
    assert_eq!(
        m.ino(),
        std::env::var("WOBBEGONG_OWNER_FIXTURE_INO")
            .unwrap()
            .parse::<u64>()
            .unwrap()
    );
    root
}
fn database(path: &std::path::Path) -> Connection {
    let connection = Connection::open(path).unwrap();
    connection
        .pragma_update(None, "key", "synthetic-private-fixture-key")
        .unwrap();
    connection
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires the owned private-bus/keyring controller and explicit opt-in"]
async fn product_writer_owner_replacement() {
    tokio::time::timeout(std::time::Duration::from_secs(25), run())
        .await
        .unwrap();
}
async fn run() {
    let root = fixture_root();
    let owner = std::env::var("WOBBEGONG_OWNER_FIXTURE_OWNER").unwrap();
    let session = owner_service::encrypted().await.unwrap();
    let qualified = session
        .qualify()
        .await
        .unwrap()
        .expect("reviewed backend required");
    assert_eq!(qualified.writer().unique_owner, owner);
    let collection = session.service().session_collection().await.unwrap();
    assert!(!collection.is_locked().await.unwrap());
    let attributes = HashMap::from([("wbg-test", "product-owner-persistence-v1")]);
    let item = collection
        .create_item(
            "Synthetic product witness",
            &attributes,
            Secret::blob(b"synthetic-before"),
            false,
            None,
        )
        .await
        .unwrap();
    assert_eq!(item.secret().await.unwrap().as_bytes(), b"synthetic-before");
    let path = root.join("pending.db");
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    let connection = database(&path);
    connection.execute_batch(TABLE_SQL).unwrap();
    let profile = super::super::RepositoryProfile::new(1, 1).unwrap();
    let context = WitnessContext::new(&[42; 32], [43; 32], profile).unwrap();
    let pending = begin_qualified(&connection, [1; 32], [2; 32], &context, &qualified).unwrap();
    let record = load(&connection).unwrap().unwrap();
    assert!(record.attempt.is_some() && record.witness.is_some());
    authenticate(&record, Some(&context)).unwrap();
    let reopened = database(&path);
    assert!(load(&reopened).unwrap().as_ref() == Some(&record));
    drop(reopened);
    assert_ne!(&std::fs::read(&path).unwrap()[..16], b"SQLite format 3\0");
    session.validate_qualified(Some(&qualified)).await.unwrap();
    item.set_secret(Secret::blob(b"synthetic-after"))
        .await
        .unwrap();
    assert_eq!(item.secret().await.unwrap().as_bytes(), b"synthetic-after");
    // Model caller disappearance after dispatch, before journal completion.
    drop(pending);
    println!("READY product-witness-persisted");
    std::io::stdout().flush().unwrap();
    let replacement = control_line(81);
    assert!(replacement.len() <= 80 && replacement.ends_with('\n'));
    let replacement =
        zbus::names::OwnedUniqueName::try_from(replacement.trim().to_owned()).unwrap();
    assert_ne!(owner, replacement.as_str());
    assert!(session.validate_qualified(Some(&qualified)).await.is_err());
    assert!(session.qualify().await.is_err());
    assert!(
        item.set_secret(Secret::blob(b"must-not-follow-owner"))
            .await
            .is_err()
    );
    assert!(item.secret().await.is_err());
    assert!(collection.search_items(&attributes).await.is_err());
    assert!(load(&connection).unwrap().as_ref() == Some(&record));
    let _fresh = fresh_replacement(replacement.as_str(), &attributes).await;
    let mut reopened = database(&path);
    {
        let transaction = reopened.transaction().unwrap();
        assert!(reconcile_in(&transaction, [1; 32], Some(&context)).is_err());
    }
    assert!(load(&reopened).unwrap().as_ref() == Some(&record));
    let transaction = reopened.transaction().unwrap();
    reconcile_in(&transaction, [2; 32], Some(&context)).unwrap();
    transaction.commit().unwrap();
    assert!(load(&reopened).unwrap().is_none());
    println!("PASS product-witness-encrypted-owner-replacement");
    std::io::stdout().flush().unwrap();
    assert_eq!(control_line(16), "done\n");
}

pub(super) fn control_line(limit: u64) -> String {
    let stdin = std::io::stdin();
    let mut polls = [rustix::event::PollFd::new(
        &stdin,
        rustix::event::PollFlags::IN,
    )];
    assert_eq!(
        rustix::event::poll(
            &mut polls,
            Some(&rustix::event::Timespec {
                tv_sec: 10,
                tv_nsec: 0
            })
        )
        .unwrap(),
        1
    );
    let mut line = String::new();
    stdin.lock().take(limit).read_line(&mut line).unwrap();
    line
}
async fn fresh_replacement(
    replacement: &str,
    attributes: &HashMap<&str, &str>,
) -> (owner_service::Session, owner_service::QualifiedWriter) {
    let fresh = owner_service::encrypted().await.unwrap();
    let fresh_writer = fresh
        .qualify()
        .await
        .unwrap()
        .expect("replacement backend required");
    assert_eq!(fresh_writer.writer().unique_owner, replacement);
    let fresh_collection = fresh.service().session_collection().await.unwrap();
    assert!(
        fresh_collection
            .search_items(attributes)
            .await
            .unwrap()
            .is_empty()
    );
    let fresh_item = fresh_collection
        .create_item(
            "Synthetic replacement",
            attributes,
            Secret::blob(b"replacement-only"),
            false,
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        fresh_item.secret().await.unwrap().as_bytes(),
        b"replacement-only"
    );
    fresh_item.delete(None).await.unwrap();
    (fresh, fresh_writer)
}
