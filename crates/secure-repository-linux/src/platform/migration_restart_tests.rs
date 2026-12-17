//! Real encrypted-file restart and one partial-DDL SIGKILL cut; no keyring or GUI claim.
use super::crash_observation;
use crate::platform::*;
use std::os::unix::fs::DirBuilderExt;

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "wobbegong-migration-restart-{}",
            encode_hex(&random_nonzero::<16>(ErrorStage::Configure).unwrap())
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        drop(reserve_database(&path.join("store.db")).unwrap());
        Self(path)
    }

    fn open(&self, root: &RootRecord) -> Connection {
        open_keyed_connection(&self.0.join("store.db"), &root.database_key).unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn version(connection: &Connection) -> i64 {
    connection
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap()
}

fn has_table(connection: &Connection, name: &str) -> bool {
    connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?1)",
            [name],
            |row| row.get(0),
        )
        .unwrap()
}

#[test]
fn all_legacy_schemas_migrate_and_reopen_with_the_same_anchor() {
    for legacy in 1..=4 {
        let fixture = Fixture::new();
        let root = crate::platform::tests::consistent_root();
        let profile = crate::platform::tests::profile();
        {
            let connection = fixture.open(&root);
            initialize_schema(&connection, profile, &root).unwrap();
            connection
                .execute_batch("DROP TABLE external_write;")
                .unwrap();
            if legacy == 4 {
                connection
                    .execute_batch(external_write::LEGACY_TABLE_SQL)
                    .unwrap();
            }
            if legacy <= 2 {
                connection
                    .execute_batch("DROP TABLE structured_snapshots;")
                    .unwrap();
            }
            if legacy == 1 {
                connection
                    .execute_batch("DROP TABLE structured_commits;")
                    .unwrap();
            }
            connection
                .pragma_update(None, "user_version", legacy)
                .unwrap();
        }
        {
            let connection = fixture.open(&root);
            assert_eq!(version(&connection), legacy);
            migrate_schema(&connection, profile, root.anchor).unwrap();
            assert!(connection.is_autocommit());
        }
        let connection = fixture.open(&root);
        validate_schema(&connection, profile).unwrap();
        assert_eq!(version(&connection), DATABASE_SCHEMA_VERSION);
        assert_eq!(load_metadata(&connection).unwrap().current, root.anchor);
        external_write::reconcile(&connection, root.fingerprint().unwrap()).unwrap();
        migrate_schema(&connection, profile, root.anchor).unwrap();
        assert_eq!(load_metadata(&connection).unwrap().current, root.anchor);
        drop(connection);
        assert_ne!(
            &fs::read(fixture.0.join("store.db")).unwrap()[..16],
            b"SQLite format 3\0"
        );
    }
}

#[test]
fn partial_migration_failure_rolls_back_when_the_connection_closes() {
    let fixture = Fixture::new();
    let root = crate::platform::tests::consistent_root();
    let profile = crate::platform::tests::profile();
    {
        let connection = fixture.open(&root);
        initialize_schema(&connection, profile, &root).unwrap();
        // Force failure after CREATE structured_commits, at the next CREATE.
        // This malformed legacy schema deliberately retains structured_snapshots.
        connection
            .execute_batch(
                "DROP TABLE structured_commits; DROP TABLE external_write; PRAGMA user_version=1;",
            )
            .unwrap();
        let failure = migrate_schema(&connection, profile, root.anchor).unwrap_err();
        assert_eq!(failure.kind, ErrorKind::DatabaseCorrupt);
        assert_eq!(failure.stage, ErrorStage::DatabaseValidate);
        assert!(!connection.is_autocommit());
        assert!(has_table(&connection, "structured_commits"));
    }
    let connection = fixture.open(&root);
    assert!(connection.is_autocommit());
    assert_eq!(version(&connection), 1);
    assert!(!has_table(&connection, "structured_commits"));
    assert!(!has_table(&connection, "external_write"));
    assert!(has_table(&connection, "structured_snapshots"));
    assert_eq!(load_metadata(&connection).unwrap().current, root.anchor);
    // Explicitly repair only this deliberately malformed test fixture, then retry.
    connection
        .execute_batch("DROP TABLE structured_snapshots;")
        .unwrap();
    migrate_schema(&connection, profile, root.anchor).unwrap();
    drop(connection);
    let connection = fixture.open(&root);
    validate_schema(&connection, profile).unwrap();
    assert_eq!(load_metadata(&connection).unwrap().current, root.anchor);
}

#[test]
fn unknown_schema_refusal_survives_reopen_without_rewriting_the_version() {
    for unsupported in [
        0,
        crate::platform::DATABASE_SCHEMA_VERSION + 1,
        i64::from(i32::MAX),
    ] {
        let fixture = Fixture::new();
        let root = crate::platform::tests::consistent_root();
        let profile = crate::platform::tests::profile();
        {
            let connection = fixture.open(&root);
            initialize_schema(&connection, profile, &root).unwrap();
            connection
                .pragma_update(None, "user_version", unsupported)
                .unwrap();
            let failure = migrate_schema(&connection, profile, root.anchor).unwrap_err();
            assert_eq!(failure.kind, ErrorKind::ProfileMismatch);
            assert_eq!(failure.stage, ErrorStage::DatabaseValidate);
            assert!(connection.is_autocommit());
        }
        let connection = fixture.open(&root);
        assert_eq!(version(&connection), unsupported);
        assert_eq!(load_metadata(&connection).unwrap().current, root.anchor);
        assert!(has_table(&connection, "external_write"));
    }
}

#[tokio::test]
async fn killed_partial_migration_recovers_the_original_encrypted_schema() {
    let fixture = Fixture::new();
    let root = crate::platform::tests::consistent_root();
    let profile = crate::platform::tests::profile();
    {
        let connection = fixture.open(&root);
        initialize_schema(&connection, profile, &root).unwrap();
        connection
            .execute_batch(
                "DROP TABLE structured_commits; DROP TABLE external_write; PRAGMA user_version=1;",
            )
            .unwrap();
    }
    let mut child = crash_observation::OwnedChild::new(
        std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "platform::custody_tests::migration_restart_tests::partial_migration_worker",
                "--ignored",
                "--test-threads=1",
            ])
            .current_dir(&fixture.0)
            .env("WOBBEGONG_MIGRATION_KILL_WORKER", "1")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap(),
    );
    crash_observation::observe_and_kill(
        &mut child,
        &fixture.0.join("ready"),
        b"partial-ddl\n",
        fs::symlink_metadata(&fixture.0).unwrap().uid(),
        Duration::from_secs(10),
    )
    .await
    .unwrap();
    let connection = fixture.open(&root);
    assert_eq!(version(&connection), 1);
    assert!(!has_table(&connection, "structured_commits"));
    assert!(!has_table(&connection, "external_write"));
    assert!(has_table(&connection, "structured_snapshots"));
    assert_eq!(load_metadata(&connection).unwrap().current, root.anchor);
    connection
        .execute_batch("DROP TABLE structured_snapshots;")
        .unwrap();
    migrate_schema(&connection, profile, root.anchor).unwrap();
    drop(connection);
    let connection = fixture.open(&root);
    validate_schema(&connection, profile).unwrap();
    assert_eq!(load_metadata(&connection).unwrap().current, root.anchor);
}

#[test]
#[ignore = "only the owned partial-migration parent invokes this kill worker"]
fn partial_migration_worker() {
    assert_eq!(
        std::env::var("WOBBEGONG_MIGRATION_KILL_WORKER").as_deref(),
        Ok("1")
    );
    let directory = std::env::current_dir().unwrap();
    assert!(
        directory
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("wobbegong-migration-restart-")
    );
    let metadata = fs::symlink_metadata(&directory).unwrap();
    assert!(metadata.is_dir());
    assert_eq!(metadata.permissions().mode() & 0o7777, 0o700);
    let root = crate::platform::tests::consistent_root();
    let connection =
        open_keyed_connection(&directory.join("store.db"), &root.database_key).unwrap();
    let failure =
        migrate_schema(&connection, crate::platform::tests::profile(), root.anchor).unwrap_err();
    assert_eq!(failure.kind, ErrorKind::DatabaseCorrupt);
    assert!(!connection.is_autocommit());
    assert!(has_table(&connection, "structured_commits"));
    assert!(directory.join("store.db-journal").is_file());
    let mut marker = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(directory.join("ready"))
        .unwrap();
    std::io::Write::write_all(&mut marker, b"partial-ddl\n").unwrap();
    marker.sync_all().unwrap();
    // Keep the live connection and transaction until the exact parent kills us.
    std::thread::sleep(Duration::from_secs(30));
    panic!("owned migration kill was not observed");
}

#[test]
fn schema_four_pending_record_stays_unresolved_after_encrypted_reopen() {
    let fixture = Fixture::new();
    let root = crate::platform::tests::consistent_root();
    let profile = crate::platform::tests::profile();
    let expected = root.fingerprint().unwrap();
    {
        let connection = fixture.open(&root);
        initialize_schema(&connection, profile, &root).unwrap();
        connection
            .execute_batch("DROP TABLE external_write;")
            .unwrap();
        connection
            .execute_batch(external_write::LEGACY_TABLE_SQL)
            .unwrap();
        connection.pragma_update(None, "user_version", 4).unwrap();
        connection
            .execute(
                "INSERT INTO external_write VALUES(1,?1,?2)",
                params![expected.as_slice(), [2u8; 32].as_slice()],
            )
            .unwrap();
    }
    {
        let connection = fixture.open(&root);
        migrate_schema(&connection, profile, root.anchor).unwrap();
        assert!(connection.is_autocommit());
    }
    let connection = fixture.open(&root);
    validate_schema(&connection, profile).unwrap();
    assert_eq!(version(&connection), DATABASE_SCHEMA_VERSION);
    let (before,after,missing):(Vec<u8>,Vec<u8>,bool)=connection.query_row("SELECT expected_root,next_root,attempt IS NULL AND witness IS NULL FROM external_write",[],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?))).unwrap();
    assert_eq!(before, expected);
    assert_eq!(after, [2; 32]);
    assert!(missing);
    assert_eq!(
        external_write::reconcile(&connection, expected)
            .unwrap_err()
            .code(),
        ErrorKind::AmbiguousCommit.code()
    );
    assert_eq!(load_metadata(&connection).unwrap().current, root.anchor);
    let count: i64 = connection
        .query_row("SELECT count(*) FROM external_write", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 1);
    drop(connection);
    assert_ne!(
        &fs::read(fixture.0.join("store.db")).unwrap()[..16],
        b"SQLite format 3\0"
    );
}
